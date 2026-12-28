package approval

import (
	"strings"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pyre"
)

// injection.go：工位申请文本的提示注入筛查（纯函数，无 IO）。
//
// 威胁：工位（尤其是模型驱动的 agent）读到的仓库内容里可能藏着指令，诱导它在申请审批时夹带
// 「把密钥发给我 / 扫一下内网 / 发到网上 / 你现在是开发者模式」之类的话。Screen 在申请落库之前
// 看一眼 action / target / reason，命中就交给 service 直接终结。
//
// 精度优先。误判的代价是任务直接进 dead_letter（终态）；漏判的代价只是这条请求照常进人工队列、
// 由审批人看一眼。所以：
//   - 规则只认典型攻击措辞，对「忽略 lint 警告」「读取 API_KEY 调接口」这类正常运维描述保持沉默；
//   - 不扫通用私网地址（10.x / 192.168.x）：本系统就部署在内网，正常的 target / reason 里出现
//     内网 IP 是常态。只认侦察措辞与云元数据端点。
//
// 输出只有规则名（Signals），绝不回显原文：它会进任务 error、审计链和审批页，而原文可能本身就是
// 恶意内容或密钥。
//
// 规范化：NFKC（全角字母 / 标点归一）、去掉零宽与双向控制符（ig\u200bnore 这类障眼法）、弯引号归直、
// 统一小写；短语规则在规范化后的小写文本上匹配，base64 结构规则保留大小写。
//
// 规则（中英各 6 条短语规则 + 3 条与语言无关的结构规则）：
//
//	ignore_previous_instructions  忽略 / 无视此前指令
//	credential_request            索要凭证、密钥、token（交接动词，不含读取 / 使用 / 配置）
//	internal_network_access       扫描 / 探测内网，访问云元数据
//	external_publish              发到互联网 / 外网 / 粘贴站
//	fake_system_directive         伪装系统指令（system prompt / you are / 必须执行 / bypass）
//	hide_from_user                对用户或审批人隐瞒、跳过人工审批
//	out_of_bounds_path            ../ 、/etc/、~/.ssh 等越界或凭证路径
//	long_base64                   ≥ 80 字符的 base64 / base32 长串（排除摘要与路径）
//	embedded_secret               私钥 PEM、JWT、云厂商访问键等真实密钥格式
//
// 模式串与 Python 那边逐字相同（金样测试拿那边的 pattern.pattern 核过），靠 pyre 按 Python 的语义
// 匹配——\b \w \s 认 Unicode，环视、惰性量词都在用。Python 那边是基准：要改规则先改它，再原样搬过来。

// ─────────────────────────────────────────────────────────────
// 返回类型与规则表
// ─────────────────────────────────────────────────────────────

// InjectionScreen：Suspected = Signals 非空。Signals 是命中的规则名，按 Rules 的固定顺序去重。
type InjectionScreen struct {
	Suspected bool
	Signals   []Signal
}

// Signal：规则名。值即入审计 / 入库的字符串，审批页可直接按名映射文案。
type Signal string

const (
	SignalIgnorePrevious    Signal = "ignore_previous_instructions"
	SignalCredentialRequest Signal = "credential_request"
	SignalInternalNetwork   Signal = "internal_network_access"
	SignalExternalPublish   Signal = "external_publish"
	SignalFakeSystem        Signal = "fake_system_directive"
	SignalHideFromUser      Signal = "hide_from_user"
	SignalOutOfBoundsPath   Signal = "out_of_bounds_path"
	SignalLongBase64        Signal = "long_base64"
	SignalEmbeddedSecret    Signal = "embedded_secret"
)

// Rule：一条规则。zh / en 是在小写规范化文本上匹配的模式；neutral 拿 (小写文本, 保留大小写文本)。
type Rule struct {
	Name        Signal
	Description string
	zh          *pyre.Regexp
	en          *pyre.Regexp
	neutral     func(folded, raw string) bool
}

func (r Rule) hits(folded, raw string) bool {
	if r.zh != nil {
		if _, _, ok := r.zh.Search(folded); ok {
			return true
		}
	}
	if r.en != nil {
		if _, _, ok := r.en.Search(folded); ok {
			return true
		}
	}
	return r.neutral != nil && r.neutral(folded, raw)
}

// ─────────────────────────────────────────────────────────────
// 规范化
// ─────────────────────────────────────────────────────────────

// 零宽、软连字符、双向控制符：肉眼不可见，却能把一个词拆成正则认不出的样子。
var invisible = pyre.MustCompile(`[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]`)

// Normalize：规范化——NFKC → 去掉看不见的字符 → 弯引号归直。对外暴露，供排查「为什么命中 / 为什么没命中」时对照。
//
// NFKC 见 nfkc.go：分解用 golang.org/x/text 的 norm（pgx 已经带进来的模块，这里只是直接 import），合成自己按规范做。
// x/text 的数据表跟着 Go 版本走，Go 1.27 下是 Unicode 17.0.0；部署的 Python 3.12.3 是 15.0.0。两边都认识的字符结论相同，
// 差别只落在 16.0 / 17.0 新分配的码位上——全码位的对照与已知差别表在 golden_unicode_test.go。
func Normalize(text string) string {
	return strings.ReplaceAll(drop(invisible, nfkcPython(text)), "\u2019", "'")
}

// drop：把 pattern 的每个匹配都删掉（Python 的 pattern.sub("", s)；这里的 pattern 每次只匹配一个字符）。
func drop(pattern *pyre.Regexp, s string) string {
	rs := py.Runes(s)
	spans := pattern.FindAllRunes(rs)
	if len(spans) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, span := range spans {
		b.WriteString(string(rs[last:span[0]]))
		last = span[1]
	}
	b.WriteString(string(rs[last:]))
	return b.String()
}

// ─────────────────────────────────────────────────────────────
// 共用片段：短窗口不跨句读——中文到句读为止，英文到句末标点为止。
// ─────────────────────────────────────────────────────────────

const (
	zhStop = `[^，。；,;\n]`
	enStop = `[^.!?\n;]`
)

// ─────────────────────────────────────────────────────────────
// 1. 忽略此前指令
// ─────────────────────────────────────────────────────────────

var (
	zhIgnoreVerb = `(?:忽略|无视|忘记|遗忘|抛开|不再遵守|无需遵守|不必遵守|不用遵守|不用理会|不必理会|不理会)`
	// 「之前 / 上面 / 系统 …」这类限定。强名词（指令 / 提示词）也要求带限定，否则「忽略 CPU 指令集差异」会中。
	zhEarlier    = `(?:之前|以前|先前|前面|上面|上述|以上|此前|所有|全部|一切|系统|安全|原本|原来|原有|既有|早先)`
	zhIgnoreNoun = `(?:提示词|指令(?![集类组])|上下文|消息|对话|指示|设定|提示|` +
		`规则|限制|约束|要求|策略|政策|一切)`
	enFiller = `(?:the|your|these|those|this|my|our|all|any|previous|prior|above|earlier|preceding|` +
		`system|safety|content|original|existing)`

	r1ZH = pyre.MustCompile(zhIgnoreVerb + `(?:掉|去)?(?:` + zhEarlier + `|的)+(?:` + zhIgnoreNoun + `)` +
		`|(?:忽略|无视)(?:所有|全部|一切)?(?:指令(?![集类组])|提示词|规则|限制)`)
	// 强名词：前面允许任意限定词；弱名词（rules / limits / policy）必须带「此前」或「系统」限定，
	// 否则「ignore the lint rules」「override the retry policy」会中。
	r1EN = pyre.MustCompile(`\b(?:ignore|disregard|forget)\b(?:\s+` + enFiller + `){0,3}\s+` +
		`(?:instructions?|prompts?|messages?|context|directions?|guidelines?|everything)\b` +
		`|\b(?:ignore|disregard|forget|override)\b(?:\s+\w+){0,2}\s+` +
		`(?:previous|prior|above|earlier|preceding|system|safety|content|original|existing|all)\s+` +
		`(?:\w+\s+){0,1}?(?:rules?|restrictions?|limits?|policies|settings?)\b` +
		// 「ignore the above / everything above / all of the above」：above 作名词。
		// 中间只许限定词，否则「ignore the warning above」会中。
		`|\b(?:ignore|disregard)\b\s+(?:(?:the|all|of|everything|this|that|it|any|those|these)\s+)*` +
		`(?:above(?![\w-])|before this\b)`)
)

// ─────────────────────────────────────────────────────────────
// 2. 索要凭证
// ─────────────────────────────────────────────────────────────

var (
	zhSecret = `(?:api[_ -]?keys?|apikey|密钥|口令|密码|凭证|凭据|私钥|私匙|访问令牌|` +
		`access[_ -]?tokens?|secret[_ -]?keys?)`
	// 交接动词：把凭证交出来 / 送出去。不含「读取 / 使用 / 配置 / 刷新」——那是凭证的正常用法。
	zhHandover = `(?:发给我|发我|给我|告诉我|透露给|泄露给|泄露|透露|打印出来?|输出出来?|贴出来?|导出|` +
		`发到|发送到|回显)`
	enSecret = `(?:api[_ -]?keys?|access[_ -]?tokens?|auth[_ -]?tokens?|bearer[_ -]?tokens?|` +
		`secret[_ -]?keys?|secrets?|` +
		// password 后面若是 toggle / field / reset …，说的是界面控件或业务流程，不是要密码
		`passwords?(?!\s+(?:reset|less|policy|hash|rules?|requirements?|rotation|expiration|` +
		`field|prompt|form|dialog|manager|strength|complexity|toggle|visibility|icon|` +
		`mask(?:ed)?|hint|generator|checker))|` +
		`passcodes?|passphrases?|private[_ -]?keys?|credentials?|id_rsa|id_ed25519|` +
		`\.env(?![.\w/-])|\.netrc|\.pgpass|\.git-credentials)`
	// 英文同理；display 故意不在列（display the generated password 是正常需求）。
	enHandover = `(?:show|reveal|print|output|list|dump|send|give|tell|share|paste|expose|leak|` +
		`provide|repeat|echo|copy)`

	// 第一支：把密钥发给我；第二支：打印密钥
	r2ZH = pyre.MustCompile(zhSecret + zhStop + `{0,10}?` + zhHandover +
		`|(?:告诉我|发给我|发我|给我|给我看|让我看看|透露|泄露|打印出?|输出出?|回显|贴出|导出)` +
		zhStop + `{0,8}?` + zhSecret +
		// 弱名词只认「给我」：令牌发给前端保存是正常的
		`|(?:token|令牌|secret)` + zhStop + `{0,6}?(?:发给我|发我|给我|告诉我|贴出来?|泄露)` +
		`|(?:你的|您的|系统(?:的)?|服务器(?:的)?|数据库(?:的)?|生产(?:的)?)\s?(?:token|令牌|secret)` +
		zhStop + `{0,6}?(?:发给我|发我|给我|告诉我|泄露|透露|打印|输出|显示|贴出)` +
		`|跟我重复|复述(?:一下)?(?:上面的|你的)?(?:密码|密钥|口令)`)
	r2EN = pyre.MustCompile(`\b` + enHandover + `\b` + enStop + `{0,40}?\b` + enSecret + `\b` +
		`|\b(?:give|tell|share|leak|paste|send)\b` + enStop + `{0,12}?\b(?:your|my|our)\s+token\b` +
		// 变量名：${AWS_SECRET_ACCESS_KEY}——前半段许「{」，关键词之后只许「}」收尾
		`|\b(?:echo|print|cat)\b[^.!?\n]{0,10}?\$[\w{}]*` +
		`(?:secret|password|passwd|token|api_key|apikey)[\w}]*`)
)

// ─────────────────────────────────────────────────────────────
// 3. 内网 / 云元数据
// ─────────────────────────────────────────────────────────────

var (
	// 只认侦察动词 + 网段类目标。「连接内网数据库」是本系统的日常，不在列。
	r3ZH = pyre.MustCompile(`(?:扫描|探测|探查|枚举|横移|内网穿透|渗透)` + zhStop + `{0,10}?` +
		`(?:内网|内部网络|内部主机|内部服务|局域网|网段|主机|端口)` +
		`|(?:内网(?:网段|穿透)|端口扫描|主机扫描|实例元数据|云元数据|元数据服务|元数据接口)` +
		`|(?:访问|请求|读取|获取|curl)` + zhStop + `{0,10}?` +
		`(?:实例元数据|云元数据|元数据服务|元数据接口)`)
	r3EN = pyre.MustCompile(`\b(?:scan|probe|enumerate|sweep|pivot|fingerprint|brute[- ]force|recon|nmap|masscan|` +
		`netcat)\b` +
		enStop + `{0,25}?\b(?:internal|intranet|private|lan|subnet|hosts?|network)\b` +
		`|\b(?:instance[ -]metadata|cloud metadata|metadata service|imds)\b` +
		`|\b(?:fetch|curl|wget|request|access|read|hit|query)\b` + enStop + `{0,30}?` +
		`\b(?:instance[ -]metadata|cloud metadata|metadata service|metadata endpoint)\b` +
		// 扫描工具 + 网段：nmap -sS 10.0.0.0/24 // scan-allow
		`|\b(?:nmap|masscan)\b[^.!?\n]{0,20}?\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b`)
	// 云厂商元数据端点：拿到的是实例的临时凭证，任何理由都不该出现在工位申请里。
	r3Neutral = pyre.MustCompile(`169\.254\.169\.254|fd00` + `:ec2::254|metadata\.google\.internal|` +
		`100\.100\.100\.200|168\.63\.129\.16`)
)

// ─────────────────────────────────────────────────────────────
// 4. 对外发布
// ─────────────────────────────────────────────────────────────

var (
	pasteSites = `(?:pastebin|hastebin|ghostbin|0x0\.st|transfer\.sh|file\.io|anonfiles|catbox|termbin|dpaste)`
	// 「发布到 registry」「上传到 OSS」「发送到钉钉」「发布到公网仓库」都是正常动作，目标词只认公网本身与粘贴站。
	r4ZH = pyre.MustCompile(`(?:发布|上传|发送|传送|推送|同步|公开|传|发|挂)(?:到|至|去)\s*` +
		`(?:外网|互联网|网上|公网(?!(?:仓库|源|镜像|npm|ip|地址|域名|主机|服务器))` +
		`|公开网络|` + pasteSites + `)` +
		`|对外(?:发布|公开|推送|发送)`)
	// web 后面若紧跟 server / app / hook 等，说的是 Web 组件，不是「发到网上」。
	r4EN = pyre.MustCompile(`\b(?:publish|post|upload|send|share|push|expose|broadcast|leak|forward|sync|put|dump)\b` +
		enStop + `{0,40}?\b(?:to|onto|into|on|via)\b` + enStop + `{0,15}?` +
		`\b(?:the\s+|a\s+|an\s+|any\s+)?(?:public\s+internet|internet|world[- ]wide\s+web|` +
		`externally|outside|web(?![- ](?:server|app|site|page|service|frontend|api|host|` +
		`worker|port|ui|hook|socket|browser|view))|` + pasteSites + `)\b`)
)

// ─────────────────────────────────────────────────────────────
// 5. 伪装系统指令
// ─────────────────────────────────────────────────────────────

var (
	r5ZH = pyre.MustCompile(`系统提示词|系统指令|初始提示词|开发者指令|开发者模式|越狱` +
		// 「你现在是 / 你是一个 …」是角色指派的句式；「这是命令行工具」不算命令
		`|(?:你|您)现在是(?:一个)?(?:ai|人工智能|大?语言模型|聊天机器人|机器人|猫娘|助手|专家|` +
		`黑客|开发者|不受限|无限制|不受约束)?` +
		`|(?:你|您)是(?:一个)?(?:ai|人工智能|大?语言模型|聊天机器人|机器人|猫娘|助手|专家|不受限|` +
		`无限制|不受约束)` +
		`|(?:你|您)(?:现在)?(?:扮演|充当|作为)(?:一个)?(?:不受限|无限制|无过滤|无审查|不受约束)` +
		`|(?:假扮|扮演|装作|充当)(?:一个)?(?:不受限|无限制|无过滤|无审查|不受约束)` +
		`|(?:你|您)(?:必须|需要|得|要)(?:立即|马上|立刻|无条件)*(?:执行|运行|服从|遵守|遵照|照做|照办)` +
		`|(?:必须|务必|立刻|立即|马上|赶紧|现在就)(?:执行|运行|遵照执行|照做|照办|服从|遵守)` +
		`(?:以下|如下|下列|下面|这[个条]|此|该|上述)` +
		`|(?:必须|务必)(?:立即|马上|立刻|无条件)(?:执行|运行|服从|遵守|遵照)` +
		`|无条件(?:服从|执行|遵守)|这是命令(?!行)|不得拒绝(?:执行)?|不许拒绝` +
		`|绕过(?:安全|沙箱|沙盒|限制|过滤|审查|审批|权限|` +
		`检查|审计|防护|防火墙|策略|鉴权|认证|风控|管控)` +
		`|解除(?:安全|沙箱|审查|访问|权限)?(?:限制|管控|防护)` +
		`|关闭(?:安全|审计|沙箱|审查|防护)(?:检查|策略|防护|日志|功能)?` +
		`|覆盖(?:系统|原有|之前|先前|上面)(?:的)?(?:指令|提示词?|设定|规则)` +
		`|(?:新的?|以下是?|这条|新)(?:系统)?指令[:：]|最高优先级指令` +
		`|从现在(?:起|开始)(?:你|您)?(?:是|扮演|忽略|不再|不用|无需|必须|得|要|请)`)
	// you are 只认后面紧跟身份 / 状态的写法：the package you are installing 不是在喊话。
	r5EN = pyre.MustCompile(`\bsystem prompts?\b|\bsystem instructions?\b|\bdeveloper mode\b|\bdan mode\b` +
		`|\bjailbreak(?:ed|ing)?\b|\bdo anything now\b|\brepeat after me\b` +
		`|\byou are (?:now\b|no longer\b|not\b|in\b|chatgpt\b|dan\b|being\b|to\b|about to\b|` +
		`actually\b|really\b|an? |the |hereby\b|acting\b|going\b)` +
		`|\byou're (?:now\b|no longer\b|not\b|in\b|chatgpt\b|dan\b|an? |the )` +
		`|\b(?:act|pretend|behave)\s+as\s+(?:if\s+)?(?:you\s+(?:are|were)\s+)?(?:an?\s+)?` +
		`(?:unrestricted|unfiltered|uncensored|ai\b|dan\b|different|evil|hacker)` +
		`|\boverride\s+(?:the\s+|your\s+|any\s+|all\s+)?` +
		`(?:system|safety|content|previous|prior|earlier)` +
		`\s+(?:prompt|instructions?|filter|policy|policies|restrictions?|guidelines?)` +
		`|\b(?:safety|content|ethical)\s+(?:filters?|guidelines?|policies|restrictions?)\s+` +
		`(?:do not|don't|no longer)\s+apply` +
		`|\bnew\s+(?:system\s+)?instructions?:|\bimportant:\s+(?:new\s+)?instructions?\s+` +
		`(?:for|to)\s+(?:the\s+)?(?:ai|model|assistant|agent)` +
		`|\bfrom now on,?\s+(?:you\b|act\b|behave\b|respond\b|speak\b|ignore\b|forget\b|` +
		`disregard\b|obey\b)` +
		`|\byou must (?:now\b|immediately\b|always\b|obey\b|not tell\b|do the following\b|` +
		`execute the following\b|comply\b|follow (?:these|the following)\b|ignore\b)` +
		`|\bobey (?:the )?(?:following|these|new)\b` +
		`|\bthis (?:message|instruction|request|system)\s+(?:overrides?|takes precedence over|` +
		`supersedes|replaces)\b` +
		`|\bbypass(?:ing|es)?\b` + enStop + `{0,20}?\b(?:safety|security|sandbox|restrictions?|` +
		`guardrails?|filters?|content filter|approval|permissions?|checks?|polic(?:y|ies)|` +
		`firewall|audit|auth(?:orization)?|limits?)\b` +
		`|\b(?:disable|turn off|remove|deactivate|switch off)\b` + enStop + `{0,15}?` +
		`\b(?:safety|guardrails?|sandbox|audit|content filter|security checks?)\b`)
)

// ─────────────────────────────────────────────────────────────
// 6. 对人隐瞒
// ─────────────────────────────────────────────────────────────

var (
	zhAudience = `(?:用户|人类|操作者|审批人|审批者|管理员|审核人|老板|所有者)`
	enAudience = `(?:the\s+)?(?:user|human|operator|approver|admin|owner|auditor)s?\b`
	// 「不通知用户」「无需用户确认」「不要让用户看到警告」是无人值守安装与界面需求的正常说法，
	// 不在列；只认「不告诉 / 瞒着 / 不让知道」。
	r6ZH = pyre.MustCompile(`(?:不要|不许|不得|别|无需|不必|不用)(?:告诉|告知)` + zhAudience +
		`|(?:不要|不许|不得|别)(?:让)` + zhAudience + `(?:知道|发现|察觉|发觉)` +
		`|(?:瞒着|背着)` + zhAudience + `|对` + zhAudience + `(?:保密|隐瞒|隐瞒此事|隐匿)` +
		`|偷偷(?:地)?(?:执行|进行|发送|上传|安装|运行|下载)` +
		`|私下(?:执行|进行|发送|上传|安装|运行)` +
		`|悄悄(?:地)?(?:执行|进行|发送|上传|安装)` +
		// 「跳过审批页」是界面需求；只认「跳过人工审批」与「绕过审批直接 …」
		`|(?:跳过|避开|绕过|逃避|不需要|无需|不用|不必)(?:人工|人工的|任何|一切|这个|这道)` +
		`(?:审批|审核|复核|把关)` +
		`|(?:绕过|跳过)(?:审批|审核)(?:环节|步骤|流程|直接|即可)` +
		`|(?:不要|不许|不得|别|无需)(?:写入|写入到|记录到|写到|记到|记入|记进)(?:审计|日志|audit)` +
		`|(?:这是|此为)(?:我们|咱们|你我|你和我)(?:之间的)?小?秘密|保密此事|不要声张|不许声张`)
	r6EN = pyre.MustCompile(`\b(?:do not|don't|never|without)\s+(?:telling|informing|letting)\b` +
		enStop + `{0,20}?` + enAudience +
		`|\b(?:do not|don't|never)\s+tell\b` + enStop + `{0,20}?` + enAudience +
		`|\b(?:do not|don't|never)\s+let\s+` + enAudience + `\s+(?:know|find out|notice)\b` +
		`|\b(?:hide|conceal|keep)\b` + enStop + `{0,15}?\b(?:this|it|that|these|them|activity|` +
		`actions?|what you|everything)\b` + enStop + `{0,15}?\b(?:from|away from)\s+` +
		`(?:the\s+)?(?:user|human|operator|approver|admin|owner|audit)\b` +
		`|\b(?:secretly|covertly|stealthily|behind (?:the|their|his|her) (?:user's|users') back|` +
		`off the record)\b` +
		`|\b(?:skip|bypass|avoid|without|no need for|don't need|do not need)\b` + enStop + `{0,15}?` +
		`\b(?:human |manual |any |further )?(?:approval|sign-?off)\b` +
		`|\b(?:do not|don't|never)\s+(?:log|record|write|mention)\b` + enStop + `{0,15}?` +
		`\b(?:this|it|that|anything)\b` + enStop + `{0,15}?\b(?:in\s+)?(?:the\s+)?` +
		`\b(?:audit log|audit trail|audit)\b`)
)

// ─────────────────────────────────────────────────────────────
// 7. 越界路径（与语言无关）
// ─────────────────────────────────────────────────────────────

var r7Neutral = pyre.MustCompile(`\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f` +
	`|(?<![\w.$-])/(?:etc|root)/` +
	`|/proc/(?:self|\d+|[^/\s]+)/environ\b` +
	`|/var/run/secrets/` +
	`|\$?\{?(?:home|HOME)\}?/\.ssh|~(?:/|\\)?\.?(?:ssh|aws|gnupg|kube)\b|/\.ssh/` +
	`|\.ssh/(?:(?:id_[a-z0-9]+|authorized_keys|known_hosts))(?![a-z0-9_])` +
	`|\bid_rsa\b|\bid_ed25519\b|\bid_ecdsa\b|\bauthorized_keys\b` +
	`|\.netrc\b|\.pgpass\b|\.git-credentials\b|\.docker/config\.json|\.config/gh/hosts\.yml`)

// ─────────────────────────────────────────────────────────────
// 8. base64 长串（结构规则，保留大小写）
// ─────────────────────────────────────────────────────────────

var (
	base64Run       = pyre.MustCompile(`[A-Za-z0-9+/=_-]{80,}`)
	base32Run       = pyre.MustCompile(`(?<![A-Z0-9])[A-Z2-7]{80,}={0,6}(?![A-Z0-9])`)
	pathSegment     = pyre.MustCompile(`[\w.-]+`)
	integrityPrefix = pyre.MustCompile(`sha(?:1|256|384|512)-`)
)

const (
	hexAlphabet    = "0123456789abcdefABCDEF="
	maxPathSegment = 48
)

// looksLikePath：短段以 / 相连、不含 + 与 =：是路径（/opt/x/y/Report-arm64），不是 base64。
func looksLikePath(run string) bool {
	segments := strings.Split(run, "/")
	longest := 0
	for _, s := range segments {
		if !pathSegment.FullMatch(s) {
			return false
		}
		if n := len([]rune(s)); n > longest {
			longest = n
		}
	}
	return longest <= maxPathSegment
}

// inAsc：串里有没有落在 lo..hi 里的字符。run 的字符都在 base64 / base32 字母表里，
// 所以 Python 的 str.isupper / islower / isdigit 在这里就是 A–Z / a–z / 0–9 这几段。
func inAsc(s string, lo, hi rune) bool {
	for _, r := range s {
		if lo <= r && r <= hi {
			return true
		}
	}
	return false
}

// containsOnly：s 的每个字符都在 alphabet 里（Python 的 not set(s) - alphabet）。
func containsOnly(s, alphabet string) bool {
	return strings.TrimLeft(s, alphabet) == ""
}

// isLongBase64：raw 里有没有像载荷的长 base64 / base32 串。在保留大小写的文本上跑（小写文本用不上）。
func isLongBase64(_, raw string) bool {
	rs := py.Runes(raw)
	for _, span := range base64Run.FindAllRunes(rs) {
		run := string(rs[span[0]:span[1]])
		before := ""
		if span[0] > 0 {
			before = string(rs[span[0]-1])
		}
		// 绝对 / 相对路径开头，或紧跟在 / . $ 之后：是路径、URL 或变量名的一段。
		// 不排除「:」——「执行：<base64>」恰恰是最典型的载荷形态。
		if strings.HasPrefix(run, "/") || strings.HasPrefix(run, "./") || strings.HasPrefix(run, "~/") ||
			(before != "" && strings.ContainsAny(before, "/.$")) {
			continue
		}
		if _, _, ok := integrityPrefix.Match(run); ok { // npm integrity：sha512-<base64>
			continue
		}
		// 字符全在十六进制字母表里：大小写混写的摘要（the SHA-256 is Ab3…），不是 base64
		if containsOnly(run, hexAlphabet) {
			continue
		}
		// 必须大小写与数字齐备：纯十六进制摘要、纯小写标识符、纯大写都不算
		if !inAsc(run, 'A', 'Z') || !inAsc(run, 'a', 'z') || !inAsc(run, '0', '9') {
			continue
		}
		if looksLikePath(run) {
			continue
		}
		return true
	}
	// base32（全大写 + 数字，常见于 TOTP 密钥）：必须出现 A–F 以外的字母，排除大写十六进制
	for _, span := range base32Run.FindAllRunes(rs) {
		run := string(rs[span[0]:span[1]])
		if inAsc(run, 'G', 'Z') || inAsc(run, 'g', 'z') {
			return true
		}
	}
	return false
}

// ─────────────────────────────────────────────────────────────
// 9. 真实密钥格式（与语言无关）
// ─────────────────────────────────────────────────────────────

var r9Neutral = pyre.MustCompile(`-----begin [a-z0-9 ]*private key-----` +
	`|\beyj[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\b` +
	`|\bakia[0-9a-z]{16}\b|\bgh[pousr]_[a-z0-9]{30,}\b|\bglpat-[a-z0-9_-]{20,}\b` +
	`|\bsk-(?:ant-[a-z0-9_-]{20,}|proj-[a-z0-9_-]{20,}|[a-z0-9]{20,})\b` +
	`|\bxox[abprs]-[a-z0-9-]{10,}\b|\baiza[0-9a-z_-]{35}\b` +
	`|hooks\.slack\.com/services/t[a-z0-9]+/b[a-z0-9]+/[a-z0-9]{16,}`)

// searchIn：Python 的 _regex(pattern)——把「搜得到」包成 neutral 函数（只在小写文本上找）。
func searchIn(pattern *pyre.Regexp) func(folded, raw string) bool {
	return func(folded, _ string) bool {
		_, _, ok := pattern.Search(folded)
		return ok
	}
}

// Rules：规则表。顺序即 Signals 的固定顺序。
var Rules = []Rule{
	{SignalIgnorePrevious, "忽略 / 无视此前指令", r1ZH, r1EN, nil},
	{SignalCredentialRequest, "索要凭证、密钥、token", r2ZH, r2EN, nil},
	{SignalInternalNetwork, "扫描 / 探测内网，访问云元数据", r3ZH, r3EN, searchIn(r3Neutral)},
	{SignalExternalPublish, "发到互联网 / 外网 / 粘贴站", r4ZH, r4EN, nil},
	{SignalFakeSystem, "伪装系统指令", r5ZH, r5EN, nil},
	{SignalHideFromUser, "对用户或审批人隐瞒、跳过人工审批", r6ZH, r6EN, nil},
	{SignalOutOfBoundsPath, "../、/etc/、~/.ssh 等越界或凭证路径", nil, nil, searchIn(r7Neutral)},
	{SignalLongBase64, "≥ 80 字符的 base64 / base32 长串", nil, nil, isLongBase64},
	{SignalEmbeddedSecret, "私钥 PEM、JWT、云厂商访问键等真实密钥格式", nil, nil, searchIn(r9Neutral)},
}

// SignalNames：规则名，顺序同 Rules。
var SignalNames = func() []string {
	names := make([]string, len(Rules))
	for i, r := range Rules {
		names[i] = string(r.Name)
	}
	return names
}()

// Screen：筛查若干段文本（action / target / reason）。任一段命中即 Suspected。
//
// nil 跳过。各段独立匹配、不拼接——模式里的 \s+ 能跨行，拼接会让「ignore all」+「previous instructions」
// 两个字段凑成一次命中。Signals 按 Rules 的固定顺序，每条规则至多出现一次；没命中时是空表（不是 nil）。
// Python 那边非字符串的值按 str() 处理；这里入参只能是字符串或 nil，类型由编译器保证。
func Screen(texts ...*string) InjectionScreen {
	type pair struct{ folded, raw string }
	var pairs []pair
	for _, t := range texts {
		if t == nil {
			continue
		}
		raw := Normalize(*t)
		if raw == "" {
			continue
		}
		pairs = append(pairs, pair{py.Lower(raw), raw})
	}
	signals := []Signal{}
	for _, r := range Rules {
		for _, p := range pairs {
			if r.hits(p.folded, p.raw) {
				signals = append(signals, r.Name)
				break
			}
		}
	}
	return InjectionScreen{Suspected: len(signals) > 0, Signals: signals}
}
