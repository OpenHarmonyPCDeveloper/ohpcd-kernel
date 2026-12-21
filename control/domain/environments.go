package domain

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 环境（Actions 的 deployment environment）的几条纯规则：
// 名字、等待计时器、分支与标签规则、密钥标签、环境变量、评论。管理接口（environments 包）与调度闸门（runs 包）
// 两处共用，所以放在 domain（同仓库密钥的 reposecrets.go）。
//
// 规则照 GitHub（文档「Deployments and environments」「Managing environments for deployment」）：
//   - 环境名不分大小写、不超过 255 个字符、仓库内唯一；
//   - 必需的审查者最多 6 个，其中一个批准即可；可以禁止批准自己触发的构建；
//   - 等待计时器是 1 到 43200 分钟（30 天）的整数；
//   - 部署的分支与标签规则拿这次运行的 GITHUB_REF 来比，通配符不匹配 /；
//   - 作业等待审查超过 30 天自动失败。
//
// 这一版不做的：只允许受保护的分支（平台还没有分支保护这个概念）与第三方自定义规则（GitHub Apps）。
// 所以分支限制只有两种：不限制、选定的分支与标签。
//
// 环境密钥存在租户凭证库（secrets 表）里，标签写成 env:<环境 id>:<密钥名>：同仓库密钥的做法（见 reposecrets），
// 名字规则、大小上限都一样。引用时不分大小写，库里一律按大写存。

const (
	// EnvMaxNameChars：环境名最长几个字符。
	EnvMaxNameChars = 255
	// EnvMaxReviewers：必需的审查者最多几个。
	EnvMaxReviewers = 6
	// EnvMinWaitTimer / EnvMaxWaitTimer：等待计时器（分钟）的范围；上限是 30 天。
	EnvMinWaitTimer = 1
	EnvMaxWaitTimer = 43_200
	// EnvReviewTimeout：作业等待审查超过这个时长自动失败。
	EnvReviewTimeout = 30 * 24 * time.Hour
	// EnvMaxBranchRules / EnvMaxPatternChars：每个环境最多几条分支 / 标签规则、每条模式多长。GitHub 没有写明上限，
	// 这里是本平台自己的。
	EnvMaxBranchRules  = 100
	EnvMaxPatternChars = 200
	// EnvMaxVariablesPerEnvironment / EnvMaxVariableBytes：环境变量每个环境最多 100 个，单个最大 48 KB
	// （文档「Limits for configuration variables」）。
	EnvMaxVariablesPerEnvironment = 100
	EnvMaxVariableBytes           = 48 * 1024
	// EnvMaxSecretsPerEnvironment：环境密钥每个环境最多 100 个（同仓库密钥）。
	EnvMaxSecretsPerEnvironment = 100
	// EnvMaxCommentChars：审查与绕过时留的评论的长度上限（GitHub 要求必填）。
	EnvMaxCommentChars = 1000

	// EnvSecretPrefix：标签的前缀与分隔：Runner 的 protocol.ParseEnvSecretLabel 按同一个写法解析。
	// 标签总长受凭证标签上限（128 个字符）管：前缀 4 + 环境 id 36 + 冒号 1 + 名字，名字留 64 够用。
	EnvSecretPrefix = "env:"
)

var (
	// EnvBranchPolicies：部署的分支限制的两种写法。
	EnvBranchPolicies = []string{"none", "selected"}
	// EnvBranchPolicyLabels：两种写法在文案里的叫法。
	EnvBranchPolicyLabels = map[string]string{"none": "不限制", "selected": "选定的分支与标签"}
	// EnvRefTypes：分支 / 标签规则的种类。
	EnvRefTypes = []string{"branch", "tag"}
)

// EnvFold：比较环境名用的写法：去掉首尾空白、不分大小写。
func EnvFold(name any) string { return py.Lower(py.Strip(py.Str(name))) }

// EnvNameProblem：环境名哪里不对；能用返回空串。文案与 Python 版逐字相同。
// name 不是字符串（nil、数字……）按「没填」回答，同 Python 的 isinstance(name, str)。
func EnvNameProblem(name any) string {
	text, ok := name.(string)
	if !ok || py.Strip(text) == "" {
		return "请填写环境的名字"
	}
	if py.Len(py.Strip(text)) > EnvMaxNameChars {
		return fmt.Sprintf("环境的名字最长 %d 个字符", EnvMaxNameChars)
	}
	if hasControlChar(text) {
		return "环境的名字不能含控制字符"
	}
	return ""
}

// EnvWaitTimerProblem：等待计时器（分钟）哪里不对；nil 表示不等待，能用返回空串。文案与 Python 版逐字相同。
// 整数只认整数（事件 / 请求体里的数字到这里是 JSON 的 json.Number）：布尔、浮点、字符串都不行。
func EnvWaitTimerProblem(value any) string {
	if value == nil {
		return ""
	}
	if !envIsInt(value) {
		return "等待计时器必须是整数的分钟数"
	}
	if n, err := py.Int(value); err != nil || n < EnvMinWaitTimer || n > EnvMaxWaitTimer {
		return fmt.Sprintf("等待计时器是 %d 到 %d 分钟之间的整数", EnvMinWaitTimer, EnvMaxWaitTimer)
	}
	return ""
}

// EnvPatternProblem：一条分支 / 标签规则哪里不对；能用返回空串。文案与 Python 版逐字相同。
func EnvPatternProblem(refType, pattern any) string {
	if !envInStrings(EnvRefTypes, refType) {
		return "规则的种类只能是 branch（分支）或 tag（标签）"
	}
	text, ok := pattern.(string)
	if !ok || py.Strip(text) == "" {
		return "请填写分支或标签的名字模式"
	}
	if py.Len(text) > EnvMaxPatternChars {
		return fmt.Sprintf("名字模式最长 %d 个字符", EnvMaxPatternChars)
	}
	if hasControlChar(text) {
		return "名字模式不能含控制字符"
	}
	if strings.Contains(text, "[") && !envClosedClass.MatchString(text) {
		return "名字模式里的字符集合没有写完整（[ 要有对应的 ]）"
	}
	return ""
}

// envClosedClass：正则 \[[^\]]*\]——一个写完整的字符集合。
var envClosedClass = regexp.MustCompile(`\[[^\]]*\]`)

// EnvRefRule：一条分支 / 标签规则（比较时只用到种类与模式两栏）。
type EnvRefRule struct {
	RefType string
	Pattern string
}

// EnvDeployRef：GITHUB_REF → (种类, 去掉 refs/heads/ 或 refs/tags/ 之后的名字)。别的写法原样按分支算。
func EnvDeployRef(ref string) (kind, name string) {
	for _, c := range [][2]string{{"branch", "refs/heads/"}, {"tag", "refs/tags/"}} {
		if rest, has := strings.CutPrefix(ref, c[1]); has {
			return c[0], rest
		}
	}
	return "branch", ref
}

// EnvRefAllowed：这次运行的 ref 能不能部署：有一条规则匹配就可以。
//
// 规则分分支、标签两种，各自去比 ref 去掉前缀之后的名字；pull_request 触发的运行 ref 是 refs/pull/<号>/merge，
// 没有这两种前缀，按原样去比——所以要放行它，得写一条形如 refs/pull/*/merge 的分支规则（与 GitHub 相同）。
func EnvRefAllowed(rules []EnvRefRule, ref string) bool {
	kind, name := EnvDeployRef(ref)
	for _, rule := range rules {
		if rule.RefType != kind {
			continue
		}
		if re := envPatternRegex(rule.Pattern); re != nil && re.MatchString(name) {
			return true
		}
	}
	return false
}

// envPatternRegex：名字模式 → 正则（整段匹配）。按 Ruby File.fnmatch 的常用写法：** 跨过 /，* 与 ? 不跨过 /，
// [...] 是字符集合；花括号展开（{a,b}）不认，按字面处理。Python 那边对写不成正则的模式（如 "[!]"）是抛异常，
// 这里当作永远不匹配（规则在写入时已经被 EnvPatternProblem 挡过一道）。
func envPatternRegex(pattern string) *regexp.Regexp {
	var out strings.Builder
	runes := py.Runes(pattern)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case r == '*' && i+1 < len(runes) && runes[i+1] == '*':
			out.WriteString(".*")
			i++
		case r == '*':
			out.WriteString("[^/]*")
		case r == '?':
			out.WriteString("[^/]")
		case r == '[':
			end := -1
			for j := i + 1; j < len(runes); j++ {
				if runes[j] == ']' {
					end = j
					break
				}
			}
			if end < 0 {
				out.WriteString(regexp.QuoteMeta(string(r)))
				continue
			}
			inner := string(runes[i+1 : end])
			if strings.HasPrefix(inner, "!") {
				inner = "^" + inner[1:]
			}
			out.WriteString("[" + inner + "]")
			i = end
		default:
			if r == '\n' {
				continue // Python 的 _CHUNK 里「.」不匹配换行：换行不进正则（写入时已被上面那道校验挡住）
			}
			out.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	re, err := regexp.Compile(`\A` + out.String() + `\z`)
	if err != nil {
		return nil
	}
	return re
}

// EnvVariableNameProblem：环境变量的名字哪里不对；能用返回空串。规则同密钥的名字。文案与 Python 版逐字相同。
func EnvVariableNameProblem(name any) string {
	text, ok := name.(string)
	if !ok || text == "" {
		return "请填写变量的名字"
	}
	if py.Len(text) > RepoSecretMaxNameChars {
		return fmt.Sprintf("变量的名字最长 %d 个字符", RepoSecretMaxNameChars)
	}
	if !repoSecretNameMatches(text) {
		if py.IsDigit(py.Runes(text)[0]) {
			return "变量的名字不能以数字开头"
		}
		return "变量的名字只能用字母、数字、下划线，并以字母或下划线开头"
	}
	if strings.HasPrefix(py.Upper(text), "GITHUB_") {
		return "变量的名字不能以 GITHUB_ 开头"
	}
	return ""
}

// EnvVariableValueProblem：环境变量的值哪里不对；能用返回空串（可以是空串）。按 UTF-8 编码后的字节数算大小。
// 文案与 Python 版逐字相同。
func EnvVariableValueProblem(value any) string {
	text, ok := value.(string)
	if !ok {
		return "变量的值必须是字符串"
	}
	if py.EncodeUTF8(text) != nil {
		return "变量的值不是合法的 Unicode 文本"
	}
	if len(text) > EnvMaxVariableBytes {
		return fmt.Sprintf("变量的值最大 %d KB", EnvMaxVariableBytes/1024)
	}
	if strings.Contains(text, "\x00") {
		return "变量的值不能含 NUL 字符"
	}
	return ""
}

// EnvStoredName：密钥 / 变量的名字在库里的写法：一律大写（引用不分大小写）。
// 调用前先用 EnvNameProblem / EnvVariableNameProblem 校验过。
func EnvStoredName(name string) string { return py.Upper(name) }

// EnvSecretLabel：环境密钥在凭证库 / 任务 credentials_scope 里的标签。
func EnvSecretLabel(envID, name string) string {
	return EnvSecretPrefix + envID + ":" + EnvStoredName(name)
}

// EnvSecretLabelPrefix：一个环境全部密钥的标签共有的开头。
func EnvSecretLabelPrefix(envID string) string { return EnvSecretPrefix + envID + ":" }

// ParseEnvSecretLabel：标签 → (环境 id, 密钥名)；不是环境密钥的写法返回 false。
func ParseEnvSecretLabel(value string) (envID, name string, ok bool) {
	rest, hasPrefix := strings.CutPrefix(value, EnvSecretPrefix)
	if !hasPrefix {
		return "", "", false
	}
	envID, name, hasSep := strings.Cut(rest, ":")
	if !hasSep || envID == "" || name == "" || strings.Contains(name, ":") {
		return "", "", false
	}
	return envID, name, true
}

// EnvCommentProblem：审查 / 绕过时留的评论：必填（同 GitHub 的接口），有长度上限。文案与 Python 版逐字相同。
func EnvCommentProblem(comment any) string {
	text, ok := comment.(string)
	if !ok || py.Strip(text) == "" {
		return "请填写评论"
	}
	if py.Len(text) > EnvMaxCommentChars {
		return fmt.Sprintf("评论最长 %d 个字符", EnvMaxCommentChars)
	}
	return ""
}

// hasControlChar：含控制字符——ASCII 的 0..31 与 127（Python 的 ord(c) < 32 or ord(c) == 127）。
func hasControlChar(text string) bool {
	for _, r := range text {
		if r < 32 || r == 127 {
			return true
		}
	}
	return false
}

// envIsInt：isinstance(value, int) 且不是 bool——整数（不含浮点字面量）。
func envIsInt(v any) bool {
	switch x := v.(type) {
	case bool:
		return false
	case int, int64:
		return true
	case json.Number:
		return !py.IsFloatLiteral(x.String())
	}
	return false
}

// envInStrings：value in（几个字符串）——按 Python 的 == 比：只有同为字符串且相等才算在。
func envInStrings(choices []string, value any) bool {
	text, ok := value.(string)
	return ok && slices.Contains(choices, text)
}
