package control

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"regexp"
	"strings"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 配置：强类型、启动即校验。
//
// 这个包存在的直接原因是一次真实的生产事故：旧网关里 `OHPCD_DEBUG=true` 会
// 跳过 JWT 密钥的启动校验，同时挂载一个可以按请求体任意建 admin 账号的 dev-login 端点——保险丝自己把自己拔了。
//
// 设计原则：
//
//  1. 调试能力不是「运行期开关」，而是「构建期是否编译进去」。生产产物里没有 dev-login 这个路由——不是「关着」，是「不存在」。
//  2. 安全校验不受任何开关影响。环境是 prod 时，密钥是默认值 / 太短 / 缺失 → 直接拒绝启动。没有例外，没有 bypass。
//  3. 所有配置来自环境变量（12-factor），类型错误在启动时暴露而不是运行时。

const (
	EnvPrefix = "OHPCD_CONTROL_"
	// MinSecretEntropyBytes：密钥最短字节数（256 bit）。
	MinSecretEntropyBytes = 32
)

// knownInsecureSecrets：这些值出现在任何环境都意味着「有人用了示例配置」。
var knownInsecureSecrets = map[string]bool{
	"dev-insecure-secret": true,
	"dev_insecure_secret": true,
	"changeme":            true,
	"change-me":           true,
	"secret":              true,
	"password":            true,
	"insecure":            true,
}

// ConfigError：配置校验失败。只列「字段： 原因」，绝不带输入值——被拒的输入要是原样打进报错（服务令牌表里只要
// 一项写错，启动失败时整张表就跟着进了 journal），令牌就泄露了；这里从构造上就不往里放。
type ConfigError struct {
	Errors []string
}

func (e *ConfigError) Error() string {
	return "配置校验失败:\n  - " + strings.Join(e.Errors, "\n  - ")
}

// DocsEnabledEnv：接口文档三页（/docs、/openapi.json、/docs/oauth2-redirect）的开关，进程环境变量；
// 与接入层用的是同一个名字。
const DocsEnabledEnv = "OHPCD_DOCS_ENABLED"

// DocsEnabled：接口文档三页要不要登记。只有进程环境变量 OHPCD_DOCS_ENABLED 的值是 "1"（首尾空白不计）时为真：
// 缺省关闭，与环境（dev / test / prod）无关。
// 它是进程级的开关，不在 OHPCD_CONTROL_* 之列，也不从 .env 文件读；Settings 与 Python 的字段一一对应，所以不放进 Settings。
// control --check 输出里的 docs= 与装配用的是同一个判断。
func DocsEnabled(lookup func(key string) (string, bool)) bool {
	v, ok := lookup(DocsEnabledEnv)
	return ok && strings.TrimSpace(v) == "1"
}

// Settings：内核自己的配置项。可选字符串用 *string（nil = 没设置）。
// 功能包（CI、AI）自己的配置项不在这里：各功能包经 Lookup 读自己声明的那几项（设计文档 docs/server-split.md 第 7.3 节）。
type Settings struct {
	Env       string // dev / test / prod
	Port      int
	DBURL     string
	JWTSecret *string
	// CredentialEncryptionKey：凭证库主密钥
	CredentialEncryptionKey *string
	LogLevel                string

	// 租约参数（固定值；只允许在非 prod 下被测试覆盖）
	LeaseTTLSeconds          int
	HeartbeatIntervalSeconds int
	ReaperIntervalSeconds    int
	// WorkerTokenMaxLineageDays：工位令牌续期链上限（PROTOCOL §3.12）。离最近一次凭票据注册超过这么多天，
	// 工位必须带票据重新注册。0 = 不封顶，只靠吊销。
	WorkerTokenMaxLineageDays int
	// CancelGraceSeconds：请求取消的宽限期（OHPCD_CONTROL_CANCEL_GRACE_SECONDS）。任务被请求取消后过了这么久仍在
	// 工位手上，周期循环直接收回它（lease.cancel(force=True)）。最少 30 秒。
	CancelGraceSeconds int
	// ClaimWaitMaxMS：认领接口长轮询的上限（OHPCD_CONTROL_CLAIM_WAIT_MAX_MS，毫秒）。工位带 wait_ms 来认领、
	// 暂时没有可领的任务时最多挂这么久；工位请求的比它大时按它来，应答的 claim_wait_ms 回实际采用的上限。
	// 0 = 关闭长轮询
	ClaimWaitMaxMS int

	// LoopsEnabled：周期循环（reaper 重派、代续租、打锚、预算巡检）。测试时关掉，由测试自己驱动。
	LoopsEnabled          bool
	AnchorIntervalSeconds int
	// VerifierIntervalSeconds：验收器独立进程的扫描间隔。任务上报结果到验收完成之间的等待就是它，
	// 扫描走 status = 'verifying' 的部分索引，间隔短也不贵
	VerifierIntervalSeconds int
	ArtifactDir             string
	// JobLogMaxBytes：单个作业日志的上限（工位经 PUT /v1/runners/tasks/{task_id}/logs 上传，存在产物目录里每个
	// 任务的 job.log）。合法范围 1 KiB–64 MiB。
	JobLogMaxBytes int
	// JobLogRetentionDays：作业日志的保留期（天），到期由周期循环删除；0 = 不清理。
	JobLogRetentionDays int
	// InternalToken：验收器进程向控制面提交结论用的内部令牌
	InternalToken *string
	// PortalJWTSecret：门户 JWT（HS256），控制面只验证、不签发
	PortalJWTSecret   *string
	AdminUsernames    string // 逗号分隔：可提交 / 取消任务、打锚
	DefaultTenantID   *string
	ApproverUsernames string // 逗号分隔：可审批
	// ServiceTokens：服务令牌表原文 "name:token,name:token"。取值只经 ServiceTokenMap()；打印 Settings
	// 走 Format / String 打码，调试日志误打印配置时不泄露令牌。
	ServiceTokens string
	// WebhookBaseURL：控制面对外的接入地址前缀，拼每仓 webhook 密钥的投递地址用；没配置时是空串，
	// 这时不拼地址（不猜一个）。不是密钥，打印 Settings 时照常可见。
	WebhookBaseURL string

	// 下面两项排在最后（Runner 协议 1.3 的按任务的短期凭据）。

	// TaskCredentialTTLSeconds：任务级凭据的有效期上限（秒；配置项 task_credential_ttl_seconds，缺省 24 小时，
	// 合法范围 60 秒–30 天）。讲 1.3 的工位认领任务时得到一张只对这个任务有效的凭据，任务级接口用它；真正决定
	// 凭据能不能用的是任务此刻是否仍在这台工位手上，到期时间只是兜底：任务有截止时间时取「截止时间加余量」与
	// 「签发时间加这个上限」里较早的一个，没有截止时间时就是「签发时间加这个上限」。
	TaskCredentialTTLSeconds int
	// TaskCredentialEnforce：任务级凭据的总开关（配置项 task_credential_enforce，缺省打开）。关闭时认领应答里
	// 不下发 task_credential，任务级接口也不拒绝工位令牌——任务级凭据是协议 1.3 的能力，这个开关一关对所有工位
	// 都不启用，出问题时靠它立刻回退。
	TaskCredentialEnforce bool

	// 下面五项排在最后。

	// VerifyTimeoutSeconds：验收阶段的时限（秒；配置项 verify_timeout_seconds，缺省 3600）。任务进入验收中之后
	// 超过这么久还没结论，控制面的周期循环把它显式终结为失败（dead_letter，原因「验收超时」），不重试。
	// 0 = 不设时限。只在启用了周期循环的部署里生效。
	VerifyTimeoutSeconds int
	// VerifyMaxErrors：验收器连续出错多少次就终结任务（配置项 verify_max_errors，缺省 5）。出错指验收器自己
	// 出了问题（产物读不出来、结论递不回控制面），不是验收不过。达到上限的任务显式终结为失败（原因
	// 「验收器连续出错」），不重试。0 = 不设上限。
	VerifyMaxErrors int
	// ArtifactRetentionDays：产物的保留期（天；配置项 artifact_retention_days，缺省 30），从任务终结算起。
	// 到期的产物由周期循环删除（每轮删除的数量有上限），之后下载回 410 artifact_expired。0 = 不清理。
	// 作业日志的保留期另见 JobLogRetentionDays，不受这一项影响。
	ArtifactRetentionDays int
	// TaskCredentialRetentionDays：按任务的短期凭据（task_credentials）里已经用不上的记录保留多少天（配置项
	// task_credential_retention_days，缺省 30，与工位令牌续期链上限的缺省值一致）。已吊销的记录、或到期超过这么多天
	// 的记录由周期循环删除（每轮删除的行数有上限），每次删了东西都在系统链上记一条审计事件（只记删了多少行、
	// 截止到哪个时间）。0 = 不清理；任务级凭据的总开关（task_credential_enforce）关闭、或周期循环没开
	// （loops_enabled 为 false）时同样不清理。
	TaskCredentialRetentionDays int
	// TickHealthRounds：随巡检做的周期工作连续多少轮没有完全成功，就在周期工作的健康状态里算达到了显示的门槛
	// （配置项 tick_health_rounds，缺省 3；按缺省的 45 秒一轮约 2 分 15 秒）。管理员经 GET /v1/tick-health 看。
	TickHealthRounds int
}

// LoadSettings：进程内单例配置。首次调用即校验——配置错误在启动时炸，不在第一个请求时。
// 环境变量优先，其次当前目录的 .env 文件（与 pydantic-settings 一致）。
func LoadSettings() (*Settings, error) {
	dotenv, err := readDotenv(".env")
	if err != nil {
		return nil, err
	}
	return SettingsFromEnv(func(key string) (string, bool) {
		if v, ok := os.LookupEnv(key); ok {
			return v, true
		}
		v, ok := dotenv[key]
		return v, ok
	})
}

// SettingsFromEnv：从给定的取值函数装配并校验配置。key 是带前缀的全名；第二个返回值表示「有没有设置」
// （设置了但为空串与「没设置」是两回事，pydantic-settings 同样区分）。
func SettingsFromEnv(lookup func(key string) (string, bool)) (*Settings, error) {
	s := &Settings{
		Env:                         "dev",
		Port:                        8091,
		LogLevel:                    "INFO",
		LeaseTTLSeconds:             300,
		HeartbeatIntervalSeconds:    45,
		ReaperIntervalSeconds:       45,
		WorkerTokenMaxLineageDays:   30,
		CancelGraceSeconds:          600,
		ClaimWaitMaxMS:              20000,
		LoopsEnabled:                true,
		AnchorIntervalSeconds:       600,
		VerifierIntervalSeconds:     2,
		ArtifactDir:                 "/var/lib/ohpcd-control/artifacts",
		JobLogMaxBytes:              16 * 1024 * 1024,
		JobLogRetentionDays:         30,
		TaskCredentialTTLSeconds:    24 * 60 * 60, // credential.DefaultTaskCredentialTTL（24 小时；这里不能 import credential 包）
		TaskCredentialEnforce:       true,
		VerifyTimeoutSeconds:        3600,
		VerifyMaxErrors:             5,
		ArtifactRetentionDays:       30,
		TaskCredentialRetentionDays: 30,
		TickHealthRounds:            3, // scheduler.DefaultTickHealthRounds（这里不能 import scheduler 包）
	}
	var errs []string
	raw := make(map[string]string, 24)
	get := func(field string) (string, bool) {
		v, ok := lookup(EnvPrefix + strings.ToUpper(field))
		if ok {
			raw[field] = v
		}
		return v, ok
	}
	fail := func(field, msg string) {
		if field != "" {
			msg = field + ": " + msg
		}
		errs = append(errs, msg)
	}

	// ── 标量字段 ──
	if v, ok := get("env"); ok {
		switch v {
		case "dev", "test", "prod":
			s.Env = v
		default:
			fail("env", "Input should be 'dev', 'test' or 'prod'")
		}
	}
	if v, ok := get("port"); ok {
		n, msg := parseBounded(v, 1024, 65535)
		if msg != "" {
			fail("port", msg)
		} else {
			s.Port = n
		}
	}
	v, ok := get("db_url")
	switch {
	case !ok:
		fail("db_url", "Field required")
	case v == "":
		fail("db_url", "String should have at least 1 character")
	case !strings.HasPrefix(v, "postgresql+asyncpg://") && !strings.HasPrefix(v, "postgresql://"):
		fail("db_url", "db_url 必须是 PostgreSQL（本系统不再支持 SQLite 双方言）")
	default:
		s.DBURL = v
	}
	if v, ok := get("log_level"); ok {
		s.LogLevel = v
	}
	for _, f := range []struct {
		field string
		min   int
		max   int // 0 = 不设上限
		dst   *int
	}{
		{"lease_ttl_seconds", 1, 0, &s.LeaseTTLSeconds},
		{"heartbeat_interval_seconds", 1, 0, &s.HeartbeatIntervalSeconds},
		{"reaper_interval_seconds", 1, 0, &s.ReaperIntervalSeconds},
		{"worker_token_max_lineage_days", 0, 0, &s.WorkerTokenMaxLineageDays},
		{"cancel_grace_seconds", 30, 0, &s.CancelGraceSeconds},
		{"claim_wait_max_ms", 0, 0, &s.ClaimWaitMaxMS},
		{"anchor_interval_seconds", 1, 0, &s.AnchorIntervalSeconds},
		{"verifier_interval_seconds", 1, 0, &s.VerifierIntervalSeconds},
		{"job_log_max_bytes", 1024, 64 * 1024 * 1024, &s.JobLogMaxBytes},
		{"job_log_retention_days", 0, 0, &s.JobLogRetentionDays},
		{"task_credential_ttl_seconds", 60, 30 * 24 * 60 * 60, &s.TaskCredentialTTLSeconds},
		// 下面三项：0 都是「关闭」，其余必须为正
		{"verify_timeout_seconds", 0, 365 * 24 * 60 * 60, &s.VerifyTimeoutSeconds},
		{"verify_max_errors", 0, 1000, &s.VerifyMaxErrors},
		{"artifact_retention_days", 0, 3650, &s.ArtifactRetentionDays},
		{"task_credential_retention_days", 0, 3650, &s.TaskCredentialRetentionDays},
		// 周期工作的健康状态的门槛：至少 1 轮
		{"tick_health_rounds", 1, 1000, &s.TickHealthRounds},
	} {
		v, ok := get(f.field)
		if !ok {
			continue
		}
		n, msg := parseBounded(v, f.min, f.max)
		if msg != "" {
			fail(f.field, msg)
		} else {
			*f.dst = n
		}
	}
	if v, ok := get("loops_enabled"); ok {
		b, err := parseBool(v)
		if err != nil {
			fail("loops_enabled", "Input should be a valid boolean, unable to parse string as a boolean")
		} else {
			s.LoopsEnabled = b
		}
	}
	if v, ok := get("task_credential_enforce"); ok {
		b, err := parseBool(v)
		if err != nil {
			fail("task_credential_enforce", "Input should be a valid boolean, unable to parse string as a boolean")
		} else {
			s.TaskCredentialEnforce = b
		}
	}
	if v, ok := get("artifact_dir"); ok {
		s.ArtifactDir = v
	}
	if v, ok := get("default_tenant_id"); ok {
		s.DefaultTenantID = &v
	}
	for _, f := range []struct {
		field string
		dst   *string
	}{{"admin_usernames", &s.AdminUsernames}, {"approver_usernames", &s.ApproverUsernames}, {"service_tokens", &s.ServiceTokens}} {
		if v, ok := get(f.field); ok {
			*f.dst = v
		}
	}
	if v, ok := get("webhook_base_url"); ok {
		s.WebhookBaseURL = v
	}

	// ── 密钥字段：只在「有值」时检查质量；「prod 下必须存在」由模型级校验负责 ──
	secrets := []struct {
		field string
		dst   **string
	}{
		{"jwt_secret", &s.JWTSecret},
		{"credential_encryption_key", &s.CredentialEncryptionKey},
		{"internal_token", &s.InternalToken},
		{"portal_jwt_secret", &s.PortalJWTSecret},
	}
	for _, f := range secrets {
		v, ok := get(f.field)
		if !ok {
			continue
		}
		if err := checkSecret(v, f.field); err != nil {
			fail(f.field, err.Error())
			continue
		}
		*f.dst = &v
	}
	if v, ok := get("service_tokens"); ok {
		if err := checkServiceTokens(v); err != nil {
			fail("service_tokens", err.Error())
		}
	}
	if len(errs) > 0 {
		return nil, &ConfigError{Errors: errs}
	}

	// ── 模型级：prod 环境的硬性要求。注意：这个校验没有任何 bypass。 ──
	// 模型级校验只报第一条：在字段校验全部通过之后才跑，撞上第一条不满足的就停。
	if s.Env == "prod" {
		if msg := prodFault(s); msg != "" {
			return nil, &ConfigError{Errors: []string{msg}}
		}
	}
	return s, nil
}

// prodFault：prod 环境的硬性要求。返回第一条不满足的要求，空串表示通过。
func prodFault(s *Settings) string { return hardeningFault(s, "prod 环境") }

// listenFaultWhy：监听地址不是回环地址时，硬性要求的报错里对「为什么检查」的说法（见 ListenFault）。
const listenFaultWhy = "监听地址不是回环地址时"

// ListenFault：控制面要监听的不是回环地址时，密钥的硬性要求不管环境是 dev / test / prod 都要满足
// ——对外监听的服务按 prod 的那一套检查（hardeningFault，一项不少）。环境的缺省值是 dev：只看环境的话，
// 忘了设环境变量时签名用的密钥可以为空就启动。回环地址上的开发部署不在这项检查之内。
// host 是监听地址（命令行 --host 的原样）；空串等于监听所有地址，按「不是回环地址」处理。
// 返回第一条不满足的要求，空串表示通过（或监听的是回环地址）。
func ListenFault(s *Settings, host string) string {
	if loopbackHost(host) {
		return ""
	}
	return hardeningFault(s, listenFaultWhy)
}

// loopbackHost：监听地址是不是本机——127.0.0.0/8、::1、localhost（不分大小写）。按地址的字面判断，不查域名：
// 写成别的主机名（哪怕它解析到本机）、0.0.0.0、::、空串，都按「不是回环地址」处理。
func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// hardeningFault：密钥的硬性要求，env 是报错里对「为什么检查」的说法（prod 环境 / 监听地址不是回环地址时）。
// 返回第一条不满足的要求，空串表示通过。
func hardeningFault(s *Settings, env string) string {
	if s.JWTSecret == nil {
		return env + "必须设置 OHPCD_CONTROL_JWT_SECRET"
	}
	if s.CredentialEncryptionKey == nil {
		return env + "必须设置 OHPCD_CONTROL_CREDENTIAL_ENCRYPTION_KEY"
	}
	if *s.JWTSecret == *s.CredentialEncryptionKey {
		return "jwt_secret 与 credential_encryption_key 不得相同"
	}
	// 租约参数在这套检查下固定，不允许被环境变量悄悄改掉
	if s.LeaseTTLSeconds != 300 || s.HeartbeatIntervalSeconds != 45 || s.ReaperIntervalSeconds != 45 {
		return env + "的租约参数固定为 TTL=300s / heartbeat=45s / reaper=45s，不能用环境变量改"
	}
	// 验收器内部令牌与门户 JWT 密钥必须存在，且与其它密钥互不相同
	if s.InternalToken == nil {
		return env + "必须设置 OHPCD_CONTROL_INTERNAL_TOKEN"
	}
	if s.PortalJWTSecret == nil {
		return env + "必须设置 OHPCD_CONTROL_PORTAL_JWT_SECRET"
	}
	distinct := map[string]bool{}
	for _, k := range []*string{s.JWTSecret, s.CredentialEncryptionKey, s.InternalToken, s.PortalJWTSecret} {
		distinct[*k] = true
	}
	if len(distinct) != 4 {
		return "jwt_secret / credential_encryption_key / internal_token / portal_jwt_secret 不得相同"
	}
	// 服务令牌与其它密钥不得相同（一枚泄露不能连带解开别的身份）；彼此之间不同由字段校验保证
	for _, e := range serviceTokensOf(s) {
		if distinct[e.Token] {
			return fmt.Sprintf("service_tokens[%s] 不得与其它密钥相同", e.Name)
		}
	}
	if s.AdminUsernames == "" {
		return env + "必须设置 OHPCD_CONTROL_ADMIN_USERNAMES"
	}
	return ""
}

// AdminSet：可提交 / 取消任务、打锚的用户名集合（去空白、去空项、大小写不敏感）。
func (s *Settings) AdminSet() map[string]bool { return nameSet(s.AdminUsernames) }

// ApproverSet：可审批的用户名集合。
func (s *Settings) ApproverSet() map[string]bool { return nameSet(s.ApproverUsernames) }

// ServiceTokenMap：服务令牌表。Settings 已校验时不会出错。
func (s *Settings) ServiceTokenMap() (map[string]string, error) {
	return ParseServiceTokens(s.ServiceTokens)
}

// Lookup：读配置项用的取值函数——进程环境变量优先，其次当前目录的 .env 文件，与 LoadSettings 是同一个规矩。
// 功能包读自己的配置项时用它（key 是带前缀的全名；第二个返回值表示「有没有设置」）。
func Lookup() func(key string) (string, bool) {
	dotenv, err := readDotenv(".env")
	return func(key string) (string, bool) {
		if v, ok := os.LookupEnv(key); ok {
			return v, true
		}
		if err != nil {
			return "", false
		}
		v, ok := dotenv[key]
		return v, ok
	}
}

// CheckSecret：密钥质量（不是示例值、够长）。功能包读自己声明的密钥时用它；what 是报错里对这一项的说法。
func CheckSecret(value, what string) error { return checkSecret(value, what) }

// CheckServiceName：服务令牌表里的名字那种写法（小写字母开头的标识符，最长 32 个字符；首尾空白去掉、转小写）。
// 返回 (规范形式, 报错文案)；文案为空表示通过。功能包读「某一枚服务令牌叫什么」的配置项时用它。
func CheckServiceName(raw string) (string, string) {
	name := py.Lower(py.Strip(raw))
	if !serviceNameRE.MatchString(name) {
		return "", "必须是小写字母开头的标识符（同 service_tokens 里的名字）"
	}
	return name, ""
}

// ParseBounded：把字符串认成带下限（可选上限，0 = 不设上限）的整数，规矩同内核的整数配置项。msg 为空表示通过。
func ParseBounded(v string, min, max int) (n int, msg string) { return parseBounded(v, min, max) }

// Format / String：fmt 与日志库走到这里的所有格式化路径都打码——服务令牌表、各密钥、db_url 里的口令
// 不随调试日志外泄。
// Format 用值接收者：`fmt.Sprintf("%v", *s)` 这种值形式不会调指针接收者的 String()。
func (s Settings) Format(f fmt.State, _ rune) { io.WriteString(f, s.redacted()) }

// String：给直接调 .String() 的日志库用（slog 等）。
func (s Settings) String() string { return s.redacted() }

func (s Settings) redacted() string {
	masked := func(p *string) string {
		if p == nil {
			return "<unset>"
		}
		return "***"
	}
	tokens := "***"
	if s.ServiceTokens == "" {
		tokens = `""`
	}
	opt := func(p *string) string {
		if p == nil {
			return "<unset>"
		}
		return *p
	}
	return fmt.Sprintf("Settings{Env:%s Port:%d DBURL:%s LogLevel:%s LeaseTTLSeconds:%d HeartbeatIntervalSeconds:%d "+
		"ReaperIntervalSeconds:%d WorkerTokenMaxLineageDays:%d CancelGraceSeconds:%d "+
		"LoopsEnabled:%t AnchorIntervalSeconds:%d "+
		"VerifierIntervalSeconds:%d ArtifactDir:%s JobLogMaxBytes:%d JobLogRetentionDays:%d JWTSecret:%s "+
		"CredentialEncryptionKey:%s InternalToken:%s "+
		"PortalJWTSecret:%s AdminUsernames:%s DefaultTenantID:%s ApproverUsernames:%s "+
		"ServiceTokens:%s WebhookBaseURL:%s "+
		"TaskCredentialTTLSeconds:%d TaskCredentialEnforce:%t "+
		"VerifyTimeoutSeconds:%d VerifyMaxErrors:%d ArtifactRetentionDays:%d TaskCredentialRetentionDays:%d TickHealthRounds:%d}",
		s.Env, s.Port, redactURL(s.DBURL), s.LogLevel, s.LeaseTTLSeconds, s.HeartbeatIntervalSeconds,
		s.ReaperIntervalSeconds, s.WorkerTokenMaxLineageDays, s.CancelGraceSeconds, s.LoopsEnabled, s.AnchorIntervalSeconds,
		s.VerifierIntervalSeconds, s.ArtifactDir, s.JobLogMaxBytes, s.JobLogRetentionDays, masked(s.JWTSecret),
		masked(s.CredentialEncryptionKey),
		masked(s.InternalToken), masked(s.PortalJWTSecret), s.AdminUsernames, opt(s.DefaultTenantID),
		s.ApproverUsernames, tokens, s.WebhookBaseURL,
		s.TaskCredentialTTLSeconds, s.TaskCredentialEnforce,
		s.VerifyTimeoutSeconds, s.VerifyMaxErrors, s.ArtifactRetentionDays, s.TaskCredentialRetentionDays, s.TickHealthRounds)
}

// redactURL：把 DSN 里的口令换成星号（`postgresql://u:p@localhost/db` → `postgresql://u:***@localhost/db`）。
func redactURL(raw string) string {
	schemeEnd := strings.Index(raw, "://")
	if schemeEnd < 0 {
		return raw
	}
	rest := raw[schemeEnd+3:]
	authority := rest
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		authority = rest[:slash]
	}
	at := strings.LastIndexByte(authority, '@')
	if at < 0 {
		return raw
	}
	userinfo := authority[:at]
	colon := strings.IndexByte(userinfo, ':')
	if colon < 0 {
		return raw
	}
	return raw[:schemeEnd+3] + userinfo[:colon+1] + "***" + rest[at:]
}

// nameSet：逗号分隔的用户名名单 → 集合（去空白、去空项、大小写不敏感）。
// 空白与大小写都按 Python 的 str.strip() / str.lower() 来——标准库的 strings.TrimSpace / ToLower
// 在个别码位上与之不同（strip 的空白集合、İ 之类的小写写法）。
func nameSet(raw string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		if p := py.Lower(py.Strip(part)); p != "" {
			out[p] = true
		}
	}
	return out
}

var serviceNameRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// serviceToken：服务令牌表里的一项。
type serviceToken struct {
	Name  string
	Token string
}

// parseServiceTokens：服务令牌表 `name:token,name:token`，按出现顺序（名字大小写不敏感、去空白）。
//
// 服务令牌是服务进程（CI 接入层等）调控制面用的凭证——与门户 JWT（人）、工位令牌（设备）是三类身份。
// 每个调用方一枚，按名记审计（actor = service:<名>），可以单独轮换 / 撤掉。出错信息只报序号，绝不回显条目内容。
// 保留出现顺序：两条令牌都有问题时，报的是先出现的那一条。
func parseServiceTokens(raw string) ([]serviceToken, error) {
	var out []serviceToken
	seen := map[string]bool{}
	for i, part := range strings.Split(raw, ",") {
		entry := strings.TrimSpace(part)
		if entry == "" {
			continue
		}
		name, token, hasColon := strings.Cut(entry, ":")
		name = strings.ToLower(strings.TrimSpace(name))
		if !hasColon || !serviceNameRE.MatchString(name) {
			return nil, fmt.Errorf("service_tokens 第 %d 项格式应为 name:token（name 小写字母开头）", i+1)
		}
		if seen[name] {
			return nil, fmt.Errorf("service_tokens 里 name 重复：%s", name)
		}
		seen[name] = true
		out = append(out, serviceToken{Name: name, Token: strings.TrimSpace(token)})
	}
	return out, nil
}

// ParseServiceTokens：服务令牌表 → {name: token}。
func ParseServiceTokens(raw string) (map[string]string, error) {
	entries, err := parseServiceTokens(raw)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(entries))
	for _, e := range entries {
		out[e.Name] = e.Token
	}
	return out, nil
}

// serviceTokensOf：已校验配置的服务令牌表。解析失败只会发生在 Settings 绕过校验直接构造的时候，此时当作空表。
func serviceTokensOf(s *Settings) []serviceToken {
	entries, _ := parseServiceTokens(s.ServiceTokens)
	return entries
}

// checkServiceTokens：每枚令牌过质量检查；同一枚令牌不得给两个名字用。
func checkServiceTokens(raw string) error {
	entries, err := parseServiceTokens(raw)
	if err != nil {
		return err
	}
	seen := map[string]string{}
	for _, e := range entries {
		if err := checkSecret(e.Token, "service_tokens["+e.Name+"]"); err != nil {
			return err
		}
		if other, dup := seen[e.Token]; dup {
			return fmt.Errorf("service_tokens 里 %s 与 %s 用了同一枚令牌", e.Name, other)
		}
		seen[e.Token] = e.Name
	}
	return nil
}

// checkSecret：密钥质量：不是示例值、够长。用在字段校验与服务令牌表两处。
func checkSecret(value, what string) error {
	if knownInsecureSecrets[strings.ToLower(strings.TrimSpace(value))] {
		return fmt.Errorf("%s 是已知的示例值，不能用于任何环境", what)
	}
	if len(value) < MinSecretEntropyBytes {
		return fmt.Errorf("%s 太短（< %d 字节）；用 `python -c \"import secrets; print(secrets.token_urlsafe(48))\"` 生成",
			what, MinSecretEntropyBytes)
	}
	return nil
}

// GenerateSecret：生成一个满足质量要求的密钥（用于初始化脚本，不用于运行时）——48 字节的 base64url，无填充。
func GenerateSecret() (string, error) {
	var b [48]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// parseBool：pydantic 从字符串认布尔的规矩（大小写不敏感）：true / false / 1 / 0 / on / off / yes / no / t / f / y / n。
func parseBool(v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "on", "yes", "t", "y":
		return true, nil
	case "false", "0", "off", "no", "f", "n":
		return false, nil
	}
	return false, errors.New("not a boolean")
}

// parseBounded：pydantic lax 模式把字符串认成带下限（可选上限）的整数。返回的 msg 为空表示通过，否则是 pydantic 的原话。
//
// 先去掉首尾 Unicode 空白，再按 Python 字面量解析——允许数字间夹下划线、以 .0 结尾的小数；空串不行。
// 范围比较用大整数：超出 int64 的输入在 Python 那边是合法的 int，只会撞到 ge / le 约束，报的也该是同一句。
func parseBounded(v string, min, max int) (n int, msg string) {
	bigN, ok := py.ParseInt(v)
	if !ok {
		return 0, "Input should be a valid integer, unable to parse string as an integer"
	}
	if bigN.Cmp(big.NewInt(int64(min))) < 0 {
		return 0, fmt.Sprintf("Input should be greater than or equal to %d", min)
	}
	fitsInt64 := bigN.IsInt64()
	if max > 0 && (!fitsInt64 || bigN.Int64() > int64(max)) {
		return 0, fmt.Sprintf("Input should be less than or equal to %d", max)
	}
	if !fitsInt64 {
		// 没有上限约束却超出 int64：存不下。Python 没有这个限制，但这个量级只可能是配置写错。
		return 0, "Input should be a valid integer, unable to parse string as an integer"
	}
	return int(bigN.Int64()), ""
}

// readDotenv：当前目录的 .env 文件（python-dotenv 的子集）：`KEY=value`、`export KEY=value`、`#` 注释、
// 成对引号、不带引号的值里 ` #` 之后是注释。文件不存在返回空表。
// 文件在、但读不到（比如当前目录进不去）或者不是普通文件，同样返回空表——python-dotenv 只在它是一个
// 普通文件时才读，读不到就当没有。以别的用户身份从 root 的家目录里跑自检时正是这种情况。
func readDotenv(path string) (map[string]string, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return map[string]string{}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, hasEq := strings.Cut(line, "=")
		if !hasEq {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') {
			// 引号里的内容原样（可以含 #）；引号之后如果还有东西是注释，忽略
			if end := strings.IndexByte(value[1:], value[0]); end >= 0 {
				value = value[1 : 1+end]
			}
		} else if i := strings.Index(value, " #"); i >= 0 {
			value = strings.TrimSpace(value[:i])
		}
		if key != "" {
			out[key] = value
		}
	}
	return out, nil
}
