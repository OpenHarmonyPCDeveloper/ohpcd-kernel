package control

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// 配置安全校验：prod 下的硬性要求没有 bypass。
//
// 每条测试都在钉死「这种事不可能发生」：跳过 JWT 密钥校验，或挂载可任意建 admin 的 dev-login。

const (
	baseURL   = "postgresql+asyncpg://u:p@" + "127.0.0.1:5432/x"
	goodSec   = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxA9!~"
	otherGood = "yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyB7!~"
	tokenA    = "svc-" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	tokenB    = "svc-" + "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
)

func envMap(overrides map[string]string) func(string) (string, bool) {
	m := map[string]string{"OHPCD_CONTROL_DB_URL": baseURL}
	for k, v := range overrides {
		m[k] = v
	}
	return func(key string) (string, bool) {
		v, ok := m[key]
		return v, ok
	}
}

// build：用显式的键值构造配置（不读进程环境），只在 overrides 里给值。
func build(overrides map[string]string) (*Settings, error) {
	return SettingsFromEnv(envMap(overrides))
}

func prodOK() map[string]string {
	return map[string]string{
		"OHPCD_CONTROL_ENV":                       "prod",
		"OHPCD_CONTROL_JWT_SECRET":                goodSec,
		"OHPCD_CONTROL_CREDENTIAL_ENCRYPTION_KEY": otherGood,
		"OHPCD_CONTROL_INTERNAL_TOKEN":            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzC3!~",
		"OHPCD_CONTROL_PORTAL_JWT_SECRET":         "wwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwD5!~",
		"OHPCD_CONTROL_ADMIN_USERNAMES":           "Alice, bob",
		"OHPCD_CONTROL_APPROVER_USERNAMES":        "carol",
	}
}

// firstKnownInsecure：名单里按字典序最小的那个（测试里不写这些值本身）。
func firstKnownInsecure() string {
	names := make([]string, 0, len(knownInsecureSecrets))
	for k := range knownInsecureSecrets {
		names = append(names, k)
	}
	sort.Strings(names)
	return names[0]
}

func configErr(t *testing.T, overrides map[string]string) *ConfigError {
	t.Helper()
	_, err := build(overrides)
	if err == nil {
		t.Fatalf("expected config error, got nil")
	}
	ce, ok := err.(*ConfigError)
	if !ok {
		t.Fatalf("error type = %T (%v), want *ConfigError", err, err)
	}
	return ce
}

func wantErrContaining(t *testing.T, overrides map[string]string, subs ...string) *ConfigError {
	t.Helper()
	ce := configErr(t, overrides)
	for _, sub := range subs {
		if !strings.Contains(ce.Error(), sub) {
			t.Errorf("error %q does not contain %q", ce.Error(), sub)
		}
	}
	return ce
}

func wantOK(t *testing.T, overrides map[string]string) *Settings {
	t.Helper()
	s, err := build(overrides)
	if err != nil {
		t.Fatalf("unexpected config error: %v", err)
	}
	return s
}

func TestDevAndTestAreLenient(t *testing.T) {
	// dev 只需要 db_url
	if s := wantOK(t, nil); s.Env != "dev" {
		t.Fatalf("env = %q", s.Env)
	}
	// dev 也拒绝已知的示例密钥——防呆：有人把 dev 配置原样带上生产时第一关就拦住
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_JWT_SECRET": firstKnownInsecure()}, "已知的示例值")
}

func TestProdCannotStartUnsafe(t *testing.T) {
	// 每条都是「prod + 某种不安全配置 → 必须拒绝启动」
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_ENV": "prod"}, "必须设置 OHPCD_CONTROL_JWT_SECRET")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_ENV": "prod", "OHPCD_CONTROL_JWT_SECRET": goodSec},
		"CREDENTIAL_ENCRYPTION_KEY")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_ENV": "prod", "OHPCD_CONTROL_JWT_SECRET": firstKnownInsecure(),
		"OHPCD_CONTROL_CREDENTIAL_ENCRYPTION_KEY": otherGood}, "已知的示例值")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_ENV": "prod", "OHPCD_CONTROL_JWT_SECRET": "short",
		"OHPCD_CONTROL_CREDENTIAL_ENCRYPTION_KEY": otherGood}, "太短")
	// 两个密钥相同 = 一个泄露两个都泄露
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_ENV": "prod", "OHPCD_CONTROL_JWT_SECRET": goodSec,
		"OHPCD_CONTROL_CREDENTIAL_ENCRYPTION_KEY": goodSec}, "不得相同")

	// 基线参数在 prod 固定——想改必须改代码过评审，不能靠环境变量悄悄动
	for key, value := range map[string]string{
		"OHPCD_CONTROL_LEASE_TTL_SECONDS":          "600",
		"OHPCD_CONTROL_HEARTBEAT_INTERVAL_SECONDS": "10",
		"OHPCD_CONTROL_REAPER_INTERVAL_SECONDS":    "5",
	} {
		m := map[string]string{"OHPCD_CONTROL_ENV": "prod", "OHPCD_CONTROL_JWT_SECRET": goodSec,
			"OHPCD_CONTROL_CREDENTIAL_ENCRYPTION_KEY": otherGood}
		m[key] = value
		wantErrContaining(t, m, "固定为")
	}

	// 一切正确就能启动
	s := wantOK(t, prodOK())
	if s.Env != "prod" {
		t.Fatalf("env = %q", s.Env)
	}
	if !reflect.DeepEqual(s.AdminSet(), map[string]bool{"alice": true, "bob": true}) {
		t.Errorf("admin_set = %v", s.AdminSet())
	}
	if !reflect.DeepEqual(s.ApproverSet(), map[string]bool{"carol": true}) {
		t.Errorf("approver_set = %v", s.ApproverSet())
	}

	// 验收器提交结论的内部令牌在 prod 下必须存在
	for key, msg := range map[string]string{
		"OHPCD_CONTROL_INTERNAL_TOKEN":    "必须设置 OHPCD_CONTROL_INTERNAL_TOKEN",
		"OHPCD_CONTROL_PORTAL_JWT_SECRET": "必须设置 OHPCD_CONTROL_PORTAL_JWT_SECRET",
		"OHPCD_CONTROL_ADMIN_USERNAMES":   "必须设置 OHPCD_CONTROL_ADMIN_USERNAMES",
	} {
		m := prodOK()
		delete(m, key)
		wantErrContaining(t, m, msg)
	}

	// 内部令牌复用 JWT 密钥 = 一处泄露全线失守
	m := prodOK()
	m["OHPCD_CONTROL_INTERNAL_TOKEN"] = goodSec
	wantErrContaining(t, m, "jwt_secret / credential_encryption_key / internal_token / portal_jwt_secret 不得相同")

	// 名单大小写不敏感、去空白
	s = wantOK(t, map[string]string{"OHPCD_CONTROL_ADMIN_USERNAMES": " Alice , BOB,,carol "})
	if !reflect.DeepEqual(s.AdminSet(), map[string]bool{"alice": true, "bob": true, "carol": true}) {
		t.Errorf("admin_set = %v", s.AdminSet())
	}

	// 空白与小写的判定：U+0130 小写是两个码位（i + U+0307），U+001C 与 U+00A0 都算空白
	s = wantOK(t, map[string]string{"OHPCD_CONTROL_APPROVER_USERNAMES": "\u0130\x1c, DAVE\u00a0"})
	if want := map[string]bool{"i\u0307": true, "dave": true}; !reflect.DeepEqual(s.ApproverSet(), want) {
		t.Errorf("approver_set 的键不对（共 %d 个，想要 2 个：%v）", len(s.ApproverSet()), want)
	}
}

func TestProdReportsFirstFaultOnly(t *testing.T) {
	// 模型级校验撞上第一条不满足的就停（只报 JWT_SECRET，不往下数）
	ce := configErr(t, map[string]string{"OHPCD_CONTROL_ENV": "prod"})
	if n := len(ce.Errors); n != 1 {
		t.Fatalf("errors = %q, want exactly one", ce.Errors)
	}
	if !strings.Contains(ce.Error(), "必须设置 OHPCD_CONTROL_JWT_SECRET") {
		t.Fatalf("error = %q", ce.Error())
	}
	// 完整报错文本的形状（模型级的报错不带字段前缀）
	want := "配置校验失败:\n  - prod 环境必须设置 OHPCD_CONTROL_JWT_SECRET"
	if ce.Error() != want {
		t.Errorf("Error() = %q, want %q", ce.Error(), want)
	}
}

func TestFieldErrorsAreCollectedAndModelCheckIsSkipped(t *testing.T) {
	// 字段级的错误一起报（pydantic 把所有字段的错误收进同一个 ValidationError）
	ce := configErr(t, map[string]string{"OHPCD_CONTROL_ENV": "production", "OHPCD_CONTROL_PORT": "80"})
	if n := len(ce.Errors); n != 2 {
		t.Fatalf("errors = %q, want 2", ce.Errors)
	}
	if ce.Error() != "配置校验失败:\n  - env: Input should be 'dev', 'test' or 'prod'\n  - port: Input should be greater than or equal to 1024" {
		t.Errorf("Error() = %q", ce.Error())
	}
	// 有字段级错误时模型级校验不跑：报「太短」就停，不会再报缺 CREDENTIAL_ENCRYPTION_KEY
	ce = wantErrContaining(t, map[string]string{"OHPCD_CONTROL_ENV": "prod", "OHPCD_CONTROL_JWT_SECRET": "short"}, "太短")
	if strings.Contains(ce.Error(), "CREDENTIAL_ENCRYPTION_KEY") {
		t.Errorf("model-level check ran on top of a field error: %q", ce.Error())
	}
}

func TestThereIsNoBypass(t *testing.T) {
	// 配置里根本没有 debug / bypass / skip / insecure / unsafe / allow_ 字段——不是「关着」，是不存在
	rt := reflect.TypeOf(Settings{})
	var fields []string
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i).Name
		fields = append(fields, f)
		lower := strings.ToLower(f)
		if strings.Contains(lower, "debug") {
			t.Errorf("field %s looks like a debug switch", f)
		}
		for _, k := range []string{"bypass", "skip", "insecure", "unsafe", "allow_"} {
			if strings.Contains(lower, k) {
				t.Errorf("suspicious field %s", f)
			}
		}
	}
	// Settings 的字段集合与次序（防漏、防多）
	want := []string{"Env", "Port", "DBURL", "JWTSecret", "CredentialEncryptionKey", "LogLevel",
		"LeaseTTLSeconds", "HeartbeatIntervalSeconds", "ReaperIntervalSeconds", "WorkerTokenMaxLineageDays",
		"CancelGraceSeconds", "ClaimWaitMaxMS",
		"LoopsEnabled", "AnchorIntervalSeconds", "VerifierIntervalSeconds", "ArtifactDir", "JobLogMaxBytes",
		"JobLogRetentionDays", "InternalToken",
		"PortalJWTSecret", "AdminUsernames", "DefaultTenantID", "ApproverUsernames",
		"ServiceTokens", "WebhookBaseURL",
		"TaskCredentialTTLSeconds", "TaskCredentialEnforce",
		"VerifyTimeoutSeconds", "VerifyMaxErrors", "ArtifactRetentionDays", "TaskCredentialRetentionDays", "TickHealthRounds"}
	if !reflect.DeepEqual(fields, want) {
		t.Errorf("Settings 字段 = %v\nwant %v", fields, want)
	}
	// env 只接受三个字面值；拼写错误（'production'）直接报错而不是回落到 dev
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_ENV": "production"}, "env: Input should be 'dev', 'test' or 'prod'")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_ENV": ""}, "env: Input should be 'dev', 'test' or 'prod'")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_ENV": "PROD"}, "env: Input should be 'dev', 'test' or 'prod'")
}

func TestKnownInsecureList(t *testing.T) {
	if len(knownInsecureSecrets) != 7 {
		t.Fatalf("list size = %d, want 7", len(knownInsecureSecrets))
	}
	for bad := range knownInsecureSecrets {
		// 大小写与首尾空白不影响判定
		for _, variant := range []string{bad, strings.ToUpper(bad), "  " + bad + "\t"} {
			ce := configErr(t, map[string]string{"OHPCD_CONTROL_JWT_SECRET": variant})
			if !strings.Contains(ce.Error(), "是已知的示例值，不能用于任何环境") {
				t.Errorf("variant accepted or wrong message: %q", ce.Error())
			}
		}
		// 变了形的值不出现在报错里（原样那个可能是报错里本来就有的词，如「jwt_secret」，不拿来比）
		for _, variant := range []string{strings.ToUpper(bad), "  " + bad + "\t"} {
			ce := configErr(t, map[string]string{"OHPCD_CONTROL_JWT_SECRET": variant})
			if strings.Contains(ce.Error(), variant) {
				t.Errorf("error echoed the (insecure) value: %q", ce.Error())
			}
		}
	}
	if MinSecretEntropyBytes < 32 {
		t.Fatalf("MIN_SECRET_ENTROPY_BYTES = %d", MinSecretEntropyBytes)
	}
}

func TestDbType(t *testing.T) {
	for _, url := range []string{"sqlite:///x.db", "mysql://u:p@" + "h/x", "not-a-url", ""} {
		wantErrContaining(t, map[string]string{"OHPCD_CONTROL_DB_URL": url}, "db_url")
	}
	if s := wantOK(t, nil); !strings.HasPrefix(s.DBURL, "postgresql+asyncpg://") {
		t.Fatalf("db_url = %q", s.DBURL)
	}
	if got := wantOK(t, map[string]string{"OHPCD_CONTROL_DB_URL": "postgresql://u:p@" + "h/db"}).DBURL; got != "postgresql://u:p@"+"h/db" {
		t.Fatalf("db_url = %q", got)
	}
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_DB_URL": ""}, "db_url: String should have at least 1 character")
	// 没设 db_url
	_, err := SettingsFromEnv(func(string) (string, bool) { return "", false })
	if err == nil || !strings.Contains(err.Error(), "db_url: Field required") {
		t.Fatalf("missing db_url: %v", err)
	}
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_DB_URL": "PostgreSQL://u@h/db"}, "db_url 必须是 PostgreSQL")
}

func TestServiceTokens(t *testing.T) {
	// 空 = 没有任何服务能调
	if s := wantOK(t, nil); len(mustTokens(t, s)) != 0 {
		t.Fatal("empty service_tokens must map to no service")
	}
	// 名字大小写不敏感、去空白；末尾多一个逗号不算一项
	s := wantOK(t, map[string]string{"OHPCD_CONTROL_SERVICE_TOKENS": "gateway:" + tokenA + ", Ingress :" + tokenB + ","})
	if !reflect.DeepEqual(mustTokens(t, s), map[string]string{"gateway": tokenA, "ingress": tokenB}) {
		t.Fatalf("service_token_map = %v", mustTokens(t, s))
	}
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_SERVICE_TOKENS": "gateway"}, "第 1 项格式应为 name:token")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_SERVICE_TOKENS": "Gate way:" + tokenA}, "name:token")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_SERVICE_TOKENS": "gw:" + tokenA + ",GW:" + tokenB}, "name 重复")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_SERVICE_TOKENS": "gw:short-token"}, "service_tokens[gw] 太短")
	// 示例令牌在任何环境都拒绝
	ce := wantErrContaining(t, map[string]string{"OHPCD_CONTROL_SERVICE_TOKENS": "gw:" + firstKnownInsecure()}, "示例值")
	if strings.Contains(ce.Error(), firstKnownInsecure()) {
		t.Errorf("error echoed the (insecure) token: %q", ce.Error())
	}
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_SERVICE_TOKENS": "a:" + tokenA + ",b:" + tokenA}, "同一枚令牌")
	// 报的是先出现的那一条（按给出的先后，不是按名字排序）
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_SERVICE_TOKENS": "b:short-one, a:short-two"}, "service_tokens[b] 太短")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_SERVICE_TOKENS": "b:" + tokenA + ",a:" + tokenA},
		"service_tokens 里 a 与 b 用了同一枚令牌")
	// 第 2 项写错：报错指明序号，但第 1 项那枚有效令牌不能跟着进日志 / 终端
	ce = wantErrContaining(t, map[string]string{"OHPCD_CONTROL_SERVICE_TOKENS": "good:" + tokenA + ",bad"}, "第 2 项格式应为 name:token")
	if strings.Contains(ce.Error(), tokenA) {
		t.Fatal("error leaked a token")
	}
	// prod：令牌不得与其它密钥相同
	m := prodOK()
	m["OHPCD_CONTROL_SERVICE_TOKENS"] = "gw:" + goodSec
	wantErrContaining(t, m, "service_tokens[gw] 不得与其它密钥相同")
	m = prodOK()
	m["OHPCD_CONTROL_SERVICE_TOKENS"] = "gw:" + tokenA + ",ingress:" + tokenB
	if got := mustTokens(t, wantOK(t, m))["gw"]; got != tokenA {
		t.Fatalf("gw token = %q", got)
	}
}

func mustTokens(t *testing.T, s *Settings) map[string]string {
	t.Helper()
	m, err := s.ServiceTokenMap()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// settingsPrints：所有会把结构体打出来的格式化路径。
func settingsPrints(s *Settings) []string {
	return []string{
		fmt.Sprint(s),
		fmt.Sprintf("%v", s),
		fmt.Sprintf("%+v", s),
		fmt.Sprintf("%#v", s),
		fmt.Sprint(*s),
		fmt.Sprintf("%v", *s),
		fmt.Sprintf("%+v", *s),
		fmt.Sprintf("%#v", *s),
		s.String(),
	}
}

func TestSettingsPrintNeverLeaks(t *testing.T) {
	// 服务令牌表打印出来是星号。值和指针、所有动词都走 Format。
	s := wantOK(t, map[string]string{
		"OHPCD_CONTROL_SERVICE_TOKENS":            "gw:" + tokenA,
		"OHPCD_CONTROL_JWT_SECRET":                goodSec,
		"OHPCD_CONTROL_CREDENTIAL_ENCRYPTION_KEY": otherGood,
	})
	for _, out := range settingsPrints(s) {
		for _, secret := range []string{tokenA, goodSec, otherGood, ":p@"} {
			if strings.Contains(out, secret) {
				t.Errorf("settings print leaked a secret (%d chars): %q", len(secret), out)
			}
		}
		if !strings.Contains(out, "ServiceTokens:***") {
			t.Errorf("token table not marked as set: %q", out)
		}
	}
	// 没设置的密钥标 <unset>，非密钥字段照常可见（排查配置问题时用得上）
	plain := settingsPrints(wantOK(t, nil))[0]
	for _, want := range []string{"JWTSecret:<unset>", "ServiceTokens:\"\"", "Env:dev", "Port:8091", "DBURL:postgresql+asyncpg://u:***@127.0.0.1:5432/x"} {
		if !strings.Contains(plain, want) {
			t.Errorf("print lacks %q: %q", want, plain)
		}
	}
}

func TestRedactURL(t *testing.T) {
	cases := map[string]string{
		"postgresql://u:p@" + "h/db":                  "postgresql://u:***@h/db",
		"postgresql+asyncpg://u:p@" + "h:5432/db?x=1": "postgresql+asyncpg://u:***@h:5432/db?x=1",
		"postgresql://u@[::1]/db":                     "postgresql://u@[::1]/db",
		"postgresql://h/db":                           "postgresql://h/db",
		"postgresql://:p@h/db":                        "postgresql://:***@h/db",
		"postgresql://u:p@" + "h":                     "postgresql://u:***@h",
		// 口令里带冒号：只认 userinfo 里第一个冒号
		"postgresql://u:p:w@[::1]:5432/db": "postgresql://u:***@[::1]:5432/db",
		"nonsense":                         "nonsense",
	}
	for in, want := range cases {
		if got := redactURL(in); got != want {
			t.Errorf("redactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidationErrorsNeverEchoSecrets(t *testing.T) {
	// jwt_secret == credential_encryption_key：被拒的是整个模型，两把密钥都在输入里
	m := prodOK()
	m["OHPCD_CONTROL_CREDENTIAL_ENCRYPTION_KEY"] = goodSec
	ce := wantErrContaining(t, m, "不得相同")
	if strings.Contains(ce.Error(), goodSec) {
		t.Fatal("error echoed a secret")
	}
	// 字段级错误同样不回显值
	canary := "canary-9f3a"
	ce = wantErrContaining(t, map[string]string{"OHPCD_CONTROL_JWT_SECRET": canary}, "jwt_secret: jwt_secret 太短")
	if strings.Contains(ce.Error(), canary) {
		t.Fatal("error echoed a secret")
	}
}

func TestFieldTypes(t *testing.T) {
	// 整数 / 布尔按 pydantic 的规矩从字符串解析；坏的值启动即炸，且不回落到缺省值
	s := wantOK(t, map[string]string{"OHPCD_CONTROL_PORT": "9000", "OHPCD_CONTROL_LOOPS_ENABLED": "off",
		"OHPCD_CONTROL_LEASE_TTL_SECONDS": "600", "OHPCD_CONTROL_ANCHOR_INTERVAL_SECONDS": "600"})
	if s.Port != 9000 || s.LoopsEnabled || s.LeaseTTLSeconds != 600 || s.AnchorIntervalSeconds != 600 {
		t.Fatalf("s = %+v", *s)
	}
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_PORT": "80"}, "port: Input should be greater than or equal to 1024")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_PORT": "abc"}, "port: Input should be a valid integer, unable to parse string as an integer")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_PORT": "70000"}, "port: Input should be less than or equal to 65535")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_PORT": "99999999999999999999999"}, "port: Input should be less than or equal to 65535")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_PORT": ""}, "port: Input should be a valid integer")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_LOOPS_ENABLED": "maybe"}, "loops_enabled: Input should be a valid boolean, unable to parse string as a boolean")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_LEASE_TTL_SECONDS": "0"}, "lease_ttl_seconds: Input should be greater than or equal to 1")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_WORKER_TOKEN_MAX_LINEAGE_DAYS": "-1"},
		"worker_token_max_lineage_days: Input should be greater than or equal to 0")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_ANCHOR_INTERVAL_SECONDS": "0"},
		"anchor_interval_seconds: Input should be greater than or equal to 1")
	// 不设上限的整数：0 天 = 不封顶，合法
	if s := wantOK(t, map[string]string{"OHPCD_CONTROL_WORKER_TOKEN_MAX_LINEAGE_DAYS": "0"}); s.WorkerTokenMaxLineageDays != 0 {
		t.Fatalf("lineage days = %d", s.WorkerTokenMaxLineageDays)
	}
	// 请求取消的宽限期：最少 30 秒，不设上限
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_CANCEL_GRACE_SECONDS": "29"},
		"cancel_grace_seconds: Input should be greater than or equal to 30")
	if s := wantOK(t, map[string]string{"OHPCD_CONTROL_CANCEL_GRACE_SECONDS": "45"}); s.CancelGraceSeconds != 45 {
		t.Fatalf("cancel grace seconds = %d", s.CancelGraceSeconds)
	}
	// 认领长轮询的上限（毫秒）：0 = 关闭长轮询，不设上限
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_CLAIM_WAIT_MAX_MS": "-1"},
		"claim_wait_max_ms: Input should be greater than or equal to 0")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_CLAIM_WAIT_MAX_MS": "5s"},
		"claim_wait_max_ms: Input should be a valid integer, unable to parse string as an integer")
	if s := wantOK(t, map[string]string{"OHPCD_CONTROL_CLAIM_WAIT_MAX_MS": "0"}); s.ClaimWaitMaxMS != 0 {
		t.Fatalf("claim wait max ms = %d", s.ClaimWaitMaxMS)
	}
	// 布尔的几种写法
	for raw, want := range map[string]bool{"TRUE": true, "1": true, "yes": true, "On": true, "0": false, "n": false, "false": false, "Off": false} {
		s, err := build(map[string]string{"OHPCD_CONTROL_LOOPS_ENABLED": raw})
		if err != nil || s.LoopsEnabled != want {
			t.Errorf("loops_enabled=%q → %v (%v)", raw, s.LoopsEnabled, err)
		}
	}
	// 空串不是布尔
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_LOOPS_ENABLED": ""}, "valid boolean")
}

func TestDefaults(t *testing.T) {
	s := wantOK(t, nil)
	if s.Port != 8091 || s.LogLevel != "INFO" || s.LeaseTTLSeconds != 300 || s.HeartbeatIntervalSeconds != 45 ||
		s.ReaperIntervalSeconds != 45 || s.WorkerTokenMaxLineageDays != 30 || s.CancelGraceSeconds != 600 || !s.LoopsEnabled ||
		s.ClaimWaitMaxMS != 20000 ||
		s.AnchorIntervalSeconds != 600 || s.VerifierIntervalSeconds != 2 ||
		s.ArtifactDir != "/var/lib/ohpcd-control/artifacts" ||
		s.JobLogMaxBytes != 16*1024*1024 || s.JobLogRetentionDays != 30 {
		t.Fatalf("defaults: %+v", *s)
	}
	if s.JWTSecret != nil || s.CredentialEncryptionKey != nil || s.InternalToken != nil || s.PortalJWTSecret != nil ||
		s.DefaultTenantID != nil {
		t.Fatal("optional secrets must default to unset")
	}
	if s.AdminUsernames != "" || s.ApproverUsernames != "" || s.ServiceTokens != "" {
		t.Fatal("name lists must default to empty")
	}
	// 任务级凭据（Runner 协议 1.3）：有效期上限缺省 24 小时，总开关缺省打开
	if s.TaskCredentialTTLSeconds != 24*60*60 || !s.TaskCredentialEnforce {
		t.Fatalf("task credential defaults: ttl=%d enforce=%t", s.TaskCredentialTTLSeconds, s.TaskCredentialEnforce)
	}
	// db_url 原样保留方言前缀；连库时再 NormalizeDSN
	if s.DBURL != baseURL {
		t.Fatalf("db_url = %q", s.DBURL)
	}
	// 没约束的字符串字段原样收
	s = wantOK(t, map[string]string{"OHPCD_CONTROL_LOG_LEVEL": "debug", "OHPCD_CONTROL_ARTIFACT_DIR": "/tmp/x",
		"OHPCD_CONTROL_DEFAULT_TENANT_ID": "t1"})
	if s.LogLevel != "debug" || s.ArtifactDir != "/tmp/x" || *s.DefaultTenantID != "t1" {
		t.Fatalf("s = %+v", *s)
	}
}

// 作业日志的两个配置项：单个上限（1 KiB–64 MiB）与保留期（0 = 不清理）。
func TestJobLogSettings(t *testing.T) {
	const mib = 1024 * 1024
	for _, size := range []string{"1024", "4096", strconv.Itoa(16 * mib), strconv.Itoa(64 * mib)} {
		if got := wantOK(t, map[string]string{"OHPCD_CONTROL_JOB_LOG_MAX_BYTES": size}).JobLogMaxBytes; got != atoi(t, size) {
			t.Errorf("job_log_max_bytes=%s → %d", size, got)
		}
	}
	for _, size := range []string{"1023", "0", "-1", "64MiB", strconv.Itoa(64*mib + 1)} {
		wantErrContaining(t, map[string]string{"OHPCD_CONTROL_JOB_LOG_MAX_BYTES": size}, "job_log_max_bytes")
	}
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_JOB_LOG_MAX_BYTES": "1023"},
		"job_log_max_bytes: Input should be greater than or equal to 1024")
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_JOB_LOG_MAX_BYTES": strconv.Itoa(64*mib + 1)},
		"job_log_max_bytes: Input should be less than or equal to "+strconv.Itoa(64*mib))
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_JOB_LOG_MAX_BYTES": "64MiB"},
		"job_log_max_bytes: Input should be a valid integer, unable to parse string as an integer")
	for _, days := range []string{"0", "1", "30", "3650"} {
		if got := wantOK(t, map[string]string{"OHPCD_CONTROL_JOB_LOG_RETENTION_DAYS": days}).JobLogRetentionDays; got != atoi(t, days) {
			t.Errorf("job_log_retention_days=%s → %d", days, got)
		}
	}
	for _, days := range []string{"-1", "1.5", "thirty"} {
		wantErrContaining(t, map[string]string{"OHPCD_CONTROL_JOB_LOG_RETENTION_DAYS": days}, "job_log_retention_days")
	}
	wantErrContaining(t, map[string]string{"OHPCD_CONTROL_JOB_LOG_RETENTION_DAYS": "-1"},
		"job_log_retention_days: Input should be greater than or equal to 0")
}

func atoi(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestNormalizeDSN(t *testing.T) {
	if got := NormalizeDSN("postgresql+asyncpg://u:p@" + "h:5432/db?sslmode=disable"); got != "postgresql://u:p@"+"h:5432/db?sslmode=disable" {
		t.Fatalf("got %q", got)
	}
	if got := NormalizeDSN("postgresql://u:p@" + "h/db"); got != "postgresql://u:p@"+"h/db" {
		t.Fatalf("got %q", got)
	}
}

func TestReadDotenv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	content := "# 注释\nexport OHPCD_CONTROL_ENV=test\nOHPCD_CONTROL_ADMIN_USERNAMES='alice, bob'\n" +
		"OHPCD_CONTROL_ARTIFACT_DIR=\"/tmp/a b\"   # 行内注释\nOHPCD_CONTROL_LOG_LEVEL=DEBUG # 另一个\n" +
		"OHPCD_CONTROL_DEFAULT_TENANT_ID=\"a # b\"\n\nBAD LINE\n=x\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := readDotenv(path)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"OHPCD_CONTROL_ENV":               "test",
		"OHPCD_CONTROL_ADMIN_USERNAMES":   "alice, bob",
		"OHPCD_CONTROL_ARTIFACT_DIR":      "/tmp/a b",
		"OHPCD_CONTROL_LOG_LEVEL":         "DEBUG",
		"OHPCD_CONTROL_DEFAULT_TENANT_ID": "a # b",
	}
	if !reflect.DeepEqual(m, want) {
		t.Errorf("readDotenv = %v\nwant %v", m, want)
	}
	// 文件不存在：空表，不报错
	if m, err := readDotenv(filepath.Join(dir, "missing.env")); err != nil || len(m) != 0 {
		t.Fatalf("missing file: %v %v", m, err)
	}
	// 不是普通文件（这里用一个目录代替读不到的文件，各种平台都能稳定复现）：同样当没有这个文件
	if m, err := readDotenv(dir); err != nil || len(m) != 0 {
		t.Fatalf("unreadable file: %v %v", m, err)
	}
}

func TestLoadSettingsEnvWinsOverDotenv(t *testing.T) {
	// 环境变量优先于 .env（pydantic-settings 的次序）；.env 里没被环境变量盖住的键照常生效
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("OHPCD_CONTROL_ENV=test\nOHPCD_CONTROL_PORT=9200\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("OHPCD_CONTROL_PORT", "9100")
	for _, k := range []string{"OHPCD_CONTROL_ENV", "OHPCD_CONTROL_DB_URL"} {
		os.Unsetenv(k)
	}
	_, err := LoadSettings()
	if err == nil || !strings.Contains(err.Error(), "db_url: Field required") {
		t.Fatalf("want db_url required, got %v", err)
	}
	t.Setenv("OHPCD_CONTROL_DB_URL", baseURL)
	s, err := LoadSettings()
	if err != nil {
		t.Fatal(err)
	}
	if s.Env != "test" || s.Port != 9100 {
		t.Fatalf("env = %q port = %d", s.Env, s.Port)
	}
}

func TestGenerateSecret(t *testing.T) {
	a, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := GenerateSecret()
	if len(a) != 64 || a == b {
		t.Fatalf("GenerateSecret: len=%d same=%v", len(a), a == b)
	}
	if err := checkSecret(a, "x"); err != nil {
		t.Fatalf("generated secret rejected: %v", err)
	}
}
