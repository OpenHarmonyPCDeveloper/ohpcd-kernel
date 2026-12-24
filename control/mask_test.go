package control

// 密钥配置项的打码与启动时的核对（K15）：哪些配置项算密钥（内核自己的、功能包登记为密钥的），打印时的打码，
// 核对时报错只写配置项的名字、不写值。拼进启动摘要的那一步在 control/app（app_mask_test.go）。

import (
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// 单测夹具值，不是真实凭证。
const (
	maskTestJWT    = "unit-test-mask-jwt-secret-0123456789abcdef0123456789"
	maskTestTokenA = "unit-test-mask-service-token-a-0123456789abcdef"
	maskTestTokenB = "unit-test-mask-service-token-b-0123456789abcdef"
	maskTestDBPass = "unit-test-mask-db-password-0123456789"
	maskTestKey    = "unit-test-mask-feature-key-0123456789abcdef0123456789"

	// 测试里登记的配置项：一个密钥、一个不是。
	maskTestSecretEnv = "OHPCD_MASKTEST_KEY"
	maskTestPlainEnv  = "OHPCD_MASKTEST_PLAIN"
)

// registerMaskTestConfigs：登记测试用的两个配置项（重复登记同样的内容不算错）。
func registerMaskTestConfigs(t *testing.T) {
	t.Helper()
	err := domain.RegisterConfig("masktest", []domain.ConfigDecl{
		{Env: maskTestSecretEnv, Sensitive: true},
		{Env: maskTestPlainEnv},
	})
	if err != nil {
		t.Fatalf("登记测试用的配置项失败：%v", err)
	}
}

// maskTestLookup：按一张表读配置项的取值函数。
func maskTestLookup(values map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

// maskTestValues：内核的密钥项与测试登记的密钥项都设置了的一张表。
func maskTestValues() map[string]string {
	return map[string]string{
		EnvPrefix + "JWT_SECRET":     maskTestJWT,
		EnvPrefix + "SERVICE_TOKENS": "ci:" + maskTestTokenA + ",bridge:" + maskTestTokenB,
		EnvPrefix + "DB_URL":         "postgresql://ohpcd:" + maskTestDBPass + "@db.invalid/ohpcd",
		maskTestSecretEnv:            maskTestKey,
		maskTestPlainEnv:             "plain-value-0123456789",
	}
}

// 哪些配置项算密钥：内核自己的六项（连接串与服务令牌表整项算），功能包登记为密钥的项；功能包登记的普通项、没登记过的
// 名字不算。
func TestSecretConfig_FollowsTheKernelTableAndTheDeclarations(t *testing.T) {
	registerMaskTestConfigs(t)
	for _, env := range kernelSecretEnvs {
		if !SecretConfig(env) {
			t.Errorf("内核的 %s 应是密钥配置项", env)
		}
	}
	if !SecretConfig(maskTestSecretEnv) {
		t.Errorf("功能包登记为密钥的 %s 应是密钥配置项", maskTestSecretEnv)
	}
	for _, env := range []string{maskTestPlainEnv, "OHPCD_MASKTEST_NEVER", "", "OHPCD_CONTROL_PORT", "OHPCD_CONTROL_ENV"} {
		if SecretConfig(env) {
			t.Errorf("%q 不是密钥配置项", env)
		}
	}
}

// 打码：密钥配置项的值换成星号（空值还是空）；其余配置项、不带配置项名字的值原样。
func TestMaskConfig(t *testing.T) {
	registerMaskTestConfigs(t)
	if got := MaskConfig(maskTestSecretEnv, maskTestKey); got != MaskedValue {
		t.Errorf("功能包的密钥配置项打码后是 %q，应为 %q", got, MaskedValue)
	}
	if got := MaskConfig(EnvPrefix+"JWT_SECRET", maskTestJWT); got != MaskedValue {
		t.Errorf("内核的密钥配置项打码后是 %q，应为 %q", got, MaskedValue)
	}
	if got := MaskConfig(EnvPrefix+"DB_URL", "postgresql://u:never-print-me-0123@"+"h/db"); got != MaskedValue {
		t.Errorf("连接串打码后是 %q，应为 %q", got, MaskedValue)
	}
	if got := MaskConfig(maskTestSecretEnv, ""); got != "" {
		t.Errorf("密钥配置项没有值时应还是空，得到 %q", got)
	}
	for _, c := range []struct{ env, value string }{
		{maskTestPlainEnv, "plain-value"},
		{"", "no-env-value"},
		{"OHPCD_MASKTEST_NEVER", "never-registered-value"},
	} {
		if got := MaskConfig(c.env, c.value); got != c.value {
			t.Errorf("MaskConfig(%q, %q) 改动了值：得到 %q", c.env, c.value, got)
		}
	}
}

// 核对：每一段密钥出现在文字里各报一条，只写配置项的名字；服务令牌表里的每一枚、连接串里的口令（原样写的、百分号编码
// 解码后的）都算；报错里不带任何值。
func TestCheckMasked_ReportsEverySecretShownByNameOnly(t *testing.T) {
	registerMaskTestConfigs(t)
	encodedPass := "p%40ss+word-0123456789"
	writtenPass, err := url.PathUnescape(encodedPass)
	if err != nil || writtenPass != "p@ss+word-0123456789" {
		t.Fatalf("夹具：解码 %q 得到 %q（%v）", encodedPass, writtenPass, err)
	}
	values := maskTestValues()
	values[EnvPrefix+"DB_URL"] = "postgresql://ohpcd:" + encodedPass + "@db.invalid/ohpcd"
	lookup := maskTestLookup(values)
	secrets := []string{maskTestJWT, maskTestTokenA, maskTestTokenB, encodedPass, writtenPass, maskTestKey}

	t.Run("四段密钥都出现了，报四条", func(t *testing.T) {
		text := "jwt=" + maskTestJWT + " token=" + maskTestTokenB + " db=postgresql://ohpcd:" + encodedPass +
			"@db.invalid/ohpcd key=" + maskTestKey
		err := CheckMasked("测试的摘要", text, lookup)
		var cfgErr *ConfigError
		if !errors.As(err, &cfgErr) {
			t.Fatalf("应报配置错误，得到 %v", err)
		}
		want := []string{
			EnvPrefix + "JWT_SECRET", EnvPrefix + "SERVICE_TOKENS", EnvPrefix + "DB_URL", maskTestSecretEnv,
		}
		if len(cfgErr.Errors) != len(want) {
			t.Fatalf("报了 %d 条，应为 %d 条：%v", len(cfgErr.Errors), len(want), cfgErr.Errors)
		}
		for i, env := range want {
			if !strings.Contains(cfgErr.Errors[i], "测试的摘要") || !strings.Contains(cfgErr.Errors[i], env) {
				t.Errorf("第 %d 条 %q 里没有写明是哪一段、哪个配置项（%s）", i+1, cfgErr.Errors[i], env)
			}
		}
		for _, s := range secrets {
			if strings.Contains(err.Error(), s) {
				t.Errorf("报错里带出了密钥的值")
			}
		}
	})
	for _, c := range []struct {
		name string
		text string
		env  string
	}{
		{"功能包登记的密钥", "key=" + maskTestKey, maskTestSecretEnv},
		{"服务令牌表里的一枚令牌", "token=" + maskTestTokenA, EnvPrefix + "SERVICE_TOKENS"},
		{"连接串里的口令，按原样写的", "db=…:" + encodedPass + "@…", EnvPrefix + "DB_URL"},
		{"连接串里的口令，按解码后的形式", "password: " + writtenPass, EnvPrefix + "DB_URL"},
		{"整条连接串", values[EnvPrefix+"DB_URL"], EnvPrefix + "DB_URL"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := CheckMasked("测试的摘要", c.text, lookup)
			var cfgErr *ConfigError
			if !errors.As(err, &cfgErr) || len(cfgErr.Errors) != 1 || !strings.Contains(cfgErr.Errors[0], c.env) {
				t.Fatalf("应报一条、写明 %s，得到 %v", c.env, err)
			}
			for _, s := range secrets {
				if strings.Contains(err.Error(), s) {
					t.Errorf("报错里带出了密钥的值")
				}
			}
		})
	}
}

// 核对通过的情形：密钥都打了码；密钥没有设置；值太短不找；服务令牌表写得不合规时按整项的原值找、连接串没有口令时没有
// 要找的；不带取值函数时读进程环境变量。
func TestCheckMasked_PassesWhenNothingSecretIsShown(t *testing.T) {
	registerMaskTestConfigs(t)
	lookup := maskTestLookup(maskTestValues())
	if err := CheckMasked("测试的摘要", "key=*** db=postgresql://ohpcd:***@db.invalid/ohpcd env=test plain=plain-value-0123456789", lookup); err != nil {
		t.Errorf("密钥都打了码、普通项照常显示，不应报错：%v", err)
	}
	if err := CheckMasked("测试的摘要", "", lookup); err != nil {
		t.Errorf("空的文字不应报错：%v", err)
	}
	// 没有设置的密钥项不核对
	if err := CheckMasked("测试的摘要", "key="+maskTestKey, maskTestLookup(map[string]string{})); err != nil {
		t.Errorf("密钥没有设置时不应报错：%v", err)
	}
	// 太短的值不找：一位数字这样的片段在正常的文字里也有
	if err := CheckMasked("测试的摘要", "db=postgresql://ohpcd:p@db.invalid/ohpcd port=8091", lookup); err != nil {
		t.Errorf("口令太短时不核对，不应报错：%v", err)
	}
	values := maskTestValues()
	values[EnvPrefix+"DB_URL"] = "postgresql://db.invalid/ohpcd"
	if err := CheckMasked("测试的摘要", "db=postgresql://db.invalid/ohpcd", maskTestLookup(values)); err != nil {
		t.Errorf("连接串里没有口令时不应报错：%v", err)
	}
	// 连接串按打码后的样子出现不算；口令与用户名、主机名、库名都相同时也不误报
	same := "postgresql://postgres:postgres@localhost/postgres"
	values[EnvPrefix+"DB_URL"] = same
	if err := CheckMasked("测试的摘要", "db="+redactURL(same)+" env=test", maskTestLookup(values)); err != nil {
		t.Errorf("打了码的连接串不应报错：%v", err)
	}
	// 没有打码的连接串照旧报出来
	if err := CheckMasked("测试的摘要", "db="+same, maskTestLookup(values)); err == nil {
		t.Error("没有打码的连接串出现在文字里应报错")
	}
	if err := CheckMasked("测试的摘要", "anything at all", nil); err != nil {
		t.Errorf("不带取值函数时读进程环境变量，这些密钥项没有设置，不应报错：%v", err)
	}
}

// 核对时值两头的空白不计；服务令牌表写得不合规时按整项的原值找。
func TestCheckMasked_TrimsTheValueAndFallsBackToTheWholeTokenTable(t *testing.T) {
	registerMaskTestConfigs(t)
	values := maskTestValues()
	values[EnvPrefix+"JWT_SECRET"] = "  " + maskTestJWT + "\n"
	if err := CheckMasked("测试的摘要", "jwt="+maskTestJWT, maskTestLookup(values)); err == nil {
		t.Error("值两头的空白不应影响核对")
	}
	values[EnvPrefix+"SERVICE_TOKENS"] = "not-a-token-table-0123456789"
	err := CheckMasked("测试的摘要", "tokens=not-a-token-table-0123456789", maskTestLookup(values))
	var cfgErr *ConfigError
	if !errors.As(err, &cfgErr) || len(cfgErr.Errors) != 1 || !strings.Contains(cfgErr.Errors[0], EnvPrefix+"SERVICE_TOKENS") {
		t.Errorf("服务令牌表写得不合规时应按整项的原值核对并报 SERVICE_TOKENS，得到 %v", err)
	}
}

// 内核配置的回显（Settings.String）里不能出现任何一个密钥：逐项手写的打码漏了哪一项，这里就会报出来。
func TestCheckMasked_TheSettingsEchoShowsNoSecret(t *testing.T) {
	values := map[string]string{
		"ENV":                       "test",
		"DB_URL":                    "postgresql+asyncpg://ohpcd:" + maskTestDBPass + "@db.invalid/ohpcd",
		"JWT_SECRET":                maskTestJWT,
		"CREDENTIAL_ENCRYPTION_KEY": "unit-test-mask-enc-key-0123456789abcdef0123456789abcdef",
		"INTERNAL_TOKEN":            "unit-test-mask-internal-token-0123456789abcdef0123456789",
		"PORTAL_JWT_SECRET":         "unit-test-mask-portal-secret-0123456789abcdef0123456789",
		"SERVICE_TOKENS":            "ci:" + maskTestTokenA + ",bridge:" + maskTestTokenB,
	}
	s, err := SettingsFromEnv(func(key string) (string, bool) {
		v, ok := values[strings.TrimPrefix(key, EnvPrefix)]
		return v, ok
	})
	if err != nil {
		t.Fatalf("配置不对：%v", err)
	}
	lookup := maskTestLookup(map[string]string{
		EnvPrefix + "JWT_SECRET":     maskTestJWT,
		EnvPrefix + "DB_URL":         values["DB_URL"],
		EnvPrefix + "SERVICE_TOKENS": values["SERVICE_TOKENS"],
	})
	if err := CheckMasked("内核配置的回显", s.String(), lookup); err != nil {
		t.Errorf("内核配置的回显里出现了密钥：%v", err)
	}
	for _, secret := range []string{maskTestJWT, maskTestDBPass, maskTestTokenA, maskTestTokenB} {
		if strings.Contains(s.String(), secret) {
			t.Errorf("内核配置的回显里带出了密钥的值")
		}
	}
}
