package app

// 启动摘要与启动告警的打码核对（不连库）：摘要里写了 Env、取值来自密钥配置项的项换成星号；摘要或启动告警里出现了任何一个
// 密钥配置项的值时核对报错，报错写明是哪一段、哪个配置项，不带值。装配时走这一步、进程不启动的连库用例在
// app_mask_pgtest_test.go；核对本身的用例在 control 包（mask_test.go）。

import (
	"errors"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// 单测夹具值，不是真实凭证。
const (
	maskAppKey = "unit-test-mask-app-key-0123456789abcdef0123456789"

	// 测试里登记的配置项：一个密钥、一个不是。
	maskAppSecretEnv = "OHPCD_MASKTEST_APP_KEY"
	maskAppPlainEnv  = "OHPCD_MASKTEST_APP_PLAIN"
)

// registerMaskAppConfigs：登记测试用的两个配置项（重复登记同样的内容不算错）。
func registerMaskAppConfigs(t *testing.T) {
	t.Helper()
	err := domain.RegisterConfig("maskapp", []domain.ConfigDecl{
		{Env: maskAppSecretEnv, Sensitive: true},
		{Env: maskAppPlainEnv},
	})
	if err != nil {
		t.Fatalf("登记测试用的配置项失败：%v", err)
	}
}

// maskAppLookup：内核的四个密钥、连接串、测试登记的密钥都设置了的取值函数。
func maskAppLookup() func(string) (string, bool) {
	values := map[string]string{
		control.EnvPrefix + "JWT_SECRET":                testAppKey,
		control.EnvPrefix + "CREDENTIAL_ENCRYPTION_KEY": testAppEncKey,
		control.EnvPrefix + "INTERNAL_TOKEN":            testAppInternal,
		control.EnvPrefix + "PORTAL_JWT_SECRET":         testAppPortal,
		control.EnvPrefix + "DB_URL":                    "postgresql://ohpcd:" + testAppDBSecret + "@db.invalid/ohpcd",
		maskAppSecretEnv:                                maskAppKey,
		maskAppPlainEnv:                                 "plain-value-0123456789",
	}
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

// 摘要里属于功能包的项：写了 Env、取值来自密钥配置项的换成星号；没有值的还是空；普通配置项、没有写 Env 的项原样。
func TestFeatureSummary_MasksItemsWhoseConfigIsASecret(t *testing.T) {
	registerMaskAppConfigs(t)
	a := &App{features: []Feature{{Name: "masked", CheckSummary: []SummaryItem{
		{Name: "gateway", Value: "on"},
		{Name: "key", Value: maskAppKey, Env: maskAppSecretEnv},
		{Name: "plain", Value: "plain-value-0123456789", Env: maskAppPlainEnv},
		{Name: "unset-key", Value: "", Env: maskAppSecretEnv},
	}, ListenSummary: []SummaryItem{{Name: "key", Value: maskAppKey, Env: maskAppSecretEnv}}}}}
	if got := a.FeatureSummary(SummaryCheck); got != " gateway=on key=*** plain=plain-value-0123456789 unset-key=" {
		t.Errorf("配置自检的摘要里属于功能包的部分是 %q", got)
	}
	if got := a.FeatureSummary(SummaryListen); got != " key=***" {
		t.Errorf("监听的摘要里属于功能包的部分是 %q", got)
	}
}

// 核对：功能包的摘要、启动告警里出现了密钥配置项的值时报错，写明是哪一段、哪个配置项，不带值；值打了码、或者只是
// 普通配置项的值时不报。没有配置、没有功能包时通过。
func TestCheckSummariesMasked_ReportsTheLineAndTheConfigNeverTheValue(t *testing.T) {
	registerMaskAppConfigs(t)
	settings := settingsFrom(t, map[string]string{"ENV": "test", "DB_URL": "postgresql://ohpcd:" + testAppDBSecret + "@db.invalid/ohpcd"})
	shown := []SummaryItem{{Name: "key", Value: maskAppKey}}
	masked := []SummaryItem{{Name: "key", Value: control.MaskedValue}, {Name: "plain", Value: "plain-value-0123456789"}}
	for _, c := range []struct {
		name     string
		feature  Feature
		problems []string // 每条要有的两段文字：哪一段、哪个配置项
	}{
		{"摘要里原样带出了功能包的密钥", Feature{Name: "f", CheckSummary: shown},
			[]string{"配置自检的摘要", maskAppSecretEnv}},
		{"监听的摘要里原样带出了功能包的密钥", Feature{Name: "f", ListenSummary: shown},
			[]string{"监听的摘要", maskAppSecretEnv}},
		{"启动告警里原样带出了内核的密钥", Feature{Name: "f", StartupNotices: []string{"令牌不对：" + testAppInternal}},
			[]string{"启动告警", control.EnvPrefix + "INTERNAL_TOKEN"}},
		{"摘要里原样带出了连接串里的口令", Feature{Name: "f", CheckSummary: []SummaryItem{{Name: "db", Value: "口令是 " + testAppDBSecret}}},
			[]string{"配置自检的摘要", control.EnvPrefix + "DB_URL"}},
		{"密钥打了码、普通项照常显示", Feature{Name: "f", CheckSummary: masked, ListenSummary: masked, StartupNotices: []string{"接入层没有配置"}}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := checkSummariesMasked(settings, []Feature{c.feature}, maskAppLookup())
			if len(c.problems) == 0 {
				if err != nil {
					t.Fatalf("不应报错：%v", err)
				}
				return
			}
			var cfgErr *control.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("应报配置错误，得到 %v", err)
			}
			for _, want := range c.problems {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("报错 %q 里没有 %q", err, want)
				}
			}
			for _, secret := range []string{maskAppKey, testAppKey, testAppDBSecret} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("报错里带出了密钥的值")
				}
			}
		})
	}
	if err := checkSummariesMasked(settings, nil, maskAppLookup()); err != nil {
		t.Errorf("没有登记功能包时应通过：%v", err)
	}
	if err := checkSummariesMasked(nil, nil, maskAppLookup()); err != nil {
		t.Errorf("没有配置时应通过：%v", err)
	}
}
