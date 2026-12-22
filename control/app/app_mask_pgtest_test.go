package app

// 装配时的打码核对（连库）：功能包的摘要里原样带出了一个密钥配置项的值时，装配失败、进程不启动，错误写明是哪一段、
// 哪个配置项，不带值；同一项写了 Env（内核打码）时照常装配。没给连接串时整组跳过（pgtest.Open 自己 Skip）。

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/api"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
)

func TestNew_RefusesToStartWhenASummaryShowsASecret(t *testing.T) {
	pgtest.Open(t)
	registerMaskAppConfigs(t)
	// 装配时按进程环境变量读各个密钥配置项现在的值：把测试登记的那一项放进环境变量
	t.Setenv(maskAppSecretEnv, maskAppKey)
	settings := testAppSettings(t, os.Getenv("OHPCD_CONTROL_TEST_DB_URL"), appSecrets())

	leaky := func(*api.Services) (Feature, error) {
		return Feature{Name: "leaky_summary", CheckSummary: []SummaryItem{{Name: "key", Value: maskAppKey}}}, nil
	}
	a, err := New(context.Background(), settings, leaky)
	if err == nil {
		a.Close()
		t.Fatal("摘要里原样带出了密钥配置项的值，装配却成功了")
	}
	var cfgErr *control.ConfigError
	if !errors.As(err, &cfgErr) || len(cfgErr.Errors) != 1 {
		t.Fatalf("应报一条配置错误，得到 %v", err)
	}
	if !strings.Contains(err.Error(), "配置自检的摘要") || !strings.Contains(err.Error(), maskAppSecretEnv) {
		t.Errorf("错误 %q 里没有写明是哪一段、哪个配置项（%s）", err, maskAppSecretEnv)
	}
	if strings.Contains(err.Error(), maskAppKey) {
		t.Error("错误里带出了密钥的值")
	}

	// 同一项写了 Env：内核打码，照常装配，摘要里是星号
	masked := func(*api.Services) (Feature, error) {
		return Feature{Name: "masked_summary", CheckSummary: []SummaryItem{{Name: "key", Value: maskAppKey, Env: maskAppSecretEnv}}}, nil
	}
	a, err = New(context.Background(), settings, masked)
	if err != nil {
		t.Fatalf("密钥打了码，装配应成功：%v", err)
	}
	defer a.Close()
	if got := a.FeatureSummary(SummaryCheck); got != " key=***" {
		t.Errorf("配置自检的摘要里属于功能包的部分是 %q", got)
	}
}
