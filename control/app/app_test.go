package app

// 装配里不连库的那一部分：启动阶段的失败（连不上库、连接串写错），以及报错里不回显连接串。连库的用例在 app_pgtest_test.go。
// 模型网关的客户端由 AI 功能包自己建（AI 的仓库里核对）。

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
)

// 单测夹具值，不是真实凭证。
const (
	testAppKey      = "unit-test-app-jwt-secret-0123456789abcdef0123456789abcdef"
	testAppEncKey   = "unit-test-app-enc-key-0123456789abcdef0123456789abcdef"
	testAppDBSecret = "dbpass-never-print-me"
)

// settingsFrom：用一组环境变量的值装配配置（键不带 OHPCD_CONTROL_ 前缀）。
func settingsFrom(t *testing.T, values map[string]string) *control.Settings {
	t.Helper()
	s, err := control.SettingsFromEnv(func(key string) (string, bool) {
		v, ok := values[strings.TrimPrefix(key, control.EnvPrefix)]
		return v, ok
	})
	if err != nil {
		t.Fatalf("配置不对：%v", err)
	}
	return s
}

// testAppSettings：env=test 下的最小配置（库的地址 + 周期循环关着）；extra 追加或覆盖别的项。产物目录换成临时目录——
// 周期循环的一轮会清理过了保留期的作业日志，不能让它去动机器上真正的产物目录。
func testAppSettings(t *testing.T, dbURL string, extra map[string]string) *control.Settings {
	t.Helper()
	values := map[string]string{
		"ENV":           "test",
		"DB_URL":        dbURL,
		"LOOPS_ENABLED": "false",
		"ARTIFACT_DIR":  t.TempDir(),
	}
	for k, v := range extra {
		values[k] = v
	}
	return settingsFrom(t, values)
}

func TestNew_RequiresSettings(t *testing.T) {
	if _, err := New(context.Background(), nil); err == nil {
		t.Fatal("没有配置也装配出来了")
	}
}

// 启动即验库：连不上就装配失败，报错正文只有「database unreachable at startup」加一个粗分类，
// 不带连接串里的任何一样东西（地址、端口、账号、口令、库名）。
func TestNew_UnreachableDBIsReportedWithoutTheDSN(t *testing.T) {
	for _, c := range []struct {
		name   string
		dbURL  string
		suffix string
	}{
		{"端口没人听", "postgresql://dbuser:" + testAppDBSecret + "@127.0.0.1:1/none", "：连不上数据库的地址与端口"},
		{"连接串写错", "postgresql://dbuser:" + testAppDBSecret + "@db.internal/none?sslmode=bogus", "：连接串写错了"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			_, err := New(ctx, testAppSettings(t, c.dbURL, nil))
			if err == nil {
				t.Fatal("连不上库也装配成功了")
			}
			if want := "database unreachable at startup" + c.suffix; err.Error() != want {
				t.Errorf("报错 = %q；要 %q", err.Error(), want)
			}
			for _, secret := range []string{testAppDBSecret, "dbuser", "127.0.0.1", "db.internal", "sslmode"} {
				if strings.Contains(err.Error(), secret) {
					t.Error("报错里回显了连接串里的东西")
				}
			}
		})
	}
}

// unreachable 的粗分类：每一条都不带错误原文里的地址、主机名、账号。
func TestUnreachableClassifiesWithoutEchoing(t *testing.T) {
	for _, c := range []struct {
		name   string
		err    error
		want   string
		hidden []string
	}{
		{
			name:   "数据库拒绝连接",
			err:    fmt.Errorf("failed to connect: %w", &pgconn.PgError{Code: "28P01", Message: `password authentication failed for user "dbuser"`}),
			want:   "database unreachable at startup：数据库拒绝了连接（SQLSTATE 28P01）",
			hidden: []string{"dbuser"},
		},
		{
			name: "超时",
			err:  fmt.Errorf("ping: %w", context.DeadlineExceeded),
			want: "database unreachable at startup：连接超时",
		},
		{
			name:   "主机名解析不出来",
			err:    &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "db.internal"}},
			want:   "database unreachable at startup：主机名解析不出来",
			hidden: []string{"db.internal"},
		},
		{
			name:   "连不上地址与端口",
			err:    &net.OpError{Op: "dial", Err: errors.New("connection refused using 10.0.0.5:5432")},
			want:   "database unreachable at startup：连不上数据库的地址与端口",
			hidden: []string{"10.0.0.5"},
		},
		{
			name: "别的情况",
			err:  errors.New("unexpected EOF from 10.0.0.5:5432"),
			want: "database unreachable at startup",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := control.DBUnreachable(c.err).Error()
			if got != c.want {
				t.Errorf("unreachable = %q；要 %q", got, c.want)
			}
			for _, secret := range c.hidden {
				if strings.Contains(got, secret) {
					t.Error("报错里回显了错误原文里的东西")
				}
			}
		})
	}
}
