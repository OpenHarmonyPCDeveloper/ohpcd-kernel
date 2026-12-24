package pgtest

import (
	"context"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// 库名提取的几种写法，以及闸门对它们的裁定（只有 *_test 才放行）。Python 侧的 DSN 是 asyncpg 的 URL 形式，
// pgx 还认 key=value 形式。
func TestDBNameOf(t *testing.T) {
	cases := []struct {
		dbURL   string
		name    string
		allowed bool
	}{
		{"postgresql+asyncpg://u:p@" + "h:5432/ohpcd_control_test", "ohpcd_control_test", true},
		{"postgresql://u:p@" + "h/ohpcd_control_test?sslmode=disable", "ohpcd_control_test", true},
		{"postgres://u@h/%2Fvar%2Frun%2Fpg", "/var/run/pg", false},
		{"postgresql://u:p@" + "h:5432/?dbname=x_test", "x_test", true},
		{"host=h user=u password=p dbname=x_test", "x_test", true},
		{`host=h database="x_test"`, "x_test", true},
		{"postgresql+asyncpg://u:p@" + "h:5432/ohpcd_control", "ohpcd_control", false}, // 运行库：拦
		{"host=/var/run/pg", "", false},                                                // 取不出库名：拦
	}
	for _, c := range cases {
		got := DBNameOf(c.dbURL)
		if got != c.name || strings.HasSuffix(got, "_test") != c.allowed {
			t.Errorf("DBNameOf(%q) = %q（放行 %v），应为 %q（放行 %v）",
				c.dbURL, got, strings.HasSuffix(got, "_test"), c.name, c.allowed)
		}
	}
}

// 报错文本里的连接信息必须打码——DSN 一律不进测试输出。
func TestRedact(t *testing.T) {
	cases := map[string]string{
		"failed to connect to host=192.0.2.10 user=ohpcd_control database=ohpcd_control_test: refused": "failed to connect to host=… user=… database=… refused",
		"open postgres://ohpcd:secret@" + "192.0.2.10:5432/ohpcd_control_test failed":                  "open postgres://***@192.0.2.10:5432/ohpcd_control_test failed",
		"password authentication failed for user":                                                      "password authentication failed for user",
	}
	for in, want := range cases {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q，应为 %q", in, got, want)
		}
	}
}

// 样例功能包装进一张一次性的空模式之后：两张样例表在、枚举里有它的两个状态、登记也做了；功能包的表仍然不在
// （样例不是任何功能包）。在空模式上看，是因为公用的测试库里可能有别的测试进程装进去的功能包的表。没有测试库时跳过。
func TestSampleFeature(t *testing.T) {
	base := Open(t)
	s := NewSchema(t, base, "pgtest_sample_")
	if err := domain.RegisterStatuses(SampleOwner, SampleStatuses()); err != nil {
		t.Fatalf("登记样例功能包的任务状态失败：%v", err)
	}
	if _, err := Migrate(context.Background(), s.Pool, SampleMigrations()); err != nil {
		t.Fatalf("在空模式里装样例功能包失败：%s", Redact(err.Error()))
	}
	for table, got := range map[string]string{
		"xtest_task_trees": s.One("SELECT COALESCE(to_regclass('xtest_task_trees')::text, '')"),
		"xtest_task_ext":   s.One("SELECT COALESCE(to_regclass('xtest_task_ext')::text, '')"),
	} {
		if got == "" {
			t.Errorf("样例表没有建出来：%s", table)
		}
	}
	if got := s.One("SELECT count(*)::text FROM pg_enum WHERE enumtypid = 'task_status'::regtype AND enumlabel IN ($1, $2)",
		SampleParked, SampleClaimable); got != "2" {
		t.Errorf("task_status 枚举里样例的状态有 %s 个，应为 2 个", got)
	}
	if !domain.IsParked(SampleParked) || !domain.IsClaimable(SampleClaimable) {
		t.Error("样例的状态没有按登记分到停下等待、可认领两类")
	}
	if got := domain.StatusesOf(SampleOwner); len(got) != 2 {
		t.Errorf("样例功能包登记的状态是 %v，应为两个", got)
	}
	if feature := s.One("SELECT COALESCE(to_regclass('ai_task_ext')::text, '')"); feature != "" {
		t.Error("只装了内核与样例的模式里不该有功能包的表（ai_task_ext）")
	}
}
