package app

// 装配里连库的那一部分（需要真 PG）：三条探针与录下来的应答逐字节相同、服务全部接上、接口文档跟着环境变量开关、
// 周期循环起得来停得下、库里缺登记的迁移时进程不启动。CI、AI 登记的服务与周期工作经装配走一遍的用例在各自的仓库里。

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/api"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
)

func TestMain(m *testing.M) {
	code := m.Run()
	pgtest.Close()
	os.Exit(code)
}

// 单测夹具值，不是真实凭证。
const (
	testAppInternal = "unit-test-app-internal-token-0123456789abcdef0123456789abcdef"
	testAppPortal   = "unit-test-app-portal-secret-0123456789abcdef0123456789abcdef"
	testAppSvcToken = "unit-test-app-service-token-0123456789abcdef0123456789abcdef"
)

var appTables = []string{"tenants", "audit_events", "audit_chains", "audit_anchor_leaves", "audit_anchors"}

func get(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

// appSecrets：env=test / prod 下都要给的密钥（四个互不相同，prod 的硬性要求）。
func appSecrets() map[string]string {
	return map[string]string{
		"JWT_SECRET":                testAppKey,
		"CREDENTIAL_ENCRYPTION_KEY": testAppEncKey,
		"INTERNAL_TOKEN":            testAppInternal,
		"PORTAL_JWT_SECRET":         testAppPortal,
	}
}

// 装配出来的控制面：三条探针与录下来的应答逐字节相同，业务路由要令牌，服务全部接上，关两次不炸。
func TestNew_ServesProbesAndWiresServices(t *testing.T) {
	pgtest.Open(t) // 只为「没配连库测试用的数据库就整组跳过」
	a, err := New(context.Background(), testAppSettings(t, os.Getenv("OHPCD_CONTROL_TEST_DB_URL"), appSecrets()))
	if err != nil {
		t.Fatalf("装配失败：%v", err)
	}
	for path, want := range map[string]string{
		"/healthz":    `{"ok":true,"service":"ohpcd-control"}`,
		"/v1/healthz": `{"ok":true,"service":"ohpcd-control"}`,
		"/readyz":     `{"ok":true,"db":true}`,
	} {
		rec := get(t, a.Handler(), path)
		if rec.Code != http.StatusOK || rec.Body.String() != want {
			t.Errorf("GET %s：状态 %d，正文 %q；要 200 / %s", path, rec.Code, rec.Body.String(), want)
		}
		if got := rec.Header().Get("content-type"); got != "application/json" {
			t.Errorf("GET %s 的 content-type 是 %q，应为 application/json", path, got)
		}
	}
	if rec := get(t, a.Handler(), "/v1/tasks"); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"auth_required"`) {
		t.Errorf("不带令牌的 GET /v1/tasks：状态 %d，正文 %s；要 401 auth_required", rec.Code, rec.Body.String())
	}
	if err := a.Services.Validate(); err != nil {
		t.Errorf("服务没有接全：%v", err)
	}
	// 没有登记功能包：功能包的路由不在
	if rec := get(t, a.Handler(), "/v1/runs"); rec.Code != http.StatusNotFound || rec.Body.String() != `{"detail":"Not Found"}` {
		t.Errorf("没有登记 CI 时 GET /v1/runs：状态 %d，正文 %s；要 404 与 %s", rec.Code, rec.Body.String(), `{"detail":"Not Found"}`)
	}
	if a.Services.Pool != a.Pool || a.Services.Settings != a.Settings {
		t.Error("服务用的不是装配时给的连接池与配置")
	}
	if a.LoopsEnabled() {
		t.Error("loops_enabled=false 却起了周期循环")
	}
	if a.Server == nil || a.Server.Auth == nil || a.Server.Auth.Settings != a.Settings || len(a.Server.Handlers) == 0 {
		t.Error("HTTP 服务没有按配置装配")
	}
	a.Close()
	a.Close()
	if control.Ping(context.Background(), a.Pool) {
		t.Error("关停后连接池应该已经关了")
	}
}

// 装配时把取周期工作健康状态的入口接在周期循环上：周期循环没有开（loops_enabled=false）时入口照样接上，给的是没有行的
// 一份；周期循环开着时，在装配出来的那一个周期循环上挂一项每轮出错的周期工作、手动连跑到门槛，存活、就绪两个检查照常
// 应答（就绪只看数据库连不连得上）。管理员读这个接口、不是管理员读不到，在接口层的用例里（api 包的
// handlers_tick_health_test.go）。
func TestNew_WiresTickHealthAndFailingHooksKeepTheProbesAsRecorded(t *testing.T) {
	pgtest.Open(t)
	dbURL := os.Getenv("OHPCD_CONTROL_TEST_DB_URL")
	probes := map[string]string{
		"/healthz":    `{"ok":true,"service":"ohpcd-control"}`,
		"/v1/healthz": `{"ok":true,"service":"ohpcd-control"}`,
		"/readyz":     `{"ok":true,"db":true}`,
	}

	// 周期循环没有开：入口照样接上，没有行
	off, err := New(context.Background(), testAppSettings(t, dbURL, appSecrets()))
	if err != nil {
		t.Fatalf("装配失败：%v", err)
	}
	defer off.Close()
	if off.Services.TickHealth == nil {
		t.Fatal("周期循环没有开时装配没有接上取周期工作健康状态的入口")
	}
	if health := off.Services.TickHealth(); len(health.Hooks) != 0 || health.Threshold != scheduler.DefaultTickHealthRounds {
		t.Errorf("周期循环没有开时健康状态是 %+v；应没有行、门槛 %d", health, scheduler.DefaultTickHealthRounds)
	}

	// 周期循环开着（只装配、不启动：没有别的协程在跑，这一段里手动跑）
	withLoops := appSecrets()
	withLoops["LOOPS_ENABLED"] = "true"
	a, err := New(context.Background(), testAppSettings(t, dbURL, withLoops))
	if err != nil {
		t.Fatalf("周期循环开着时装配失败：%v", err)
	}
	defer a.Close()
	if a.loops == nil {
		t.Fatal("周期循环的开关打开时应有周期循环")
	}
	a.loops.TickHooks = []scheduler.TickHook{{Name: "budget_patrol", Run: func(context.Context, pgx.Tx) (any, error) {
		return nil, errors.New("周期工作自己的逻辑出错了")
	}}}
	for range scheduler.DefaultTickHealthRounds {
		if _, err := a.loops.Tick(context.Background(), true); err != nil {
			t.Fatalf("周期工作出错不该让这一轮没有提交：%v", err)
		}
	}
	health := a.Services.TickHealth()
	if len(health.Hooks) != 1 || !health.Hooks[0].Reached || health.Hooks[0].ErrorClass != scheduler.ErrorClassOther {
		t.Errorf("连续 %d 轮出错以后健康状态是 %+v；应只有一行、类别 other、已达到门槛", scheduler.DefaultTickHealthRounds, health.Hooks)
	}
	for path, want := range probes {
		if rec := get(t, a.Handler(), path); rec.Code != http.StatusOK || rec.Body.String() != want {
			t.Errorf("周期工作连续出错时 GET %s：状态 %d，正文 %q；要 200 / %s（探针不随周期工作的健康状态变）",
				path, rec.Code, rec.Body.String(), want)
		}
	}
}

// 接口文档三页：缺省不登记（与环境是不是 prod 无关）——404；只有进程环境变量 OHPCD_DOCS_ENABLED=1 时才登记。
func TestNew_DocsFollowTheEnvSwitch(t *testing.T) {
	pgtest.Open(t)
	dbURL := os.Getenv("OHPCD_CONTROL_TEST_DB_URL")
	docs := []string{"/docs", "/openapi.json", "/docs/oauth2-redirect"}
	assertDocs := func(a *App, want int) {
		t.Helper()
		for _, path := range docs {
			rec := get(t, a.Handler(), path)
			if rec.Code != want {
				t.Errorf("GET %s：状态 %d，正文 %d 字节；要 %d", path, rec.Code, rec.Body.Len(), want)
			}
			if want == http.StatusNotFound && rec.Body.String() != `{"detail":"Not Found"}` {
				t.Errorf("GET %s：正文 %q；要 %q", path, rec.Body.String(), `{"detail":"Not Found"}`)
			}
			if want == http.StatusOK && rec.Body.Len() == 0 {
				t.Errorf("GET %s：正文是空的", path)
			}
		}
	}

	// env=test、没设环境变量：不登记
	t.Setenv(control.DocsEnabledEnv, "")
	a, err := New(context.Background(), testAppSettings(t, dbURL, appSecrets()))
	if err != nil {
		t.Fatalf("env=test 装配失败：%v", err)
	}
	assertDocs(a, http.StatusNotFound)
	a.Close()

	// 设了 OHPCD_DOCS_ENABLED=1：登记。环境变量是唯一的开关，prod 也是同一个规矩。
	t.Setenv(control.DocsEnabledEnv, "1")
	for _, env := range []string{"test", "prod"} {
		secrets := appSecrets()
		secrets["ENV"] = env
		secrets["ADMIN_USERNAMES"] = "admin"
		a, err = New(context.Background(), testAppSettings(t, dbURL, secrets))
		if err != nil {
			t.Fatalf("env=%s 装配失败：%v", env, err)
		}
		assertDocs(a, http.StatusOK)
		if env == "prod" {
			if rec := get(t, a.Handler(), "/healthz"); rec.Code != http.StatusOK {
				t.Errorf("prod 的 GET /healthz：状态 %d；探针在 prod 下照常", rec.Code)
			}
		}
		a.Close()
	}

	// 别的取值（true / 0 / 只有空白）都算没开
	for _, value := range []string{"true", "0", "  "} {
		t.Setenv(control.DocsEnabledEnv, value)
		a, err = New(context.Background(), testAppSettings(t, dbURL, appSecrets()))
		if err != nil {
			t.Fatalf("OHPCD_DOCS_ENABLED=%q 装配失败：%v", value, err)
		}
		assertDocs(a, http.StatusNotFound)
		a.Close()
	}
}

// 周期循环：Start 之后第一轮立刻跑（跑过的痕迹是「上次打锚时刻」被记下）；重复 Start 不起第二个；
// Close 停得干净——等循环退出、连接池关掉。
func TestStart_LoopsRunAndStopCleanly(t *testing.T) {
	pgtest.Open(t)
	a, err := New(context.Background(), testAppSettings(t, os.Getenv("OHPCD_CONTROL_TEST_DB_URL"), map[string]string{
		"LOOPS_ENABLED":             "true",
		"REAP_INTERVAL_SECONDS":     "1",
		"CREDENTIAL_ENCRYPTION_KEY": testAppEncKey,
	}))
	if err != nil {
		t.Fatalf("装配失败：%v", err)
	}
	if !a.LoopsEnabled() {
		t.Fatal("loops_enabled=true 却没有周期循环")
	}
	// 还没跑过：按「间隔特别长」问一次，到没到打锚时间只取决于上次打锚时刻有没有记下
	if !a.loops.AnchorDue(1e9, nil) {
		t.Fatal("还没起循环，上次打锚时刻不该已经记下")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.Start(ctx)
	a.Start(ctx)
	deadline := time.Now().Add(10 * time.Second)
	for a.loops.AnchorDue(1e9, nil) {
		if time.Now().After(deadline) {
			a.Close()
			t.Fatal("Start 之后 10 秒内周期循环没有跑第一轮")
		}
		time.Sleep(20 * time.Millisecond)
	}
	begun := time.Now()
	a.Close()
	if took := time.Since(begun); took > 4*time.Second {
		t.Errorf("关停用了 %s，应在几秒内", took)
	}
	if a.cancel != nil || control.Ping(ctx, a.Pool) {
		t.Error("关停后循环应该已经停了、连接池应该已经关了")
	}
}

// 启动时核对登记的迁移都已经应用：内核的迁移都在、登记了一个功能包、它的迁移没有应用时装配失败，错误里写明缺的是哪个
// 归属的哪些文件、先运行什么，进程不起服务；把缺的装上之后照常装配。
func TestNew_RefusesToStartWhenARegisteredMigrationIsMissing(t *testing.T) {
	base := pgtest.Open(t)
	s := pgtest.NewSchema(t, base, "split_app_")
	ctx := context.Background()
	if _, err := control.Migrate(ctx, s.Pool); err != nil {
		t.Fatalf("只装内核的迁移失败：%v", err)
	}
	set := xtestMigrations(t)
	migrate := func(*api.Services) (Feature, error) {
		return Feature{Name: xtestName, Migrations: []control.MigrationSet{set}}, nil
	}
	_, err := New(ctx, testAppSettings(t, s.URL(), appSecrets()), migrate)
	if err == nil || !strings.Contains(err.Error(), "还没有应用这些迁移") {
		t.Fatalf("库里缺登记的迁移时装配应当失败并说明原因，实际 %v", err)
	}
	for _, want := range []string{xtestName + "：3001_a.sql", "先运行 ohpcd-scheduler control --migrate"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("错误 %q 里没有 %q", err, want)
		}
	}
	if _, err := control.Migrate(ctx, s.Pool, set); err != nil {
		t.Fatalf("补上登记的迁移失败：%v", err)
	}
	a, err := New(ctx, testAppSettings(t, s.URL(), appSecrets()), migrate)
	if err != nil {
		t.Fatalf("登记的迁移都应用之后装配应当成功，实际 %v", err)
	}
	a.Close()
}

// xtestMigrations：测试用的功能包带来的一份迁移（一个文件，什么都不建）。
func xtestMigrations(t *testing.T) control.MigrationSet {
	t.Helper()
	const body = "SELECT 1;\n"
	files := fstest.MapFS{"migrations/3001_a.sql": &fstest.MapFile{Data: []byte(body)}}
	files["migrations/manifest.sha256"] = &fstest.MapFile{Data: []byte(pgtest.ManifestLines(map[string]string{"3001_a.sql": body}))}
	return control.MigrationSet{Owner: xtestName, Dir: "migrations", Files: files, Min: 3001, Max: 3999}
}
