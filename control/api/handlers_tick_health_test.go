package api

// 周期工作的健康状态接口（GET /v1/tick-health）的测试，不连库：只给管理员读——不带令牌 401、普通用户 403，两种都不去
// 调取状态的入口；管理员读到的就是周期循环给出的那一行不差的对象；取状态的入口没有接线时 500。
// 路由在路由表里、身份依赖只有 require_admin，由 golden_routes_test.go 的 assertKernelStatusRoute 核对。

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
)

func TestTickHealthIsForAdminsAndGivesWhatTheLoopsGive(t *testing.T) {
	admin, bob := gwToken(t, "2", "admin"), gwToken(t, "3", "bob")
	auth := testAuth(t, map[string]string{"OHPCD_CONTROL_ADMIN_USERNAMES": "admin"})
	onPanic := func(_ *http.Request, v any) {
		t.Helper()
		t.Errorf("处理器抛了没预料到的异常：%v", v)
	}
	calls := 0
	at := time.Date(2026, 12, 23, 1, 2, 3, 0, time.UTC)
	started := time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)
	svc := &Services{Settings: auth.Settings}
	svc.TickHealth = func() scheduler.TickHealth {
		calls++
		return scheduler.TickHealth{Threshold: 3, StartedAt: started, Hooks: []scheduler.HookHealth{
			{Name: "budget_patrol", NotSuccessful: 3, Errors: 2, Partial: 1, ErrorClass: scheduler.ErrorClassOther, MissingPart: "金额刷新", Reached: true},
			{Name: "runs", LastSuccess: &at},
		}}
	}
	srv := &Server{Auth: auth, OnPanic: onPanic, Handlers: map[string]Handler{"tick_health": (&Handlers{Svc: svc}).tickHealth}}

	dsWant(t, serve(srv, http.MethodGet, "/v1/tick-health", nil, nil), 401, domain.CodeAuthRequired)
	dsWant(t, serve(srv, http.MethodGet, "/v1/tick-health", dsHeaders(bob), nil), 403, domain.CodeForbidden)
	if calls != 0 {
		t.Fatalf("没有管理员身份，却去取了 %d 次健康状态", calls)
	}
	reply := dsWant(t, serve(srv, http.MethodGet, "/v1/tick-health", dsHeaders(admin), nil), 200, "")
	want := `{"threshold":3,"started_at":"2026-12-23T01:00:00Z","hooks":[{"name":"budget_patrol","not_successful":3,"errors":2,"partial":1,` +
		`"error_class":"other","missing_part":"金额刷新","last_success":null,"reached":true},` +
		`{"name":"runs","not_successful":0,"errors":0,"partial":0,"error_class":null,"missing_part":null,` +
		`"last_success":"2026-12-23T01:02:03Z","reached":false}]}`
	if got := dsJSON(t, reply.data); got != want {
		t.Errorf("管理员读到的是\n%s\n应为\n%s", got, want)
	}
	if calls != 1 {
		t.Errorf("取了 %d 次健康状态，应为 1 次", calls)
	}

	// 取状态的入口没有接线（周期循环没有装配上）：接口层按没预料到的异常处理——500，纯文本，不带信封
	var unwiredErr any
	unwired := &Server{Auth: auth, OnPanic: func(_ *http.Request, v any) { unwiredErr = v }, Handlers: map[string]Handler{
		"tick_health": (&Handlers{Svc: &Services{Settings: auth.Settings}}).tickHealth,
	}}
	rec := serve(unwired, http.MethodGet, "/v1/tick-health", dsHeaders(admin), nil)
	if rec.Code != http.StatusInternalServerError || rec.Body.String() != "Internal Server Error" {
		t.Errorf("入口没有接线时：状态 %d，正文 %q；要 500 Internal Server Error", rec.Code, rec.Body.String())
	}
	if unwiredErr == nil || !strings.Contains(fmt.Sprint(unwiredErr), "TickHealth") {
		t.Errorf("入口没有接线时应报出没有接线的是 TickHealth，得到 %v", unwiredErr)
	}
}

// 周期循环没有开（装配时交给服务的是没有周期循环的那一个取法）：200，行是空数组，不是 null；门槛按缺省值。
func TestTickHealthGivesAnEmptyListWhenTheLoopsAreOff(t *testing.T) {
	admin := gwToken(t, "2", "admin")
	auth := testAuth(t, map[string]string{"OHPCD_CONTROL_ADMIN_USERNAMES": "admin"})
	var off *scheduler.Loops
	svc := &Services{Settings: auth.Settings}
	svc.TickHealth = off.TickHealth
	srv := &Server{Auth: auth, OnPanic: func(_ *http.Request, v any) {
		t.Helper()
		t.Errorf("处理器抛了没预料到的异常：%v", v)
	}, Handlers: map[string]Handler{"tick_health": (&Handlers{Svc: svc}).tickHealth}}

	reply := dsWant(t, serve(srv, http.MethodGet, "/v1/tick-health", dsHeaders(admin), nil), 200, "")
	if got := dsJSON(t, gwKey(reply.data, "hooks")); got != "[]" {
		t.Errorf("周期循环没有开时行是 %s，应为空数组 []", got)
	}
	if got := gInt(t, reply.data, "threshold"); got != scheduler.DefaultTickHealthRounds {
		t.Errorf("周期循环没有开时门槛是 %d，应为缺省的 %d", got, scheduler.DefaultTickHealthRounds)
	}
}
