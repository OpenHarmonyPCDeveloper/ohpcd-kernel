package api

// 处理器的登记与接线：不连库。

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/approval"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/registry"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/repos"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// wiredServices：接全了的服务。连接池只是个非空的占位——这几条用例不连库。
func wiredServices() *Services {
	return &Services{
		Pool:     &pgxpool.Pool{},
		Settings: &control.Settings{},
		Scheduler: &scheduler.Service{
			CancelApprovals: func(context.Context, pgx.Tx, string) ([]string, error) { return nil, nil },
		},
		Registry:    &registry.Service{},
		Approval:    &approval.Service{},
		Credentials: &credential.Service{},
		Repos:       &repos.Service{},
	}
}

// TestServices_Validate：缺哪一项接线就报到哪一项；接全了才过。
func TestServices_Validate(t *testing.T) {
	cases := []struct {
		name string
		want string
		drop func(s *Services)
	}{
		{"全缺", "Pool", func(s *Services) { *s = Services{} }},
		{"缺连接池", "Pool", func(s *Services) { s.Pool = nil }},
		{"缺配置", "Settings", func(s *Services) { s.Settings = nil }},
		{"缺调度器", "Scheduler", func(s *Services) { s.Scheduler = nil }},
		{"取消任务时作废审批没接线", "Scheduler.CancelApprovals", func(s *Services) { s.Scheduler.CancelApprovals = nil }},
		{"缺工位注册服务", "Registry", func(s *Services) { s.Registry = nil }},
		{"缺审批服务", "Approval", func(s *Services) { s.Approval = nil }},
		{"缺凭证服务", "Credentials", func(s *Services) { s.Credentials = nil }},
		{"缺仓库接入服务", "Repos", func(s *Services) { s.Repos = nil }},
	}
	for _, c := range cases {
		s := wiredServices()
		c.drop(s)
		err := s.Validate()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s：想要报到 %s，得到 %v", c.name, c.want, err)
		}
	}
	if err := wiredServices().Validate(); err != nil {
		t.Errorf("接全了仍然报错：%v", err)
	}
}

// TestHandlers_AllRoutesWired：业务路由都登记了处理器，登记的名字也都在路由表里（多出来的或拼错的在这里露出来）。
func TestHandlers_AllRoutesWired(t *testing.T) {
	handlers := NewHandlers(&Services{})
	health := map[string]bool{"healthz": true, "healthz_v1": true, "readyz": true}
	wired := 0
	for _, rt := range routeTable {
		if rt.plain || health[rt.name] {
			continue
		}
		if handlers[rt.name] == nil {
			t.Errorf("路由 %s（%s）没有登记处理器", rt.name, rt.path)
			continue
		}
		wired++
	}
	if wired != len(handlers) {
		t.Errorf("路由表里有处理器的 %d 条，NewHandlers 给了 %d 条——有多出来的或名字对不上的", wired, len(handlers))
	}
}

// TestRequest_SetResponseHeader：端点里加的应答头按给出的写法上线（名字不转大小写），且只随成功应答出去。
func TestRequest_SetResponseHeader(t *testing.T) {
	doc := routesDoc(t)
	admin := gStr(gOptOD(doc, "tokens"), "admin")
	srv := &Server{
		Auth:   routesFixtureAuth(t, doc),
		Routes: registeredRoutes(),
		Handlers: map[string]Handler{
			"get_task": func(_ context.Context, req *Request) (any, error) {
				req.SetResponseHeader(ReplayHeader, "1")
				return py.NewOD("task_id", req.Path["task_id"]), nil
			},
			"cancel_task": func(_ context.Context, req *Request) (any, error) {
				req.SetResponseHeader(ReplayHeader, "1")
				return nil, domain.Conflict("任务不在可以取消的状态")
			},
		},
	}
	const taskID = "0196f0a2-7c1b-4d3e-9f52-6a8b1c2d3e4f"
	rec := serve(srv, http.MethodGet, "/v1/tasks/"+taskID, [][2]string{{"authorization", admin}}, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != `{"ok":true,"data":{"task_id":"`+taskID+`"},"error":null}` {
		t.Fatalf("成功应答：%d %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header()[ReplayHeader]; len(got) != 1 || got[0] != "1" {
		t.Fatalf("成功应答应带 %s: 1，得到 %q", ReplayHeader, got)
	}
	if _, canonical := rec.Header()["X-Ohpcd-Idempotent-Replay"]; canonical {
		t.Fatalf("应答头的名字被转成了规范写法")
	}
	rec = serve(srv, http.MethodPost, "/v1/tasks/"+taskID+"/cancel", [][2]string{{"authorization", admin}}, nil)
	if rec.Code != http.StatusConflict || len(rec.Header()[ReplayHeader]) != 0 {
		t.Fatalf("出错时不带端点加的应答头：状态 %d、头 %q", rec.Code, rec.Header()[ReplayHeader])
	}
}
