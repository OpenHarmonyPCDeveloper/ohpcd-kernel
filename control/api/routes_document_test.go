package api

// 路由登记清单与「门户可以转发」这一登记项的核对（不连库）。实现见 routes_document.go、routes_document_check.go。

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

// notPortalThoughEligible：满足门户可以转发的四个条件、却没有登记为可以转发的路由。每一条都是有意的：工位登记接口
// 不带身份依赖，凭请求体里的登记票据，不能让浏览器经门户转发；样例功能包的那两条（sample_features_test.go）故意不登记，
// 试的就是「满足四个条件、却没有登记」这一种。新加的路由满足四个条件时，要么登记为可以转发（Route.Portal），要么在这里写明。
// 真实的 CI、AI 在各自的仓库里核对它们登记的路由。
var notPortalThoughEligible = []string{"register_runner", "sample_a_put", "sample_b_list"}

// TestPortalRoutesMeetTheConditions：登记为门户可以转发的路由都满足四个条件；满足四个条件却没有登记的只有
// notPortalThoughEligible 里的那几条。
func TestPortalRoutesMeetTheConditions(t *testing.T) {
	var eligible []string
	for _, rt := range assembledRoutes() {
		problem := portalProblem(rt.path, rt.methods, rt.identity(), rt.taskLevel)
		if rt.portal && problem != "" {
			t.Errorf("路由 %s 登记为门户可以转发，但%s", rt.name, problem)
		}
		if !rt.portal && problem == "" {
			eligible = append(eligible, rt.name)
		}
	}
	if !slices.Equal(eligible, notPortalThoughEligible) {
		t.Errorf("满足四个条件却没有登记为门户可以转发的路由是 %v，与 notPortalThoughEligible（%v）不同", eligible, notPortalThoughEligible)
	}
	byName := map[string]*route{}
	for _, rt := range assembledRoutes() {
		byName[rt.name] = rt
	}
	for name, want := range map[string]bool{
		// 匿名的只读接口给门户用：登记为可以转发
		"healthz_v1": true, "list_public_repos": true, "get_me": true,
		// 只认机器的、工位侧的、不在 /v1/ 之下的：不转发
		"resolve": false, "forge_token_for_ingress": false, "claim": false, "start_task": false, "verification": false,
		"healthz": false,
	} {
		if got := byName[name].portal; got != want {
			t.Errorf("路由 %s 的 portal 是 %v，应为 %v", name, got, want)
		}
	}
}

// TestRouteCheckPortal：功能包登记路由时，登记为门户可以转发却不满足四个条件的某一条，登记被拒，错误里写明是哪一条。
func TestRouteCheckPortal(t *testing.T) {
	forwardable := Route{Name: "x", Path: "/v1/t/x", Methods: []string{"GET"}, Handler: noopHandler, Portal: true}
	for _, c := range []struct {
		what  string
		route Route
		want  string
	}{
		{"路径不在 /v1/ 之下", Route{Name: "x", Path: "/x", Methods: []string{"GET"}, Handler: noopHandler, Portal: true},
			"登记为门户可以转发，但路径不在 /v1/ 之下"},
		{"方法不是五种之一", Route{Name: "x", Path: "/v1/t/x", Methods: []string{"HEAD"}, Handler: noopHandler, Portal: true},
			"登记为门户可以转发，但方法 HEAD 不是门户转发的五种之一"},
		{"带着只认机器的身份依赖", Route{Name: "x", Path: "/v1/t/x", Methods: []string{"GET"}, Handler: noopHandler,
			Deps: []string{"require_service"}, Portal: true}, "登记为门户可以转发，但身份依赖里有只认机器的 require_service"},
		{"工位侧任务级接口", Route{Name: "x", Path: "/v1/runners/tasks/{task_id}/x", Methods: []string{"POST"}, Handler: noopHandler,
			Deps: WorkerDeps, TaskLevel: true, Portal: true}, "登记为门户可以转发，但是工位侧任务级接口"},
	} {
		err := c.route.check(Feature{Name: "t", RoutePrefixes: []string{"/v1/t/"}})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s：得到 %v，应报「%s」", c.what, err, c.want)
		}
	}
	if err := forwardable.check(Feature{Name: "t", RoutePrefixes: []string{"/v1/t/"}}); err != nil {
		t.Errorf("满足四个条件、登记为门户可以转发的路由应当通过：%v", err)
	}
}

// TestRoutesDocumentPassesItsOwnCheck：按测试装配（内核与两个样例功能包）生成的清单合格式；几条特殊路由在清单里的写法。
// 正式装配（内核、CI、AI）的清单在发行入口的仓库里核对（包名是 ai、ci、kernel）。
func TestRoutesDocumentPassesItsOwnCheck(t *testing.T) {
	svc := withFeatures(&Services{})
	doc, err := svc.RoutesDocument("ohpcd-scheduler test")
	if err != nil {
		t.Fatalf("生成清单失败：%v", err)
	}
	if !slices.Equal(doc.Packages, []string{"kernel", "sample-a", "sample-b"}) {
		t.Errorf("packages 是 %v，应为 [kernel sample-a sample-b]", doc.Packages)
	}
	if doc.Source != "ohpcd-scheduler test" {
		t.Errorf("source 是 %q", doc.Source)
	}
	// 次序：按路径，同一路径上按方法的先后
	methodAt := func(method string) int {
		return slices.Index([]string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}, method)
	}
	for i, r := range doc.Routes {
		if r.Identity == nil {
			t.Errorf("routes[%d]（%s）的 identity 是 nil，应为空数组", i, r.Name)
		}
		if strings.HasPrefix(r.Path, "/docs") || r.Path == "/openapi.json" {
			t.Errorf("接口文档三页不列在清单里，列了 %s", r.Path)
		}
		if i > 0 {
			prev := doc.Routes[i-1]
			if prev.Path > r.Path || (prev.Path == r.Path && methodAt(prev.Method) >= methodAt(r.Method)) {
				t.Errorf("routes[%d]（%s %s）排在前一条（%s %s）之前", i, r.Method, r.Path, prev.Method, prev.Path)
			}
		}
	}
	byKey := map[string]RouteRecord{}
	for _, r := range doc.Routes {
		byKey[r.Method+" "+r.Path] = r
	}
	for key, want := range map[string]RouteRecord{
		// 在读请求体之前核对的那一项（_scoped_token）也写在身份依赖里
		"POST /v1/credentials/resolve": {Package: "kernel", Identity: []string{"_scoped_token"}, Portal: false},
		"POST /v1/runners/register":    {Package: "kernel", Identity: []string{}, Portal: false},
		"GET /v1/healthz":              {Package: "kernel", Identity: []string{}, Portal: true},
		"POST /v1/runners/tasks/{task_id}/start": {Package: "kernel", Identity: []string{"require_worker", "_fencing"},
			WorkerTask: true, Portal: false},
		// 功能包登记的路由记在功能包名下
		"GET /v1/sample-a/thing": {Package: "sample-a", Identity: []string{}, Portal: true},
		"PUT /v1/sample-a/thing": {Package: "sample-a", Identity: []string{"require_user"}, Portal: false},
		"GET /v1/sample-b/items": {Package: "sample-b", Identity: []string{"require_admin_or_service"}, Portal: false},
		"POST /v1/runners/tasks/{task_id}/sample": {Package: "sample-b", Identity: []string{"require_worker", "_fencing"},
			WorkerTask: true, Portal: false},
	} {
		got := byKey[key]
		if got.Package != want.Package || !slices.Equal(got.Identity, want.Identity) || got.WorkerTask != want.WorkerTask ||
			got.Portal != want.Portal {
			t.Errorf("%s 在清单里是 %+v，应为 %+v", key, got, want)
		}
	}
	// 写出来合格式，摘要值是文件内容的 SHA-256
	text, err := doc.Canonical()
	if err != nil {
		t.Fatalf("写不出清单：%v", err)
	}
	digest, errs := CheckRoutesDocument(text)
	if len(errs) > 0 {
		t.Fatalf("生成的清单不合格式：%v", errs)
	}
	sum := sha256.Sum256(text)
	if digest != hex.EncodeToString(sum[:]) {
		t.Errorf("摘要值是 %s，应为文件内容的 SHA-256 %s", digest, hex.EncodeToString(sum[:]))
	}
	if !strings.HasSuffix(string(text), "}\n") || strings.Contains(string(text), "\r") {
		t.Error("清单应当以一个换行结尾，不用 CRLF")
	}
}
