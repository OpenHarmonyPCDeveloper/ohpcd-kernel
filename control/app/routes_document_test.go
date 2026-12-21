package app

// 路由登记清单（不连库）：调用方带来的功能包也列在清单里。仓库里留的那一份清单与这个构建登记的路由逐条相同——这一项在
// 各个构建自己的仓库里核对（发行入口、带 AI 的构建），内核自己不是一个构建。

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/api"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/version"
)

// TestRoutesDocumentOfTheKernelAlone：没有登记功能包时清单里只有内核自己的路由，合格式。
func TestRoutesDocumentOfTheKernelAlone(t *testing.T) {
	doc, err := RoutesDocument()
	if err != nil {
		t.Fatalf("生成清单失败：%v", err)
	}
	if !slices.Equal(doc.Packages, []string{"kernel"}) {
		t.Errorf("packages 是 %v，应为 [kernel]", doc.Packages)
	}
	if want := "ohpcd-scheduler " + version.Version; doc.Source != want {
		t.Errorf("source 是 %q，应为 %q", doc.Source, want)
	}
	text, err := doc.Canonical()
	if err != nil {
		t.Fatalf("写不出清单：%v", err)
	}
	if digest, errs := api.CheckRoutesDocument(text); len(errs) > 0 {
		t.Errorf("内核自己的清单不合格式：%v", digest)
	}
}

// TestRoutesDocumentListsExtraFeatures：调用方带来的功能包也列在清单里——记在它自己的名字下，路由与代码里的功能包的
// 排在一起。不连库、不读配置。
func TestRoutesDocumentListsExtraFeatures(t *testing.T) {
	extra := func(svc *api.Services) (Feature, error) {
		return Feature{
			Name: "demo", RoutePrefixes: []string{"/v1/demo"},
			Routes: []api.Route{{Name: "get_demo", Portal: true, Path: "/v1/demo/x", Methods: []string{"GET"},
				Handler: func(context.Context, *api.Request) (any, error) { return nil, nil }}},
		}, nil
	}
	doc, err := RoutesDocument(extra)
	if err != nil {
		t.Fatalf("生成清单失败：%v", err)
	}
	if !slices.Equal(doc.Packages, []string{"demo", "kernel"}) {
		t.Errorf("packages 是 %v，应为 [demo kernel]", doc.Packages)
	}
	var found *api.RouteRecord
	for i, r := range doc.Routes {
		if r.Name == "get_demo" {
			found = &doc.Routes[i]
		}
	}
	if found == nil || found.Package != "demo" || !found.Portal || found.Path != "/v1/demo/x" {
		t.Errorf("调用方带来的功能包的路由在清单里是 %+v", found)
	}
	if text, err := doc.Canonical(); err != nil || !strings.Contains(string(text), `"package": "demo"`) {
		t.Errorf("清单里没有写下功能包 demo：%v", err)
	}
}
