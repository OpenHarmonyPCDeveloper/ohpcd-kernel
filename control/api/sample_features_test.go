package api

// 登记机制的用例用的样例功能包。真实的 CI、AI 在各自的仓库里，内核的测试不引用它们：这里用两个样例功能包
// 试「功能包向内核登记」这件事本身——路由并进路由表、接口文档并进给出的文档、请求体模型登记、门户转发与工位侧任务级
// 接口的登记条件。各条路由只求把几种写法都占上，处理器都是占位的。
//
// 不连库的测试自己拼服务器、又不想要服务对象的，用 assembledServer / assembledRoutes / assembledDoc（route_register_test.go）。

import "github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydvalid"

// sampleFeatureA：样例一——前缀 /v1/sample-a/ 下三条路由：门户可以转发的一条、带请求体的一条、接口文档里写了的一条。
func sampleFeatureA(*Services) Feature {
	return Feature{
		Name: "sample-a", RoutePrefixes: []string{"/v1/sample-a/"},
		Routes: []Route{
			{Name: "sample_a_get", Path: "/v1/sample-a/thing", Methods: []string{"GET"}, Handler: noopHandler, Portal: true, InSchema: true},
			{Name: "sample_a_put", Path: "/v1/sample-a/thing", Methods: []string{"PUT"}, Handler: noopHandler, Deps: []string{"require_user"},
				Body: RequiredBody("SampleThingBody"), BodyLimit: LimitSmall},
		},
		OpenAPI: []byte(`{"components":{"schemas":{"SampleThing":{"type":"object"}}},` +
			`"paths":{"/v1/sample-a/thing":{"get":{"operationId":"sample_a_get","responses":` +
			`{"200":{"description":"ok","content":{"application/json":{"schema":{"$ref":"#/components/schemas/SampleThing"}}}}}}}}}`),
		BodyModels: []*pydvalid.Model{{Name: "SampleThingBody", Fields: []pydvalid.Field{pydvalid.Req("name", TStr)}}},
	}
}

// sampleFeatureB：样例二——前缀 /v1/sample-b/ 下一条路由，另有一条工位侧的任务级接口（不在前缀之下，路径由工位协议定死）。
// 没有登记接口文档。
func sampleFeatureB(*Services) Feature {
	return Feature{
		Name: "sample-b", RoutePrefixes: []string{"/v1/sample-b/"},
		Routes: []Route{
			{Name: "sample_b_list", Path: "/v1/sample-b/items", Methods: []string{"GET"}, Handler: noopHandler, Deps: []string{"require_admin_or_service"}},
			{Name: "sample_b_task", Path: "/v1/runners/tasks/{task_id}/sample", Methods: []string{"POST"}, Handler: noopHandler,
				Deps: WorkerDeps, TaskLevel: true, PathParams: []Param{PathParam("task_id")}},
		},
	}
}

// registerFeatureSet：把两个样例功能包登记到 svc 上（出错时 panic：只在测试的装配里用）。
func registerFeatureSet(svc *Services) {
	for _, f := range []Feature{sampleFeatureA(svc), sampleFeatureB(svc)} {
		if err := svc.RegisterFeature(f); err != nil {
			panic("测试里登记功能包失败：" + err.Error())
		}
	}
}
