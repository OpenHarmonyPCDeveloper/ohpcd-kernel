package api

// 接口文档按功能包登记（Feature.OpenAPI）的测试：不连库。
//   - TestOpenAPIDocWithFeatures：只登记内核时给出的文档；登记了样例功能包时多出它登记的那一部分。
//   - TestRegisterFeature_OpenAPI：登记时的核对。
//   - TestRegisterFeature_OpenAPIAfterOneWithoutDocs：先登记的功能包没有登记接口文档时，后面的照常登记。
//   - TestMergeOpenAPI_Parts：几份文档按次序合并。

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// jsonOf：把一份文档解析成通用的结构（比较时不看键的次序与写法）。
func jsonOf(t *testing.T, what string, data []byte) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("%s不是 JSON 对象：%v", what, err)
	}
	return v
}

// jsonText：把解析出来的结构写回 JSON（给 sameJSON 用）。
func jsonText(t *testing.T, v any) []byte {
	t.Helper()
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// sameJSON：两份文档按数据比。不同时列出前几处差别（位置与差在哪一类上）。
func sameJSON(t *testing.T, what string, got, want []byte) {
	t.Helper()
	g, w := jsonOf(t, "实际 "+what, got), jsonOf(t, "预期 "+what, want)
	var diffs []string
	var walk func(path string, a, b any)
	walk = func(path string, a, b any) {
		if len(diffs) >= 8 {
			return
		}
		switch a := a.(type) {
		case map[string]any:
			bm, ok := b.(map[string]any)
			if !ok {
				diffs = append(diffs, path+"：一边是对象、一边不是")
				return
			}
			for k, v := range a {
				other, there := bm[k]
				if !there {
					diffs = append(diffs, path+"."+k+"：预期里没有")
					continue
				}
				walk(path+"."+k, v, other)
			}
			for k := range bm {
				if _, there := a[k]; !there {
					diffs = append(diffs, path+"."+k+"：实际里没有")
				}
			}
		case []any:
			other, ok := b.([]any)
			if !ok || len(a) != len(other) {
				diffs = append(diffs, fmt.Sprintf("%s：数组不一样长或一边不是数组（实际 %d 项）", path, len(a)))
				return
			}
			for i := range a {
				walk(fmt.Sprintf("%s[%d]", path, i), a[i], other[i])
			}
		default:
			if !reflect.DeepEqual(a, b) {
				diffs = append(diffs, path+"：值不同")
			}
		}
	}
	walk("$", g, w)
	for _, d := range diffs {
		t.Errorf("%s与预期不同——%s", what, d)
	}
}

// docCounts：一份文档里路径、操作、数据结构的个数。
func docCounts(doc map[string]any) (paths, operations, schemas int) {
	paths = len(doc["paths"].(map[string]any))
	for _, item := range doc["paths"].(map[string]any) {
		operations += len(item.(map[string]any))
	}
	if components, ok := doc["components"].(map[string]any); ok {
		schemas = len(components["schemas"].(map[string]any))
	}
	return paths, operations, schemas
}

// TestOpenAPIDocWithFeatures：接口文档由录下来的原文、内核的补充文件、功能包登记的部分并成（Server.openAPIDoc）。
//   - 只登记内核时：88 条路径、114 个操作、63 个数据结构；
//   - 登记了样例功能包时：多出样例一登记的那一条路径（一个操作）与一个数据结构；样例二没有登记接口文档，不影响文档；
//   - 构建的排队原因、公开的构建汇总那两条路径与作业日志接口后加的查询参数由 CI 登记的那一部分文档带进来（CI 的仓库里核对）；
//   - 没有登记功能包的服务与只登记内核的服务给出同一份文档。
//
// 公开的构建（内核 + CI）给出的比只登记内核时的那一份多出 CI 登记的那两条路径（在 CI 的仓库与发行入口里核对）；
// AI 登记的那一部分在 AI 的仓库里核对。
func TestOpenAPIDocWithFeatures(t *testing.T) {
	kernelOnly, err := (&Server{}).openAPIDoc()
	if err != nil {
		t.Fatalf("合并接口文档：%v", err)
	}
	if p, o, s := docCounts(jsonOf(t, "只登记内核时给出的文档", kernelOnly)); p != 88 || o != 114 || s != 63 {
		t.Errorf("只登记内核时：路径 %d 条、操作 %d 个、数据结构 %d 个；应为 88 / 114 / 63", p, o, s)
	}
	withSample := assembledDoc(t)
	if p, o, s := docCounts(jsonOf(t, "登记了样例功能包时给出的文档", withSample)); p != 89 || o != 115 || s != 64 {
		t.Errorf("登记了样例功能包时：路径 %d 条、操作 %d 个、数据结构 %d 个；应为 89 / 115 / 64", p, o, s)
	}
	// 没有登记接口文档的功能包不影响文档
	var withoutDocs Services
	if err := withoutDocs.RegisterFeature(sampleFeatureB(&withoutDocs)); err != nil {
		t.Fatal(err)
	}
	if docs := withoutDocs.FeatureDocs(); len(docs) != 0 {
		t.Errorf("样例二没有登记接口文档，FeatureDocs 却给出 %d 份", len(docs))
	}
	plain, err := (&Server{}).openAPIDoc()
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != string(kernelOnly) {
		t.Errorf("同一个服务第二次取文档与第一次不同")
	}
}

// TestRegisterFeature_OpenAPI：登记的接口文档那一部分写得对不对，在登记时报出来（checkOpenAPI）。
func TestRegisterFeature_OpenAPI(t *testing.T) {
	part := func(text string) Feature {
		return Feature{
			Name: "t", RoutePrefixes: []string{"/v1/t/"},
			Routes:  []Route{{Name: "a", Path: "/v1/t/a", Methods: []string{"GET"}, Handler: noopHandler}},
			OpenAPI: []byte(text),
		}
	}
	cases := []struct{ name, part, want string }{
		{"写了不是自己的操作", `{"paths":{"/v1/t/b":{"get":{"responses":{}}}}}`, "GET /v1/t/b 不是这个功能包登记的路由"},
		{"写了别的功能包的路径", `{"paths":{"/v1/ai/teams":{"get":{"responses":{}}}}}`, "不是这个功能包登记的路由"},
		{"顶层写了 paths 与 components 以外的键", `{"info":{}}`, "顶层只能有 paths 与 components"},
		{"路径条目里写了操作以外的键", `{"paths":{"/v1/t/a":{"summary":"s"}}}`, "只能写 HTTP 方法"},
		{"改了文档里已有的操作", `{"paths":{"/v1/tasks":{"get":{"summary":"s"}}}}`, "只能写 parameters 与 responses"},
		{"不是合法的 JSON", `{`, "不是合法的 JSON"},
	}
	for _, c := range cases {
		var svc Services
		err := svc.RegisterFeature(part(c.part))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s：报错是 %v；应包含「%s」", c.name, err, c.want)
		}
		if docs := svc.FeatureDocs(); len(docs) != 0 {
			t.Errorf("%s：登记没有通过，FeatureDocs 却有 %d 份", c.name, len(docs))
		}
	}

	// 合规的：登记进去，按登记的先后取出来；并进文档时排在内核的两部分后面
	good := `{"components":{"schemas":{"TThing":{"type":"object"}}},"paths":{"/v1/t/a":{"get":{"operationId":"t_a","responses":` +
		`{"200":{"description":"ok","content":{"application/json":{"schema":{"$ref":"#/components/schemas/TThing"}}}}}}}}}`
	var svc Services
	if err := svc.RegisterFeature(part(good)); err != nil {
		t.Fatalf("合规的那一部分登记不了：%v", err)
	}
	if docs := svc.FeatureDocs(); len(docs) != 1 || string(docs[0]) != good {
		t.Errorf("FeatureDocs 给出 %d 份，第 1 份与登记的不是同一份", len(docs))
	}
	doc, err := (&Server{FeatureDocs: svc.FeatureDocs()}).openAPIDoc()
	if err != nil {
		t.Fatalf("合并接口文档：%v", err)
	}
	merged := jsonOf(t, "登记了 t 之后的文档", doc)
	if _, there := merged["paths"].(map[string]any)["/v1/t/a"]; !there {
		t.Errorf("登记了 t 之后，文档里没有它的路径 /v1/t/a")
	}
	if _, there := merged["components"].(map[string]any)["schemas"].(map[string]any)["TThing"]; !there {
		t.Errorf("登记了 t 之后，文档里没有它的数据结构 TThing")
	}
	pyDoc := decoded(t, string(doc))
	schemas := gOD(t, gVal(gOD(t, gVal(pyDoc, "components"), "components"), "schemas"), "schemas")
	assertOpenAPIRefsResolve(t, pyDoc, schemas, "文档")
}

// TestRegisterFeature_OpenAPIAfterOneWithoutDocs：先登记的功能包没有登记接口文档（CI 就是这样），再登记一个登记了接口文档的
// （正式装配里 CI 在前、AI 在后）。登记时的核对把前面的几部分合起来看，没有登记的那一份不能当成一份空文档。
func TestRegisterFeature_OpenAPIAfterOneWithoutDocs(t *testing.T) {
	var svc Services
	if err := svc.RegisterFeature(Feature{Name: "first", RoutePrefixes: []string{"/v1/first/"}, Routes: []Route{
		{Name: "a", Path: "/v1/first/a", Methods: []string{"GET"}, Handler: noopHandler},
	}}); err != nil {
		t.Fatalf("没有登记接口文档的功能包登记不了：%v", err)
	}
	withDocs := Feature{
		Name: "second", RoutePrefixes: []string{"/v1/second/"},
		Routes: []Route{{Name: "b", Path: "/v1/second/a", Methods: []string{"GET"}, Handler: noopHandler}},
		OpenAPI: []byte(`{"paths":{"/v1/second/a":{"get":{"operationId":"second_a","responses":` +
			`{"200":{"description":"ok"}}}}}}`),
	}
	if err := svc.RegisterFeature(withDocs); err != nil {
		t.Fatalf("在没登记接口文档的功能包之后登记不了带接口文档的功能包：%v", err)
	}
	docs := svc.FeatureDocs()
	if len(docs) != 1 || string(docs[0]) != string(withDocs.OpenAPI) {
		t.Fatalf("FeatureDocs 应只给出第二个功能包登记的那一份，实得 %d 份", len(docs))
	}
	if _, err := (&Server{FeatureDocs: docs}).openAPIDoc(); err != nil {
		t.Errorf("合并接口文档：%v", err)
	}
}

// TestMergeOpenAPI_Parts：几份文档按次序合并，错误说明是第几份的问题。
func TestMergeOpenAPI_Parts(t *testing.T) {
	if _, err := MergeOpenAPI(); err == nil || !strings.Contains(err.Error(), "一份文档都没有给") {
		t.Errorf("一份都没给：报错是 %v；应说明一份文档都没有给", err)
	}
	one := []byte(`{"openapi":"3.1.0","paths":{"/a":{"get":{"operationId":"a","responses":{"200":{"description":"ok"}}}}}}`)
	if out, err := MergeOpenAPI(one); err != nil || string(out) != string(one) {
		t.Errorf("只给一份时应当原样给出：%v", err)
	}
	two := []byte(`{"paths":{"/b":{"get":{"operationId":"b","responses":{"200":{"description":"ok"}}}}}}`)
	bad := []byte(`{"paths":{"/a":{"get":{"summary":"改原文"}}}}`)
	if _, err := MergeOpenAPI(one, two, bad); err == nil || !strings.Contains(err.Error(), "第 3 份") {
		t.Errorf("第三份不合规：报错是 %v；应说明是第 3 份", err)
	}
	out, err := MergeOpenAPI(one, two)
	if err != nil {
		t.Fatalf("MergeOpenAPI：%v", err)
	}
	for _, path := range []string{"/a", "/b"} {
		if !strings.Contains(string(out), `"`+path+`":`) {
			t.Errorf("合并后的文档里没有路径 %s：%s", path, out)
		}
	}
}
