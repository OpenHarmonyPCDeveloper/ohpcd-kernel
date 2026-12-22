package api

// 合并函数（openapi_overlay.go）的单元测试：不连库。前几个用一份小的原文与补充文件逐条对规矩；最后一个用仓库里
// 真的那两份（static/openapi.json 与 static/openapi-go.json）核对合并出来的文档。

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// overlayTestBase：一份缩小的原文——两条路径（/a 有 get、post 两个方法，/b 只有 get）、两个数据结构。
const overlayTestBase = `{"openapi":"3.1.0","info":{"title":"t","version":"1"},` +
	`"paths":{` +
	`"/a":{"get":{"summary":"A","operationId":"a_get","parameters":[{"name":"x","in":"query","required":false,` +
	`"schema":{"type":"string"}},{"name":"authorization","in":"header","required":false,"schema":{"type":"string"}}],` +
	`"responses":{"200":{"description":"ok"},"422":{"description":"bad"}}},` +
	`"post":{"summary":"AP","operationId":"a_post","requestBody":{"required":true},` +
	`"responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"type":"object"}}}}}}},` +
	`"/b":{"get":{"summary":"B","operationId":"b_get"}},` +
	`"/d":{"put":{"summary":"D","operationId":"d_put"}}},` +
	`"components":{"schemas":{"Thing":{"type":"object","properties":{"a":{"type":"string"}},"required":["a"]},` +
	`"Plain":{"type":"object","additionalProperties":true}}}}`

// mergeForTest：合并并要求成功；结果再解析一遍，按结构断言用。第二个返回值是合并后的文本。
func mergeForTest(t *testing.T, base, overlay string) (*py.OD, string) {
	t.Helper()
	out, err := mergeOpenAPI([]byte(base), []byte(overlay))
	if err != nil {
		t.Fatalf("mergeOpenAPI 报错：%v", err)
	}
	v, err := py.DecodeJSONOrdered(out)
	if err != nil {
		t.Fatalf("合并结果不是合法 JSON：%v", err)
	}
	return v.(*py.OD), string(out)
}

// dumpOf：文档里某个对象的紧凑写法（拿来与原文里的那一段逐字比）。
func dumpOf(t *testing.T, v any) string {
	t.Helper()
	text, err := py.Dumps(v)
	if err != nil {
		t.Fatalf("py.Dumps：%v", err)
	}
	return text
}

func decoded(t *testing.T, text string) *py.OD {
	t.Helper()
	v, err := py.DecodeJSONOrdered([]byte(text))
	if err != nil {
		t.Fatalf("不是合法 JSON：%v", err)
	}
	return v.(*py.OD)
}

func pathsOf(t *testing.T, doc *py.OD) *py.OD {
	t.Helper()
	return gOD(t, gVal(doc, "paths"), "paths")
}

func operationOf(t *testing.T, doc *py.OD, path, method string) *py.OD {
	t.Helper()
	return gOD(t, gVal(gOD(t, gVal(pathsOf(t, doc), path), "paths."+path), method), method+" "+path)
}

// 补充文件是空的（几种写法）：输出与原文逐字相同。
func TestMergeOpenAPI_EmptyOverlayKeepsBase(t *testing.T) {
	for _, overlay := range []string{`{}`, `{"paths":{}}`, `{"components":{"schemas":{}}}`,
		`{"components":{"schemas":{}},"paths":{}}`} {
		_, out := mergeForTest(t, overlayTestBase, overlay)
		if out != overlayTestBase {
			t.Errorf("补充文件 %s：输出与原文不同", overlay)
		}
	}
	// 仓库里那一份原文也必须原样走一遍（它的写法是 Python 的 json.dumps，键序、数字与转义都不能变）
	recorded, err := docsFS.ReadFile("static/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	out, err := mergeOpenAPI(recorded, []byte("{}"))
	if err != nil {
		t.Fatalf("mergeOpenAPI：%v", err)
	}
	if string(out) != string(recorded) {
		t.Errorf("空的补充文件：输出与 static/openapi.json 不同（%d 字节，原文 %d 字节）", len(out), len(recorded))
	}
}

// 原文没有的路径整条加进去（排在 paths 末尾、按补充文件里的次序）；原文没有的方法整个加进去。
func TestMergeOpenAPI_NewPathAndMethod(t *testing.T) {
	doc, out := mergeForTest(t, overlayTestBase, `{"paths":{`+
		`"/c":{"get":{"summary":"C","operationId":"c_get","responses":{"200":{"description":"ok"}}},`+
		`"post":{"summary":"CP","operationId":"c_post"}},`+
		`"/a":{"delete":{"summary":"AD","operationId":"a_delete"}}}}`)
	paths := pathsOf(t, doc)
	if got := strings.Join(paths.Keys, " "); got != "/a /b /d /c" {
		t.Errorf("合并后 paths 的次序是 %s", got)
	}
	// 原文里没被补充的两条路径一个字节都没变（/a 多了一个 delete，另算）
	base := decoded(t, overlayTestBase)
	for _, p := range []string{"/b", "/d"} {
		if dumpOf(t, paths.Vals[p]) != dumpOf(t, pathsOf(t, base).Vals[p]) {
			t.Errorf("原文里的路径 %s 变了", p)
		}
	}
	// /a 多了一个 delete，排在原来的两个方法之后
	if got := strings.Join(gOD(t, gVal(paths, "/a"), "/a").Keys, " "); got != "get post delete" {
		t.Errorf("/a 上的方法次序是 %s", got)
	}
	if !strings.Contains(out, `"operationId":"c_get"`) || !strings.Contains(out, `"operationId":"c_post"`) {
		t.Errorf("新路径的两个操作没有进文档：%s", out)
	}
}

// 给原文已有的操作追加查询参数：按补充文件里的次序排在末尾，按 (in, name) 去重，原有的参数不动。
func TestMergeOpenAPI_QueryParams(t *testing.T) {
	doc, _ := mergeForTest(t, overlayTestBase, `{"paths":{`+
		`"/a":{"get":{"parameters":[{"name":"y","in":"query","schema":{"type":"integer"}},`+ // 新的
		`{"name":"x","in":"query","schema":{"type":"string","maxLength":5}},`+ // 原文已有：不重复、不改
		`{"name":"authorization","in":"query","schema":{"type":"string"}}]},`+ // 与请求头参数同名，但 in 不同：算新的
		`"post":{"parameters":[{"name":"page","in":"query","schema":{"type":"integer"}}]}},`+ // 原文没有 parameters：补上
		`"/b":{"get":{"parameters":[{"name":"x","in":"query","schema":{"type":"string"}}]}}}}`)
	names := func(op *py.OD) []string {
		var out []string
		for _, item := range gList(t, op, "parameters") {
			p := gOD(t, item, "parameter")
			out = append(out, gStr(p, "in")+" "+gStr(p, "name"))
		}
		return out
	}
	if got := names(operationOf(t, doc, "/a", "get")); strings.Join(got, ",") != "query x,header authorization,query y,query authorization" {
		t.Errorf("GET /a 的参数是 %v", got)
	}
	if got := names(operationOf(t, doc, "/a", "post")); strings.Join(got, ",") != "query page" {
		t.Errorf("POST /a 的参数是 %v", got)
	}
	if got := names(operationOf(t, doc, "/b", "get")); strings.Join(got, ",") != "query x" {
		t.Errorf("GET /b 的参数是 %v", got)
	}
	// 原文的 x 没被补充文件里那一份替换掉
	first := gList(t, operationOf(t, doc, "/a", "get"), "parameters")[0]
	if dumpOf(t, first) != `{"name":"x","in":"query","required":false,"schema":{"type":"string"}}` {
		t.Errorf("原有的参数 x 变了：%s", dumpOf(t, first))
	}
	// 追加的参数原样进文档（带着它的 schema）
	last := gList(t, operationOf(t, doc, "/a", "get"), "parameters")
	if dumpOf(t, last[2]) != `{"name":"y","in":"query","schema":{"type":"integer"}}` {
		t.Errorf("追加的参数 y 是 %s", dumpOf(t, last[2]))
	}
	// parameters 是空数组、responses 是空对象：什么也不加，输出与原文相同（不会多出 "parameters":[] 之类的键）
	_, out := mergeForTest(t, overlayTestBase, `{"paths":{"/a":{"get":{"parameters":[],"responses":{}}},`+
		`"/b":{"get":{"parameters":[]}}}}`)
	if out != overlayTestBase {
		t.Errorf("空的 parameters / responses 让输出与原文不同了：%s", out)
	}
}

// 加入与替换应答：已有的状态码原位替换，别的状态码不动，新的排在后面。
func TestMergeOpenAPI_Responses(t *testing.T) {
	doc, _ := mergeForTest(t, overlayTestBase, `{"paths":{`+
		`"/a":{"get":{"responses":{"422":{"description":"换成 Go 版的"},"409":{"description":"新加的"}}}},`+
		`"/d":{"put":{"responses":{"200":{"description":"ok"}}}}}}`)
	responses := gOD(t, gVal(operationOf(t, doc, "/a", "get"), "responses"), "responses")
	if got := strings.Join(responses.Keys, " "); got != "200 422 409" {
		t.Errorf("GET /a 的应答次序是 %s", got)
	}
	if got := gStr(gOD(t, gVal(responses, "200"), "200"), "description"); got != "ok" {
		t.Errorf("200 被改了：%s", got)
	}
	if got := gStr(gOD(t, gVal(responses, "422"), "422"), "description"); got != "换成 Go 版的" {
		t.Errorf("422 没有被替换：%s", got)
	}
	// 原文里没有 responses 的操作：补上，排在最后一个键之后
	put := operationOf(t, doc, "/d", "put")
	if keys := strings.Join(put.Keys, " "); keys != "summary operationId responses" {
		t.Errorf("PUT /d 的键是 %s", keys)
	}
	// 只换应答时，操作上别的键不动
	if gStr(operationOf(t, doc, "/a", "get"), "summary") != "A" {
		t.Errorf("GET /a 的 summary 被改了")
	}
}

// 数据结构：新的整个加进去；已有的只追加它缺的属性，已有的属性与 required 不动。
func TestMergeOpenAPI_Schemas(t *testing.T) {
	doc, _ := mergeForTest(t, overlayTestBase, `{"components":{"schemas":{`+
		`"Thing":{"properties":{"b":{"type":"integer"},"a":{"type":"boolean","description":"想改 a"}}},`+
		`"Other":{"type":"object","properties":{"k":{"type":"string"}}},`+
		`"Plain":{"properties":{"c":{"type":"string"}}}}}}`)
	schemas := gOD(t, gVal(gOD(t, gVal(doc, "components"), "components"), "schemas"), "schemas")
	if got := strings.Join(schemas.Keys, " "); got != "Thing Plain Other" {
		t.Errorf("数据结构的次序是 %s", got)
	}
	thing := dumpOf(t, schemas.Vals["Thing"])
	if thing != `{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"integer"}},"required":["a"]}` {
		t.Errorf("Thing 合并后是 %s", thing)
	}
	if plain := dumpOf(t, schemas.Vals["Plain"]); plain != `{"type":"object","additionalProperties":true,"properties":{"c":{"type":"string"}}}` {
		t.Errorf("Plain 合并后是 %s", plain)
	}
	if other := dumpOf(t, schemas.Vals["Other"]); other != `{"type":"object","properties":{"k":{"type":"string"}}}` {
		t.Errorf("Other 是 %s", other)
	}
}

// 补充文件（或原文）不合法、结构不对、违反合并规矩：都报错，不返回半份文档。
func TestMergeOpenAPI_InvalidInput(t *testing.T) {
	cases := []struct{ base, overlay, want string }{
		{overlayTestBase, `{"paths":`, "JSON"},
		{overlayTestBase, `[]`, "顶层"},
		{overlayTestBase, `{"info":{"title":"改标题"}}`, "顶层只能有 paths 与 components"},
		{overlayTestBase, `{"openapi":"3.0.0"}`, "顶层只能有 paths 与 components"},
		{overlayTestBase, `{"paths":[]}`, "paths 必须是对象"},
		{overlayTestBase, `{"paths":{"x":[]}}`, "必须是对象"},
		{overlayTestBase, `{"paths":{"/x":{}}}`, "没有操作"},
		{overlayTestBase, `{"paths":{"/x":{"summary":"s"}}}`, "只能写 HTTP 方法"},
		{overlayTestBase, `{"paths":{"/x":{"GET":{"summary":"s"}}}}`, "只能写 HTTP 方法"},
		{overlayTestBase, `{"paths":{"/x":{"get":[]}}}`, "必须是对象"},
		{overlayTestBase, `{"paths":{"/a":{"get":{"summary":"改了"}}}}`, "只能写 parameters 与 responses"},
		{overlayTestBase, `{"paths":{"/a":{"get":{"requestBody":{}}}}}`, "只能写 parameters 与 responses"},
		{overlayTestBase, `{"paths":{"/a":{"get":{"parameters":{}}}}}`, "必须是数组"},
		{overlayTestBase, `{"paths":{"/a":{"get":{"parameters":["x"]}}}}`, "必须是对象"},
		{overlayTestBase, `{"paths":{"/a":{"get":{"parameters":[{"in":"query","schema":{"type":"string"}}]}}}}`, "缺 name"},
		{overlayTestBase, `{"paths":{"/a":{"get":{"parameters":[{"name":"","in":"query"}]}}}}`, "缺 name"},
		{overlayTestBase, `{"paths":{"/a":{"get":{"parameters":[{"name":"h","in":"header"}]}}}}`, "只能是 query"},
		{overlayTestBase, `{"paths":{"/a":{"get":{"parameters":[{"name":"p","in":"path"}]}}}}`, "只能是 query"},
		{overlayTestBase, `{"paths":{"/a":{"get":{"responses":[]}}}}`, "必须是对象"},
		{overlayTestBase, `{"paths":{"/a":{"get":{"responses":{"200":"ok"}}}}}`, "必须是对象"},
		{overlayTestBase, `{"components":[]}`, "components 必须是对象"},
		{overlayTestBase, `{"components":{"securitySchemes":{}}}`, "只能有 schemas"},
		{overlayTestBase, `{"components":{"schemas":[]}}`, "必须是对象"},
		{overlayTestBase, `{"components":{"schemas":{"New":"object"}}}`, "必须是对象"},
		{overlayTestBase, `{"components":{"schemas":{"Thing":{"required":["b"]}}}}`, "只能写 properties"},
		{overlayTestBase, `{"components":{"schemas":{"Thing":{"type":"string"}}}}`, "只能写 properties"},
		{overlayTestBase, `{"components":{"schemas":{"Thing":{"properties":[]}}}}`, "必须是对象"},
		{overlayTestBase, `{"components":{"schemas":{"Thing":{"properties":{"b":true}}}}}`, "必须是对象"},
		{overlayTestBase, `{"paths":{},"paths":{"/a":{"post":{"responses":{}}}}}`, "重复的键"},
		{overlayTestBase, `{"components":{"schemas":{"Thing":{"properties":{"b":{}},"properties":{"c":{}}}}}}`, "重复的键"},
		{overlayTestBase, `{"components":{"schemas":{"Thing":{"properties":{"b":{}}}}},"components":{"schemas":{}}}`, "重复的键"},
		// 原文不合法
		{`{"info":{}}`, `{}`, "原文里没有 paths"},
		{`[]`, `{}`, "顶层"},
		{`{"paths":[]}`, `{}`, "paths 必须是对象"},
		{`{"paths":{"/a":[]}}`, `{"paths":{"/a":{"post":{"responses":{"200":{"description":"ok"}}}}}}`, "条目不是对象"},
		{`{"paths":{"/a":{"get":"x"}}}`, `{"paths":{"/a":{"get":{"responses":{"200":{"description":"ok"}}}}}}`, "不是对象"},
		{`{"paths":{"/a":{"get":{"parameters":{}}}}}`, `{"paths":{"/a":{"get":{"parameters":[{"name":"q","in":"query"}]}}}}`, "不是数组"},
		{`{"paths":{"/a":{"get":{"responses":[]}}}}`, `{"paths":{"/a":{"get":{"responses":{"200":{"description":"ok"}}}}}}`, "不是对象"},
		{`{"paths":{},"components":{"schemas":{"Thing":[]}}}`, `{"components":{"schemas":{"Thing":{"properties":{"a":{}}}}}}`, "不是对象"},
		{`{"paths":{},"components":{"schemas":{"Thing":{"properties":[]}}}}`, `{"components":{"schemas":{"Thing":{"properties":{"a":{}}}}}}`, "不是对象"},
	}
	for i, c := range cases {
		out, err := mergeOpenAPI([]byte(c.base), []byte(c.overlay))
		if err == nil {
			t.Errorf("cases[%d]：补充文件 %s 没有报错，输出了 %s", i, c.overlay, out)
			continue
		}
		if out != nil {
			t.Errorf("cases[%d]：报错的同时还返回了文档", i)
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("cases[%d]：错误说明是 %q，要包含 %q", i, err, c.want)
		}
	}
}

// 同样的两份输入，合并出来的字节一样；补充文件的排版（缩进、空白、键的转义写法）不影响结果。
func TestMergeOpenAPI_Deterministic(t *testing.T) {
	recorded, err := docsFS.ReadFile("static/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	overlay, err := docsFS.ReadFile("static/openapi-go.json")
	if err != nil {
		t.Fatal(err)
	}
	recordedBefore, overlayBefore := append([]byte(nil), recorded...), append([]byte(nil), overlay...)
	first, err := mergeOpenAPI(recorded, overlay)
	if err != nil {
		t.Fatalf("mergeOpenAPI：%v", err)
	}
	for i := 0; i < 3; i++ {
		again, err := mergeOpenAPI(recorded, overlay)
		if err != nil || string(again) != string(first) {
			t.Fatalf("第 %d 次合并的结果与第一次不同（err=%v）", i+2, err)
		}
	}
	// 补充文件改成紧凑写法、给字符串换一种等价的转义：合并结果不变
	v, err := py.DecodeJSONOrdered(overlay)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := py.Dumps(v)
	if err != nil {
		t.Fatal(err)
	}
	if string(compact) == string(overlay) {
		t.Fatal("补充文件本来就是紧凑写法，这个用例测不到「排版不影响结果」")
	}
	reformatted, err := mergeOpenAPI(recorded, []byte(compact))
	if err != nil {
		t.Fatalf("mergeOpenAPI：%v", err)
	}
	if string(reformatted) != string(first) {
		t.Errorf("补充文件的排版不同，合并结果就不同了")
	}
	// 仓库里的补充文件不是空的：合并确实加进了东西，且两份输入都没被改动
	if bytes.Equal(recorded, first) {
		t.Errorf("合并后的文档与原文相同：补充文件没有加进任何东西")
	}
	if !bytes.Equal(recorded, recordedBefore) || !bytes.Equal(overlay, overlayBefore) {
		t.Errorf("合并改动了输入的两份文件")
	}
}

// openapiOperationKeys：一份文档里的「方法 + 路径」与操作数（按文档里的次序）。
func openapiOperations(t *testing.T, doc *py.OD) []string {
	t.Helper()
	var out []string
	paths := pathsOf(t, doc)
	for _, p := range paths.Keys {
		item := gOD(t, gVal(paths, p), "paths."+p)
		for _, key := range item.Keys {
			if openapiHTTPMethods[key] {
				out = append(out, strings.ToUpper(key)+" "+p)
			}
		}
	}
	return out
}

// assertOpenAPIRefsResolve：文档里指向 components.schemas 的 $ref 都能找到。
func assertOpenAPIRefsResolve(t *testing.T, v any, schemas *py.OD, what string) {
	t.Helper()
	switch v := v.(type) {
	case *py.OD:
		for _, key := range v.Keys {
			if key == "$ref" {
				ref, ok := v.Vals[key].(string)
				if !ok || !strings.HasPrefix(ref, "#/components/schemas/") {
					t.Errorf("%s：$ref 是 %v，只认 #/components/schemas/<名字>", what, v.Vals[key])
					continue
				}
				if _, ok := schemas.Get(strings.TrimPrefix(ref, "#/components/schemas/")); !ok {
					t.Errorf("%s：$ref %s 指向的数据结构不存在", what, ref)
				}
				continue
			}
			assertOpenAPIRefsResolve(t, v.Vals[key], schemas, what+"."+key)
		}
	case []any:
		for i, item := range v {
			assertOpenAPIRefsResolve(t, item, schemas, fmt.Sprintf("%s[%d]", what, i))
		}
	}
}

// TestMergedOpenAPI：内核自己的两部分（录下来的原文 + 补充文件）并出来的文档——没有登记功能包的服务（公开的构建：
// 内核 + CI）给出的就是它。两个功能包都登记时给出的文档见 TestOpenAPIDocWithFeatures。
// 数量写死了：补充文件加了接口或数据结构时，这里的数要跟着改（scripts/openapi_counts.py 列得出明细）。
func TestMergedOpenAPI(t *testing.T) {
	recorded, err := docsFS.ReadFile("static/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	overlay, err := docsFS.ReadFile("static/openapi-go.json")
	if err != nil {
		t.Fatal(err)
	}
	merged, err := MergeOpenAPI(kernelOpenAPI()...)
	if err != nil {
		t.Fatalf("合并接口文档：%v", err)
	}
	doc, base, over := decoded(t, string(merged)), decoded(t, string(recorded)), decoded(t, string(overlay))

	// 顶层内容一律取原文
	if got := strings.Join(doc.Keys, " "); got != "openapi info paths components" {
		t.Errorf("合并后顶层的键是 %s", got)
	}
	for _, key := range []string{"openapi", "info"} {
		if dumpOf(t, doc.Vals[key]) != dumpOf(t, base.Vals[key]) {
			t.Errorf("合并后的 %s 与原文不同", key)
		}
	}

	// 数量：路径、操作、数据结构
	mergedPaths, basePaths, overPaths := pathsOf(t, doc), pathsOf(t, base), pathsOf(t, over)
	mergedOps, baseOps := openapiOperations(t, doc), openapiOperations(t, base)
	schemas := func(d *py.OD) *py.OD {
		return gOD(t, gVal(gOD(t, gVal(d, "components"), "components"), "schemas"), "schemas")
	}
	mergedSchemas, baseSchemas, overSchemas := schemas(doc), schemas(base), schemas(over)
	if len(basePaths.Keys) != 73 || len(baseOps) != 93 || len(baseSchemas.Keys) != 41 {
		t.Errorf("录下来的原文：路径 %d 条、操作 %d 个、数据结构 %d 个；应为 73 / 93 / 41",
			len(basePaths.Keys), len(baseOps), len(baseSchemas.Keys))
	}
	// 合并后的数 = 原文 + 补充文件新加的：中台驾驶舱里属于内核的接口，以及 ADR-008 的门户接口
	// （12 条路径、15 个操作、13 个数据结构）与 ADR-009 的仓库访问令牌（2 条路径、5 个操作、3 个数据结构），
	// 再加上构建排队原因（1 条路径、1 个操作，数据结构写在操作里），改最低隔离级别
	// （1 条路径、1 个操作、1 个数据结构），以及周期工作的健康状态（1 条路径、1 个操作、2 个数据结构）。
	// AI 的接口（25 条路径、29 个操作、25 个数据结构）全部由 AI 功能包登记（aifeature/openapi.json），不在这里。
	if len(mergedPaths.Keys) != 89 || len(mergedOps) != 115 || len(mergedSchemas.Keys) != 65 {
		t.Errorf("合并后：路径 %d 条、操作 %d 个、数据结构 %d 个；应为 89 / 115 / 65",
			len(mergedPaths.Keys), len(mergedOps), len(mergedSchemas.Keys))
	}
	// 原文里的都在、次序不变，新路径排在后面
	if got := strings.Join(mergedPaths.Keys[:len(basePaths.Keys)], " "); got != strings.Join(basePaths.Keys, " ") {
		t.Errorf("合并后 paths 的前 %d 条与原文的次序不同：%s", len(basePaths.Keys), got)
	}
	// 补充文件里原文没有的路径：合并后排在末尾，次序同补充文件
	var added []string
	for _, p := range overPaths.Keys {
		if _, ok := basePaths.Get(p); !ok {
			added = append(added, p)
		}
	}
	if got := strings.Join(mergedPaths.Keys[len(basePaths.Keys):], " "); got != strings.Join(added, " ") {
		t.Errorf("合并后新加的路径是 %s；按补充文件应为 %s", got, strings.Join(added, " "))
	}
	// 原文里的路径，补充文件没碰过的逐字不变
	for _, p := range basePaths.Keys {
		if _, touched := overPaths.Get(p); touched {
			continue
		}
		if dumpOf(t, mergedPaths.Vals[p]) != dumpOf(t, basePaths.Vals[p]) {
			t.Errorf("补充文件没有写路径 %s，合并后它却变了", p)
		}
	}
	// 被补充的那几个操作：只多了 parameters、换了或加了 responses，其余的键不变
	for _, p := range overPaths.Keys {
		overItem := gOD(t, gVal(overPaths, p), "补充文件 paths."+p)
		baseItem := gOptOD(basePaths, p)
		mergedItem := gOD(t, gVal(mergedPaths, p), "合并后 paths."+p)
		if baseItem == nil {
			continue
		}
		for _, m := range overItem.Keys {
			baseOp := gOD(t, gVal(baseItem, m), "原文 "+m+" "+p)
			mergedOp := gOD(t, gVal(mergedItem, m), "合并后 "+m+" "+p)
			for _, key := range baseOp.Keys {
				if key == "parameters" || key == "responses" {
					continue
				}
				if dumpOf(t, mergedOp.Vals[key]) != dumpOf(t, baseOp.Vals[key]) {
					t.Errorf("原文里的 %s %s 的 %s 被补充文件改了", strings.ToUpper(m), p, key)
				}
			}
		}
	}
	// 原文里的数据结构都在、次序不变，新加的排在后面
	if got := strings.Join(mergedSchemas.Keys[:len(baseSchemas.Keys)], " "); got != strings.Join(baseSchemas.Keys, " ") {
		t.Errorf("合并后数据结构的前 %d 个与原文的次序不同", len(baseSchemas.Keys))
	}
	for _, name := range baseSchemas.Keys {
		baseSchema := gOD(t, gVal(baseSchemas, name), "原文数据结构 "+name)
		mergedSchema := gOD(t, gVal(mergedSchemas, name), "合并后数据结构 "+name)
		// 已有的属性一个都不许丢、不许改；required 不动
		if dumpOf(t, gVal(mergedSchema, "required")) != dumpOf(t, gVal(baseSchema, "required")) {
			t.Errorf("数据结构 %s 的 required 被改了", name)
		}
		if baseProps := gOptOD(baseSchema, "properties"); baseProps != nil {
			mergedProps := gOptOD(mergedSchema, "properties")
			for _, prop := range baseProps.Keys {
				if mergedProps == nil || dumpOf(t, mergedProps.Vals[prop]) != dumpOf(t, baseProps.Vals[prop]) {
					t.Errorf("数据结构 %s 的属性 %s 被改了", name, prop)
				}
			}
		}
	}
	// 补充文件里的数据结构都在合并后的文档里：原文没有的与补充文件里写的逐字相同
	for _, name := range overSchemas.Keys {
		if _, inBase := baseSchemas.Get(name); inBase {
			continue
		}
		if dumpOf(t, mergedSchemas.Vals[name]) != dumpOf(t, overSchemas.Vals[name]) {
			t.Errorf("补充文件里的数据结构 %s 没有原样进合并后的文档", name)
		}
	}

	// operationId 不能重复（Swagger UI 遇到重复的会报错）；$ref 都能解析
	seen := map[string]bool{}
	for _, p := range mergedPaths.Keys {
		item := gOD(t, gVal(mergedPaths, p), "paths."+p)
		for _, m := range item.Keys {
			if !openapiHTTPMethods[m] {
				continue
			}
			id := gStr(gOD(t, gVal(item, m), m+" "+p), "operationId")
			if id == "" || seen[id] {
				t.Errorf("%s %s 的 operationId %q 是空的或者与别的操作重复", strings.ToUpper(m), p, id)
			}
			seen[id] = true
		}
	}
	assertOpenAPIRefsResolve(t, doc, mergedSchemas, "文档")
}
