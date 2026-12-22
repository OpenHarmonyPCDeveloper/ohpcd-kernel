package api

// 路由按登记装配的核对（不连库）。实现见 route_register.go。
//
//   - 内核自己的路由表里拆分之前就有的那些与拆分之前存下的那一张逐条相同：固定数据 testdata/routes_before_split.json 是
//     拆分之前录下的清单里属于内核的那 90 条（接口文档三页加 87 条；方法、路径、名字、各个标记、身份依赖、请求体上限、
//     各类参数与请求体、相对顺序）。拆分以后内核新加的接口（routes.go 的 kernelStatusRoutes）不在这份清单里，不比。
//     功能包登记的路由并进来之后的整张表，在带 AI 的构建里与拆分之前比（ohpcd-ai 仓库的 before_split_test.go）；
//   - 登记的时候核对出的装配错误。
//
// 不连库的测试自己拼服务对象或服务器时用这里最后面的两个辅助函数，路由表才是装配之后的那一张。

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydvalid"
)

// ── 与拆分前的清单逐条比对 ─────────────────────────────────────────────────

// rowParam / rowBody / routeRow：固定数据里一条路由的各项。键名与固定数据相同；比较按数据比（两边都规范成按键排序的
// JSON 再比），所以与导出时字段排的顺序无关。各项为空时与固定数据一样不写（导出的时候就是这样的）。
type rowParam struct {
	Name     string        `json:"name"`
	Alias    string        `json:"alias"`
	Type     pydvalid.Type `json:"type"`
	Required bool          `json:"required,omitempty"`
	Default  any           `json:"default,omitempty"`
}

type rowBody struct {
	Model    string `json:"model"`
	Optional bool   `json:"optional,omitempty"`
}

type routeRow struct {
	Index        int        `json:"index"`
	Path         string     `json:"path"`
	Methods      []string   `json:"methods"`
	Name         string     `json:"name,omitempty"`
	InSchema     bool       `json:"in_schema,omitempty"`
	Deps         []string   `json:"deps,omitempty"`
	PathParams   []rowParam `json:"path_params,omitempty"`
	QueryParams  []rowParam `json:"query_params,omitempty"`
	HeaderParams []rowParam `json:"header_params,omitempty"`
	Body         *rowBody   `json:"body,omitempty"`
	NewQuery     int        `json:"new_query,omitempty"`
	Plain        bool       `json:"plain,omitempty"`
	GoOnly       bool       `json:"go_only,omitempty"`
	TaskLevel    bool       `json:"task_level,omitempty"`
	Protocol11   bool       `json:"protocol_11,omitempty"`
	Protocol12   bool       `json:"protocol_12,omitempty"`
	CIPortal     bool       `json:"ci_portal,omitempty"`
	CIPortalPub  bool       `json:"ci_portal_public,omitempty"`
	ServiceOnly  bool       `json:"service_only,omitempty"`
	BodyLimit    string     `json:"body_limit,omitempty"`
	ReadsBody    bool       `json:"reads_body,omitempty"`
	TakesRequest bool       `json:"takes_request,omitempty"`
	PreBody      []string   `json:"pre_body,omitempty"`
}

var rowParams = func(ps []Param) []rowParam {
	out := make([]rowParam, len(ps))
	for i, p := range ps {
		out[i] = rowParam{Name: p.Name, Alias: p.Alias, Type: p.Type, Required: p.Required, Default: p.Default}
	}
	return out
}

// rowLimitNames：请求体上限的类别在固定数据里写的名字。没登记的（LimitDefault）不在里面，固定数据里不写。
var rowLimitNames = map[BodyLimit]string{
	LimitTiny: "tiny", LimitSmall: "small", LimitSecret: "secret", LimitReport: "report", LimitBig: "big",
	LimitRun: "run", LimitArtifact: "artifact", LimitJobLog: "job_log",
}

// routeRowOf：路由表里的一条按固定数据的各项写出来。
func routeRowOf(index int, rt *route) routeRow {
	row := routeRow{
		Index:        index,
		Path:         rt.path,
		Methods:      rt.methods,
		Name:         rt.name,
		InSchema:     rt.inSchema,
		Deps:         rt.deps,
		PathParams:   rowParams(rt.pathParams),
		QueryParams:  rowParams(rt.queryParams),
		HeaderParams: rowParams(rt.headerParams),
		NewQuery:     rt.newQuery,
		Plain:        rt.plain,
		GoOnly:       rt.goOnly,
		TaskLevel:    rt.taskLevel,
		Protocol11:   rt.protocolMinor == 1,
		Protocol12:   rt.protocolMinor == 2,
		CIPortal:     isCIPortalRoute(rt),
		CIPortalPub:  ciPortalPublicRoutes[rt.name],
		ServiceOnly:  isServiceOnlyRoute(rt),
		BodyLimit:    rowLimitNames[rt.limit],
		ReadsBody:    rt.readsBody,
		TakesRequest: requestRoutes[rt.path],
		PreBody:      rt.preBody,
	}
	if rt.body != nil {
		row.Body = &rowBody{Model: rt.body.Model, Optional: rt.body.Optional}
	}
	return row
}

// canonicalJSON：规范成按键排序的紧凑 JSON。
func canonicalJSON(t *testing.T, raw []byte) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("不是 JSON：%v（%.200s）", err, raw)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		t.Fatalf("写不出 JSON：%v", err)
	}
	return strings.TrimSpace(buf.String())
}

// storedRoutes：固定数据，一行一条。每行的 index 是它在拆分前那张整表里的序号（中间空着的号是功能包的路由），
// 这里不比它：读进来一律写成 0，与按内核自己的表写出来的行一致。
func storedRoutes(t *testing.T) []string {
	t.Helper()
	f, err := os.Open("testdata/routes_before_split.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			var row routeRow
			if err := json.Unmarshal([]byte(line), &row); err != nil {
				t.Fatalf("固定数据的一行不是 routeRow 的写法：%v", err)
			}
			row.Index = 0
			raw, err := json.Marshal(row)
			if err != nil {
				t.Fatal(err)
			}
			lines = append(lines, canonicalJSON(t, raw))
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return lines
}

// kernelRowsOf：内核自己的路由表（接口文档开着）里拆分之前就有的那一些，按固定数据的各项写出来，每条规范成按键排序的 JSON。
// 拆分以后新加的接口（kernelStatusRoutes，见 routes.go）不在拆分前的清单里，跳过。
func kernelRowsOf(t *testing.T) []string {
	t.Helper()
	table := (&Server{DocsEnabled: true}).routes()
	out := make([]string, 0, len(table))
	i := 0
	for _, rt := range table {
		if isKernelStatusRoute(rt) {
			continue
		}
		row := routeRowOf(i, rt)
		i++
		row.Index = 0
		raw, err := json.Marshal(row)
		if err != nil {
			t.Fatalf("第 %d 条（%s）写不出 JSON：%v", i, rt.path, err)
		}
		out = append(out, canonicalJSON(t, raw))
	}
	return out
}

// TestRoutesBeforeSplit_KernelOnly：不登记功能包时路由表只有内核自己的那一张——文档三页加 88 条（其中 1 条是拆分以后
// 新加的周期工作的健康状态），没有 /v1/runs/、/v1/ai/ 下面与 CI 的仓库接口，也没有 CI 与 AI 的工位侧任务级接口。
func TestRoutesBeforeSplit_KernelOnly(t *testing.T) {
	srv := &Server{DocsEnabled: true}
	if n := len(srv.routes()); n != 91 {
		t.Fatalf("内核的路由表有 %d 条，应为 91 条（文档三页加 88 条）", n)
	}
	for _, rt := range srv.routes() {
		for _, prefix := range []string{"/v1/runs", "/v1/ai/"} {
			if underPrefix(rt.path, prefix) {
				t.Errorf("内核的路由表里有 %s 下面的路由（%s）", prefix, rt.path)
			}
		}
		for _, name := range []string{"list_repo_workflows", "dispatch_repo", "list_environments", "source_archive", "source_ticket", "llm_key"} {
			if rt.name == name {
				t.Errorf("内核的路由表里有 CI 或 AI 的路由 %s", name)
			}
		}
	}
	// 处理器表里没有文档三页与三个探针（它们不经处理器表）：88 条里的 85 条
	handlers := NewHandlers(&Services{})
	if n := len(handlers); n != 85 {
		t.Errorf("内核的处理器有 %d 个，应为 85 个", n)
	}
}

// TestRoutesBeforeSplit_KernelRows：内核自己的路由表与拆分之前存下的清单里属于内核的那 90 条逐条相同（方法、路径、
// 名字、各个标记、身份依赖、请求体上限、各类参数与请求体、相对顺序）。
func TestRoutesBeforeSplit_KernelRows(t *testing.T) {
	stored := storedRoutes(t)
	if len(stored) != 90 {
		t.Fatalf("固定数据有 %d 条，应为 90 条", len(stored))
	}
	got := kernelRowsOf(t)
	if len(got) != len(stored) {
		t.Fatalf("内核的路由表有 %d 条，拆分前的清单里属于内核的是 %d 条", len(got), len(stored))
	}
	for i := range got {
		if got[i] != stored[i] {
			t.Errorf("第 %d 条与拆分前不同。\n得到：%s\n拆分前：%s", i, got[i], stored[i])
		}
	}
}

// ── 登记的时候核对 ───────────────────────────────────────────────────────

// noopHandler：核对登记用的占位处理器。
func noopHandler(context.Context, *Request) (any, error) { return nil, nil }

// TestRouteRegister_Rejects：登记得不合规时 RegisterFeature 报错，错误里有功能包的名字与路由的名字。
func TestRouteRegister_Rejects(t *testing.T) {
	good := Route{Name: "x", Path: "/v1/t/x", Methods: []string{"GET"}, Handler: noopHandler, InSchema: true}
	worker := Route{Name: "w", Path: "/v1/runners/tasks/{task_id}/w", Methods: []string{"POST"}, Handler: noopHandler,
		Deps: WorkerDeps, TaskLevel: true}
	placed := good
	placed.Name, placed.Path = "placed", "/v1/t/placed"
	placed.After = "get_task"
	cases := []struct {
		what string
		f    Feature
		want string
	}{
		{"前缀不是路径", Feature{Name: "t", RoutePrefixes: []string{"v1/t/"}, Routes: []Route{good}}, "路由前缀"},
		{"名字与内核的路由重复", Feature{Name: "t", RoutePrefixes: []string{"/v1/t/"}, Routes: []Route{good, {Name: "get_task", Path: "/v1/t/y", Methods: []string{"GET"}, Handler: noopHandler}}}, "get_task 的名字已经有了"},
		{"路径与方法与内核的路由重复", Feature{Name: "t", RoutePrefixes: []string{"/v1/tasks"}, Routes: []Route{{Name: "y", Path: "/v1/tasks", Methods: []string{"GET"}, Handler: noopHandler}}}, "GET /v1/tasks 已经有了"},
		{"没给名字", Feature{Name: "t", RoutePrefixes: []string{"/v1/t/"}, Routes: []Route{{Path: "/v1/t/a", Methods: []string{"GET"}, Handler: noopHandler}}}, "没有给名字"},
		{"没给处理器", Feature{Name: "t", RoutePrefixes: []string{"/v1/t/"}, Routes: []Route{{Name: "a", Path: "/v1/t/a", Methods: []string{"GET"}}}}, "没有给处理器"},
		{"路径不以 / 开头", Feature{Name: "t", RoutePrefixes: []string{"/v1/t/"}, Routes: []Route{{Name: "a", Path: "v1/t/a", Methods: []string{"GET"}, Handler: noopHandler}}}, "路径不是以 / 开头"},
		{"没给方法", Feature{Name: "t", RoutePrefixes: []string{"/v1/t/"}, Routes: []Route{{Name: "a", Path: "/v1/t/a", Handler: noopHandler}}}, "没有给方法"},
		{"方法的写法不对", Feature{Name: "t", RoutePrefixes: []string{"/v1/t/"}, Routes: []Route{{Name: "a", Path: "/v1/t/a", Methods: []string{"get"}, Handler: noopHandler}}}, `"get" 的写法不对`},
		{"身份依赖不存在", Feature{Name: "t", RoutePrefixes: []string{"/v1/t/"}, Routes: []Route{{Name: "a", Path: "/v1/t/a", Methods: []string{"GET"}, Handler: noopHandler, Deps: []string{"require_nobody"}}}}, `"require_nobody" 不是内核认的名字`},
		{"功能包登记不了 _scoped_token", Feature{Name: "t", RoutePrefixes: []string{"/v1/t/"}, Routes: []Route{{Name: "a", Path: "/v1/t/a", Methods: []string{"GET"}, Handler: noopHandler, Deps: []string{"_scoped_token"}}}}, `"_scoped_token" 不是内核认的名字`},
		{"路径不在登记的前缀下面", Feature{Name: "t", RoutePrefixes: []string{"/v1/t/"}, Routes: []Route{{Name: "a", Path: "/v1/other/a", Methods: []string{"GET"}, Handler: noopHandler}}}, "路径不在登记的任何一个路由前缀下面"},
		{"路径与前缀只差一段、中间没有 /", Feature{Name: "u", RoutePrefixes: []string{"/v1/u"}, Routes: []Route{{Name: "a", Path: "/v1/ux/a", Methods: []string{"GET"}, Handler: noopHandler}}}, "路径不在登记的任何一个路由前缀下面"},
		{"任务级接口的路径不在任务级前缀下面", Feature{Name: "t", RoutePrefixes: []string{"/v1/t/"}, Routes: []Route{{Name: "a", Path: "/v1/t/a", Methods: []string{"POST"}, Handler: noopHandler, Deps: WorkerDeps, TaskLevel: true}}}, "路径却不在 /v1/runners/tasks/{task_id}/ 下面"},
		{"任务级接口的身份依赖不对", Feature{Name: "t", RoutePrefixes: []string{"/v1/t/"}, Routes: []Route{{Name: "w2", Path: "/v1/runners/tasks/{task_id}/w", Methods: []string{"POST"}, Handler: noopHandler, Deps: []string{"require_worker"}, TaskLevel: true}}}, "身份依赖是 [require_worker]，应为 [require_worker _fencing]"},
		{"锚点不是内核的路由", Feature{Name: "t", RoutePrefixes: []string{"/v1/t/"}, Routes: []Route{{Name: "anchor", Path: "/v1/t/x", Methods: []string{"GET"}, Handler: noopHandler, After: "list_runs"}}}, "锚点 list_runs 不是内核的路由"},
		{"请求体上限的类别不存在", Feature{Name: "t", RoutePrefixes: []string{"/v1/t/"}, Routes: []Route{{Name: "limit1", Path: "/v1/t/x", Methods: []string{"GET"}, Handler: noopHandler, BodyLimit: LimitJobLog + 1}}}, "请求体上限的类别 9 不存在"},
		{"请求体上限的类别是负数", Feature{Name: "t", RoutePrefixes: []string{"/v1/t/"}, Routes: []Route{{Name: "limit2", Path: "/v1/t/x", Methods: []string{"GET"}, Handler: noopHandler, BodyLimit: -1}}}, "请求体上限的类别 -1 不存在"},
	}
	// 每一条都对着还没有登记任何功能包的服务试：要的是这一条登记自己的错；被拒的登记不留下来
	for _, c := range cases {
		var fresh Services
		err := fresh.RegisterFeature(c.f)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s：得到 %v，应报「%s」", c.what, err, c.want)
		}
		if len(fresh.features) != 0 {
			t.Errorf("%s：被拒的登记留了下来", c.what)
		}
	}
	// 合规的登记：普通的一条、带锚点的一条、任务级的一条
	var svc Services
	if err := svc.RegisterFeature(Feature{Name: "t", RoutePrefixes: []string{"/v1/t/"}, Routes: []Route{good, placed, worker}}); err != nil {
		t.Fatalf("合规的登记被拒了：%v", err)
	}
	names := map[string]bool{}
	for _, r := range svc.FeatureRoutes() {
		names[r.Name] = true
	}
	for _, name := range []string{"x", "placed", "w"} {
		if !names[name] {
			t.Errorf("路由 %s 没有登记上", name)
		}
	}
	// 再登记一个功能包：前缀与已登记的有包含关系、名字与已登记的功能包或路由重复、路径与方法重复，都是装配错误
	for _, c := range []struct {
		what string
		f    Feature
		want string
	}{
		{"前缀与已登记的功能包的有包含关系", Feature{Name: "u", RoutePrefixes: []string{"/v1/"}, Routes: []Route{{Name: "b", Path: "/v1/b", Methods: []string{"GET"}, Handler: noopHandler}}}, `路由前缀 "/v1/" 与功能包 t 的 "/v1/t/" 有包含关系`},
		{"前缀与已登记的功能包的相同", Feature{Name: "u", RoutePrefixes: []string{"/v1/t/"}, Routes: []Route{good}}, `路由前缀 "/v1/t/" 与功能包 t 的 "/v1/t/" 有包含关系`},
		{"功能包重名", Feature{Name: "t"}, "登记了两次"},
		{"路由的名字与已登记的重复", Feature{Name: "u", RoutePrefixes: []string{"/v1/u/"}, Routes: []Route{{Name: "x", Path: "/v1/u/x", Methods: []string{"GET"}, Handler: noopHandler}}}, "路由 x 的名字已经有了"},
		{"路径与方法与已登记的重复", Feature{Name: "u", RoutePrefixes: []string{"/v1/u/"}, Routes: []Route{{Name: "y", Path: "/v1/runners/tasks/{task_id}/w", Methods: []string{"POST"}, Handler: noopHandler, Deps: WorkerDeps, TaskLevel: true}}}, "路由 y：POST /v1/runners/tasks/{task_id}/w 已经有了"},
	} {
		err := svc.RegisterFeature(c.f)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s：得到 %v，应报「%s」", c.what, err, c.want)
		}
	}
	if n := len(svc.features); n != 1 {
		t.Errorf("被拒的登记不该留下：登记了 %d 个功能包", n)
	}
	if err := (&Services{}).RegisterFeature(Feature{}); err == nil || !strings.Contains(err.Error(), "没有给名字") {
		t.Errorf("功能包登记时没有给名字：得到 %v，应报错", err)
	}
}

// TestUnderPrefix：前缀按路径的段算——不以 / 结尾的前缀之下是它自己与它加 / 开头的路径。
func TestUnderPrefix(t *testing.T) {
	for _, c := range []struct {
		path, prefix string
		want         bool
	}{
		{"/v1/runs", "/v1/runs", true},
		{"/v1/runs/1/jobs", "/v1/runs", true},
		{"/v1/runs-foo", "/v1/runs", false},
		{"/v1/ai/tasks", "/v1/ai/", true},
		{"/v1/ai/", "/v1/ai/", true},
		{"/v1/ai", "/v1/ai/", false},
		{"/v1/aix/tasks", "/v1/ai/", false},
	} {
		if got := underPrefix(c.path, c.prefix); got != c.want {
			t.Errorf("underPrefix(%s, %s) = %v，应为 %v", c.path, c.prefix, got, c.want)
		}
	}
}

// TestFeatureDeps_NameListsAgree：内核的路由表用到的身份依赖都在功能包能写的那些里（只有 /v1/credentials/resolve 的
// _scoped_token 除外）；反过来，功能包能写的每一个名字都有路由在用——没有过时的名字。
func TestFeatureDeps_NameListsAgree(t *testing.T) {
	used := map[string]bool{}
	for _, rt := range assembledServer(t, true).routes() {
		for _, dep := range slices.Concat(rt.deps, rt.preBody) {
			used[dep] = true
			if dep != "_scoped_token" && !slices.Contains(featureDeps, dep) {
				t.Errorf("路由 %s 用了身份依赖 %s，功能包登记不了这个名字", rt.name, dep)
			}
		}
	}
	for _, dep := range featureDeps {
		if !used[dep] {
			t.Errorf("featureDeps 里的 %s 没有路由在用", dep)
		}
	}
}

// ── 不连库的测试用的辅助函数 ─────────────────────────────────────────────

// assembledServer：登记了两个样例功能包的服务器，处理器是 NewHandlers 给的那一份，不连库。docs：接口文档三页
// 登记不登记。
func assembledServer(t *testing.T, docs bool) *Server {
	t.Helper()
	svc := withFeatures(&Services{})
	return &Server{Auth: testAuth(t, nil), Handlers: NewHandlers(svc), Routes: svc.FeatureRoutes(), FeatureDocs: svc.FeatureDocs(), DocsEnabled: docs}
}

// registeredRoutes：样例功能包登记的路由（sample_features_test.go）。自己拼服务器、又不想要服务对象的测试把它交给
// Server.Routes。
func registeredRoutes() []Route {
	var svc Services
	registerFeatureSet(&svc)
	return svc.FeatureRoutes()
}

// registeredDocs：样例功能包登记的接口文档（现在只有样例一登记了）。自己拼服务器、又不想要服务对象的测试把它交给
// Server.FeatureDocs。
func registeredDocs() [][]byte {
	var svc Services
	registerFeatureSet(&svc)
	return svc.FeatureDocs()
}

// assembledDoc：登记了样例功能包时 /openapi.json 给出的文档——录下来的原文、内核的补充文件、功能包登记的部分并成的整份。
func assembledDoc(t *testing.T) []byte {
	return mergedDoc(t, registeredDocs())
}

// kernelDoc：不登记功能包时 /openapi.json 给出的文档——录下来的原文与内核的补充文件并成的那一份。
func kernelDoc(t *testing.T) []byte {
	return mergedDoc(t, nil)
}

func mergedDoc(t *testing.T, featureDocs [][]byte) []byte {
	t.Helper()
	doc, err := (&Server{FeatureDocs: featureDocs}).openAPIDoc()
	if err != nil {
		t.Fatalf("合并接口文档：%v", err)
	}
	return doc
}

// kernelRoutes：内核自己的整张路由表，不登记任何功能包；接口文档三页在前。
func kernelRoutes() []*route {
	return (&Server{DocsEnabled: true}).routes()
}

// assembledRoutes：内核的路由表加上样例功能包登记的，接口文档三页在前。只看路由表、不发请求的测试用它。
func assembledRoutes() []*route {
	return mergeRoutes(routeTable, registeredRoutes())
}

// withFeatures：不连库的测试用的服务对象——两个样例功能包登记上去（路由与处理器随登记装配），各服务都没有接。
func withFeatures(svc *Services) *Services {
	svc.features = nil
	registerFeatureSet(svc)
	return svc
}
