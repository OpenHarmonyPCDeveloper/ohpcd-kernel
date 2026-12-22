package api

// 路由金样的回放：金样（testdata/python_routes_golden.json）是固定的回归基线——
// app.routes 的路由表、四张函数级的表（查询串 / 请求头 / UTF-8 解码 / fencing 令牌）、一千一百多条真实请求的应答
// （404 / 405 / 307、探针、接口文档三页、请求体先读、身份依赖的顺序、各类参数与请求体的校验）。这里拿同一批请求喂
// Go 版的 HTTP 入口，应答逐条对；哪一条岔开了都先在金样上叫。要连库才能给出应答的行（金样里 case 以 db. 开头的那
// 几十条，以及 readyz）不在这里回放——它们由 handlers_pgtest_test.go 里的 TestGoldenRoutes_ReplayDB 对着真库回放
// （给了连库测试用的数据库才跑）。行为是有意改动时，按新的预期更新金样里对应的条目（不改 meta）。
// 接口文档三页（static/ 下的文件）是从这份金样的正文导出来的；回放时两页 HTML 由 Go 版按请求发出去，与金样逐字相同。
// /openapi.json 发出去的是「录下来的原文 + Go 版补充文件」合并之后的文档（见 openapi_overlay.go），正文与金样不同——
// 这是有意的一处不同，按第四类有意变化核对（见 replayIntentionalMergedOpenAPI）。
// 金样里的令牌都是录制时与单元测试夹具用的固定值，不是真实凭证。
//
// 307 的 Location 是有意的一处不同：金样里是带主机的绝对地址，主机取自请求的 Host 头；
// Go 版只有路径与查询串的相对地址，不回显 Host 头（internal/starlette 的 RedirectLocation）。对照时只比路径与查询串，
// 并要求 Go 版的 Location 里没有协议和主机（见 replayDiff）。

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydvalid"
)

const routesGolden = "python_routes_golden.json"

// requestRoutes：直接收 request 的路由——上传制品与上传作业日志这两条（请求体是原始字节，端点自己读），以及认领
// （请求体照常按模型解析，另外要拿 request：长轮询期间察觉工位断开连接）。
var requestRoutes = map[string]bool{
	"/v1/runners/tasks/{task_id}/artifact": true,
	"/v1/runners/tasks/{task_id}/logs":     true,
	"/v1/runners/claim":                    true,
}

func routesDoc(t *testing.T) *py.OD {
	t.Helper()
	doc := gLoad(t, routesGolden)
	assertGoldenRecordedInDeployment(t, doc)
	return doc
}

// routesFixtureAuth：按金样里记的配置搭验身份用的环境（管理员 / 审批人名单、服务令牌、内部令牌都与录制时相同）。
// 金样的 tokens 里各项都是请求头的写法（"Bearer …"）；两个服务令牌按 settings.service_tokens 记的顺序对应。
func routesFixtureAuth(t *testing.T, doc *py.OD) *Auth {
	t.Helper()
	settings := gOptOD(doc, "settings")
	tokens := gOptOD(doc, "tokens")
	bearer := func(name string) string {
		return strings.TrimPrefix(gStr(tokens, name), "Bearer ")
	}
	var services []string
	for i, name := range gStrList(t, gList(t, settings, "service_tokens"), "service_tokens") {
		services = append(services, name+":"+bearer([]string{"svc", "svc2"}[i]))
	}
	overrides := map[string]string{"OHPCD_CONTROL_ENV": gStr(settings, "env")}
	if len(services) > 0 {
		overrides["OHPCD_CONTROL_SERVICE_TOKENS"] = strings.Join(services, ",")
	}
	if internal := bearer("internal"); internal != "" {
		overrides["OHPCD_CONTROL_INTERNAL_TOKEN"] = internal
	}
	auth := testAuth(t, overrides)
	for _, name := range []string{"svc", "svc2"} {
		if auth.ServiceFromToken(bearer(name)) == nil {
			t.Fatalf("金样里的服务令牌 %s 没有进配置", name)
		}
	}
	if got := auth.Settings.Env; got != gStr(settings, "env") {
		t.Fatalf("环境是 %q，金样是 %q", got, gStr(settings, "env"))
	}
	for name, set := range map[string]map[string]bool{"admin": auth.Settings.AdminSet(), "approver": auth.Settings.ApproverSet()} {
		want := gStrList(t, gList(t, settings, name), name)
		if len(set) != len(want) {
			t.Fatalf("%s 名单有 %d 个，金样是 %d 个", name, len(set), len(want))
		}
		for _, n := range want {
			if !set[n] {
				t.Fatalf("%s 名单里没有 %q", name, n)
			}
		}
	}
	return auth
}

// fixtureWorkerBearer：路由金样里「过了工位身份」的几行用的 Authorization 头（取源码包那条路由：查询参数的 422、
// 任务号不是 UUID、不在这个工位手上的任务）。录制时没有注册过的工位，录这几行时把身份依赖换成了一个固定的
// 工位（录制时的 _SOURCE_ARCHIVE_BEARER）；回放到这里同样换——认这个头的值，不查库。
const fixtureWorkerBearer = "Bearer fixture-worker"

// fixtureWorkerID：换上去的那个工位的编号（00000000-0000-0000-0000-000000000001，同录制时；不是任何一次 uuid4 的产物）。
const fixtureWorkerID = "00000000-0000-0000-0000-000000000001"

// isFixtureWorker：这条请求带的是不是那个固定的工位令牌。
func isFixtureWorker(authorization *string) bool {
	return authorization != nil && *authorization == fixtureWorkerBearer
}

func fixtureWorkerIdentity() *credential.WorkerIdentity {
	return &credential.WorkerIdentity{WorkerID: fixtureWorkerID, TenantID: fixtureWorkerID, JTI: "fixture"}
}

// replayServer：回放用的服务。连库的两处（就绪探针、工位令牌）在非连库的行里都不该走到——走到了就回 500，
// 在对账时暴露出来。
func replayServer(auth *Auth) *Server {
	return &Server{
		Auth: auth,
		// 金样是接口文档开着的时候录的（路由表里有那三页，rows 里也有它们的应答）：回放用的服务把它们登记上。
		// 登记不登记的开关见 TestServer_DocsSwitch
		DocsEnabled: true,
		Ping:        func(context.Context) bool { return true },
		AuthenticateWorker: func(_ context.Context, authorization *string) (*credential.WorkerIdentity, error) {
			if isFixtureWorker(authorization) {
				return fixtureWorkerIdentity(), nil
			}
			if _, err := BearerToken(authorization, "工位令牌"); err != nil {
				return nil, err
			}
			return nil, errors.New("这条请求走到了连库那一步：不在非连库回放的范围内")
		},
		// /v1/credentials/resolve 的临时令牌校验在读请求体之前（路由表的 preBody "_scoped_token"，见
		// Server.AuthenticateScoped）。请求头不合规格的几行不用连库就能回，这里先照金样的前几行对上；规格对了的行在
		// 金样里都是连库行（验令牌要开数据库会话），真走到验令牌那一步在这里明确报出来
		AuthenticateScoped: func(_ context.Context, authorization *string) (*credential.ScopedIdentity, error) {
			if _, err := BearerToken(authorization, "scoped token"); err != nil {
				return nil, err
			}
			return nil, errors.New("这条请求走到了连库那一步：不在非连库回放的范围内")
		},
		Handlers: map[string]Handler{},
	}
}

// replayNoTx：非连库回放里交给服务函数的会话（pgx.Tx）。服务函数在第一条 SQL 之前就判定的行用不到它；真用到——
// 调到哪一个方法都一样——就是这条请求不该出现在非连库回放里，回一个明确的错误（没列在这里的少数方法同理：
// 内嵌的接口是空的，调到就崩，回放对不上）。
type replayNoTx struct{ pgx.Tx }

var errReplayNeedsDB = errors.New("这条请求走到了连库那一步：不在非连库回放的范围内")

func (replayNoTx) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, errReplayNeedsDB
}

func (replayNoTx) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errReplayNeedsDB
}

func (replayNoTx) QueryRow(context.Context, string, ...any) pgx.Row {
	return replayErrRow{}
}

func (replayNoTx) Begin(context.Context) (pgx.Tx, error) { return nil, errReplayNeedsDB }

func (replayNoTx) Commit(context.Context) error { return errReplayNeedsDB }

func (replayNoTx) Rollback(context.Context) error { return errReplayNeedsDB }

// replayErrRow：Scan 一调就报错的行。
type replayErrRow struct{}

func (replayErrRow) Scan(...any) error { return errReplayNeedsDB }

// replayRequest：金样的一行 → 请求。路径、查询串、请求头、请求体都按录制时发出去的样子给（不经 net/http 的
// 解析——它对坏转义会先回 400，而这里要的是录制时的原样）。
func replayRequest(t *testing.T, row *py.OD) *http.Request {
	t.Helper()
	target := gStr(row, "path")
	rawPath, rawQuery, _ := strings.Cut(target, "?")
	req := &http.Request{
		Method:     gStr(row, "method"),
		URL:        &url.URL{Path: rawPath, RawQuery: rawQuery},
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		RequestURI: target,
		Host:       "testserver",
		Header:     make(http.Header),
		Body:       http.NoBody,
	}
	for _, item := range gList(t, row, "headers") {
		pair := item.([]any)
		// 金样里按 latin-1 摆开的值 → 线上的字节
		req.Header.Add(pair[0].(string), string(latin1Bytes(t, pair[1].(string), "headers."+pair[0].(string))))
	}
	if b64 := gStr(row, "content_b64"); b64 != "" {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			t.Fatalf("%s 的请求体不是 base64: %v", gStr(row, "case"), err)
		}
		req.Body = io.NopCloser(bytes.NewReader(raw))
		req.ContentLength = int64(len(raw))
	}
	return req
}

// serve：发一条请求、收回来的应答（测试里的小件：方法、路径（可带查询串）、请求头、请求体）。
func serve(srv *Server, method, path string, headers [][2]string, content []byte) *httptest.ResponseRecorder {
	rawPath, rawQuery, _ := strings.Cut(path, "?")
	req := &http.Request{
		Method:     method,
		URL:        &url.URL{Path: rawPath, RawQuery: rawQuery},
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		RequestURI: path,
		Host:       "testserver",
		Header:     make(http.Header),
		Body:       http.NoBody,
	}
	for _, h := range headers {
		req.Header.Add(h[0], h[1])
	}
	if len(content) > 0 {
		req.Body = io.NopCloser(bytes.NewReader(content))
		req.ContentLength = int64(len(content))
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

// needsDB：这一行的应答要连库才给得出。
func needsDB(caseName string) bool { return strings.HasPrefix(caseName, "db.") || caseName == "readyz" }

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// latin1Bytes：金样里按 latin-1 摆开的字符串 → 原始字节。
func latin1Bytes(t *testing.T, s, what string) []byte {
	t.Helper()
	out := make([]byte, 0, len(s))
	for _, r := range py.Runes(s) {
		if r >= 0x100 {
			t.Fatalf("%s 里有 Latin-1 放不下的字符 U+%04X", what, r)
		}
		out = append(out, byte(r))
	}
	return out
}

// bigOf：金样里的整数（不限于 64 位）。
func bigOf(t *testing.T, od *py.OD, key string) *big.Int {
	t.Helper()
	n, ok := gVal(od, key).(json.Number)
	if !ok {
		t.Fatalf("%s 不是整数：%#v", key, gVal(od, key))
	}
	v, ok := new(big.Int).SetString(n.String(), 10)
	if !ok {
		t.Fatalf("%s 不是十进制整数：%s", key, n.String())
	}
	return v
}

// ── 路由表 ───────────────────────────────────────────────────────────────────

func TestGoldenRoutes_Table(t *testing.T) {
	doc := routesDoc(t)
	want := gList(t, doc, "routes")
	// 金样是接口文档开着的时候录的（三页都在路由表里）：这里按「文档开着」取路由表来比。文档登记不登记由
	// DocsEnabled 决定（进程环境变量 OHPCD_DOCS_ENABLED=1，缺省不登记），见 TestServer_DocsSwitch。
	// 取的是内核自己的整张路由表。金样里还有 CI 的路由（Python 版就有、现在由 CI 功能包登记）：那一些不在内核里比，
	// 只核对个数（featureGoldenRoutes），逐条的比对在 CI 的仓库里按它登记的路由做。
	table := kernelRoutes()
	full := table // 整张路由表（含 Go 版独有的与工位侧任务级的）：下面核对合并后的接口文档时用
	// Go 版独有的路由（路由表上显式标了 goOnly，见 isGoOnlyRoute）不与金样比：金样里没有它们。内核自己的路由表里没有这一种
	// （AI 的那一些由 AI 功能包登记），这里照样核对：带标记的全在 aiPrefix 下面、aiPrefix 下面的全都带了标记，再把它们从表里
	// 滤掉，剩下的逐条对着金样比。
	//
	// Runner 协议 1.1 的五条任务级接口（金样里也没有）同样不比：它们不在 aiPrefix 下面，所以不能标 goOnly
	// （路由上标的是 taskLevel 与最低协议次版本，见 routes.go 的 isProtocol11WorkerRoute），这里认出来，另核对三条规矩
	// （assertProtocol11WorkerRoute）。Runner 协议 1.2 的任务级接口（换限时下载地址）同理，见 isProtocol12WorkerRoute。
	//
	// ADR-008 的门户接口（我的身份、仓库成员、对外展示、接入概览与四条匿名只读）金样里也没有，它们面向登录的门户
	// 用户与匿名访客，不能放在 aiPrefix 下面，所以同样不带 goOnly 标记（见 routes.go 的 ciPortalRoutes）；这里按名单认出来，
	// 另核对三条规矩（assertCIPortalRoute），并把它们从与金样的比对里排除。
	//
	// 只认服务令牌的内部接口（接入层按仓库取平台访问令牌，ADR-009）金样里也没有：路径不能放进 aiPrefix 下面，
	// 不能标 goOnly；按名单认出来（routes.go 的 serviceOnlyRoutes），另核对三条规矩（assertServiceOnlyRoute），
	// 同样从与金样的比对里排除。
	//
	// 拆分以后内核新加的、只许管理员用的接口（周期工作的健康状态）金样里同样没有：按名单认出来（routes.go 的
	// kernelStatusRoutes），另核对三条规矩（assertKernelStatusRoute），同样从与金样的比对里排除。
	goOnly, protocol11, protocol12, ciPortal, serviceOnly, kernelStatus := 0, 0, 0, 0, 0, 0
	goOnlyDocumented := 0 // 其中进接口文档的条数（进的是 Go 版的补充文件，见 openapi_overlay.go）
	for _, rt := range table {
		switch {
		case isGoOnlyRoute(rt):
			goOnly++
			if !strings.HasPrefix(rt.path, aiPrefix) {
				t.Errorf("Go 版独有的路由 %s 不在 %s 下面", rt.path, aiPrefix)
			}
			if rt.inSchema {
				goOnlyDocumented++
			}
		case isProtocol11WorkerRoute(rt):
			protocol11++
			assertProtocol11WorkerRoute(t, rt)
		case isProtocol12WorkerRoute(rt):
			protocol12++
			assertProtocol11WorkerRoute(t, rt) // 三条规矩与协议 1.1 的那五条相同
		case isCIPortalRoute(rt):
			ciPortal++
			assertCIPortalRoute(t, rt)
		case isServiceOnlyRoute(rt):
			serviceOnly++
			assertServiceOnlyRoute(t, rt)
		case isKernelStatusRoute(rt):
			kernelStatus++
			assertKernelStatusRoute(t, rt)
		case strings.HasPrefix(rt.path, aiPrefix):
			t.Errorf("路由 %s 在 %s 下面，却没有标成 Go 版独有（goOnly）", rt.path, aiPrefix)
		}
	}
	if goOnly != 0 {
		t.Errorf("内核的路由表里有 %d 条 Go 版独有的路由，应为 0 条（不在金样里的那一些由功能包登记，如 AI 的 /v1/ai/ 之下）", goOnly)
	}
	if serviceOnly != len(serviceOnlyRoutes) {
		t.Errorf("路由表里只认服务令牌的内部接口有 %d 条，名单（serviceOnlyRoutes）里有 %d 条", serviceOnly, len(serviceOnlyRoutes))
	}
	if ciPortal != len(ciPortalRoutes) {
		t.Errorf("路由表里 ADR-008 的门户接口有 %d 条，名单（ciPortalRoutes）里有 %d 条", ciPortal, len(ciPortalRoutes))
	}
	if kernelStatus != len(kernelStatusRoutes) {
		t.Errorf("路由表里拆分以后新加的管理接口有 %d 条，名单（kernelStatusRoutes）里有 %d 条", kernelStatus, len(kernelStatusRoutes))
	}
	mirrored := make([]*route, 0, len(table)-goOnly-protocol11-protocol12-ciPortal-serviceOnly-kernelStatus)
	for _, rt := range table {
		if !isGoOnlyRoute(rt) && !isWorkerOnlyRoute(rt) && !isCIPortalRoute(rt) && !isServiceOnlyRoute(rt) && !isKernelStatusRoute(rt) {
			mirrored = append(mirrored, rt)
		}
	}
	table = mirrored
	newQuery := 0 // 金样里没有的查询参数的个数（见下面 newQuery 处的核对）
	// 金样的路由里属于功能包的那一些（内核的路由表里没有这个路径）
	kernelPaths := map[string]bool{}
	for _, rt := range table {
		kernelPaths[rt.path] = true
	}
	feature := 0
	kernelWant := make([]any, 0, len(want))
	for _, item := range want {
		if kernelPaths[gStr(gOD(t, item, "routes"), "path")] {
			kernelWant = append(kernelWant, item)
		} else {
			feature++
		}
	}
	if feature != featureGoldenRoutes {
		t.Fatalf("金样里不属于内核的路由有 %d 条，应为 %d 条（CI 登记的那一些；个数变了要同步改 featureGoldenRoutes）", feature, featureGoldenRoutes)
	}
	want = kernelWant
	if len(table) != len(want) {
		t.Fatalf("与 Python 版一致的路由有 %d 条，金样里属于内核的是 %d 条", len(table), len(want))
	}
	plain, Documented := 0, 0
	for i, item := range want {
		g := gOD(t, item, fmt.Sprintf("routes[%d]", i))
		rt := table[i]
		what := fmt.Sprintf("routes[%d] %s", i, gStr(g, "path"))
		if rt.path != gStr(g, "path") {
			t.Errorf("%s：路径 Go 是 %s，金样是 %s", what, rt.path, gStr(g, "path"))
		}
		methods := gStrList(t, gList(t, g, "methods"), what+".methods")
		if !sameStrings(rt.methods, methods) {
			t.Errorf("%s：方法 %v，金样是 %v", what, rt.methods, methods)
		}
		deps := gStrList(t, gList(t, g, "dependencies"), what+".dependencies")
		if gStr(g, "kind") == "Route" {
			// Starlette 的普通 Route：接口文档三页，不解析入参
			if !rt.plain || rt.name != "" || len(deps) > 0 || len(rt.pathParams)+len(rt.queryParams)+len(rt.headerParams) > 0 || rt.body != nil {
				t.Errorf("%s：金样是普通 Route，Go 这边是 plain=%v name=%q deps=%v body=%v", what, rt.plain, rt.name, rt.deps, rt.body)
			}
			plain++
			continue
		}
		if rt.plain {
			t.Errorf("%s：金样是 APIRoute，Go 这边标成了普通 Route", what)
		}
		if rt.name != gStr(g, "name") {
			t.Errorf("%s：端点名 %q，金样是 %q", what, rt.name, gStr(g, "name"))
		}
		if rt.inSchema != (gVal(g, "include_in_schema") == true) {
			t.Errorf("%s：include_in_schema 金样是 %v，Go 这边是 %v", what, gVal(g, "include_in_schema"), rt.inSchema)
		}
		if rt.inSchema {
			Documented++
		}
		if strings.Join(rt.methods, ", ") != gStr(g, "allow") {
			t.Errorf("%s：Allow %q，金样是 %q", what, strings.Join(rt.methods, ", "), gStr(g, "allow"))
		}
		if !sameStrings(rt.deps, deps) && len(rt.deps)+len(deps) > 0 {
			t.Errorf("%s：依赖 %v，金样是 %v", what, rt.deps, deps)
		}
		assertRouteParams(t, what+".path_params", gList(t, g, "path_params"), rt.pathParams, true)
		// 金样里没有的查询参数（route.newQuery）不比：只认作业日志接口的分段参数那三个
		if rt.newQuery != 0 && (rt.name != "get_job_log" || rt.newQuery != 3) {
			t.Errorf("%s：标了 %d 个 Go 版后来加的查询参数；只认 get_job_log 的 3 个", what, rt.newQuery)
		}
		newQuery += min(rt.newQuery, len(rt.queryParams))
		assertRouteParams(t, what+".query_params", gList(t, g, "query_params"), rt.queryParams[:len(rt.queryParams)-min(rt.newQuery, len(rt.queryParams))], false)
		assertRouteParams(t, what+".header_params", gList(t, g, "header_params"), rt.headerParams, false)
		bodies := gList(t, g, "body_params")
		switch {
		case len(bodies) == 0 && rt.body == nil:
		case len(bodies) == 1 && rt.body != nil:
			b := gOD(t, bodies[0], what+".body_params[0]")
			annotation := gStr(b, "annotation")
			if !strings.Contains(annotation, "ohpcd_control.api.schemas."+rt.body.Model) {
				t.Errorf("%s：请求体模型 %s，金样是 %s", what, rt.body.Model, annotation)
			}
			optional := strings.HasSuffix(annotation, " | None")
			if optional != rt.body.Optional || optional == (gVal(b, "required") == true) {
				t.Errorf("%s：请求体可选与否金样是 %v（required=%v），Go 这边 optional=%v",
					what, optional, gVal(b, "required"), rt.body.Optional)
			}
		default:
			t.Errorf("%s：请求体参数金样有 %d 个，Go 这边是 %#v", what, len(bodies), rt.body)
		}
		if (gStr(g, "request_param") == "request") != requestRoutes[rt.path] {
			t.Errorf("%s：直接收 request 的路由只有上传产物、上传作业日志与认领三条，金样是 %v", what, gVal(g, "request_param"))
		}
	}
	if plain != 3 {
		t.Errorf("接口文档路由有 %d 条，应为 3", plain)
	}
	// 作业日志接口后加的三个查询参数（offset、limit、tail）归 CI，在 CI 的仓库里核对；内核的路由没有后加的查询参数
	if newQuery != 0 {
		t.Errorf("内核的路由里 Go 版后来加的查询参数共 %d 个，应为 0 个", newQuery)
	}
	// 不进接口文档的业务路由有两条：/internal/verifications 与 /v1/webhook-keys/{key_id}（接入层取验签密钥的内部接口）。
	// 这里数的是金样里有的那部分路由（它们进的是录下来的原文）；Go 版独有的路由另外进补充文件，见下面
	if Documented != len(want)-plain-2 {
		t.Errorf("与 Python 版一致的路由里进 openapi.json 的有 %d 条，应为 %d（除接口文档三页、/internal/verifications 与 /v1/webhook-keys/{key_id}）",
			Documented, len(want)-plain-2)
	}

	// 录下来的原文（static/openapi.json）里登记的「方法 + 路径」与路由表里进文档的那些（金样里也有的）一致。原文里还有
	// CI、AI 的路由（Python 版就有）：只比路径在内核的路由表里的那些
	raw, err := docsFS.ReadFile("static/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	openapi, err := py.DecodeJSONOrdered(raw)
	if err != nil {
		t.Fatalf("static/openapi.json 不是合法 JSON: %v", err)
	}
	var documented2 []string
	paths := gOptOD(gOD(t, openapi, "openapi"), "paths")
	if paths == nil {
		t.Fatal("static/openapi.json 里没有 paths")
	}
	servedPaths := map[string]bool{}
	for _, rt := range full {
		servedPaths[rt.path] = true
	}
	for _, p := range paths.Keys {
		if !servedPaths[p] {
			continue
		}
		for _, m := range gOD(t, paths.Vals[p], "paths."+p).Keys {
			documented2 = append(documented2, strings.ToUpper(m)+" "+p)
		}
	}
	var fromTable []string
	for _, rt := range table {
		if rt.inSchema {
			for _, m := range rt.methods {
				fromTable = append(fromTable, m+" "+rt.path)
			}
		}
	}
	sort.Strings(documented2)
	sort.Strings(fromTable)
	if !sameStrings(documented2, fromTable) {
		t.Errorf("openapi.json 里的接口与路由表不一致：\n文档 %v\n路由表 %v", documented2, fromTable)
	}

	// 合并后的文档（/openapi.json 实际给出的：录下来的原文 + 内核的补充文件 static/openapi-go.json + 功能包登记的部分，
	// 见 openapi_overlay.go）里登记的「方法 + 路径」与整张路由表里进文档的那些一致：Go 版独有的管理接口（aiPrefix 下面的）与
	// ADR-008 的门户接口进的是补充的部分；协议 1.1 / 1.2 的任务级接口与接口文档三页不进文档，也不该在这里出现。这里合并的
	// 是不登记功能包的那一份（录下来的原文 + 内核的补充文件）；原文里 CI、AI 的路由同上，只比内核的那些。
	merged := kernelDoc(t)
	mergedDoc, err := py.DecodeJSONOrdered(merged)
	if err != nil {
		t.Fatalf("合并后的接口文档不是合法 JSON: %v", err)
	}
	var fromFullTable []string
	var goOnlyOps []string       // 路由表里 Go 版独有的路由，按路由表的次序
	var ciPortalOps []string     // 路由表里 ADR-008 的门户接口，按路由表的次序（排在 Go 版独有的那些后面）
	var kernelStatusOps []string // 路由表里拆分以后新加的管理接口，按路由表的次序（排在门户接口的前面：补充文件里它先写）
	for _, rt := range full {
		if rt.inSchema {
			for _, m := range rt.methods {
				fromFullTable = append(fromFullTable, m+" "+rt.path)
			}
		}
		if isGoOnlyRoute(rt) {
			for _, m := range rt.methods {
				goOnlyOps = append(goOnlyOps, m+" "+rt.path)
			}
		}
		if isCIPortalRoute(rt) {
			for _, m := range rt.methods {
				ciPortalOps = append(ciPortalOps, m+" "+rt.path)
			}
		}
		if isKernelStatusRoute(rt) {
			for _, m := range rt.methods {
				kernelStatusOps = append(kernelStatusOps, m+" "+rt.path)
			}
		}
	}
	recorded := make(map[string]bool, len(documented2))
	for _, op := range documented2 {
		recorded[op] = true
	}
	var documented3, added []string // added：合并后比原文多出来的接口，按文档里的次序
	mergedPaths := gOptOD(gOD(t, mergedDoc, "openapi"), "paths")
	if mergedPaths == nil {
		t.Fatal("合并后的接口文档里没有 paths")
	}
	for _, p := range mergedPaths.Keys {
		if !servedPaths[p] {
			continue
		}
		for _, m := range gOD(t, mergedPaths.Vals[p], "paths."+p).Keys {
			op := strings.ToUpper(m) + " " + p
			documented3 = append(documented3, op)
			if !recorded[op] {
				added = append(added, op)
			}
		}
	}
	sort.Strings(documented3)
	sort.Strings(fromFullTable)
	if !sameStrings(documented3, fromFullTable) {
		t.Errorf("合并后的接口文档与路由表不一致：\n文档 %v\n路由表 %v", documented3, fromFullTable)
	}
	if goOnlyDocumented != goOnly {
		t.Errorf("Go 版独有的路由有 %d 条，进接口文档的有 %d 条", goOnly, goOnlyDocumented)
	}
	// 合并后比原文多出来的恰好是内核的补充部分与功能包登记的部分里的那些接口（一条不多、一条不少），次序也相同：
	// 内核的在前（按补充文件的次序：拆分以后新加的管理接口、ADR-008 的门户接口，各自按路由表的次序），功能包登记的在后
	// （AI 的路由，按路由表的次序）
	if want := slices.Concat(kernelStatusOps, ciPortalOps, goOnlyOps); !sameStrings(added, want) {
		t.Errorf("合并后的文档比原文多出来的接口，与路由表里新加的管理接口、门户接口加 Go 版独有的路由不一致：\n文档 %v\n路由表 %v %v %v",
			added, kernelStatusOps, ciPortalOps, goOnlyOps)
	}
	// 参数的名字也对着路由表核。Go 版独有的路由与门户接口没有金样可对：补充文件里写的路径参数、查询参数的名字要与
	// 路由表相同（必填与否、缺省值、上下限按处理器的实现写，这里不比）。金样里有的路由只核金样里没有的那几个
	// 查询参数（route.newQuery）有没有写进文档——原有的参数上面已经对着金样比过了。
	for _, rt := range full {
		if !rt.inSchema {
			continue
		}
		op := gOptOD(gOptOD(mergedPaths, rt.path), strings.ToLower(rt.methods[0]))
		if op == nil {
			t.Errorf("合并后的接口文档里没有 %s %s", rt.methods[0], rt.path)
			continue
		}
		var docQuery, docPath []string
		for _, level := range []*py.OD{gOptOD(mergedPaths, rt.path), op} {
			for _, item := range gList(t, level, "parameters") {
				p := gOD(t, item, rt.path+".parameters")
				switch gStr(p, "in") {
				case "path":
					docPath = append(docPath, gStr(p, "name"))
				case "query":
					docQuery = append(docQuery, gStr(p, "name"))
				}
			}
		}
		if !isGoOnlyRoute(rt) && !isCIPortalRoute(rt) && !isKernelStatusRoute(rt) {
			for _, p := range rt.queryParams[len(rt.queryParams)-min(rt.newQuery, len(rt.queryParams)):] {
				if !slices.Contains(docQuery, p.Name) {
					t.Errorf("%s：Go 版后来加的查询参数 %s 没写进接口文档（文档里是 %v）", rt.path, p.Name, docQuery)
				}
			}
			continue
		}
		var tableQuery, tablePath []string
		for _, p := range rt.queryParams {
			tableQuery = append(tableQuery, p.Name)
		}
		for _, p := range rt.pathParams {
			tablePath = append(tablePath, p.Name)
		}
		sort.Strings(docQuery)
		sort.Strings(tableQuery)
		if !sameStrings(docQuery, tableQuery) {
			t.Errorf("%s：接口文档里的查询参数是 %v，路由表里是 %v", rt.path, docQuery, tableQuery)
		}
		sort.Strings(docPath)
		sort.Strings(tablePath)
		if !sameStrings(docPath, tablePath) {
			t.Errorf("%s：接口文档里的路径参数是 %v，路由表里是 %v", rt.path, docPath, tablePath)
		}
	}
}

// assertCIPortalRoute：ADR-008 的门户接口（金样里没有）的三条规矩——鉴权依赖只有两种（要登录的那十一条是
// require_user；四条匿名只读接口没有身份依赖），路径在 /v1/ 下面而不在 aiPrefix 下面，进接口文档（补充文件）。
// 带 goOnly 标记的只有管理员或服务令牌能调（见 Server.dependency），门户用户要调的接口不能带。
func assertCIPortalRoute(t *testing.T, rt *route) {
	t.Helper()
	var wantDeps []string
	if !ciPortalPublicRoutes[rt.name] {
		wantDeps = []string{"require_user"}
	}
	if !sameStrings(rt.deps, wantDeps) {
		t.Errorf("门户接口 %s 的鉴权依赖是 %v，应为 %v", rt.path, rt.deps, wantDeps)
	}
	if !strings.HasPrefix(rt.path, "/v1/") || strings.HasPrefix(rt.path, aiPrefix) {
		t.Errorf("门户接口 %s 不在 /v1/ 下面，或者在 %s 下面", rt.path, aiPrefix)
	}
	if !rt.inSchema || rt.goOnly || rt.plain {
		t.Errorf("门户接口 %s：inSchema=%v goOnly=%v plain=%v（应为真、假、假）", rt.path, rt.inSchema, rt.goOnly, rt.plain)
	}
}

// assertKernelStatusRoute：拆分以后内核新加的、只许管理员用的接口（金样里没有，见 routes.go 的 kernelStatusRoutes）的三条
// 规矩——鉴权依赖只有 require_admin，路径在 /v1/ 下面而不在 aiPrefix 下面，进接口文档（补充文件）。
func assertKernelStatusRoute(t *testing.T, rt *route) {
	t.Helper()
	if !sameStrings(rt.deps, []string{"require_admin"}) {
		t.Errorf("拆分以后新加的管理接口 %s 的鉴权依赖是 %v，应为 [require_admin]", rt.path, rt.deps)
	}
	if !strings.HasPrefix(rt.path, "/v1/") || strings.HasPrefix(rt.path, aiPrefix) {
		t.Errorf("拆分以后新加的管理接口 %s 不在 /v1/ 下面，或者在 %s 下面", rt.path, aiPrefix)
	}
	if !rt.inSchema || rt.goOnly || rt.plain {
		t.Errorf("拆分以后新加的管理接口 %s：inSchema=%v goOnly=%v plain=%v（应为真、假、假）", rt.path, rt.inSchema, rt.goOnly, rt.plain)
	}
}

// assertProtocol11WorkerRoute：Runner 协议 1.1 的任务级接口（金样里没有）的三条规矩——鉴权依赖与 1.0 的任务级
// 写接口相同（工位令牌 + fencing token 头），路径在任务级接口的前缀下面，不进接口文档（接口文档的补充文件只写
// aiPrefix 下面的管理接口与门户接口，见 openapi_overlay.go）。
func assertProtocol11WorkerRoute(t *testing.T, rt *route) {
	t.Helper()
	if !sameStrings(rt.deps, WorkerDeps) {
		t.Errorf("协议 1.1 的任务级接口 %s 的鉴权依赖是 %v，应为 %v", rt.path, rt.deps, WorkerDeps)
	}
	if !strings.HasPrefix(rt.path, protocol11WorkerPrefix) {
		t.Errorf("协议 1.1 的任务级接口 %s 不在 %s 下面", rt.path, protocol11WorkerPrefix)
	}
	if rt.inSchema || rt.goOnly || rt.plain {
		t.Errorf("协议 1.1 的任务级接口 %s：inSchema=%v goOnly=%v plain=%v（都应为假）", rt.path, rt.inSchema, rt.goOnly, rt.plain)
	}
}

// assertServiceOnlyRoute：只认服务令牌的内部接口（金样里没有，见 routes.go 的 serviceOnlyRoutes）的三条规矩——
// 鉴权依赖只有 require_service，路径在 /v1/ 下面而不在 aiPrefix 下面，不进接口文档。
func assertServiceOnlyRoute(t *testing.T, rt *route) {
	t.Helper()
	if !sameStrings(rt.deps, []string{"require_service"}) {
		t.Errorf("只认服务令牌的内部接口 %s 的鉴权依赖是 %v，应为 [require_service]", rt.path, rt.deps)
	}
	if !strings.HasPrefix(rt.path, "/v1/") || strings.HasPrefix(rt.path, aiPrefix) {
		t.Errorf("只认服务令牌的内部接口 %s 不在 /v1/ 下面，或者在 %s 下面", rt.path, aiPrefix)
	}
	if rt.inSchema || rt.goOnly || rt.plain {
		t.Errorf("只认服务令牌的内部接口 %s：inSchema=%v goOnly=%v plain=%v（都应为假）", rt.path, rt.inSchema, rt.goOnly, rt.plain)
	}
}

// assertRouteParams：一组参数（路径 / 查询 / 请求头）与金样逐个对：名字、别名、必填与否、缺省值、约束。
// path 为真时这一组是路径参数（全是必填的 str）。
func assertRouteParams(t *testing.T, what string, want []any, got []Param, path bool) {
	t.Helper()
	if len(want) != len(got) {
		t.Errorf("%s：金样有 %d 个，Go 这边有 %d 个", what, len(want), len(got))
		return
	}
	for i, item := range want {
		w := gOD(t, item, fmt.Sprintf("%s[%d]", what, i))
		p := got[i]
		label := fmt.Sprintf("%s.%s", what, gStr(w, "name"))
		if p.Name != gStr(w, "name") || p.Alias != gStr(w, "alias") {
			t.Errorf("%s：参数名 / 别名 Go 是 %q / %q，金样是 %q / %q", label, p.Name, p.Alias, gStr(w, "name"), gStr(w, "alias"))
			continue
		}
		if p.Required != (gVal(w, "required") == true) {
			t.Errorf("%s：必填与否金样是 %v，Go 这边是 %v", label, gVal(w, "required"), p.Required)
		}
		if path && (p.Type.Kind != pydvalid.Str || p.Type.Optional) {
			t.Errorf("%s：路径参数应是必填的 str", label)
		}
		// 缺省值
		def := gOptOD(w, "default")
		switch {
		case def == nil || gStr(def, "kind") == "none":
			if p.Default != nil {
				t.Errorf("%s：缺省值金样是 None，Go 这边是 %#v", label, p.Default)
			}
		case gStr(def, "kind") == "int" || gStr(def, "kind") == "str":
			var gotText string
			switch v := p.Default.(type) {
			case json.Number:
				gotText = v.String()
			case string:
				gotText = v
			}
			if gotText != gStr(def, "value") {
				t.Errorf("%s：缺省值金样是 %s，Go 这边是 %#v", label, gStr(def, "value"), p.Default)
			}
		default:
			t.Errorf("%s：金样里的缺省值是没见过的写法 %s", label, gStr(def, "kind"))
		}
		// 约束
		for _, c := range []struct {
			key string
			v   *int64
		}{{"ge", p.Type.Ge}, {"le", p.Type.Le}} {
			wantText := ""
			if n, ok := gVal(w, c.key).(json.Number); ok {
				wantText = n.String()
			}
			gotText := ""
			if c.v != nil {
				gotText = fmt.Sprint(*c.v)
			}
			if gotText != wantText {
				t.Errorf("%s：%s 金样是 %q，Go 这边是 %q", label, c.key, wantText, gotText)
			}
		}
		for _, c := range []struct {
			key string
			v   int
		}{{"min_length", p.Type.MinLen}, {"max_length", p.Type.MaxLen}} {
			wantText := ""
			if n, ok := gVal(w, c.key).(json.Number); ok {
				wantText = n.String()
			}
			gotText := ""
			if c.v != 0 {
				gotText = fmt.Sprint(c.v)
			}
			if gotText != wantText {
				t.Errorf("%s：%s 金样是 %q，Go 这边是 %q", label, c.key, wantText, gotText)
			}
		}
	}
}

// ── 函数级的表 ───────────────────────────────────────────────────────────────

func TestGoldenRoutes_QueryParams(t *testing.T) {
	for i, item := range gList(t, routesDoc(t), "query_params") {
		row := gOD(t, item, fmt.Sprintf("query_params[%d]", i))
		what := fmt.Sprintf("query_params[%d]", i)
		got := py.ParseQSL(string(latin1Bytes(t, gStr(row, "raw"), what)))
		want := gList(t, row, "pairs")
		if len(got) != len(want) {
			t.Errorf("%s（raw=%q）：得到 %d 对，金样是 %d 对", what, gStr(row, "raw"), len(got), len(want))
			continue
		}
		for j, w := range want {
			pair := w.([]any)
			if got[j] != [2]string{pair[0].(string), pair[1].(string)} {
				t.Errorf("%s（raw=%q）：第 %d 对得到 %q，金样是 %q", what, gStr(row, "raw"), j, got[j], [2]string{pair[0].(string), pair[1].(string)})
			}
		}
	}
}

func TestGoldenRoutes_Headers(t *testing.T) {
	for i, item := range gList(t, routesDoc(t), "headers") {
		row := gOD(t, item, fmt.Sprintf("headers[%d]", i))
		what := fmt.Sprintf("headers[%d]", i)
		var raw [][2]string
		for _, h := range gList(t, row, "raw") {
			pair := h.([]any)
			// 金样里按 latin-1 摆开的字符串 → 线上的字节
			raw = append(raw, [2]string{
				string(latin1Bytes(t, pair[0].(string), what+".name")),
				string(latin1Bytes(t, pair[1].(string), what+".value"))})
		}
		h := py.NewHeaders(raw)
		wantKeys := gStrList(t, gList(t, row, "keys"), what+".keys")
		if keys := h.Keys(); !sameStrings(keys, wantKeys) {
			t.Errorf("%s：keys 得到 %q，金样是 %q", what, keys, wantKeys)
		}
		get := gOptOD(row, "get")
		for _, name := range get.Keys {
			got, _ := h.Get(name)
			switch want := get.Vals[name].(type) {
			case string:
				if got != want {
					t.Errorf("%s：get(%q) 得到 %q，金样是 %q", what, name, got, want)
				}
			case nil:
				if got != "" {
					t.Errorf("%s：get(%q) 得到 %q，金样是没有", what, name, got)
				}
			default:
				t.Errorf("%s：get(%q) 的金样不是字符串：%#v", what, name, get.Vals[name])
			}
		}
		getlist := gOptOD(row, "getlist")
		for _, name := range getlist.Keys {
			want := gStrList(t, getlist.Vals[name].([]any), what+".getlist")
			if got := h.GetList(name); !sameStrings(got, want) {
				t.Errorf("%s：getlist(%q) 得到 %q，金样是 %q", what, name, got, want)
			}
		}
		contains := gOptOD(row, "contains")
		for _, name := range contains.Keys {
			if got := h.Has(name); got != (contains.Vals[name] == true) {
				t.Errorf("%s：contains(%q) 得到 %v，金样是 %v", what, name, got, contains.Vals[name])
			}
		}
	}
}

func TestGoldenRoutes_UTF8Replace(t *testing.T) {
	for i, item := range gList(t, routesDoc(t), "utf8_replace") {
		row := gOD(t, item, fmt.Sprintf("utf8_replace[%d]", i))
		what := "utf8_replace " + gStr(row, "raw_hex")
		raw, err := hex.DecodeString(gStr(row, "raw_hex"))
		if err != nil {
			t.Fatalf("%s：%v", what, err)
		}
		got := py.Runes(py.UTF8Replace(raw))
		want := gList(t, row, "text")
		if len(got) != len(want) {
			t.Errorf("%s：得到 %d 个字符，金样是 %d 个", what, len(got), len(want))
			continue
		}
		for j, w := range want {
			if n, ok := w.(json.Number); !ok || n.String() != fmt.Sprint(int64(got[j])) {
				t.Errorf("%s：第 %d 个字符得到 U+%04X，金样是 %v", what, j, got[j], w)
			}
		}
	}
}

func TestGoldenRoutes_Fencing(t *testing.T) {
	for i, item := range gList(t, routesDoc(t), "fencing") {
		row := gOD(t, item, fmt.Sprintf("fencing[%d]", i))
		what := fmt.Sprintf("fencing[%d]", i)
		value, present := gVal(row, "value").(string)
		res := gOptOD(row, "result")
		n, err := fencingToken(value, present)
		if e := gOptOD(res, "error"); e != nil {
			var de *domain.Error
			if !errors.As(err, &de) {
				t.Errorf("%s：想要业务错误，得到 %v", what, err)
				continue
			}
			if de.Code != gStr(e, "code") || int64(de.Status) != bigOf(t, e, "http_status").Int64() || de.Message != gStr(e, "message") {
				t.Errorf("%s：得到 %d %s %q，金样是 %s %s %q", what, de.Status, de.Code, de.Message,
					gStr(e, "http_status"), gStr(e, "code"), gStr(e, "message"))
			}
			continue
		}
		if err != nil {
			t.Errorf("%s：%v", what, err)
			continue
		}
		if n.Cmp(bigOf(t, res, "ok")) != 0 {
			t.Errorf("%s：得到 %s，金样是 %s", what, n.String(), gStr(res, "ok"))
		}
	}
}

// ── 请求回放 ─────────────────────────────────────────────────────────────────

// replayDiff：一行应答与金样的差别（状态、Content-Type、正文、Allow、Location）；没有差别时是空的。
func replayDiff(t *testing.T, rec *httptest.ResponseRecorder, want *py.OD) []string {
	t.Helper()
	var diffs []string
	if rec.Code != gInt(t, want, "status") {
		diffs = append(diffs, fmt.Sprintf("状态 %d，金样是 %d", rec.Code, gInt(t, want, "status")))
	}
	if ct := rec.Header().Get("Content-Type"); ct != gStr(want, "content_type") {
		diffs = append(diffs, fmt.Sprintf("Content-Type %q，金样是 %q", ct, gStr(want, "content_type")))
	}
	if body := rec.Body.String(); body != gStr(want, "body") {
		diffs = append(diffs, fmt.Sprintf("正文 %s，金样是 %s", goldenShort(body), goldenShort(gStr(want, "body"))))
	}
	if allow, ok := gVal(want, "allow").(string); ok {
		if got := rec.Header().Get("Allow"); got != allow {
			diffs = append(diffs, fmt.Sprintf("Allow %q，金样是 %q", got, allow))
		}
	}
	// 307 的 Location：Go 版只有路径与查询串（相对地址，不回显 Host 头），金样里前面还带着 scheme://主机。
	// 路径与查询串要一致，而且 Go 版的 Location 里不许出现协议或主机。
	wantLoc, hasLoc := gVal(want, "location").(string)
	if hasLoc {
		wantLoc = replayWantLocation(wantLoc)
	}
	if got := rec.Header().Get("Location"); hasLoc && got != wantLoc || !hasLoc && got != "" {
		diffs = append(diffs, fmt.Sprintf("Location %q，金样是 %q", got, wantLoc))
	} else if hasLoc && got != "" {
		if u, err := url.Parse(got); err != nil || u.IsAbs() || u.Host != "" {
			diffs = append(diffs, fmt.Sprintf("Location %q 不是不带主机的相对地址", got))
		}
	}
	return diffs
}

// replayWantLocation：金样里的 Location（scheme://主机 + 路径 + 查询串）→ Go 版应有的 Location
// （只有路径与查询串）。解析不了的金样值原样比，让差别报出来。
func replayWantLocation(pyLoc string) string {
	u, err := url.Parse(pyLoc)
	if err != nil {
		return pyLoc
	}
	return u.RequestURI()
}

// replayCountingBody：数服务端从请求体里读了多少字节的读法（套在请求体外）。
type replayCountingBody struct {
	io.ReadCloser
	n int
}

func (b *replayCountingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n += n
	return n, err
}

// replayBodyBeforeAuth：回放里有意与金样不同的一类行——「没带身份、请求体又读不懂」（显式清单，按端点函数名）。
//
// 身份依赖先于读请求体（见 server.go 文件头）：这类请求金样里是请求体的错
// （400「There was an error parsing the body」或 422 json_invalid），Go 版回的是身份的错（401）。清单里是
// 端点函数名 → 这条路由上这类行应有的错误码；每个端点在金样里恰好 5 行（录制时对每条带请求体的路由发了 5 种读不懂的
// 请求体）。回放到与金样岔开的行，只有同时满足下面每一条才算这一类（replayIntentionalBodyError），否则照旧算失败：
//   - 端点函数名在清单里，这一行算它 5 行里的一行（多出来的行算失败）；
//   - 请求没带 Authorization 头；
//   - 金样的应答正是「请求体读不懂」那一种（400「There was an error parsing the body」，或 422「<位置>: JSON decode error」）；
//   - Go 版的应答与「同一条请求、去掉请求体」的应答逐字相同，是 401，错误码与清单里记的一样；并且服务端从请求体里
//     读取的字节数是 0；
//   - 同一条请求带上有效的身份之后，应答与金样逐字相同（身份通过之后，请求体的错照旧）。
//
// 金样以后给某条路由多加了这类行、或者路由表里加了带请求体的路由，这里对不上就会报出来——那时按实际情况改清单，
// 不要放宽核对。
var replayBodyBeforeAuth = map[string]string{
	"add_group_repository":   domain.CodeAuthRequired,
	"ask_approval":           domain.CodeAuthRequired,
	"cancel_task":            domain.CodeAuthRequired,
	"claim":                  domain.CodeAuthRequired,
	"create_access_request":  domain.CodeAuthRequired,
	"create_join_ticket":     domain.CodeAuthRequired,
	"create_webhook_key":     domain.CodeAuthRequired,
	"create_worker_group":    domain.CodeAuthRequired,
	"decide":                 domain.CodeAuthRequired,
	"decide_access_request":  domain.CodeAuthRequired,
	"heartbeat":              domain.CodeAuthRequired,
	"move_worker":            domain.CodeAuthRequired,
	"put_repo_secret":        domain.CodeAuthRequired,
	"put_repo_variable":      domain.CodeAuthRequired,
	"renew_repo_access":      domain.CodeAuthRequired,
	"report":                 domain.CodeAuthRequired,
	"report_failure":         domain.CodeAuthRequired,
	"report_result":          domain.CodeAuthRequired,
	"revoke_worker":          domain.CodeAuthRequired,
	"set_group_repositories": domain.CodeAuthRequired,
	"submit_task":            domain.CodeAuthRequired,
	"update_repo_access":     domain.CodeAuthRequired,
	"update_worker_group":    domain.CodeAuthRequired,
	"upsert_repository":      domain.CodeAuthRequired,
	// 内部校验上报的身份是内部令牌：没带的时候错误码是 auth_invalid_token
	"verification": CodeAuthInvalidToken,
}

// replayRowsPerBodyRoute：清单里每个端点在金样里应有的行数。
const replayRowsPerBodyRoute = 5

// replayRouteOf：这一行请求对上路由表里的哪一条路由（按方法与路径，同 serve 的匹配）。
func replayRouteOf(row *py.OD) *route {
	path := py.UnquotePath(strings.SplitN(gStr(row, "path"), "?", 2)[0])
	for _, rt := range kernelRoutes() {
		if _, ok := rt.match(path); ok && rt.allows(gStr(row, "method")) {
			return rt
		}
	}
	return nil
}

// featureGoldenRoutes：路由金样里不属于内核的路由的条数——Python 版就有、现在由 CI、AI 功能包登记的那一些（CI 30 条、
// AI 1 条）。CI、AI 的仓库各按它登记的路由逐条比对；个数变了（功能包加了 Python 版就有的路由的行）要同步改这里。
const featureGoldenRoutes = 31

// kernelServes：金样的这一行在不在内核的回放范围。按金样自己记的路由表认（只看路径，不看方法——方法不对的行回 405，
// 路径归谁与它无关）：这一行的路径匹配的路由里有内核的，就在范围内；匹配上的全是功能包的路由，就不在范围内；
// 哪一条路由都不匹配的（不认识的路径、带点段的路径 → 404 的行）在范围内。
// 带尾斜杠的路径（Python 版回 307 的行）按去掉尾斜杠之后的路径再认一次：它属于哪一条路由，去掉尾斜杠才看得出。
func kernelServes(t *testing.T, row *py.OD) bool {
	t.Helper()
	path := py.UnquotePath(strings.SplitN(gStr(row, "path"), "?", 2)[0])
	if path != "/" && strings.HasSuffix(path, "/") {
		path = strings.TrimSuffix(path, "/")
	}
	return kernelServesPath(t, path)
}

// kernelServesPath：kernelServes 的判定本身，对一个具体的路径做。路由表只算一次（回放一行一行地调用它）。
func kernelServesPath(t *testing.T, path string) bool {
	t.Helper()
	ownershipOnce.Do(func() {
		for _, rt := range kernelRoutes() {
			ownershipKernel[rt.path] = true
		}
		for _, item := range gList(t, routesDoc(t), "routes") {
			ownershipGolden = append(ownershipGolden, gStr(gOD(t, item, "routes"), "path"))
		}
	})
	kernelMatched, foreignMatched := false, false
	for _, pattern := range ownershipGolden {
		if !routePatternMatches(pattern, path) {
			continue
		}
		if ownershipKernel[pattern] {
			kernelMatched = true
		} else {
			foreignMatched = true
		}
	}
	return kernelMatched || !foreignMatched
}

// ownershipOnce / ownershipKernel / ownershipGolden：kernelServesPath 用的两张表（内核路由表的路径、金样的路由模板），整个
// 测试进程里只算一次。
var (
	ownershipOnce   sync.Once
	ownershipKernel = map[string]bool{}
	ownershipGolden []string
)

// routePatternMatches：路由的路径写法（{参数} 各匹配一段不含斜杠的路径）匹配不匹配一个具体的路径。
func routePatternMatches(pattern, path string) bool {
	parts := strings.Split(pattern, "{")
	var b strings.Builder
	b.WriteString("^")
	b.WriteString(regexp.QuoteMeta(parts[0]))
	for _, p := range parts[1:] {
		end := strings.Index(p, "}")
		if end < 0 {
			return false
		}
		b.WriteString("[^/]+")
		b.WriteString(regexp.QuoteMeta(p[end+1:]))
	}
	b.WriteString("$")
	ok, err := regexp.MatchString(b.String(), path)
	return err == nil && ok
}

// replayHasAuthorization：请求带没带 Authorization 头。
func replayHasAuthorization(row *py.OD) bool {
	items, _ := gVal(row, "headers").([]any)
	for _, item := range items {
		pair, ok := item.([]any)
		if ok && len(pair) == 2 {
			if name, ok := pair[0].(string); ok && strings.EqualFold(name, "authorization") {
				return true
			}
		}
	}
	return false
}

// replayIsJSONDecodeError：422 的正文是不是「请求体不是合法 JSON」那一种应答。信封里只带第一条问题的位置与文案
// （见 ValidationMessage）：位置是正文里的偏移，文案是「JSON decode error」。
func replayIsJSONDecodeError(t *testing.T, body string) bool {
	t.Helper()
	decoded, err := py.DecodeJSONOrdered([]byte(body))
	if err != nil {
		return false
	}
	e, ok := gVal(gOD(t, decoded, "body"), "error").(*py.OD)
	if !ok || e == nil || gStr(e, "code") != "validation_error" {
		return false
	}
	return replayJSONDecodeMessage.MatchString(gStr(e, "message"))
}

var replayJSONDecodeMessage = regexp.MustCompile(`^[0-9]+: JSON decode error$`)

// replayErrorCode：应答正文里信封的错误码（不是失败信封时返回空串）。
func replayErrorCode(t *testing.T, body string) string {
	t.Helper()
	decoded, err := py.DecodeJSONOrdered([]byte(body))
	if err != nil {
		return ""
	}
	if e, ok := gVal(gOD(t, decoded, "body"), "error").(*py.OD); ok && e != nil {
		return gStr(e, "code")
	}
	return ""
}

// replayIntentionalBodyError：与金样岔开的这一行是不是 replayBodyBeforeAuth 里的那一类（逐条核对见那里的说明）。
// 是 → true；不是 → false，并说明是哪一条核对不过。read 是这一行回放时服务端从请求体里读取的字节数。
func replayIntentionalBodyError(t *testing.T, srv *Server, row, want *py.OD, tokens *py.OD, rec *httptest.ResponseRecorder, read int) (bool, string) {
	t.Helper()
	route := replayRouteOf(row)
	if route == nil {
		return false, "没有对上路由表里的路由"
	}
	code, listed := replayBodyBeforeAuth[route.name]
	if !listed {
		return false, "端点 " + route.name + " 不在有意变化的清单里"
	}
	if replayHasAuthorization(row) {
		return false, "请求带了 Authorization 头"
	}
	switch gInt(t, want, "status") {
	case http.StatusBadRequest:
		if gStr(want, "body") != `{"detail":"There was an error parsing the body"}` {
			return false, "金样的 400 不是「请求体读不懂」的那一种"
		}
	case http.StatusUnprocessableEntity:
		if !replayIsJSONDecodeError(t, gStr(want, "body")) {
			return false, "金样的 422 不是「请求体不是合法 JSON」的那一种"
		}
	default:
		return false, "金样的状态不是 400 / 422"
	}
	if rec.Code != http.StatusUnauthorized {
		return false, "Go 版回的不是 401"
	}
	if got := replayErrorCode(t, rec.Body.String()); got != code {
		return false, "Go 版的错误码是 " + got + "，清单里记的是 " + code
	}
	// 服务端没有读请求体
	if read != 0 {
		return false, "服务端从请求体里读了字节"
	}
	// 同一条请求去掉请求体：应答逐字相同（身份不通过时请求体不影响应答）
	bare := replayRequest(t, row)
	bare.Body = http.NoBody
	bare.ContentLength = 0
	ref := httptest.NewRecorder()
	srv.ServeHTTP(ref, bare)
	if ref.Code != rec.Code || ref.Body.String() != rec.Body.String() || ref.Header().Get("Content-Type") != rec.Header().Get("Content-Type") {
		return false, "带着读不懂的请求体与不带请求体的应答不一样"
	}
	// 带上有效的身份：应答与金样逐字相同
	identified := replayRequest(t, row)
	identified.Header.Set("authorization", replayIdentityFor(route, tokens))
	withIdentity := httptest.NewRecorder()
	srv.ServeHTTP(withIdentity, identified)
	if diffs := replayDiff(t, withIdentity, want); len(diffs) > 0 {
		return false, "带上有效身份之后与金样不同：" + strings.Join(diffs, "；")
	}
	return true, ""
}

// replayPathIDRows：金样（不连库的行）里「路径里的编号不是 UUID 写法 → Go 版回 404」的行，按端点函数名计的行数
// （显式清单，同 replayBodyBeforeAuth 的做法）。金样以后多加了这类行、或者路由表里加了带编号参数的用户接口，
// 这里对不上就会报出来——那时按实际情况改清单，不要放宽核对。
var replayPathIDRows = map[string]int{}

// replayPathIDNotUUID：这一行的路径里应当是 UUID 写法的编号参数有没有不是 UUID 的（按路由表里的路由与百分号解码一次
// 之后的路径判断，同 pathIDNotUUID）。有 → 那条路由与第一个这样的参数名。工位路由与 pathIDExempt 里的路由恒为否。
func replayPathIDNotUUID(row *py.OD) (*route, string, bool) {
	route := replayRouteOf(row)
	if route == nil {
		return nil, "", false
	}
	path := py.UnquotePath(strings.SplitN(gStr(row, "path"), "?", 2)[0])
	args, _ := route.match(path)
	if !pathIDNotUUID(route, args) {
		return nil, "", false
	}
	for i, p := range route.pathParams {
		if i < len(args) && strings.HasSuffix(p.Name, "_id") {
			if _, err := control.ParseUUID(args[i]); err != nil {
				return route, p.Name, true
			}
		}
	}
	return route, "", true
}

// replayPathIDNotFoundBody：路径里的编号不是 UUID 写法时 Go 版固定回的应答正文（与 pathIDNotFoundText 同一处来）。
func replayPathIDNotFoundBody(t *testing.T) string {
	t.Helper()
	envelope, err := ErrorEnvelope(domain.NotFound(pathIDNotFoundText))
	if err != nil {
		t.Fatalf("生成「编号不是 UUID」的应答出错：%v", err)
	}
	text, err := py.Dumps(envelope.Body)
	if err != nil {
		t.Fatalf("序列化「编号不是 UUID」的应答出错：%v", err)
	}
	return text
}

// replayIntentionalPathID：与金样岔开的这一行是不是「路径里的编号不是 UUID 写法 → 404」那一类（见 server.go 的
// pathIDNotUUID）。是 → true；不是 → false，并说明是哪一条核对不过。
//
// 金样里这些行的应答各不相同：录制时这些编号一直带到端点，端点回的是它自己的应答——不连库就能回的那一种是 422
// （「<参数名> 必须是 UUID」，或者端点里另一条与编号无关、也不用查库的校验），要连库的那几种是业务上的 404 / 500。
// Go 版一律在进端点之前回 404。逐条核对：
//   - 这一行对上路由表里的用户接口，路径里的编号参数确实有不是 UUID 写法的（replayPathIDNotUUID）；
//   - 金样的状态是 404 / 422 / 500（身份与方法那两步的应答不变：401 / 403 / 405 的行不许出现在这里）；
//   - 金样是 422 时，它只能是下面两种之一：端点对编号写法的应答（validation_error，「<参数名> 必须是 UUID」，run 编号
//     的还带着原样）；或者把编号换成合法的 UUID 之后同一条请求的应答与金样逐字相同（说明这个 422 来自端点里另一条
//     不查库的校验）。请求体、查询参数在管线里校验不过的 422 应答不变，不该岔开——换不换编号它们都在管线里回，
//     走不到这里；
//   - Go 版的应答逐字是固定的那一个 404 信封。
func replayIntentionalPathID(t *testing.T, srv *Server, row, want *py.OD, rec *httptest.ResponseRecorder) (bool, string) {
	t.Helper()
	_, name, bad := replayPathIDNotUUID(row)
	if !bad {
		return false, "路径里的编号都是 UUID 写法，或这条路由不做这项检查"
	}
	switch gInt(t, want, "status") {
	case http.StatusNotFound, http.StatusUnprocessableEntity, http.StatusInternalServerError:
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusMethodNotAllowed:
		return false, "金样是身份或方法不对的应答，这一行的应答不该变"
	default:
		return false, "金样的状态不是 404 / 422 / 500"
	}
	if gInt(t, want, "status") == http.StatusUnprocessableEntity && !replayIsUUIDArgError(t, gStr(want, "body"), name) {
		if ref := replayWithUUIDPath(t, srv, row); ref == nil || len(replayDiff(t, ref, want)) > 0 {
			return false, "金样的 422 既不是端点对「编号必须是 UUID」的应答，也不是换成合法编号后原样不变的应答"
		}
	}
	if rec.Code != http.StatusNotFound {
		return false, "Go 版回的不是 404"
	}
	if body := rec.Body.String(); body != replayPathIDNotFoundBody(t) {
		return false, "Go 版的 404 不是固定的那一个信封"
	}
	return true, ""
}

// replayValidUUID：replayWithUUIDPath 换上去的编号——全零不代表任何真实对象，只是写法合法。
const replayValidUUID = "00000000-0000-4000-8000-000000000000"

// replayWithUUIDPath：把这一行路径里不是 UUID 写法的编号参数换成合法的 UUID（其余原样）再回放一次。路径按百分号
// 解码一次之后的段数与路由模板不一样时（参数值里带着解码出来的斜杠）没法逐段对应，返回 nil。
func replayWithUUIDPath(t *testing.T, srv *Server, row *py.OD) *httptest.ResponseRecorder {
	t.Helper()
	route := replayRouteOf(row)
	if route == nil {
		return nil
	}
	target := gStr(row, "path")
	rawPath, _, _ := strings.Cut(target, "?")
	segs := strings.Split(py.UnquotePath(rawPath), "/")
	tplSegs := strings.Split(route.path, "/")
	if len(segs) != len(tplSegs) {
		return nil
	}
	changed := false
	for i, ts := range tplSegs {
		if len(ts) < 3 || ts[0] != '{' || !strings.HasSuffix(ts, "_id}") {
			continue
		}
		if _, err := control.ParseUUID(segs[i]); err != nil {
			segs[i] = replayValidUUID
			changed = true
		}
	}
	if !changed {
		return nil
	}
	req := replayRequest(t, row)
	newPath := strings.Join(segs, "/")
	req.URL.Path = newPath
	req.RequestURI = newPath
	if req.URL.RawQuery != "" {
		req.RequestURI += "?" + req.URL.RawQuery
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

// replayIntentionalDotSegment：与金样岔开的这一行是不是「路径里有 `.` / `..` 段或反斜杠 → 404」那一类（见 server.go 的
// dotSegmentOrBackslash）。是 → true；不是 → false，并说明是哪一条核对不过。
//
// 这一类排在路由匹配之前，所以金样是什么都有可能（带点段的路径在金样里有的对上了路由、回身份的错，有的被 307 到别的
// 地址去）。核对：路径（原始的或百分号解码一次之后的）确实有点段或反斜杠；Go 版回的是对不上路由时的那一个 404，
// 没有跳转。
func replayIntentionalDotSegment(t *testing.T, row, want *py.OD, rec *httptest.ResponseRecorder) (bool, string) {
	t.Helper()
	rawPath, _, _ := strings.Cut(gStr(row, "path"), "?")
	if !dotSegmentOrBackslash(rawPath) && !dotSegmentOrBackslash(py.UnquotePath(rawPath)) {
		return false, "路径里没有点段，也没有反斜杠"
	}
	_ = want
	if rec.Code != http.StatusNotFound {
		return false, "Go 版回的不是 404"
	}
	if body := rec.Body.String(); body != `{"detail":"Not Found"}` {
		return false, "Go 版的 404 不是对不上路由时的那一个应答"
	}
	if rec.Header().Get("Location") != "" {
		return false, "Go 版跳转了"
	}
	return true, ""
}

// replayIsUUIDArgError：信封正文是不是端点对「路径编号不是 UUID 写法」的 422（repos / runs 两个包的 uuidArg 那两种文案）。
func replayIsUUIDArgError(t *testing.T, body, name string) bool {
	t.Helper()
	decoded, err := py.DecodeJSONOrdered([]byte(body))
	if err != nil {
		return false
	}
	e, ok := gVal(gOD(t, decoded, "body"), "error").(*py.OD)
	if !ok || e == nil || gStr(e, "code") != domain.CodeValidation {
		return false
	}
	msg := gStr(e, "message")
	return msg == name+" 必须是 UUID" || strings.HasPrefix(msg, name+" 必须是 UUID: ")
}

// replayIdentityFor：这条路由能通过身份依赖的请求头（取金样 tokens 里录的那个；工位路由用回放夹具的固定工位）。
func replayIdentityFor(rt *route, tokens *py.OD) string {
	has := func(name string) bool {
		for _, dep := range rt.deps {
			if dep == name {
				return true
			}
		}
		return false
	}
	switch {
	case has("require_worker"):
		return fixtureWorkerBearer
	case has("require_approver"):
		return gStr(tokens, "approver")
	case has("_internal"):
		return gStr(tokens, "internal")
	}
	return gStr(tokens, "admin")
}

func TestGoldenRoutes_Replay(t *testing.T) {
	doc := routesDoc(t)
	tokens := gOptOD(doc, "tokens")
	srv := replayServer(routesFixtureAuth(t, doc))
	rows := gList(t, doc, "rows")
	dbRows := gInt(t, gOptOD(doc, "counts"), "db_rows")
	replayed, skipped, failed, featureRows := 0, 0, 0, 0
	intentional, intentionalID, intentionalDot, intentionalMerged := 0, 0, 0, 0
	intentionalRows := map[string]int{}
	intentionalIDRows := map[string]int{}
	for _, item := range rows {
		row := gOD(t, item, "rows")
		name := gStr(row, "case")
		if needsDB(name) {
			skipped++
			continue
		}
		// CI、AI 的路由随功能包走：这些行不在内核的回放范围内
		if !kernelServes(t, row) {
			featureRows++
			continue
		}
		req := replayRequest(t, row)
		counting := &replayCountingBody{ReadCloser: req.Body}
		req.Body = counting
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		replayed++
		want := gOptOD(row, "http")
		diffs := replayDiff(t, rec, want)
		if len(diffs) > 0 {
			// 与金样岔开：只有「有意变化」清单里的那一类行可以不算错——逐条核对（见 replayBodyBeforeAuth）
			ok, why := replayIntentionalBodyError(t, srv, row, want, tokens, rec, counting.n)
			if ok {
				intentional++
				if rt := replayRouteOf(row); rt != nil {
					intentionalRows[rt.name]++
				}
				continue
			}
			// 第二类有意变化：路径里有点段或反斜杠 → 404（见 replayIntentionalDotSegment）
			okDot, whyDot := replayIntentionalDotSegment(t, row, want, rec)
			if okDot {
				intentionalDot++
				continue
			}
			// 第三类有意变化：路径里的编号不是 UUID 写法 → 404（见 replayIntentionalPathID）
			okID, whyID := replayIntentionalPathID(t, srv, row, want, rec)
			if okID {
				intentionalID++
				if rt := replayRouteOf(row); rt != nil {
					intentionalIDRows[rt.name]++
				}
				continue
			}
			// 第四类有意变化：GET /openapi.json 的正文是合并后的文档——录下来的原文加上 Go 版的补充文件
			// （见 replayIntentionalMergedOpenAPI）
			okMerged, whyMerged := replayIntentionalMergedOpenAPI(t, row, want, rec)
			if okMerged {
				intentionalMerged++
				continue
			}
			diffs = append(diffs, "不属于有意变化的行："+why+"；"+whyDot+"；"+whyID+"；"+whyMerged)
		}
		for _, d := range diffs {
			failed++
			if failed > 40 {
				t.Fatalf("岔开的行已经超过 40 条，先停在这里")
			}
			t.Errorf("%s %s %s：%s", name, gStr(row, "method"), gStr(row, "path"), d)
		}
	}
	if replayed != len(rows)-dbRows-featureRows || skipped != dbRows {
		t.Errorf("回放了 %d 行、跳过 %d 行、功能包的 %d 行不在范围内；金样共 %d 行、连库 %d 行", replayed, skipped, featureRows, len(rows), dbRows)
	}
	if featureRows != replayFeatureRows {
		t.Errorf("功能包路由的行有 %d 行，应为 %d 行（CI、AI 的路由在各自的仓库里回放）", featureRows, replayFeatureRows)
	}
	// 有意变化的行数钉住：清单里每个端点恰好 replayRowsPerBodyRoute 行，别的端点一行也没有
	for name := range replayBodyBeforeAuth {
		if intentionalRows[name] != replayRowsPerBodyRoute {
			t.Errorf("端点 %s「没带身份、请求体读不懂」的行有 %d 行，清单里记的是 %d 行", name, intentionalRows[name], replayRowsPerBodyRoute)
		}
	}
	for name := range intentionalRows {
		if _, listed := replayBodyBeforeAuth[name]; !listed {
			t.Errorf("端点 %s 不在有意变化的清单里，却有 %d 行被当成有意变化", name, intentionalRows[name])
		}
	}
	if want := len(replayBodyBeforeAuth) * replayRowsPerBodyRoute; intentional != want {
		t.Errorf("有意变化的行共 %d 行，应为 %d 行", intentional, want)
	}
	// 第二类的行数同样钉住（replayPathIDRows：端点 → 行数）
	for name, want := range replayPathIDRows {
		if intentionalIDRows[name] != want {
			t.Errorf("端点 %s「路径里的编号不是 UUID 写法」的行有 %d 行，清单里记的是 %d 行", name, intentionalIDRows[name], want)
		}
	}
	for name := range intentionalIDRows {
		if _, listed := replayPathIDRows[name]; !listed {
			t.Errorf("端点 %s 不在「编号不是 UUID」的清单里，却有 %d 行被当成有意变化", name, intentionalIDRows[name])
		}
	}
	if want := replayPathIDRowCount(); intentionalID != want {
		t.Errorf("「路径里的编号不是 UUID 写法」的行共 %d 行，应为 %d 行", intentionalID, want)
	}
	if intentionalDot != replayDotSegmentRows {
		t.Errorf("「路径里有点段或反斜杠」的行有 %d 行，清单里记的是 %d 行", intentionalDot, replayDotSegmentRows)
	}
	// 第四类的行数同样钉住（replayMergedOpenAPIRows）
	if intentionalMerged != replayMergedOpenAPIRows {
		t.Errorf("「接口文档的正文是合并后的文档」的行有 %d 行，应为 %d 行", intentionalMerged, replayMergedOpenAPIRows)
	}
	if failed == 0 {
		t.Logf("回放 %d 行：与金样相同 %d 行；有意变化（没带身份、请求体读不懂 → 回身份的错）%d 行；"+
			"有意变化（路径里有点段或反斜杠 → 404）%d 行；有意变化（路径里的编号不是 UUID 写法 → 404）%d 行；"+
			"有意变化（接口文档的正文是合并后的文档）%d 行；另有 %d 行连库的不在这里回放",
			replayed, replayed-intentional-intentionalDot-intentionalID-intentionalMerged, intentional, intentionalDot,
			intentionalID, intentionalMerged, skipped)
	}
}

// replayFeatureRows：金样（不连库的行）里路径属于功能包路由的行数——不在内核的回放范围内，个数钉住。
const replayFeatureRows = 704

// replayDotSegmentRows：金样（不连库的行）里路径带点段或反斜杠的行数（显式清单，同 replayBodyBeforeAuth 的做法）。
// 金样以后多加了这类行，这里对不上就会报出来——那时按实际情况改数字，不要放宽核对。
const replayDotSegmentRows = 1

// replayMergedOpenAPIRows：金样（不连库的行）里 GET /openapi.json 的行数。Go 版这一页给的是合并后的文档（录下来的
// 原文 + Go 版补充文件，见 openapi_overlay.go），正文与金样不同，其余（状态、Content-Type）相同。
const replayMergedOpenAPIRows = 1

// replayIntentionalMergedOpenAPI：与金样岔开的这一行是不是「GET /openapi.json 的正文是合并后的文档」那一类。
// 是 → true；不是 → false，并说明是哪一条核对不过。
//
// 核对：这一行请求的是 GET /openapi.json；只把正文换成 Go 版给的，再与金样比一遍——状态、Content-Type、Allow、
// Location 都要相同；Go 版给的正文是合并函数的输出，金样的正文是 Python 版给出的整份文档，录下来的原文的各项都要在
// 里面（见 goldenCoversRecorded）。
func replayIntentionalMergedOpenAPI(t *testing.T, row, want *py.OD, rec *httptest.ResponseRecorder) (bool, string) {
	t.Helper()
	rawPath, _, _ := strings.Cut(gStr(row, "path"), "?")
	if gStr(row, "method") != http.MethodGet || py.UnquotePath(rawPath) != "/openapi.json" {
		return false, "不是 GET /openapi.json"
	}
	body := rec.Body.String()
	if body == gStr(want, "body") {
		return false, "正文与金样相同"
	}
	withBody := py.NewOD()
	for _, key := range want.Keys {
		withBody.Set(key, want.Vals[key])
	}
	withBody.Set("body", body)
	if diffs := replayDiff(t, rec, withBody); len(diffs) > 0 {
		return false, "除正文外与金样不同：" + strings.Join(diffs, "；")
	}
	// 回放用的服务器不登记功能包：正文是录下来的原文与内核的补充文件并成的那一份（CI、AI 登记的部分在发行入口的仓库里核对）
	if body != string(kernelDoc(t)) {
		return false, "Go 版给的正文不是合并后的文档"
	}
	// 金样的正文是 Python 版给出的整份文档，里面还有功能包的接口：录下来的原文（里面不放功能包的条目）的每一项都要在
	// 金样里，内容相同（见 goldenCoversRecorded）
	if why := goldenCoversRecorded(t, gStr(want, "body")); why != "" {
		return false, why
	}
	return true, ""
}

// goldenCoversRecorded：录下来的原文（static/openapi.json）的各项是不是都在金样记下的接口文档里、内容相同。相同时返回
// 空串；不同时说明是哪一项。金样里多出来的路径与数据结构是功能包的接口和 Go 版补充的，不在这里比。
func goldenCoversRecorded(t *testing.T, body string) string {
	t.Helper()
	recorded, err := docsFS.ReadFile("static/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden, base map[string]any
	if err := json.Unmarshal([]byte(body), &golden); err != nil {
		return "金样的正文不是 JSON"
	}
	if err := json.Unmarshal(recorded, &base); err != nil {
		t.Fatalf("static/openapi.json 不是合法 JSON: %v", err)
	}
	for key, value := range base {
		if key == "paths" || key == "components" {
			continue
		}
		if !reflect.DeepEqual(golden[key], value) {
			return "金样的正文里顶层「" + key + "」与录下来的原文不同"
		}
	}
	goldenPaths, _ := golden["paths"].(map[string]any)
	for path, item := range base["paths"].(map[string]any) {
		if !reflect.DeepEqual(goldenPaths[path], item) {
			return "金样的正文里路径 " + path + " 与录下来的原文不同"
		}
	}
	schemas := func(doc map[string]any) map[string]any {
		components, _ := doc["components"].(map[string]any)
		out, _ := components["schemas"].(map[string]any)
		return out
	}
	goldenSchemas, baseSchemas := schemas(golden), schemas(base)
	for name, schema := range baseSchemas {
		if !reflect.DeepEqual(goldenSchemas[name], schema) {
			return "金样的正文里数据结构 " + name + " 与录下来的原文不同"
		}
	}
	return ""
}

// replayPathIDRowCount：replayPathIDRows 里各行数之和。
func replayPathIDRowCount() int {
	total := 0
	for _, n := range replayPathIDRows {
		total += n
	}
	return total
}

// ── 金样之外、Go 这边自己钉的几条 ───────────────────────────────────────────

// TestServer_DocsSwitch：接口文档三页登记不登记只看 DocsEnabled（进程环境变量 OHPCD_DOCS_ENABLED=1，见
// control.DocsEnabled）。缺省不登记，与环境是不是 prod 无关；
// 登记了就按录下来的原文应答（/openapi.json 给的是合并后的文档：原文 + 内核的补充文件 + 功能包登记的部分，见
// openapi_overlay.go），HEAD 不带正文。环境变量本身的取值规矩见 control 包的 TestDocsEnabled。
func TestServer_DocsSwitch(t *testing.T) {
	for _, env := range []string{"dev", "test", "prod"} {
		auth := testAuth(t, nil)
		auth.Settings.Env = env
		srv := assembledServer(t, false)
		srv.Auth = auth
		if n := len(srv.routes()); n != len(assembledRoutes())-3 {
			t.Fatalf("env=%s、没设 OHPCD_DOCS_ENABLED 时路由表有 %d 条，应为 %d（不登记接口文档三页）", env, n, len(assembledRoutes())-3)
		}
		for _, path := range []string{"/docs", "/openapi.json", "/docs/oauth2-redirect", "/docs/", "/redoc"} {
			rec := serve(srv, http.MethodGet, path, nil, nil)
			if rec.Code != http.StatusNotFound || rec.Body.String() != `{"detail":"Not Found"}` {
				t.Errorf("env=%s 的 GET %s：%d %s；要 404", env, path, rec.Code, rec.Body.String())
			}
		}
		// 登记上（装配层按环境变量设这个字段）：三页都在。两页 HTML 给录下来的原文；/openapi.json 给合并后的文档
		srv.DocsEnabled = true
		if n := len(srv.routes()); n != len(assembledRoutes()) {
			t.Fatalf("env=%s、DocsEnabled 时路由表有 %d 条，应为 %d", env, n, len(assembledRoutes()))
		}
		merged, err := srv.openAPIDoc()
		if err != nil {
			t.Fatalf("合并接口文档：%v", err)
		}
		pages := map[string]struct {
			contentType string
			body        string // 要有的正文；空串表示只核对有正文
		}{
			"/docs":                 {contentType: "text/html; charset=utf-8"},
			"/openapi.json":         {contentType: "application/json", body: string(merged)},
			"/docs/oauth2-redirect": {contentType: "text/html; charset=utf-8"},
		}
		for path, page := range pages {
			rec := serve(srv, http.MethodGet, path, nil, nil)
			if rec.Code != http.StatusOK || rec.Body.Len() == 0 || rec.Header().Get("Content-Type") != page.contentType {
				t.Errorf("env=%s 的 GET %s：%d %q %d 字节；要 200 / %s 且有正文", env, path, rec.Code,
					rec.Header().Get("Content-Type"), rec.Body.Len(), page.contentType)
			}
			if page.body != "" && rec.Body.String() != page.body {
				t.Errorf("env=%s 的 GET %s：%d 字节；要合并后的文档（%d 字节）", env, path, rec.Body.Len(), len(page.body))
			}
			if head := serve(srv, http.MethodHead, path, nil, nil); head.Code != http.StatusOK || head.Body.Len() != 0 {
				t.Errorf("env=%s 的 HEAD %s：%d %d 字节；要 200 且不带正文", env, path, head.Code, head.Body.Len())
			}
		}
	}
}

func TestServer_Readyz(t *testing.T) {
	auth := testAuth(t, nil)
	dbOK := false
	srv := replayServer(auth)
	srv.Ping = func(context.Context) bool { return dbOK }
	rec := serve(srv, http.MethodGet, "/readyz", nil, nil)
	if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != `{"ok":false,"db":false}` {
		t.Errorf("库不通：%d %s", rec.Code, rec.Body.String())
	}
	dbOK = true
	rec = serve(srv, http.MethodGet, "/readyz", nil, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != `{"ok":true,"db":true}` {
		t.Errorf("库通：%d %s", rec.Code, rec.Body.String())
	}
}

func TestServer_Handlers(t *testing.T) {
	doc := routesDoc(t)
	auth := routesFixtureAuth(t, doc)
	admin := gStr(gOptOD(doc, "tokens"), "admin")
	if !strings.HasPrefix(admin, "Bearer ") {
		admin = "Bearer " + admin
	}
	srv := &Server{Auth: auth, Handlers: map[string]Handler{}}
	calls := 0
	srv.OnPanic = func(*http.Request, any) { calls++ }

	// 业务路由没登记处理器 → 500（纯文本），OnPanic 被调用
	rec := serve(srv, http.MethodGet, "/v1/stats", [][2]string{{"authorization", admin}}, nil)
	if rec.Code != http.StatusInternalServerError || rec.Body.String() != "Internal Server Error" ||
		rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" || calls != 1 {
		t.Errorf("没登记处理器：%d %q %s（OnPanic %d 次）", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String(), calls)
	}

	// 处理器交上来的东西：入参按类型换算、身份解出来；成功 → 成功信封；业务错误 → 失败信封；别的错误 → 500
	seen := map[string]any{}
	srv.Handlers["list_tasks"] = func(_ context.Context, req *Request) (any, error) {
		if _, ok := req.Auth.Principal.(*User); !ok {
			t.Errorf("身份不是用户：%T", req.Auth.Principal)
		}
		seen["limit"] = req.Query["limit"]
		seen["offset"] = req.Query["offset"]
		seen["status"] = req.Query["status"]
		seen["q"] = req.Query["q"]
		return py.NewOD("n", json.Number("1")), nil
	}
	rec = serve(srv, http.MethodGet, "/v1/tasks?limit=5&limit=%2B7&offset=0&q=a+b", [][2]string{{"authorization", admin}}, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != `{"ok":true,"data":{"n":1},"error":null}` {
		t.Errorf("成功：%d %s", rec.Code, rec.Body.String())
	}
	want := map[string]any{"limit": json.Number("7"), "offset": json.Number("0"), "status": nil, "q": "a b"}
	for k, v := range want {
		if seen[k] != v {
			t.Errorf("查询参数 %s 得到 %#v，应为 %#v", k, seen[k], v)
		}
	}

	srv.Handlers["list_tasks"] = func(_ context.Context, req *Request) (any, error) {
		return nil, domain.NotFound("任务不存在")
	}
	rec = serve(srv, http.MethodGet, "/v1/tasks", [][2]string{{"authorization", admin}}, nil)
	if rec.Code != http.StatusNotFound || rec.Body.String() != `{"ok":false,"data":null,"error":{"code":"not_found","message":"任务不存在","fencing_token":0}}` {
		t.Errorf("业务错误：%d %s", rec.Code, rec.Body.String())
	}

	srv.Handlers["list_tasks"] = func(_ context.Context, req *Request) (any, error) {
		return nil, errors.New("数据库炸了")
	}
	rec = serve(srv, http.MethodGet, "/v1/tasks", [][2]string{{"authorization", admin}}, nil)
	if rec.Code != http.StatusInternalServerError || rec.Body.String() != "Internal Server Error" || calls != 2 {
		t.Errorf("处理器抛出别的错误：%d %s（OnPanic %d 次）", rec.Code, rec.Body.String(), calls)
	}
	rec = serve(srv, http.MethodGet, "/v4/no/such/route", [][2]string{{"authorization", admin}}, nil)
	if rec.Code != http.StatusNotFound || rec.Body.String() != `{"detail":"Not Found"}` {
		t.Errorf("没配的路由：%d %s", rec.Code, rec.Body.String())
	}
}

func TestCheckInternalToken(t *testing.T) {
	expected := "int-" + strings.Repeat("N", 40)
	cases := []struct {
		what     string
		expected *string
		provided *string
		want     string // "ok" | "401" | "500"
	}{
		{"对得上", &expected, strPtr("Bearer " + expected), "ok"},
		{"scheme 小写也认", &expected, strPtr("bearer " + expected), "ok"},
		{"两侧空白去掉", &expected, strPtr("Bearer   " + expected + "  "), "ok"},
		{"没带", &expected, nil, "401"},
		{"对不上", &expected, strPtr("Bearer " + expected + "x"), "401"},
		{"不是 Bearer", &expected, strPtr(expected), "401"},
		{"没配内部令牌", nil, strPtr("Bearer " + expected), "401"},
		{"来路带非 ASCII", &expected, strPtr("Bearer \xff"), "500"},
	}
	for _, c := range cases {
		err := checkInternalToken(c.expected, c.provided)
		switch c.want {
		case "ok":
			if err != nil {
				t.Errorf("%s：%v", c.what, err)
			}
		case "401":
			wantErr(t, err, http.StatusUnauthorized, CodeAuthInvalidToken, "内部令牌无效")
		case "500":
			var internal *py.InternalError
			if !errors.As(err, &internal) || internal.Kind != "TypeError" {
				t.Errorf("%s：想要 TypeError，得到 %v", c.what, err)
			}
		}
	}
	// 配置里的内部令牌带非 ASCII（配置校验拦得住；真到这里是 500）
	err := checkInternalToken(strPtr("密钥-非ASCII"), strPtr("Bearer "+expected))
	var internal *py.InternalError
	if !errors.As(err, &internal) || internal.Kind != "TypeError" {
		t.Errorf("配置侧带非 ASCII：想要 TypeError，得到 %v", err)
	}
}

// TestServer_BodyDepth：请求体嵌套超过上限 → 400；上限之内
// 照常往下走。上限的准确层数没有金样（见 bodyDepth 处的说明），这里只在上限两侧各留出一百层。
func TestServer_BodyDepth(t *testing.T) {
	srv := replayServer(testAuth(t, nil))
	nested := func(depth int) []byte {
		return append(bytes.Repeat([]byte("["), depth), bytes.Repeat([]byte("]"), depth)...)
	}
	jsonHeaders := [][2]string{{"content-type", "application/json"}}
	rec := serve(srv, http.MethodPost, "/v1/runners/register", jsonHeaders, nested(bodyDepth+100))
	if rec.Code != http.StatusBadRequest || rec.Body.String() != `{"detail":"There was an error parsing the body"}` {
		t.Errorf("嵌套过深：%d %s", rec.Code, rec.Body.String())
	}
	// 上限之内：身份依赖先跑，不过就回 401（请求体不读；身份通过之后读到的会是个数组）
	rec = serve(srv, http.MethodPost, "/v1/repositories", append(jsonHeaders, [2]string{"authorization", "Bearer x"}), nested(bodyDepth-100))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("嵌套在上限之内：%d %s", rec.Code, rec.Body.String())
	}
}
