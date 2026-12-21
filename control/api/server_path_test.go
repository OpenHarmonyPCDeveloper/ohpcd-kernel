package api

// 请求管线（server.go）上的三条规矩，不连库：
//
//	路径里有点段或反斜杠              → 404，排在路由匹配之前（dotSegmentOrBackslash）
//	路径里的编号参数不是 UUID 写法    → 404，不进端点（pathIDNotUUID）
//	读请求体、排空没读完的请求体      → 有时限（bodyReadTimeout / bodyDrainGrace）

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// pathTestUUID：测试用的任务编号（随便一个 UUID，不对应任何真实任务）。
const pathTestUUID = "3f2a9c4e-5b1d-4e6f-8a7b-9c0d1e2f3a4b"

// notFoundPlain：对不上路由时的 404 应答体。
const notFoundPlain = `{"detail":"Not Found"}`

// pathServer：回放用的服务（身份按金样的夹具配置），另给指定端点登记会记下调用的处理器。
func pathServer(t *testing.T, handlers map[string]Handler) (*Server, map[string]int) {
	t.Helper()
	srv := replayServer(routesFixtureAuth(t, routesDoc(t)))
	calls := map[string]int{}
	for name, h := range handlers {
		name, h := name, h
		srv.Handlers[name] = func(ctx context.Context, req *Request) (any, error) {
			calls[name]++
			return h(ctx, req)
		}
	}
	return srv, calls
}

// stubOK：进到端点就算通过——回一个固定的成功应答。
func stubOK(context.Context, *Request) (any, error) { return py.NewOD("reached", true), nil }

// 带 `.` / `..` 段（含百分号解码之后）或反斜杠的路径：对 /v1 之外的每个地址与 /v1/stats 都回 404，应答与对不上路由的
// 404 同形，不跳转。
func TestDotSegmentPathsAreNotFound(t *testing.T) {
	srv, _ := pathServer(t, nil)
	targets := []string{"/docs", "/openapi.json", "/docs/oauth2-redirect", "/internal/verifications", "/healthz", "/readyz", "/v1/stats"}
	var paths []string
	for _, target := range targets {
		// 点段夹在门户转发层的前缀（/v1）与目标地址之间：原样的、百分号编码的（大小写各一种）
		for _, seg := range []string{"..", ".", "%2e%2e", "%2E%2E", "%2e", "%2E"} {
			paths = append(paths, "/v1/"+seg+target, "/v1/x/"+seg+target)
		}
		// 点段在地址的开头或结尾
		for _, seg := range []string{"/..", "/.", "/%2e%2e", "/%2e"} {
			paths = append(paths, target+seg, "/v1"+target+seg, seg+target)
		}
		// 反斜杠：原样的、百分号编码的
		paths = append(paths, "/v1\\..\\"+strings.TrimPrefix(target, "/"), "/v1/%5c..%5c"+strings.TrimPrefix(target, "/"))
	}
	for _, path := range paths {
		rec := serve(srv, http.MethodGet, path, nil, nil)
		if rec.Code != http.StatusNotFound || rec.Body.String() != notFoundPlain {
			t.Errorf("GET %s：状态 %d，应为 404 %s", path, rec.Code, notFoundPlain)
		}
		if loc := rec.Header().Get("Location"); loc != "" {
			t.Errorf("GET %s：跳转到了 %q，带点段的路径不跳转", path, loc)
		}
	}
	// HEAD 与别的方法同样在最前面被拦（不是 405、也不是方法对应的应答）
	for _, method := range []string{http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete} {
		if rec := serve(srv, method, "/v1/../healthz", nil, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s /v1/../healthz：状态 %d，应为 404", method, rec.Code)
		}
	}
}

// 正常地址的应答不变：不是独立一段的点（a.b、abc..def）、查询串里的点，都不算点段；差一个斜杠的 307 照旧。
func TestDotSegmentNormalPathsUnchanged(t *testing.T) {
	srv, calls := pathServer(t, map[string]Handler{"get_task": stubOK, "stats": stubOK})
	admin := [][2]string{{"authorization", gStr(gOptOD(routesDoc(t), "tokens"), "admin")}}
	plain := func(method, path string) *httptest.ResponseRecorder { return serve(srv, method, path, nil, nil) }
	if rec := plain(http.MethodGet, "/healthz"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Errorf("/healthz：状态 %d 正文 %s", rec.Code, rec.Body.String())
	}
	if rec := plain(http.MethodGet, "/readyz"); rec.Code != http.StatusOK {
		t.Errorf("/readyz：状态 %d，应为 200", rec.Code)
	}
	for _, path := range []string{"/docs", "/openapi.json", "/docs/oauth2-redirect"} {
		if rec := plain(http.MethodGet, path); rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Errorf("GET %s：状态 %d、正文 %d 字节，应为 200 且有正文", path, rec.Code, rec.Body.Len())
		}
	}
	// 没带令牌的 /v1/stats 照旧是 401；/internal/verifications 只收 POST（GET 是 405），POST 不带内部令牌是 401
	if rec := plain(http.MethodGet, "/v1/stats"); rec.Code != http.StatusUnauthorized || rec.Body.String() == notFoundPlain {
		t.Errorf("GET /v1/stats：状态 %d，应为 401", rec.Code)
	}
	if rec := plain(http.MethodGet, "/internal/verifications"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /internal/verifications：状态 %d，应为 405", rec.Code)
	}
	if rec := serve(srv, http.MethodPost, "/internal/verifications", nil, nil); rec.Code != http.StatusUnauthorized || rec.Body.String() == notFoundPlain {
		t.Errorf("POST /internal/verifications（不带内部令牌）：状态 %d，应为 401", rec.Code)
	}
	if rec := serve(srv, http.MethodGet, "/v1/stats", admin, nil); rec.Code != http.StatusOK || calls["stats"] != 1 {
		t.Errorf("带令牌的 /v1/stats：状态 %d、端点被调用 %d 次，应为 200 与 1 次", rec.Code, calls["stats"])
	}
	if rec := plain(http.MethodGet, "/no/such/path"); rec.Code != http.StatusNotFound || rec.Body.String() != notFoundPlain {
		t.Errorf("/no/such/path：状态 %d，应为 404", rec.Code)
	}
	if rec := plain(http.MethodGet, "/v1/tasks/"); rec.Code != http.StatusTemporaryRedirect {
		t.Errorf("/v1/tasks/：状态 %d，差一个斜杠的地址应照旧 307", rec.Code)
	}
	// 查询串里的点不影响：照常进端点
	if rec := serve(srv, http.MethodGet, "/v1/tasks/"+pathTestUUID+"?q=a..b", admin, nil); rec.Code != http.StatusOK {
		t.Errorf("GET /v1/tasks/<编号>?q=a..b：状态 %d，查询串里的点不该触发点段规则", rec.Code)
	}
	// 不是独立一段的点（x.y、abc..def、.hidden、...）不算点段：不会被入口处的规则拦下。它们的编号不是 UUID，
	// 按另一条规矩（pathIDNotUUID）回的是 404 的失败信封，不是「Not Found」那一个应答
	for _, path := range []string{"/v1/tasks/x.y", "/v1/tasks/abc..def", "/v1/tasks/.hidden", "/v1/tasks/..."} {
		if dotSegmentOrBackslash(path) {
			t.Errorf("%s 被当成了带点段的路径", path)
		}
		if rec := serve(srv, http.MethodGet, path, admin, nil); rec.Code != http.StatusNotFound || rec.Body.String() == notFoundPlain {
			t.Errorf("GET %s：状态 %d 正文 %s，应是编号不是 UUID 的那个 404", path, rec.Code, rec.Body.String())
		}
	}
	// 只解码一次：%252e%252e 解码之后是 %2e%2e，不是点段（路由匹配同样只解码一次，对不上任何路由 → 普通的 404）
	if dotSegmentOrBackslash(py.UnquotePath("/v1/%252e%252e/docs")) {
		t.Errorf("双重编码的点段写法不该被当成点段")
	}
	if rec := plain(http.MethodGet, "/v1/%252e%252e/docs"); rec.Code != http.StatusNotFound {
		t.Errorf("双重编码的点段写法：状态 %d，对不上路由应为 404", rec.Code)
	}
}

func TestDotSegmentOrBackslash(t *testing.T) {
	for path, want := range map[string]bool{
		"/v1/../docs": true, "/v1/./docs": true, "/docs/..": true, "/docs/.": true, "/..": true, "/./x": true,
		"/a/b/../c": true, "/a/..b": false, "/a/b..": false, "/a/...": false, "/a/.b": false,
		"/v1\\..\\docs": true, "/a\\": true, "/a/b": false, "/": false, "": false, "//": false,
	} {
		if got := dotSegmentOrBackslash(path); got != want {
			t.Errorf("dotSegmentOrBackslash(%q) = %v, want %v", path, got, want)
		}
	}
}

// pathIDParamNames：路径里以 _id 结尾的参数名——钉住名字集合（它们在库里都是 UUID）。路由表里新加了这类参数时这里会
// 失败，那时先确认它在库里确实是 UUID，再把名字加进来；不是 UUID 类的参数不要用 _id 结尾的名字。这里核对的是内核的
// 路由表（连同两个样例功能包登记的）；CI、AI 登记的路由在各自的仓库里核对，合计的那一份在发行入口的仓库里核对。
func TestPathIDParameterNames(t *testing.T) {
	var names []string
	seen := map[string]bool{}
	for _, rt := range assembledRoutes() {
		for _, p := range rt.pathParams {
			if strings.HasSuffix(p.Name, "_id") && !seen[p.Name] {
				seen[p.Name] = true
				names = append(names, p.Name)
			}
		}
	}
	sort.Strings(names)
	want := []string{"group_id", "job_id", "key_id", "repo_id", "request_id", "run_id", "task_id", "worker_id"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("路径里以 _id 结尾的参数名：\n得到 %v\n应为 %v", names, want)
	}
}

// pathArgsOf：给一条路由的路径参数填值——以 _id 结尾的填 good（true 时是合法的 UUID，false 时不是），其余填普通文字。
func pathArgsOf(rt *route, good bool) []string {
	args := make([]string, len(rt.pathParams))
	for i, p := range rt.pathParams {
		args[i] = "plain-text"
		if strings.HasSuffix(p.Name, "_id") {
			args[i] = "not-a-uuid"
			if good {
				args[i] = pathTestUUID
			}
		}
	}
	return args
}

// pathIDNotUUID：只看路径里以 _id 结尾的参数；工位路由与例外清单里的路由不做这项检查。
func TestPathIDNotUUIDRule(t *testing.T) {
	userRoutesWithID, workerRoutesWithID := 0, 0
	for _, rt := range assembledRoutes() {
		hasID := false
		for _, p := range rt.pathParams {
			hasID = hasID || strings.HasSuffix(p.Name, "_id")
		}
		worker := false
		for _, dep := range rt.deps {
			worker = worker || dep == "require_worker"
		}
		switch {
		case worker:
			if hasID {
				workerRoutesWithID++
			}
			if pathIDNotUUID(rt, pathArgsOf(rt, false)) {
				t.Errorf("%s（%s）是工位路由，不做这项检查", rt.name, rt.path)
			}
		case pathIDExempt[rt.name]:
			if pathIDNotUUID(rt, pathArgsOf(rt, false)) {
				t.Errorf("%s（%s）在例外清单里，却仍然被检查", rt.name, rt.path)
			}
			if !hasID {
				t.Errorf("例外清单里的路由 %s 没有以 _id 结尾的路径参数，这个例外没有意义", rt.name)
			}
		default:
			if !hasID {
				continue
			}
			userRoutesWithID++
			if !pathIDNotUUID(rt, pathArgsOf(rt, false)) {
				t.Errorf("%s（%s）带编号参数，却没有做「编号必须是 UUID」的检查", rt.name, rt.path)
			}
			if pathIDNotUUID(rt, pathArgsOf(rt, true)) {
				t.Errorf("%s（%s）：编号都是 UUID 写法时不应被拦", rt.name, rt.path)
			}
			// 只有一个编号参数不是 UUID 也会被拦
			for i, p := range rt.pathParams {
				if !strings.HasSuffix(p.Name, "_id") {
					continue
				}
				args := pathArgsOf(rt, true)
				args[i] = "not-a-uuid"
				if !pathIDNotUUID(rt, args) {
					t.Errorf("%s（%s）：参数 %s 不是 UUID 时应被拦", rt.name, rt.path, p.Name)
				}
			}
		}
	}
	if userRoutesWithID == 0 || workerRoutesWithID == 0 {
		t.Fatalf("带编号参数的用户接口 %d 条、工位路由 %d 条，都应当不止一条", userRoutesWithID, workerRoutesWithID)
	}
}

// 路径里的编号不是 UUID 写法：回 404、不进端点；身份与参数校验在前，应答不变；工位路由不动；例外路由不动。
func TestPathIDNotUUIDIsNotFound(t *testing.T) {
	srv, calls := pathServer(t, map[string]Handler{
		"get_task":                stubOK,
		"decide_access_request":   stubOK,
		"webhook_key_for_ingress": stubOK,
	})
	tokens := gOptOD(routesDoc(t), "tokens")
	admin := [][2]string{{"authorization", gStr(tokens, "admin")}}
	service := [][2]string{{"authorization", gStr(tokens, "svc")}}
	envelope, err := ErrorEnvelope(domain.NotFound(pathIDNotFoundText))
	if err != nil {
		t.Fatal(err)
	}
	want404, err := py.Dumps(envelope.Body)
	if err != nil {
		t.Fatal(err)
	}

	// 身份通过，编号不是 UUID → 404，固定的信封，端点没有被调用
	for _, path := range []string{
		"/v1/tasks/not-a-uuid", "/v1/tasks/x", "/v1/tasks/%20", "/v1/tasks/" + pathTestUUID[:35], "/v1/tasks/" + pathTestUUID + "z",
	} {
		rec := serve(srv, http.MethodGet, path, admin, nil)
		if rec.Code != http.StatusNotFound || rec.Body.String() != want404 {
			t.Errorf("GET %s：状态 %d，应为 404 与固定的信封", path, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "not-a-uuid") {
			t.Errorf("GET %s：应答里回显了请求里的原样", path)
		}
	}
	if calls["get_task"] != 0 {
		t.Errorf("编号不是 UUID 的请求进到了端点（%d 次）", calls["get_task"])
	}

	// 大写、花括号、不带连字符的写法都算合法（端点自己规范化）：进端点
	for _, id := range []string{strings.ToUpper(pathTestUUID), "{" + pathTestUUID + "}", strings.ReplaceAll(pathTestUUID, "-", "")} {
		if rec := serve(srv, http.MethodGet, "/v1/tasks/"+id, admin, nil); rec.Code != http.StatusOK {
			t.Errorf("GET /v1/tasks/%s：状态 %d，合法写法应当进端点", id, rec.Code)
		}
	}
	if calls["get_task"] != 3 {
		t.Errorf("三种合法写法应各进端点一次，实际 %d 次", calls["get_task"])
	}

	// 没带令牌：仍是 401（身份在前；看不出编号写法对不对）
	rec := serve(srv, http.MethodGet, "/v1/tasks/not-a-uuid", nil, nil)
	if rec.Code != http.StatusUnauthorized || replayErrorCode(t, rec.Body.String()) != domain.CodeAuthRequired {
		t.Errorf("不带令牌访问编号写法不对的地址：状态 %d，应为 401 auth_required", rec.Code)
	}

	// 请求体或查询参数校验不过：仍是 422 / 400，不因为编号写法先回 404
	before := calls["decide_access_request"]
	jsonAdmin := [][2]string{{"authorization", gStr(tokens, "admin")}, {"content-type", "application/json"}}
	if rec := serve(srv, http.MethodPost, "/v1/repo-access-requests/not-a-uuid/decide", jsonAdmin, []byte(`{"approve":123}`)); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("请求体不合法 + 编号不是 UUID：状态 %d，应为 422", rec.Code)
	}
	// 请求体读不懂（JSON 语法错）是 422（文案「1: JSON decode error」）；不是 UTF-8 是 400
	if rec := serve(srv, http.MethodPost, "/v1/repo-access-requests/not-a-uuid/decide", jsonAdmin, []byte("{")); rec.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(rec.Body.String(), "JSON decode error") {
		t.Errorf("请求体读不懂 + 编号不是 UUID：状态 %d 正文 %s，应为 422 JSON decode error", rec.Code, rec.Body.String())
	}
	if rec := serve(srv, http.MethodPost, "/v1/repo-access-requests/not-a-uuid/decide", jsonAdmin, []byte("{\"a\":\"\xff\"}")); rec.Code != http.StatusBadRequest {
		t.Errorf("请求体不是 UTF-8 + 编号不是 UUID：状态 %d，应为 400", rec.Code)
	}
	if rec := serve(srv, http.MethodGet, "/v1/audit/tasks/not-a-uuid/events?limit=0", admin, nil); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("查询参数不合法 + 编号不是 UUID：状态 %d，应为 422", rec.Code)
	}
	if calls["decide_access_request"] != before {
		t.Errorf("请求不合法的请求进到了端点")
	}
	// 请求体合法：进不了端点，回 404
	if rec := serve(srv, http.MethodPost, "/v1/repo-access-requests/not-a-uuid/decide", jsonAdmin, []byte(`{"approve":true}`)); rec.Code != http.StatusNotFound ||
		rec.Body.String() != want404 {
		t.Errorf("请求体合法 + 编号不是 UUID：状态 %d，应为 404 与固定的信封", rec.Code)
	}
	if calls["decide_access_request"] != before {
		t.Errorf("编号不是 UUID 的请求进到了端点")
	}

	// 工位路由不在其列：任务号不是 UUID 的写法仍走端点自己的校验（这里是请求体缺失的 422）
	worker := [][2]string{{"authorization", fixtureWorkerBearer}, {"x-ohpcd-fencing-token", "1"}}
	if rec := serve(srv, http.MethodPost, "/v1/runners/tasks/not-a-uuid/fail", worker, nil); rec.Code != http.StatusUnprocessableEntity ||
		replayErrorCode(t, rec.Body.String()) != domain.CodeValidation {
		t.Errorf("工位路由上任务号不是 UUID：状态 %d 正文 %s，应与从前一样是 422", rec.Code, rec.Body.String())
	}

	// 例外路由（接入层按密钥编号取密钥）：编号不是 UUID 也进端点
	if rec := serve(srv, http.MethodGet, "/v1/webhook-keys/not-a-uuid", service, nil); rec.Code != http.StatusOK || calls["webhook_key_for_ingress"] != 1 {
		t.Errorf("例外路由：状态 %d、端点被调用 %d 次，应进端点", rec.Code, calls["webhook_key_for_ingress"])
	}

	// 查询串里的编号不是 UUID：不在这次的范围里，路径里的编号合法就进端点
	if rec := serve(srv, http.MethodGet, "/v1/tasks/"+pathTestUUID+"?worker_id=not-a-uuid", admin, nil); rec.Code != http.StatusOK {
		t.Errorf("查询串里的编号不是 UUID：状态 %d，路径里的编号合法应进端点", rec.Code)
	}
}

// 读请求体有时限：身份通过之后，客户端申报了请求体却不发完，连接在读时限左右被关（不回 500、不一直等）；
// 没带身份的请求应答立刻写出，之后服务器排空没读完的请求体，最多再等 bodyDrainGrace。这里起一个本机的 HTTP 服务
// （不连数据库）。
func TestBodyReadTimeout(t *testing.T) {
	oldTimeout, oldGrace := bodyReadTimeout, bodyDrainGrace
	bodyReadTimeout, bodyDrainGrace = 300*time.Millisecond, 300*time.Millisecond
	defer func() { bodyReadTimeout, bodyDrainGrace = oldTimeout, oldGrace }()

	doc := routesDoc(t)
	srv := replayServer(routesFixtureAuth(t, doc))
	ts := httptest.NewServer(srv)
	defer ts.Close()

	dial := func() net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	// post：发一条 POST /v1/tasks，请求体只发一部分（申报 200 字节，实际发几个）。
	post := func(authorization string) (net.Conn, time.Time) {
		t.Helper()
		conn := dial()
		head := "POST /v1/tasks HTTP/1.1\r\nHost: testserver\r\nContent-Type: application/json\r\nContent-Length: 200\r\n"
		if authorization != "" {
			head += "Authorization: " + authorization + "\r\n"
		}
		started := time.Now()
		if _, err := conn.Write([]byte(head + "\r\n{\"aa")); err != nil {
			t.Fatal(err)
		}
		return conn, started
	}
	readAll := func(conn net.Conn, started time.Time) (string, time.Duration) {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		reply, _ := io.ReadAll(conn)
		_ = conn.Close()
		return string(reply), time.Since(started)
	}
	admin := gStr(gOptOD(doc, "tokens"), "admin")

	// 对照：请求体发完的请求照常得到应答（空请求体缺字段 → 422）。这条带 Connection: close——应答之后连接
	// 由客户端这一侧读到底为止，不会因为服务器那边还在等排空时限而把测试拖慢
	func() {
		conn := dial()
		defer conn.Close()
		body := `{}`
		_, _ = fmt.Fprintf(conn, "POST /v1/tasks HTTP/1.1\r\nHost: testserver\r\nConnection: close\r\nContent-Type: application/json\r\n"+
			"Content-Length: %d\r\nAuthorization: %s\r\n\r\n%s", len(body), admin, body)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		reply, err := io.ReadAll(conn)
		if err != nil || !strings.HasPrefix(string(reply), "HTTP/1.1 422") {
			t.Errorf("请求体发完的请求：应答 %q（err=%v），应为 422", leadingLine(reply), err)
		}
	}()

	// 身份通过、请求体不发完：没有任何应答，连接在读时限之后被关
	conn, started := post(admin)
	reply, elapsed := readAll(conn, started)
	if reply != "" {
		t.Errorf("身份通过、请求体不发完：服务器回了应答 %q，读超时的时候应当直接关连接", leadingLine([]byte(reply)))
	}
	if elapsed < bodyReadTimeout/2 || elapsed > 3*time.Second {
		t.Errorf("身份通过、请求体不发完：连接在 %v 后结束，应在读时限（%v）左右", elapsed, bodyReadTimeout)
	}

	// 没带身份：401 立刻写出、不读请求体；之后排空没读完的请求体，最多再等 bodyDrainGrace 连接才关
	conn, started = post("")
	reply, elapsed = readAll(conn, started)
	if !strings.HasPrefix(reply, "HTTP/1.1 401") {
		t.Errorf("不带身份的请求：应答 %q，应为 401", leadingLine([]byte(reply)))
	}
	if elapsed < bodyDrainGrace/2 || elapsed > 3*time.Second {
		t.Errorf("不带身份的请求：连接在 %v 后结束，排空请求体的时限是 %v", elapsed, bodyDrainGrace)
	}
}

func leadingLine(b []byte) string {
	line, _, _ := strings.Cut(string(b), "\r\n")
	if len(line) > 60 {
		line = line[:60]
	}
	return line
}
