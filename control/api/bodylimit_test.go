package api

// 「先验身份、再读请求体」与每条路由的请求体上限（不连库）。实现见 server.go 的 resolve 与 bodylimit.go。
//
// 这里的服务不连库：工位令牌那一步只验请求头的规格；带请求体的路由登记一个记调用次数的处理器。请求体外面包一层数读了
// 几字节的读法——「身份不通过时一个字节都不读」「申报长度超限时读 0 字节」都是对着这个数断言的。

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/storage"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// blInternal：内部令牌的占位值（单元测试用，不是凭证）。
var blInternal = "i" + strings.Repeat("i", 47)

// blTaskID：任务号（路径参数用）。
const blTaskID = "3f2a9c4e-5b1d-4e6f-8a7b-9c0d1e2f3a4b"

// blCounting：数服务端从请求体里读了多少字节。
type blCounting struct {
	io.ReadCloser
	n int64
}

func (b *blCounting) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n += int64(n)
	return n, err
}

// blResp：一次应答、服务端从请求体里读取的字节数、处理器被调用的次数。
type blResp struct {
	*httptest.ResponseRecorder
	read   int64
	called int
}

func (r blResp) code() string { return gStr(gOptOD(r.envelope(), "error"), "code") }

func (r blResp) message() string { return gStr(gOptOD(r.envelope(), "error"), "message") }

func (r blResp) envelope() *py.OD {
	v, err := py.DecodeJSONOrdered(r.Body.Bytes())
	if err != nil {
		return nil
	}
	od, _ := v.(*py.OD)
	return od
}

// blEnv：不连库的服务。身份那几步只验请求头的规格；登记的处理器只记调用次数。
type blEnv struct {
	t       *testing.T
	srv     *Server
	calls   int         // 处理器被调用的次数
	current *blCounting // 正在发的这条请求的请求体（没有请求体时为 nil）
	// 验临时令牌那一步（/v1/credentials/resolve）被调用的次数，与调用那一刻已经读过的字节数
	scopedCalls int
	scopedRead  int64
}

func newBL(t *testing.T) *blEnv {
	t.Helper()
	auth := testAuth(t, map[string]string{
		"OHPCD_CONTROL_ADMIN_USERNAMES":    "admin",
		"OHPCD_CONTROL_APPROVER_USERNAMES": "carol",
		"OHPCD_CONTROL_SERVICE_TOKENS":     "ingress:" + blSvcToken,
		"OHPCD_CONTROL_INTERNAL_TOKEN":     blInternal,
	})
	e := &blEnv{t: t}
	e.srv = &Server{
		Auth: auth,
		AuthenticateWorker: func(_ context.Context, authorization *string) (*credential.WorkerIdentity, error) {
			if _, err := BearerToken(authorization, "工位令牌"); err != nil {
				return nil, err
			}
			return &credential.WorkerIdentity{WorkerID: blWorkerID, TenantID: "t", JTI: "jti", ExpiresAt: time.Now().Add(time.Hour)}, nil
		},
		AuthenticateScoped: func(_ context.Context, authorization *string) (*credential.ScopedIdentity, error) {
			e.scopedCalls++
			e.scopedRead = e.readSoFar()
			if _, err := BearerToken(authorization, "scoped token"); err != nil {
				return nil, err
			}
			return &credential.ScopedIdentity{}, nil
		},
		Handlers: map[string]Handler{},
		// 两个功能包登记的路由：上限登记在路由上（Route.BodyLimit），要并进路由表才核对得到
		Routes: registeredRoutes(),
	}
	return e
}

func (e *blEnv) readSoFar() int64 {
	if e.current == nil {
		return 0
	}
	return e.current.n
}

// blSvcToken：服务令牌的占位值（单元测试用，不是凭证）。
var blSvcToken = "s" + strings.Repeat("s", 47) + "A1!~"

// blWorkerID / blWorkerToken：工位的编号与令牌的占位值（单元测试用，不是凭证）。
const blWorkerID = "0b1c2d3e-4f50-4a6b-8c7d-8e9f0a1b2c3d"

var blWorkerToken = "w" + strings.Repeat("w", 47)

// blToken：门户 JWT（HS256，密钥是夹具里的 testSecret）。
func blToken(t *testing.T, username, role string) string {
	t.Helper()
	return makeToken(t, tokenPayload(map[string]any{"sub": "u-" + username, "username": username, "role": role}), testSecret, "HS256")
}

func blBearer(token string) map[string]string {
	return map[string]string{"authorization": "Bearer " + token}
}

// 各种身份的请求头（都是单元测试的占位值，不是凭证）。
func blAdmin(t *testing.T) map[string]string     { return blBearer(blToken(t, "ADMIN", "user")) }
func blPlainUser(t *testing.T) map[string]string { return blBearer(blToken(t, "alice", "user")) }
func blInternalHeaders() map[string]string       { return blBearer(blInternal) }

func blWorker() map[string]string {
	return map[string]string{"authorization": "Bearer " + blWorkerToken, "x-ohpcd-fencing-token": "1"}
}

// blSend：发一条请求。declared >= 0 时带 Content-Length（可以与请求体实际大小不符）；declared < 0 时不带（边读边判）。
func (e *blEnv) blSend(method, path string, headers map[string]string, body []byte, declared int64) blResp {
	e.t.Helper()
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
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	var counting *blCounting
	if body != nil {
		counting = &blCounting{ReadCloser: io.NopCloser(bytes.NewReader(body))}
		req.Body = counting
		if declared >= 0 {
			req.ContentLength = declared
			req.Header.Set("Content-Length", strconv.FormatInt(declared, 10))
		}
	}
	e.current = counting
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	r := blResp{ResponseRecorder: rec, called: e.calls}
	if counting != nil {
		r.read = counting.n
	}
	return r
}

// blSendReader：同 blSend，请求体是一个现成的读法（给出多少读多少——用来发「真去读就会超限」的请求体，又不用占内存）。
func (e *blEnv) blSendReader(method, path string, headers map[string]string, body io.Reader, declared int64) blResp {
	e.t.Helper()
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
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	counting := &blCounting{ReadCloser: io.NopCloser(body)}
	req.Body = counting
	if declared >= 0 {
		req.ContentLength = declared
		req.Header.Set("Content-Length", strconv.FormatInt(declared, 10))
	}
	e.current = counting
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	return blResp{ResponseRecorder: rec, read: counting.n, called: e.calls}
}

// blStub：给这些端点登记只记调用次数的处理器（身份通过、请求体也读完之后才轮到它）。
func (e *blEnv) blStub(names ...string) {
	for _, name := range names {
		e.srv.Handlers[name] = func(context.Context, *Request) (any, error) {
			e.calls++
			return py.NewOD("ok", true), nil
		}
	}
}

// blRoute：按端点函数名取路由（装配之后的整张路由表里找）。
func blRoute(t *testing.T, name string) *route {
	t.Helper()
	for _, rt := range assembledRoutes() {
		if rt.name == name {
			return rt
		}
	}
	t.Fatalf("路由表里没有端点 %s", name)
	return nil
}

// ── 上限表 ───────────────────────────────────────────────────────────────────

// TestBodyLimits_TableIsComplete：会读请求体的路由都登记了上限；内核的上限表里没有内核路由表上不存在的端点（没有过时的
// 项），功能包的路由把上限登记在自己那条路由上；没有请求体参数、但说明里点了名的几条也登记了上限；请求体由端点自己读的
// 正好是上传产物、上传作业日志两条。按测试装配之后的整张路由表核对（内核的加上两个样例功能包登记的）；CI、AI 的路由
// 在各自的仓库里核对。
func TestBodyLimits_TableIsComplete(t *testing.T) {
	byKind := map[BodyLimit]int{}
	var missing, stale, reads []string
	limited := 0
	for _, rt := range assembledRoutes() {
		if rt.limit == LimitDefault {
			if rt.body != nil {
				missing = append(missing, rt.name)
			}
		} else {
			limited++
			byKind[rt.limit]++
		}
		if rt.readsBody {
			reads = append(reads, rt.name)
		}
	}
	for name := range bodyLimits {
		if routesByName[name] == nil {
			stale = append(stale, name)
		}
	}
	if len(missing) > 0 {
		t.Errorf("带请求体参数却没登记上限的路由：%v", missing)
	}
	if len(stale) > 0 {
		t.Errorf("内核的上限表里有内核路由表上不存在的端点：%v", stale)
	}
	// 没有请求体参数、上限照样管着的几条（申报长度超限就回 413）
	for _, name := range []string{
		"renew_runner_token", "start_task", "resolve", "suspend_repo_access", "resume_repo_access", "cancel_access_request", "create_anchor",
	} {
		if kind := blRoute(t, name).limit; kind == LimitDefault {
			t.Errorf("端点 %s 应登记上限", name)
		}
	}
	// 请求体由端点自己读的两条：没有请求体参数，登记的类别是各自的
	if len(reads) != 2 {
		t.Errorf("请求体由端点自己读的路由有 %d 条（%v），应为 2 条", len(reads), reads)
	}
	for _, name := range reads {
		rt := blRoute(t, name)
		if rt.body != nil {
			t.Errorf("端点 %s 不该有请求体参数", name)
		}
		if kind := rt.limit; kind != LimitArtifact && kind != LimitJobLog {
			t.Errorf("端点 %s 的上限类别是 %d，应为上传产物 / 上传作业日志", name, kind)
		}
	}
	// 各类的条数钉住（改了表要连这里一起改；小 JSON 的 27 条里含 ADR-008 门户接口的 4 条、ADR-009 访问令牌的 2 条，
	// 以及改最低隔离级别的 1 条）。CI、AI 的路由各自登记的类别在各自的仓库里核对
	want := map[BodyLimit]int{
		LimitTiny: 7, LimitSmall: 27, LimitSecret: 2, LimitReport: 4, LimitBig: 1, LimitArtifact: 1, LimitJobLog: 1,
	}
	for kind, n := range want {
		if byKind[kind] != n {
			t.Errorf("上限类别 %d 有 %d 条，应为 %d 条", kind, byKind[kind], n)
		}
	}
	if limited != 43 {
		t.Errorf("登记了上限的路由共 %d 条，应为 43 条", limited)
	}
}

// TestBodyLimits_Values：各类上限的数值（说明里的那张表）。CI、AI 的路由在各自的仓库里核对（它们登记的类别）。
func TestBodyLimits_Values(t *testing.T) {
	srv := &Server{Auth: testAuth(t, nil)}
	for name, want := range map[string]int64{
		"renew_runner_token": 16 << 10,
		"resolve":            16 << 10,
		"register_runner":    64 << 10,
		"heartbeat":          64 << 10,
		"create_join_ticket": 64 << 10,
		"upsert_repository":  64 << 10,
		"put_repo_variable":  128 << 10,
		"report":             256 << 10,
		"report_result":      256 << 10,
		"report_failure":     256 << 10,
		"verification":       256 << 10,
		"submit_task":        1 << 20,
		"upload_artifact":    storage.DefaultMaxBytes + (1 << 20),
	} {
		if got := srv.bodyLimit(blRoute(t, name)); got != want {
			t.Errorf("%s 的上限是 %d，应为 %d", name, got, want)
		}
	}
	// 上传作业日志：JobLogMaxBytes 加 1 MiB；没配时用缺省值
	if got := srv.bodyLimit(blRoute(t, "upload_job_log")); got != storage.DefaultJobLogMaxBytes+(1<<20) {
		t.Errorf("作业日志的上限是 %d，应为 %d", got, int64(storage.DefaultJobLogMaxBytes)+(1<<20))
	}
	srv.Auth.Settings.JobLogMaxBytes = 100
	if got := srv.bodyLimit(blRoute(t, "upload_job_log")); got != 100+(1<<20) {
		t.Errorf("配了 JobLogMaxBytes=100 之后上限是 %d，应为 %d", got, 100+(1<<20))
	}
}

// ── 身份不通过：请求体一个字节都不读 ──────────────────────────────────────────

// TestServer_IdentityFailureReadsNoBody：没带令牌 / 令牌无效 / 权限不够时直接应答，申报长度超限与边读边超限两种请求体
// 都是读 0 字节。覆盖各种身份依赖：用户、管理员、工位、内部令牌、临时令牌（resolve），以及请求体由端点自己读的上传产物。
func TestServer_IdentityFailureReadsNoBody(t *testing.T) {
	task := "/v1/runners/tasks/" + blTaskID
	big := func(n int64) []byte { return bytes.Repeat([]byte("a"), int(n)) }
	cases := []struct {
		what     string
		method   string
		path     string
		headers  map[string]string
		limit    int64
		status   int
		wantCode string
	}{
		{"没带令牌", http.MethodPost, "/v1/repositories", nil, 64 << 10, http.StatusUnauthorized, domain.CodeAuthRequired},
		{"不是 Bearer", http.MethodPost, "/v1/repositories", map[string]string{"authorization": "Token abc"}, 64 << 10, http.StatusUnauthorized, domain.CodeAuthRequired},
		{"令牌是乱码", http.MethodPost, "/v1/repositories", blBearer("a.b.c"), 64 << 10, http.StatusUnauthorized, CodeAuthInvalidToken},
		{"普通用户调管理员接口", http.MethodPost, "/v1/repositories", blPlainUser(t), 64 << 10, http.StatusForbidden, domain.CodeForbidden},
		{"没带令牌（工位接口）", http.MethodPost, task + "/report", nil, 256 << 10, http.StatusUnauthorized, domain.CodeAuthRequired},
		{"没带内部令牌", http.MethodPost, "/internal/verifications", nil, 256 << 10, http.StatusUnauthorized, CodeAuthInvalidToken},
		{"没带临时令牌（resolve）", http.MethodPost, "/v1/credentials/resolve", nil, 16 << 10, http.StatusUnauthorized, domain.CodeAuthRequired},
		{"临时令牌不是 Bearer", http.MethodPost, "/v1/credentials/resolve", map[string]string{"authorization": "Scoped abc"}, 16 << 10, http.StatusUnauthorized, domain.CodeAuthRequired},
		{"没带工位令牌（上传产物）", http.MethodPut, task + "/artifact", nil, storage.DefaultMaxBytes + (1 << 20), http.StatusUnauthorized, domain.CodeAuthRequired},
	}
	for _, c := range cases {
		headers := map[string]string{"content-type": "application/json"}
		for k, v := range c.headers {
			headers[k] = v
		}
		// 申报长度超过上限：不读
		e := newBL(t)
		r := e.blSend(c.method, c.path, headers, []byte("{}"), c.limit+1)
		if r.Code != c.status || r.code() != c.wantCode {
			t.Errorf("%s：申报超限时得到 %d %s；要 %d %s", c.what, r.Code, r.Body.String(), c.status, c.wantCode)
		}
		if r.read != 0 {
			t.Errorf("%s：申报超限时服务端读了 %d 字节，应为 0", c.what, r.read)
		}
		// 不申报长度、请求体比上限大：同样不读
		e = newBL(t)
		r = e.blSend(c.method, c.path, headers, big(c.limit+1), -1)
		if r.Code != c.status || r.code() != c.wantCode {
			t.Errorf("%s：请求体超限时得到 %d %s；要 %d %s", c.what, r.Code, r.Body.String(), c.status, c.wantCode)
		}
		if r.read != 0 || e.calls != 0 {
			t.Errorf("%s：请求体超限时服务端读了 %d 字节、处理器被调用 %d 次，应为 0 / 0", c.what, r.read, e.calls)
		}
	}
}

// TestServer_ResolveChecksScopedTokenBeforeBody：/v1/credentials/resolve 的临时令牌在进处理器之前验（这条接口没有
// 请求体参数，请求体本来就不读）。验令牌那一步报的错原样应答；令牌对了才进处理器，处理器拿到验过的身份。
func TestServer_ResolveChecksScopedTokenBeforeBody(t *testing.T) {
	const path = "/v1/credentials/resolve"
	// 令牌规格对、但验令牌不过（过期、吊销……）：那一步的错原样出去
	e := newBL(t)
	e.srv.AuthenticateScoped = func(_ context.Context, authorization *string) (*credential.ScopedIdentity, error) {
		if _, err := BearerToken(authorization, "scoped token"); err != nil {
			return nil, err
		}
		e.scopedCalls++
		e.scopedRead = e.readSoFar()
		return nil, domain.Plain(403, "scoped_token_revoked", "临时令牌已吊销")
	}
	r := e.blSend(http.MethodPost, path, blBearer("s"), []byte(`{"secret":"x"}`), -1)
	if r.Code != http.StatusForbidden || r.code() != "scoped_token_revoked" || r.read != 0 {
		t.Errorf("验令牌不过：%d %s，读了 %d 字节；要 403 scoped_token_revoked、读 0 字节", r.Code, r.Body.String(), r.read)
	}
	if e.scopedCalls != 1 {
		t.Errorf("验令牌被调用了 %d 次，应为 1 次", e.scopedCalls)
	}
	// 令牌对：进处理器，处理器拿得到验过的身份；请求体不读
	e = newBL(t)
	seenScoped := 0
	e.srv.Handlers["resolve"] = func(_ context.Context, req *Request) (any, error) {
		if req.Auth.Scoped != nil {
			seenScoped++
		}
		return py.NewOD("ok", true), nil
	}
	r = e.blSend(http.MethodPost, path, blBearer("s"), []byte(`{"secret":"x"}`), -1)
	if r.Code != http.StatusOK || seenScoped != 1 || e.scopedCalls != 1 || e.scopedRead != 0 || r.read != 0 {
		t.Errorf("令牌对：%d，处理器里拿到身份 %d 次，验令牌调用 %d 次、调用时已读 %d 字节，共读 %d 字节；要 200 / 1 / 1 / 0 / 0",
			r.Code, seenScoped, e.scopedCalls, e.scopedRead, r.read)
	}
}

// ── 上限：413 ────────────────────────────────────────────────────────────────

// blMethodOf / blPathOf：这条路由的请求方法与一个能对上路径模板的路径（路径参数填成任务号那样的 UUID）。
func blMethodOf(rt *route) string {
	for _, m := range rt.methods {
		if m != http.MethodHead {
			return m
		}
	}
	return rt.methods[0]
}

func blPathOf(t *testing.T, rt *route) string {
	t.Helper()
	path := rt.path
	for {
		start := strings.Index(path, "{")
		if start < 0 {
			return path
		}
		end := strings.Index(path[start:], "}")
		if end < 0 {
			t.Fatalf("路由路径 %s 的花括号不成对", rt.path)
		}
		value := blTaskID
		if name := path[start+1 : start+end]; name == "name" || name == "version" {
			value = "x"
		}
		path = path[:start] + value + path[start+end+1:]
	}
}

// blIdentityFor：能通过这条路由身份依赖的请求头。
func blIdentityFor(t *testing.T, rt *route) map[string]string {
	t.Helper()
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
		return blWorker()
	case len(rt.preBody) > 0:
		return blBearer("s")
	case has("_internal"):
		return blInternalHeaders()
	case has("require_approver"):
		return blBearer(blToken(t, "carol", "user"))
	}
	return blAdmin(t)
}

// TestServer_BodyOverDeclaredLimitIs413WithoutReading：登记了上限的每一条路由（内核的与功能包登记的），申报的
// Content-Length 超过上限 → 413（错误码 log_too_large，文案里有申报的字节数与上限），请求体读 0 字节。请求体由端点
// 自己读的两条另有测试。
func TestServer_BodyOverDeclaredLimitIs413WithoutReading(t *testing.T) {
	checked := 0
	for _, rt := range assembledRoutes() {
		if rt.limit == LimitDefault || rt.readsBody {
			continue
		}
		name := rt.name
		e := newBL(t)
		e.blStub(name)
		limit := e.srv.bodyLimit(rt)
		r := e.blSend(blMethodOf(rt), blPathOf(t, rt), blIdentityFor(t, rt), []byte("{}"), limit+1)
		wantMessage := fmt.Sprintf("请求体 %d 字节超过这条接口的上限 %d 字节", limit+1, limit)
		if r.Code != http.StatusRequestEntityTooLarge || r.code() != storage.CodeLogTooLarge {
			t.Errorf("%s：申报超限得到 %d %s；要 413 log_too_large", rt.path, r.Code, r.Body.String())
			continue
		}
		if got := r.message(); got != wantMessage {
			t.Errorf("%s：文案是 %q，应为 %q", rt.path, got, wantMessage)
		}
		if r.read != 0 || e.calls != 0 {
			t.Errorf("%s：读了 %d 字节、处理器被调用 %d 次，应为 0 / 0", rt.path, r.read, e.calls)
		}
		checked++
	}
	if checked != 41 {
		t.Errorf("核对 %d 条，应为 41 条（登记了上限的 43 条里去掉请求体由端点自己读的 2 条）", checked)
	}
}

// TestServer_BodyOverLimitWhileReadingIs413：不申报长度（或者申报得不实）、请求体比上限大：读到上限多一个字节就停，
// 回 413。每一类的上限各取一条带请求体参数的路由；差一个字节的请求体不被上限拦住（读完了往下走）。
func TestServer_BodyOverLimitWhileReadingIs413(t *testing.T) {
	for _, c := range []struct {
		name  string
		limit int64
	}{
		{"upsert_repository", 64 << 10},
		{"put_repo_variable", 128 << 10},
		{"report", 256 << 10},
		{"verification", 256 << 10},
		{"submit_task", 1 << 20},
	} {
		rt := blRoute(t, c.name)
		newEnv := func() *blEnv {
			e := newBL(t)
			e.blStub(c.name)
			return e
		}
		body := bytes.Repeat([]byte("a"), int(c.limit)+1)
		wantMessage := fmt.Sprintf("请求体超过这条接口的上限 %d 字节", c.limit)
		e := newEnv()
		r := e.blSend(blMethodOf(rt), blPathOf(t, rt), blIdentityFor(t, rt), body, -1)
		if r.Code != http.StatusRequestEntityTooLarge || r.code() != storage.CodeLogTooLarge || r.message() != wantMessage {
			t.Errorf("%s：请求体超限得到 %d %s；要 413 log_too_large / %q", rt.path, r.Code, r.Body.String(), wantMessage)
		}
		// 读到上限多一个字节就停，不会把整个请求体读完
		if r.read != c.limit+1 {
			t.Errorf("%s：服务端读了 %d 字节，应为 %d 字节", rt.path, r.read, c.limit+1)
		}
		if e.calls != 0 {
			t.Errorf("%s：处理器被调用了 %d 次", rt.path, e.calls)
		}
		// 上限之内（差一个字节）：不被上限拦住——请求体整个读完，往下的校验照常（这里的请求体不是合法 JSON，回 422）
		e = newEnv()
		r = e.blSend(blMethodOf(rt), blPathOf(t, rt), blIdentityFor(t, rt), body[:int(c.limit)], -1)
		if r.Code == http.StatusRequestEntityTooLarge || r.read != c.limit {
			t.Errorf("%s：上限之内的请求体得到 %d（读了 %d 字节）；不应是 413，应读完 %d 字节", rt.path, r.Code, r.read, c.limit)
		}
		// 申报得不实（申报 1 字节、实际超限）：读的时候照样拦住
		e = newEnv()
		r = e.blSend(blMethodOf(rt), blPathOf(t, rt), blIdentityFor(t, rt), body, 1)
		if r.Code != http.StatusRequestEntityTooLarge || r.read != c.limit+1 {
			t.Errorf("%s：申报不实时得到 %d（读了 %d 字节）；要 413 / %d 字节", rt.path, r.Code, r.read, c.limit+1)
		}
	}
}

// TestServer_FencingHeaderIsCheckedAfterTheBody：_fencing 不是身份依赖：工位令牌对了之后请求体先读。请求体不是合法
// JSON 时回的是请求体的错（与 Python 版相同），不是缺请求头的错；请求体读得懂才轮到缺 X-Ohpcd-Fencing-Token 的 422。
func TestServer_FencingHeaderIsCheckedAfterTheBody(t *testing.T) {
	e := newBL(t)
	e.blStub("report")
	headers := map[string]string{"authorization": "Bearer " + blWorkerToken, "content-type": "application/json"}
	path := "/v1/runners/tasks/" + blTaskID + "/report"
	r := e.blSend(http.MethodPost, path, headers, []byte(`{"step":`), -1)
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.Body.String(), "JSON decode error") {
		t.Errorf("请求体不是合法 JSON、又缺 fencing 头：%d %s；要 422 JSON decode error", r.Code, r.Body.String())
	}
	r = e.blSend(http.MethodPost, path, headers, []byte(`{"step": 1}`), -1)
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.Body.String(), "X-Ohpcd-Fencing-Token") {
		t.Errorf("请求体合法、缺 fencing 头：%d %s；要 422 缺 X-Ohpcd-Fencing-Token 头", r.Code, r.Body.String())
	}
	if e.calls != 0 {
		t.Errorf("处理器被调用了 %d 次", e.calls)
	}
}
