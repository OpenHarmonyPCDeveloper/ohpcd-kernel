package api_test

import (
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/api"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apitest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apptest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/storage"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 内核的测试（经接口层走 HTTP、真库）

const secMismatchMessage = "这台主机名已经有工位记录，需要用为这个主机名签发的票据"

// 看板统计与审计锚点返回的是全局数字与全部审计锚点：普通用户、审批人都是 403 forbidden；管理员与服务令牌 200，
// 读到的是同一份全局数据。
func TestSecfixGlobalReadsNeedAdminOrServiceToken(t *testing.T) {
	e := apptest.NewWith(t, map[string]string{"OHPCD_CONTROL_SERVICE_TOKENS": "ingress:" + runSvcToken})
	for _, path := range []string{"/v1/stats", "/v1/audit/anchors"} {
		e.Fail(e.Call(http.MethodGet, path, nil, nil), 401, domain.CodeAuthRequired)
		e.Fail(e.Call(http.MethodGet, path, e.UserHeaders(apitest.Plain), nil), 403, domain.CodeForbidden)
		e.Fail(e.Call(http.MethodGet, path, e.UserHeaders(apitest.Approver), nil), 403, domain.CodeForbidden)
		for _, who := range []struct {
			what    string
			headers map[string]string
		}{{"管理员", e.UserHeaders(apitest.Admin)}, {"服务令牌", svcHeaders(e)}} {
			if data := e.OK(e.Call(http.MethodGet, path, who.headers, nil), 200); data == nil {
				t.Fatalf("%s 读 %s：成功信封里没有数据", who.what, path)
			}
		}
	}
	// 读到的确实是全局数据：登记一个工位之后，服务令牌读到的在线工位是 1
	e.RegisterWorker("secfix-host")
	stats := apitest.OD(t, e.OK(e.Call(http.MethodGet, "/v1/stats", svcHeaders(e), nil), 200), "stats")
	if got := apitest.IntAt(t, apitest.OD(t, apitest.Val(stats, "workers"), "workers"), "online"); got != 1 {
		t.Fatalf("服务令牌读到的在线工位是 %d，应为 1（%s）", got, py.Repr(stats))
	}
}

// secIssue：管理员签一张注册票据（可用 4 次），over 并进请求体；返回票据。
func secIssue(e *apitest.Env, over *py.OD) *py.OD {
	e.T.Helper()
	return apitest.OD(e.T, e.OK(e.Call(http.MethodPost, "/v1/runners/join-tickets", e.UserHeaders(apitest.Admin),
		runWith(py.NewOD("max_uses", apitest.Num(4)), over)), 200), "注册票据")
}

// secRegister：凭票据登记（或重新登记）一个工位，只发请求、收回来的应答。
func secRegister(e *apitest.Env, secret, hostname string) apitest.Resp {
	return e.Call(http.MethodPost, "/v1/runners/register", nil, py.NewOD(
		"ticket_secret", secret, "hostname", hostname, "os", "linux", "capabilities", apitest.Caps,
		"max_concurrent_tasks", apitest.Num(1), "version", apitest.Version, "isolation_level", "strong"))
}

// secBeat：工位心跳，只发请求、收回来的应答。
func secBeat(e *apitest.Env, token string) apitest.Resp {
	return e.Call(http.MethodPost, "/v1/runners/heartbeat",
		map[string]string{"authorization": "Bearer " + token}, py.NewOD("running_tasks", apitest.Num(0), "available", true))
}

// secRegisteredPayloads：某个工位的审计链上 worker.registered 的载荷（按先后）。
func secRegisteredPayloads(e *apitest.Env, workerID string) []*py.OD {
	e.T.Helper()
	rows := e.Values("SELECT payload::text FROM audit_events WHERE chain_id = $1 AND event_type = 'worker.registered' ORDER BY seq",
		pgtest.MustUUID(e.T, workerID))
	out := make([]*py.OD, 0, len(rows))
	for _, row := range rows {
		out = append(out, runPayload(e, row[0]))
	}
	return out
}

// 票据接口收 hostname：库里记着限定的主机名，审计 ticket.created 的载荷里也有；应答的形状不变。
// 给了但不是字符串 → 422，不签发。
func TestSecfixJoinTicketHostname(t *testing.T) {
	e := apptest.New(t)
	for _, c := range []struct {
		what   string
		over   *py.OD
		stored any // 库里的 hostname；nil = 空
	}{
		{"限定了主机名", py.NewOD("hostname", "build-01"), "build-01"},
		{"没给", nil, nil},
		{"给了 null", py.NewOD("hostname", nil), nil},
	} {
		ticket := secIssue(e, c.over)
		if _, has := ticket.Get("hostname"); has {
			t.Fatalf("%s：应答里多出了 hostname（应答的形状不变）：%s", c.what, py.Repr(ticket))
		}
		stored := e.Values("SELECT hostname FROM join_tickets WHERE ticket_id = $1",
			pgtest.MustUUID(e.T, apitest.Str(ticket, "ticket_id")))
		if len(stored) != 1 || len(stored[0]) != 1 || stored[0][0] != c.stored {
			t.Fatalf("%s：库里的 hostname 是 %v，应为 %v", c.what, stored, c.stored)
		}
		payload := runPayload(e, e.Values("SELECT payload::text FROM audit_events WHERE chain_id = 'system' " +
			"AND event_type = 'ticket.created' ORDER BY seq DESC LIMIT 1")[0][0])
		if got := apitest.Val(payload, "hostname"); got != c.stored {
			t.Fatalf("%s：审计载荷里的 hostname 是 %v，应为 %v（%s）", c.what, got, c.stored, py.Repr(payload))
		}
	}
	before := len(e.Values("SELECT ticket_id FROM join_tickets"))
	e.Fail(e.Call(http.MethodPost, "/v1/runners/join-tickets", e.UserHeaders(apitest.Admin),
		py.NewOD("hostname", apitest.Num(5))), 422, domain.CodeValidation)
	if after := len(e.Values("SELECT ticket_id FROM join_tickets")); after != before {
		t.Fatalf("hostname 不是字符串的签发不该落库：之前 %d 张，之后 %d 张", before, after)
	}
}

// 登记时按票据限定的主机名把关：经 HTTP 的状态码、错误码、文案；重新登记之后旧令牌心跳 401、
// 新令牌照常；审计载荷记着作废了几枚旧令牌。
func TestSecfixRegisterHostnameBinding(t *testing.T) {
	e := apptest.New(t)
	// 1 限定了 build-01 的票据拿来登记别的主机名：403 ticket_hostname_mismatch，库里没有这个工位
	bound := apitest.Str(secIssue(e, py.NewOD("hostname", "build-01")), "secret")
	errPart := e.Fail(secRegister(e, bound, "build-02"), 403, "ticket_hostname_mismatch")
	if apitest.Str(errPart, "message") != secMismatchMessage {
		t.Fatalf("文案是 %q，应为 %q", apitest.Str(errPart, "message"), secMismatchMessage)
	}
	if n := len(e.Values("SELECT worker_id FROM workers WHERE hostname = 'build-02'")); n != 0 {
		t.Fatalf("被拒的登记落了库：workers 里有 %d 行 build-02", n)
	}
	// 2 票据自己的主机名：登记成功，令牌可以心跳
	first := apitest.OD(t, e.OK(secRegister(e, bound, "build-01"), 200), "register")
	oldToken := apitest.Str(first, "worker_token")
	e.OK(secBeat(e, oldToken), 200)
	// 3 不限定的票据重新登记同一个主机名：403
	e.Fail(secRegister(e, apitest.Str(secIssue(e, nil), "secret"), "build-01"), 403, "ticket_hostname_mismatch")
	// 4 为这个主机名签发的票据重新登记：成功，还是同一个工位；旧令牌 401 auth_token_revoked，新令牌照常
	second := apitest.OD(t, e.OK(secRegister(e, bound, "build-01"), 200), "register")
	if apitest.Str(second, "worker_id") != apitest.Str(first, "worker_id") {
		t.Fatalf("重新登记换了一个工位：%s → %s", apitest.Str(first, "worker_id"), apitest.Str(second, "worker_id"))
	}
	e.Fail(secBeat(e, oldToken), 401, "auth_token_revoked")
	e.OK(secBeat(e, apitest.Str(second, "worker_token")), 200)
	// 5 审计：两条 worker.registered，第二条 re_registered=true、revoked_tokens=1
	payloads := secRegisteredPayloads(e, apitest.Str(first, "worker_id"))
	if len(payloads) != 2 {
		t.Fatalf("工位链上 worker.registered 有 %d 条，应为 2 条", len(payloads))
	}
	if apitest.Val(payloads[0], "re_registered") != false || apitest.IntAt(t, payloads[0], "revoked_tokens") != 0 {
		t.Fatalf("首次登记的载荷不对：%s", py.Repr(payloads[0]))
	}
	if apitest.Val(payloads[1], "re_registered") != true || apitest.IntAt(t, payloads[1], "revoked_tokens") != 1 {
		t.Fatalf("重新登记的载荷应记 re_registered=true、revoked_tokens=1：%s", py.Repr(payloads[1]))
	}
}

// secEndless：要多少给多少的请求体——真去读就会超限；数着一共被读了多少字节。
type secEndless struct{ read int64 }

func (r *secEndless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	r.read += int64(len(p))
	return len(p), nil
}

// secStream：请求体是一个流的请求；declared 是申报的 Content-Length（-1 = 不申报）。
func secStream(e *apitest.Env, method, path string, headers map[string]string, body io.Reader, declared int64) apitest.Resp {
	req := httptest.NewRequest(method, path, body)
	req.ContentLength = declared
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.Srv.ServeHTTP(rec, req)
	r := apitest.Resp{Status: rec.Code, Text: rec.Body.String(), Header: rec.Header()}
	if v, err := py.DecodeJSONOrdered(rec.Body.Bytes()); err == nil {
		r.Body, _ = v.(*py.OD)
	}
	return r
}

// secStoredFiles：产物目录里的文件数。
func secStoredFiles(t *testing.T, root string) int {
	t.Helper()
	n := 0
	err := filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			n++
		}
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("遍历产物目录：%v", err)
	}
	return n
}

// 上传产物（真库）：任务归属 / 栅栏令牌不对时，申报的长度超限、或者请求体真去读就会超限，都先报 409 fencing_conflict，
// 请求体不读、不落盘；栅栏令牌对了才管大小——申报超限 413 log_too_large，大小在上限内照常 200。
func TestSecfixArtifactUploadChecksBeforeReading(t *testing.T) {
	e := apptest.New(t)
	e.Submit(nil, nil)
	w := e.RegisterWorker("secfix-artifact")
	claim := w.Claim()
	if claim == nil {
		t.Fatal("没有领到任务")
	}
	w.Start(claim)
	path := "/v1/runners/tasks/" + claim.TaskID + "/artifact"
	limit := storage.DefaultMaxBytes + api.BodyLimitSlack

	// 栅栏令牌不对 + 申报长度超限：409
	wrong := w.FencedHeaders(claim.Fencing + 1)
	e.Fail(secStream(e, http.MethodPut, path, wrong, strings.NewReader("x"), limit+1), 409, lease.CodeFencingConflict)
	// 栅栏令牌不对 + 不申报长度、请求体要多少有多少：409，一个字节都没读
	endless := &secEndless{}
	e.Fail(secStream(e, http.MethodPut, path, wrong, endless, -1), 409, lease.CodeFencingConflict)
	if endless.read != 0 {
		t.Fatalf("栅栏令牌不对时服务端读了 %d 字节，应为 0", endless.read)
	}
	// 任务在别的工位手上 + 申报长度超限：同样先报 409
	other := e.RegisterWorker("secfix-other")
	e.Fail(secStream(e, http.MethodPut, path, other.FencedHeaders(claim.Fencing), strings.NewReader("x"), limit+1), 409, lease.CodeFencingConflict)
	if n := secStoredFiles(t, e.Svc.ArtifactDir); n != 0 {
		t.Fatalf("被拒的上传落了盘：产物目录里有 %d 个文件", n)
	}
	// 栅栏令牌对了、申报长度超限：413 log_too_large
	e.Fail(secStream(e, http.MethodPut, path, w.FencedHeaders(claim.Fencing), strings.NewReader("x"), limit+1), 413, storage.CodeLogTooLarge)
	// 栅栏令牌对了、大小在上限内：200
	data := []byte("artifact-bytes")
	w.Upload(claim, data)
	if n := secStoredFiles(t, e.Svc.ArtifactDir); n != 1 {
		t.Fatalf("上传成功后产物目录里应有 1 个文件，实际 %d 个", n)
	}
}
