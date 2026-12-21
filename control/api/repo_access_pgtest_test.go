package api_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apitest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apptest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// 内核的测试（经接口层走 HTTP、真库）

// raBaseURL：OHPCD_CONTROL_WEBHOOK_BASE_URL 的夹具值。
const raBaseURL = "https://ci.example.test/hook"

// raBob：第二个普通用户：既不是管理员，也没有申请过任何仓库。
const raBob = "bob"

// raKeyFields：密钥元数据的键集。
var raKeyFields = []string{"key_id", "label", "fingerprint", "url", "created_by", "created_at", "revoked_at", "revoked_by"}

var raHex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)

// newRAEnv：验收套件的环境 + 接入层的服务令牌（沿用 run 用例那一枚，名字 ingress）+ 接入地址前缀；
// 另给 bob 签一枚令牌。
func newRAEnv(t *testing.T) *apitest.Env {
	t.Helper()
	e := apptest.NewWith(t, map[string]string{
		"OHPCD_CONTROL_SERVICE_TOKENS":   "ingress:" + runSvcToken,
		"OHPCD_CONTROL_WEBHOOK_BASE_URL": raBaseURL,
	})
	e.Tokens[raBob] = apitest.MakeToken(t, raBob, apitest.PortalSecret, 3600)
	return e
}

// raBody：接入申请的请求体 {"provider": "atomgit", "full_name": name, **extra}。
func raBody(name string, extra *py.OD) *py.OD {
	return runWith(py.NewOD("provider", "atomgit", "full_name", name), extra)
}

// raCall：带 JSON 请求体的请求（body 为 nil 时不带请求体）。
func raCall(e *apitest.Env, method, path string, headers map[string]string, body *py.OD) apitest.Resp {
	if body == nil {
		return e.Send(method, path, headers, nil, "")
	}
	return e.Call(method, path, headers, body)
}

// raData：成功信封（200）里的 data。
func raData(e *apitest.Env, r apitest.Resp) any {
	e.T.Helper()
	return e.OK(r, 200)
}

// raObj：成功信封（200）里是对象的 data。
func raObj(e *apitest.Env, r apitest.Resp) *py.OD {
	e.T.Helper()
	return apitest.OD(e.T, raData(e, r), "应答的 data")
}

// raItems：列表应答的 items（对象数组）。
func raItems(t *testing.T, v any) []*py.OD {
	t.Helper()
	items, _ := apitest.Val(apitest.OD(t, v, "列表应答"), "items").([]any)
	out := make([]*py.OD, 0, len(items))
	for i, item := range items {
		out = append(out, apitest.OD(t, item, fmt.Sprintf("items[%d]", i)))
	}
	return out
}

// raPick：一组对象里某个字段的值（按顺序）。
func raPick(items []*py.OD, key string) []any {
	out := make([]any, 0, len(items))
	for _, item := range items {
		out = append(out, apitest.Val(item, key))
	}
	return out
}

// raWithout：去掉几个键的副本。
func raWithout(od *py.OD, drop ...string) *py.OD {
	out := py.NewOD()
	for _, key := range od.Keys {
		if !slices.Contains(drop, key) {
			out.Set(key, apitest.Val(od, key))
		}
	}
	return out
}

// raAudit：某类审计事件的行（actor 与 payload，payload 解成对象），按 seq。
func raAudit(e *apitest.Env, eventType string) []*py.OD {
	e.T.Helper()
	rows := e.Values("SELECT actor, payload::text FROM audit_events WHERE event_type = $1 ORDER BY seq", eventType)
	out := make([]*py.OD, 0, len(rows))
	for _, row := range rows {
		out = append(out, py.NewOD("actor", row[0], "payload", runPayload(e, row[1])))
	}
	return out
}

// raWantAudit：审计行（actor 与载荷）与期望逐行相同（对象不看键序）。
func raWantAudit(t *testing.T, what string, got []*py.OD, want ...*py.OD) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s：有 %d 行，应为 %d 行", what, len(got), len(want))
		return
	}
	for i := range want {
		if !apitest.Eq(got[i], want[i]) {
			t.Errorf("%s：第 %d 行是 %s，应为 %s", what, i+1, py.Repr(got[i]), py.Repr(want[i]))
		}
	}
}

// raParse：应答里的 ISO8601 时间（UTC、Z 结尾）。
func raParse(t *testing.T, stamp string) time.Time {
	t.Helper()
	ts, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		t.Fatalf("时间 %q 解析不了：%v", stamp, err)
	}
	return ts
}

// raWantRows：直接查库的行与期望逐行相同。
func raWantRows(t *testing.T, what string, got, want [][]any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s：得到 %v，应为 %v", what, got, want)
	}
}

// raRequest：提交一条接入申请，断言确实新建了；返回申请。
func raRequest(e *apitest.Env, who, name string, extra *py.OD) *py.OD {
	e.T.Helper()
	data := raObj(e, raCall(e, http.MethodPost, "/v1/repo-access-requests", e.UserHeaders(who), raBody(name, extra)))
	if apitest.Val(data, "created") != true || apitest.Str(data, "status") != "pending" {
		e.T.Fatalf("接入申请没有新建：应为 created=true、status=pending，得到 %s", py.Repr(data))
	}
	return data
}

// raConnected：申请 + 管理员批准；返回申请人视角的仓库接入。
func raConnected(e *apitest.Env, who, name string, extra *py.OD) *py.OD {
	e.T.Helper()
	req := raRequest(e, who, name, extra)
	decided := raObj(e, raCall(e, http.MethodPost,
		"/v1/repo-access-requests/"+apitest.Str(req, "request_id")+"/decide", e.UserHeaders(apitest.Admin), py.NewOD("approve", true)))
	return raObj(e, raCall(e, http.MethodGet, "/v1/repo-access/"+apitest.Str(decided, "repo_id"), e.UserHeaders(who), nil))
}

// raMakeKey：给仓库生成一把密钥（缺省由申请人操作、请求体是空对象）。
func raMakeKey(e *apitest.Env, rid, who string, body *py.OD) apitest.Resp {
	if who == "" {
		who = apitest.Plain
	}
	if body == nil {
		body = py.NewOD()
	}
	return raCall(e, http.MethodPost, "/v1/repo-access/"+rid+"/webhook-keys", e.UserHeaders(who), body)
}

// raDecide：管理员审批一条申请。
func raDecide(e *apitest.Env, requestID string, body *py.OD) *py.OD {
	e.T.Helper()
	return raObj(e, raCall(e, http.MethodPost, "/v1/repo-access-requests/"+requestID+"/decide", e.UserHeaders(apitest.Admin), body))
}

func TestRA1_WhoMayCallWhat(t *testing.T) {
	e := newRAEnv(t)
	before := runCount(e, "audit_events")
	e.Fail(raCall(e, http.MethodGet, "/v1/repo-access", nil, nil), 401, "auth_required")
	e.Fail(raCall(e, http.MethodGet, "/v1/repo-access-requests", nil, nil), 401, "auth_required")
	// 服务令牌不是门户用户：不能替人申请
	e.Fail(raCall(e, http.MethodPost, "/v1/repo-access-requests", svcHeaders(e), raBody("ohpcd/alpha", nil)),
		401, "auth_invalid_token")
	rid := pgtest.NewID(t)
	for _, c := range []struct {
		path   string
		method string
		body   *py.OD
	}{
		{"/v1/repo-access-requests/" + rid + "/decide", http.MethodPost, py.NewOD("approve", true)},
		{"/v1/repo-access/" + rid, http.MethodPatch, py.NewOD("min_isolation_level", "workspace")},
		{"/v1/repo-access/" + rid + "/suspend", http.MethodPost, nil},
		{"/v1/repo-access/" + rid + "/resume", http.MethodPost, nil},
	} {
		e.Fail(raCall(e, c.method, c.path, e.UserHeaders(apitest.Plain), c.body), 403, "forbidden")
	}
	// 取验签密钥只认服务令牌：管理员和普通用户都不行；不存在的编号 → data 为 null
	kid := pgtest.NewID(t)
	for _, who := range []string{apitest.Admin, apitest.Plain} {
		e.Fail(raCall(e, http.MethodGet, "/v1/webhook-keys/"+kid, e.UserHeaders(who), nil), 401, "auth_invalid_token")
	}
	for _, path := range []string{"/v1/webhook-keys/" + kid, "/v1/webhook-keys/not-a-uuid"} {
		if got := raData(e, raCall(e, http.MethodGet, path, svcHeaders(e), nil)); got != nil {
			t.Fatalf("%s 的应答 data 应为 null，得到 %s", path, py.Repr(got))
		}
	}
	// 这些请求都不留痕：审计表的行数与开头的基线相同（夹具自己建租户、放凭证时可能记了一行）
	if n := runCount(e, "audit_events"); n != before {
		t.Fatalf("audit_events 多出 %d 行，这些请求不应留痕（基线 %d 行，现在 %d 行）", n-before, before, n)
	}
}

func TestRA2_RequestIsDeduplicatedAndCanBeWithdrawn(t *testing.T) {
	e := newRAEnv(t)
	body := raBody("OHPCD/Alpha", py.NewOD("provider", "AtomGit", "purpose", " nightly builds ", "term_days", apitest.Num(90)))
	first := raObj(e, raCall(e, http.MethodPost, "/v1/repo-access-requests", e.UserHeaders(apitest.Plain), body))
	// 归一成小写、去掉首尾空白
	want := py.NewOD("created", true, "status", "pending", "provider", "atomgit", "full_name", "ohpcd/alpha",
		"purpose", "nightly builds", "term_days", apitest.Num(90), "requested_by", apitest.Plain, "tenant_id", apitest.DefaultTenant,
		"repo_id", nil, "decided_by", nil, "note", nil)
	for _, key := range want.Keys {
		apitest.Want(t, "申请的 "+key, apitest.Val(first, key), apitest.Val(want, key))
	}
	// 重复提交（自己或别人）→ 还是那一条待审，不新建
	for _, who := range []string{apitest.Plain, raBob} {
		again := raObj(e, raCall(e, http.MethodPost, "/v1/repo-access-requests", e.UserHeaders(who), body))
		if apitest.Str(again, "request_id") != apitest.Str(first, "request_id") || apitest.Val(again, "created") != false {
			t.Fatalf("%s 重复提交应回到同一条申请且 created=false，得到 %s", who, py.Repr(again))
		}
	}
	if n := runCount(e, "repo_access_requests"); n != 1 {
		t.Fatalf("repo_access_requests 有 %d 行，应为 1", n)
	}
	raWantRows(t, "repository.access_requested 的审计行",
		e.Values("SELECT actor, payload->>'full_name', payload->>'term_days' FROM audit_events WHERE event_type = $1 ORDER BY seq",
			"repository.access_requested"),
		[][]any{{apitest.Plain, "ohpcd/alpha", "90"}})
	// 我的申请：本人和管理员看得到，别人看不到详情、也撤不了
	mine := raObj(e, raCall(e, http.MethodGet, "/v1/repo-access-requests", e.UserHeaders(apitest.Plain), nil))
	if apitest.IntAt(t, mine, "total") != 1 {
		t.Fatalf("本人列表 total = %d，应为 1", apitest.IntAt(t, mine, "total"))
	}
	apitest.Want(t, "本人列表的申请编号", raPick(raItems(t, mine), "request_id"), []any{apitest.Str(first, "request_id")})
	everyone := raObj(e, raCall(e, http.MethodGet, "/v1/repo-access-requests", e.UserHeaders(apitest.Admin), nil))
	apitest.Want(t, "管理员列表的申请编号", raPick(raItems(t, everyone), "request_id"), []any{apitest.Str(first, "request_id")})
	path := "/v1/repo-access-requests/" + apitest.Str(first, "request_id")
	// 详情与提交时的应答一致（提交应答另带 created 标记）
	apitest.Want(t, "申请详情", raObj(e, raCall(e, http.MethodGet, path, e.UserHeaders(apitest.Admin), nil)), raWithout(first, "created"))
	e.Fail(raCall(e, http.MethodGet, path, e.UserHeaders(raBob), nil), 404, "not_found")
	e.Fail(raCall(e, http.MethodPost, path+"/cancel", e.UserHeaders(raBob), nil), 404, "not_found")
	// 撤回：只能撤待审的；撤回后可以重新申请（新的一条）
	gone := raObj(e, raCall(e, http.MethodPost, path+"/cancel", e.UserHeaders(apitest.Plain), nil))
	if apitest.Str(gone, "status") != "cancelled" || apitest.Str(gone, "decided_at") == "" || apitest.Val(gone, "decided_by") != nil {
		t.Fatalf("撤回后的申请 = %s", py.Repr(gone))
	}
	e.Fail(raCall(e, http.MethodPost, path+"/cancel", e.UserHeaders(apitest.Plain), nil), 409, "request_not_pending")
	apitest.Want(t, "repository.access_cancelled 的操作者",
		raPick(raAudit(e, "repository.access_cancelled"), "actor"), []any{apitest.Plain})
	fresh := raRequest(e, apitest.Plain, "ohpcd/alpha", nil)
	if apitest.Str(fresh, "request_id") == apitest.Str(first, "request_id") {
		t.Fatal("撤回后重新申请应是一条新的申请")
	}
	// 还没批准：申请人的仓库列表是空的
	if total := apitest.IntAt(t, raObj(e, raCall(e, http.MethodGet, "/v1/repo-access", e.UserHeaders(apitest.Plain), nil)), "total"); total != 0 {
		t.Fatalf("未批准时申请人的仓库列表 total = %d，应为 0", total)
	}
	e.Fail(raCall(e, http.MethodPost, "/v1/repo-access-requests", e.UserHeaders(raBob), raBody("x", nil)),
		422, "validation_error")
	e.Fail(raCall(e, http.MethodGet, "/v1/repo-access-requests/not-a-uuid", e.UserHeaders(apitest.Plain), nil), 404, "not_found")
}

func TestRA2B_RequestValidationLeavesNothingBehind(t *testing.T) {
	e := newRAEnv(t)
	before := runCount(e, "audit_events")
	for _, bad := range []*py.OD{
		py.NewOD("term_days", apitest.Num(0)),
		py.NewOD("term_days", apitest.Num(366)),
		py.NewOD("purpose", strings.Repeat("x", 501)),
		py.NewOD("full_name", "no-slash"),
		py.NewOD("provider", "Atom Git"),
	} {
		e.Fail(raCall(e, http.MethodPost, "/v1/repo-access-requests", e.UserHeaders(apitest.Plain), raBody("ohpcd/alpha", bad)),
			422, "validation_error")
	}
	e.Fail(raCall(e, http.MethodGet, "/v1/repo-access-requests?status=bogus", e.UserHeaders(apitest.Plain), nil), 422, "validation_error")
	if n := runCount(e, "repo_access_requests"); n != 0 {
		t.Fatalf("repo_access_requests 有 %d 行，应为 0", n)
	}
	if n := runCount(e, "audit_events"); n != before {
		t.Fatalf("audit_events 多出 %d 行，没过校验的请求不应留痕（基线 %d 行，现在 %d 行）", n-before, before, n)
	}
}

func TestRA3_DecideRejectThenApprove(t *testing.T) {
	e := newRAEnv(t)
	req := raRequest(e, apitest.Plain, "ohpcd/beta", py.NewOD("purpose", "发布 nightly"))
	path := "/v1/repo-access-requests/" + apitest.Str(req, "request_id")
	if total := apitest.IntAt(t, raObj(e, raCall(e, http.MethodGet, "/v1/repo-access", e.UserHeaders(apitest.Admin), nil)), "total"); total != 0 {
		t.Fatalf("只有申请、没人批准时仓库列表 total = %d，应为 0", total)
	}
	pending := raObj(e, raCall(e, http.MethodGet, "/v1/repo-access-requests?status=pending", e.UserHeaders(apitest.Admin), nil))
	apitest.Want(t, "待审列表的申请编号", raPick(raItems(t, pending), "request_id"), []any{apitest.Str(req, "request_id")})
	// 驳回：记下意见，不建仓库
	rejected := raDecide(e, apitest.Str(req, "request_id"), py.NewOD("approve", false, "note", "不是我们的仓库"))
	if apitest.Str(rejected, "status") != "rejected" || apitest.Str(rejected, "note") != "不是我们的仓库" {
		t.Fatalf("驳回后的申请 = %s", py.Repr(rejected))
	}
	if apitest.Str(rejected, "decided_by") != apitest.Admin || apitest.Str(rejected, "decided_at") == "" || apitest.Val(rejected, "repo_id") != nil {
		t.Fatalf("驳回后的申请 = %s", py.Repr(rejected))
	}
	if n := runCount(e, "repositories"); n != 0 {
		t.Fatalf("repositories 有 %d 行，驳回不应建仓库", n)
	}
	e.Fail(raCall(e, http.MethodPost, path+"/decide", e.UserHeaders(apitest.Admin), py.NewOD("approve", true)),
		409, "request_not_pending")
	e.Fail(raCall(e, http.MethodPost, "/v1/repo-access-requests/"+pgtest.NewID(t)+"/decide", e.UserHeaders(apitest.Admin),
		py.NewOD("approve", true)), 404, "not_found")
	// 重新申请 → 批准：仓库打开接入，租期从批准时刻起算
	req = raRequest(e, apitest.Plain, "ohpcd/beta", py.NewOD("purpose", "发布 nightly", "term_days", apitest.Num(30)))
	before := time.Now().UTC()
	approved := raDecide(e, apitest.Str(req, "request_id"), py.NewOD("approve", true))
	if apitest.Str(approved, "status") != "approved" || apitest.Str(approved, "decided_by") != apitest.Admin {
		t.Fatalf("批准后的申请 = %s", py.Repr(approved))
	}
	rid := apitest.Str(approved, "repo_id")
	repo := raObj(e, raCall(e, http.MethodGet, "/v1/repo-access/"+rid, e.UserHeaders(apitest.Plain), nil))
	wantRepo := py.NewOD("state", "active", "requested_by", apitest.Plain, "purpose", "发布 nightly", "provider", "atomgit",
		"full_name", "ohpcd/beta", "tenant_id", apitest.DefaultTenant, "min_isolation_level", "strong",
		"active_keys", apitest.Num(0), "updated_by", apitest.Admin)
	for _, key := range wantRepo.Keys {
		apitest.Want(t, "仓库接入的 "+key, apitest.Val(repo, key), apitest.Val(wantRepo, key))
	}
	if apitest.Str(repo, "created_at") == "" || apitest.Str(repo, "updated_at") == "" {
		t.Fatalf("仓库接入应有 created_at 与 updated_at：%s", py.Repr(repo))
	}
	days := raParse(t, apitest.Str(repo, "expires_at")).Sub(before).Seconds() / 86400
	if !(29.99 < days && days < 30.01) {
		t.Fatalf("租期 = %.5f 天，应约为 30 天（%s）", days, apitest.Str(repo, "expires_at"))
	}
	raWantRows(t, "repository.access_granted 的审计行",
		e.Values("SELECT actor, payload->>'repo_id', payload->>'requested_by', payload->>'term_days' FROM audit_events WHERE event_type = $1 ORDER BY seq",
			"repository.access_granted"),
		[][]any{{apitest.Admin, rid, apitest.Plain, "30"}})
	raWantRows(t, "repository.access_rejected 的审计行",
		e.Values("SELECT actor, payload->>'note' FROM audit_events WHERE event_type = $1 ORDER BY seq",
			"repository.access_rejected"),
		[][]any{{apitest.Admin, "不是我们的仓库"}})
	// 已接入的仓库不能再申请：本人、别人各一种 409
	e.Fail(raCall(e, http.MethodPost, "/v1/repo-access-requests", e.UserHeaders(apitest.Plain), raBody("ohpcd/beta", nil)),
		409, "repository_already_connected")
	e.Fail(raCall(e, http.MethodPost, "/v1/repo-access-requests", e.UserHeaders(raBob), raBody("ohpcd/beta", nil)),
		409, "repository_owned_by_other")
	// 可见范围：申请人、管理员、服务令牌看得到；别的普通用户按不存在回答
	for _, who := range []string{apitest.Plain, apitest.Admin} {
		got := raObj(e, raCall(e, http.MethodGet, "/v1/repo-access", e.UserHeaders(who), nil))
		apitest.Want(t, who+" 的仓库列表", raPick(raItems(t, got), "repo_id"), []any{rid})
		if total := apitest.IntAt(t, got, "total"); total != 1 {
			t.Fatalf("%s 的仓库列表 total = %d，应为 1", who, total)
		}
	}
	if total := apitest.IntAt(t, raObj(e, raCall(e, http.MethodGet, "/v1/repo-access", svcHeaders(e), nil)), "total"); total != 1 {
		t.Fatalf("服务令牌的仓库列表 total = %d，应为 1", total)
	}
	if total := apitest.IntAt(t, raObj(e, raCall(e, http.MethodGet, "/v1/repo-access", e.UserHeaders(raBob), nil)), "total"); total != 0 {
		t.Fatalf("bob 的仓库列表 total = %d，应为 0", total)
	}
	e.Fail(raCall(e, http.MethodGet, "/v1/repo-access/"+rid, e.UserHeaders(raBob), nil), 404, "not_found")
}

func TestRA4_ApprovingAdoptsASystemRegisteredRepository(t *testing.T) {
	e := newRAEnv(t)
	reg := raObj(e, raCall(e, http.MethodPost, "/v1/repositories", svcHeaders(e), raBody("ohpcd/gamma", nil)))
	req := raRequest(e, apitest.Plain, "ohpcd/gamma", nil)
	approved := raDecide(e, apitest.Str(req, "request_id"), py.NewOD("approve", true))
	if apitest.Str(approved, "repo_id") != apitest.Str(reg, "repo_id") {
		t.Fatalf("应沿用已登记的那一行（%s），不另建；得到 %s", apitest.Str(reg, "repo_id"), apitest.Str(approved, "repo_id"))
	}
	repo := raObj(e, raCall(e, http.MethodGet, "/v1/repo-access/"+apitest.Str(reg, "repo_id"), e.UserHeaders(apitest.Plain), nil))
	if apitest.Str(repo, "requested_by") != apitest.Plain || apitest.Str(repo, "state") != "active" || apitest.Str(repo, "created_at") == "" {
		t.Fatalf("批准后的仓库接入 = %s", py.Repr(repo))
	}
	if n := runCount(e, "repositories"); n != 1 {
		t.Fatalf("repositories 有 %d 行，应为 1", n)
	}
	// 系统登记、没人申请的仓库：普通人看不到，管理员和服务令牌看得到（按名字升序）
	raObj(e, raCall(e, http.MethodPost, "/v1/repositories", svcHeaders(e), raBody("ohpcd/delta", nil)))
	mine := raObj(e, raCall(e, http.MethodGet, "/v1/repo-access", e.UserHeaders(apitest.Plain), nil))
	apitest.Want(t, "普通用户的仓库列表", raPick(raItems(t, mine), "full_name"), []any{"ohpcd/gamma"})
	for _, headers := range []map[string]string{e.UserHeaders(apitest.Admin), svcHeaders(e)} {
		everyone := raObj(e, raCall(e, http.MethodGet, "/v1/repo-access", headers, nil))
		apitest.Want(t, "全量仓库列表", raPick(raItems(t, everyone), "full_name"), []any{"ohpcd/delta", "ohpcd/gamma"})
	}
}

func TestRA4B_DefaultTermIs365Days(t *testing.T) {
	e := newRAEnv(t)
	before := time.Now().UTC()
	repo := raConnected(e, apitest.Plain, "ohpcd/year", nil)
	days := raParse(t, apitest.Str(repo, "expires_at")).Sub(before).Seconds() / 86400
	if !(364.99 < days && days < 365.01) {
		t.Fatalf("缺省租期 = %.5f 天，应约为 365 天（%s）", days, apitest.Str(repo, "expires_at"))
	}
}

func TestRA5_WebhookKeysAreShownOnceAndRevocable(t *testing.T) {
	e := newRAEnv(t)
	repo := raConnected(e, apitest.Plain, "ohpcd/keys", nil)
	rid := apitest.Str(repo, "repo_id")
	made := raObj(e, raMakeKey(e, rid, "", py.NewOD("label", "生产")))
	if !apitest.HasKeys(made, append(append([]string{}, raKeyFields...), "secret")...) {
		t.Fatalf("生成应答的键集不对：%v", made.Keys)
	}
	secret := apitest.Str(made, "secret")
	if !raHex32.MatchString(secret) {
		t.Fatalf("密钥明文应是 32 个小写十六进制字符")
	}
	sum := sha256.Sum256([]byte(secret))
	if got := apitest.Str(made, "fingerprint"); got != hex.EncodeToString(sum[:])[:16] {
		t.Fatalf("指纹 = %s，应为明文 sha256 的前 16 个十六进制字符", got)
	}
	wantMade := py.NewOD("label", "生产", "created_by", apitest.Plain, "revoked_at", nil, "revoked_by", nil,
		"url", raBaseURL+"/webhook/atomgit/"+apitest.Str(made, "key_id"))
	for _, key := range wantMade.Keys {
		apitest.Want(t, "生成应答的 "+key, apitest.Val(made, key), apitest.Val(wantMade, key))
	}
	// 库里只有密文：明文不出现在任何一列里
	rows := e.Values("SELECT ciphertext, iv, master_key_id, revoked_at FROM repository_webhook_keys WHERE key_id = CAST($1 AS uuid)",
		apitest.Str(made, "key_id"))
	if len(rows) != 1 {
		t.Fatalf("repository_webhook_keys 里应恰有这一把：%d 行", len(rows))
	}
	ciphertext, iv := raBytes(t, rows[0][0], "ciphertext"), raBytes(t, rows[0][1], "iv")
	if len(ciphertext) != 32+16 || len(iv) != 12 {
		t.Fatalf("密文 %d 字节（应为 48）、iv %d 字节（应为 12）", len(ciphertext), len(iv))
	}
	if strings.Contains(string(ciphertext)+string(iv), secret) {
		t.Fatal("密文与 iv 里不能出现明文")
	}
	if master, ok := rows[0][2].(string); !ok || master == "" {
		t.Fatalf("master_key_id 应有值，得到 %#v", rows[0][2])
	}
	if rows[0][3] != nil {
		t.Fatalf("刚生成的密钥 revoked_at 应为 NULL，得到 %v", rows[0][3])
	}
	// 列表与审计里都没有明文
	listed := raObj(e, raCall(e, http.MethodGet, "/v1/repo-access/"+rid+"/webhook-keys", e.UserHeaders(apitest.Plain), nil))
	apitest.Want(t, "密钥列表", apitest.Val(listed, "items"), []any{raWithout(made, "secret")})
	raWantAudit(t, "repository.webhook_key_created 的审计行", raAudit(e, "repository.webhook_key_created"),
		py.NewOD("actor", apitest.Plain, "payload", py.NewOD("repo_id", rid, "webhook_key_id", apitest.Str(made, "key_id"),
			"label", "生产", "fingerprint", apitest.Str(made, "fingerprint"))))
	// 接入层按编号取到的就是生成时的那把密钥
	fetched := raObj(e, raCall(e, http.MethodGet, "/v1/webhook-keys/"+apitest.Str(made, "key_id"), svcHeaders(e), nil))
	apitest.Want(t, "接入层取回的密钥", fetched, py.NewOD("key_id", apitest.Str(made, "key_id"), "repo_id", rid,
		"tenant_id", apitest.DefaultTenant, "provider", "atomgit", "full_name", "ohpcd/keys", "state", "active", "secret", secret))
	// 第二把可以并存（轮换用），第三把到上限
	second := raObj(e, raMakeKey(e, rid, "", nil))
	if apitest.Str(second, "label") != "默认" || apitest.Str(second, "secret") == secret {
		t.Fatalf("第二把密钥 = %s", py.Repr(second))
	}
	e.Fail(raMakeKey(e, rid, "", nil), 409, "webhook_key_limit")
	if n := runCount(e, "repository_webhook_keys"); n != 2 {
		t.Fatalf("repository_webhook_keys 有 %d 行，应为 2", n)
	}
	detail := raObj(e, raCall(e, http.MethodGet, "/v1/repo-access/"+rid, e.UserHeaders(apitest.Plain), nil))
	if n := apitest.IntAt(t, detail, "active_keys"); n != 2 {
		t.Fatalf("active_keys = %d，应为 2", n)
	}
	// 别人看不到这个仓库，也就看不到、生成不了它的密钥
	e.Fail(raCall(e, http.MethodGet, "/v1/repo-access/"+rid+"/webhook-keys", e.UserHeaders(raBob), nil), 404, "not_found")
	e.Fail(raMakeKey(e, rid, raBob, nil), 404, "not_found")
	// 吊销：密文销毁、接入层立刻取不到；重复吊销幂等
	path := "/v1/repo-access/" + rid + "/webhook-keys/" + apitest.Str(made, "key_id")
	revoked := raObj(e, raCall(e, http.MethodDelete, path, e.UserHeaders(apitest.Plain), nil))
	if !apitest.HasKeys(revoked, raKeyFields...) {
		t.Fatalf("吊销应答的键集不对：%v", revoked.Keys)
	}
	if apitest.Str(revoked, "revoked_at") == "" || apitest.Str(revoked, "key_id") != apitest.Str(made, "key_id") ||
		apitest.Str(revoked, "revoked_by") != apitest.Plain || apitest.Str(revoked, "label") != "生产" ||
		apitest.Str(revoked, "fingerprint") != apitest.Str(made, "fingerprint") {
		t.Fatalf("吊销应答 = %s", py.Repr(revoked))
	}
	after := e.Values("SELECT ciphertext, iv, master_key_id, revoked_at, revoked_by FROM repository_webhook_keys WHERE key_id = CAST($1 AS uuid)",
		apitest.Str(made, "key_id"))
	if len(after) != 1 || after[0][0] != nil || after[0][1] != nil || after[0][2] != nil || after[0][4] != apitest.Plain {
		t.Fatalf("吊销后密文 / iv / master_key_id 应为 NULL、revoked_by 应是申请人：%v", after)
	}
	if got := raData(e, raCall(e, http.MethodGet, "/v1/webhook-keys/"+apitest.Str(made, "key_id"), svcHeaders(e), nil)); got != nil {
		t.Fatalf("吊销后接入层应取不到密钥，得到 %s", py.Repr(got))
	}
	apitest.Want(t, "重复吊销的应答", raObj(e, raCall(e, http.MethodDelete, path, e.UserHeaders(apitest.Plain), nil)), revoked)
	if rows := raAudit(e, "repository.webhook_key_revoked"); len(rows) != 1 {
		t.Fatalf("repository.webhook_key_revoked 应恰有 1 行，得到 %d 行", len(rows))
	}
	e.Fail(raCall(e, http.MethodDelete, "/v1/repo-access/"+rid+"/webhook-keys/"+pgtest.NewID(t), e.UserHeaders(apitest.Plain), nil),
		404, "not_found")
	e.Fail(raCall(e, http.MethodDelete, "/v1/repo-access/"+rid+"/webhook-keys/not-a-uuid", e.UserHeaders(apitest.Admin), nil),
		404, "not_found")
	// 腾出名额后可以再生成；管理员也能给别人的仓库生成
	adminKey := raObj(e, raMakeKey(e, rid, apitest.Admin, py.NewOD("label", "管理员加的")))
	if apitest.Str(adminKey, "created_by") != apitest.Admin {
		t.Fatalf("管理员生成的密钥 = %s", py.Repr(adminKey))
	}
	if n := apitest.IntAt(t, raObj(e, raCall(e, http.MethodGet, "/v1/repo-access/"+rid, e.UserHeaders(apitest.Plain), nil)), "active_keys"); n != 2 {
		t.Fatalf("active_keys = %d，应为 2", n)
	}
	keys := raObj(e, raCall(e, http.MethodGet, "/v1/repo-access/"+rid+"/webhook-keys", e.UserHeaders(apitest.Plain), nil))
	items := raItems(t, keys)
	apitest.Want(t, "密钥列表的编号", raPick(items, "key_id"),
		[]any{apitest.Str(made, "key_id"), apitest.Str(second, "key_id"), apitest.Str(adminKey, "key_id")})
	alive := make([]any, 0, len(items))
	for _, item := range items {
		alive = append(alive, apitest.Val(item, "revoked_at") == nil)
	}
	apitest.Want(t, "密钥列表里未吊销的", alive, []any{false, true, true})
}

// raBytes：库里的 bytea → 字节切片。
func raBytes(t *testing.T, v any, what string) []byte {
	t.Helper()
	switch x := v.(type) {
	case []byte:
		return x
	case string:
		return []byte(x)
	}
	t.Fatalf("%s 不是字节串：%T", what, v)
	return nil
}

func TestRA6_SuspendExpireAndRenew(t *testing.T) {
	e := newRAEnv(t)
	repo := raConnected(e, apitest.Plain, "ohpcd/lifecycle", nil)
	rid := apitest.Str(repo, "repo_id")
	key := raObj(e, raMakeKey(e, rid, "", nil))
	lookup := "/v1/webhook-keys/" + apitest.Str(key, "key_id")
	// 停用：只有管理员；停用期间接入层取不到密钥、不能生成、不能续期
	e.Fail(raCall(e, http.MethodPost, "/v1/repo-access/"+rid+"/suspend", e.UserHeaders(apitest.Plain), nil), 403, "forbidden")
	down := raObj(e, raCall(e, http.MethodPost, "/v1/repo-access/"+rid+"/suspend", e.UserHeaders(apitest.Admin), nil))
	if apitest.Str(down, "state") != "suspended" || apitest.Str(down, "updated_by") != apitest.Admin {
		t.Fatalf("停用后的仓库接入 = %s", py.Repr(down))
	}
	paused := raObj(e, raCall(e, http.MethodGet, lookup, svcHeaders(e), nil))
	if apitest.Str(paused, "state") != "suspended" {
		t.Fatalf("停用期间接入层取到的 = %s", py.Repr(paused))
	}
	if _, has := paused.Get("secret"); has {
		t.Fatal("停用期间接入层不应取到 secret")
	}
	e.Fail(raMakeKey(e, rid, "", nil), 409, "repository_not_active")
	e.Fail(raCall(e, http.MethodPost, "/v1/repo-access/"+rid+"/renew", e.UserHeaders(apitest.Plain), py.NewOD("term_days", apitest.Num(30))),
		409, "repository_suspended")
	// 恢复：密钥还在，继续可用；重复恢复无副作用
	up := raObj(e, raCall(e, http.MethodPost, "/v1/repo-access/"+rid+"/resume", e.UserHeaders(apitest.Admin), nil))
	if apitest.Str(up, "state") != "active" {
		t.Fatalf("恢复后的仓库接入 = %s", py.Repr(up))
	}
	apitest.Want(t, "重复恢复的应答",
		raObj(e, raCall(e, http.MethodPost, "/v1/repo-access/"+rid+"/resume", e.UserHeaders(apitest.Admin), nil)), up)
	if got := apitest.Str(raObj(e, raCall(e, http.MethodGet, lookup, svcHeaders(e), nil)), "secret"); got != apitest.Str(key, "secret") {
		t.Fatal("恢复后接入层取到的应仍是原来那把密钥")
	}
	// 续期：没到期时从原到期时间起算，申请人自己就能续
	first := raParse(t, apitest.Str(repo, "expires_at"))
	renewed := raObj(e, raCall(e, http.MethodPost, "/v1/repo-access/"+rid+"/renew", e.UserHeaders(apitest.Plain), py.NewOD("term_days", apitest.Num(30))))
	if gap := raParse(t, apitest.Str(renewed, "expires_at")).Sub(first).Seconds(); gap < 30*86400-5 || gap > 30*86400+5 {
		t.Fatalf("续期后的到期时间距原到期时间 %.1f 秒，应约为 30 天", gap)
	}
	if apitest.Str(renewed, "updated_by") != apitest.Plain {
		t.Fatalf("续期后的仓库接入 = %s", py.Repr(renewed))
	}
	e.Fail(raCall(e, http.MethodPost, "/v1/repo-access/"+rid+"/renew", e.UserHeaders(apitest.Plain), py.NewOD("term_days", apitest.Num(0))),
		422, "validation_error")
	e.Fail(raCall(e, http.MethodPost, "/v1/repo-access/"+rid+"/renew", e.UserHeaders(raBob), py.NewOD("term_days", apitest.Num(30))),
		404, "not_found")
	// 到期：把到期时间改到过去
	e.Exec("UPDATE repositories SET expires_at = now() - interval '1 hour' WHERE repo_id = CAST($1 AS uuid)", rid)
	expired := raObj(e, raCall(e, http.MethodGet, "/v1/repo-access/"+rid, e.UserHeaders(apitest.Admin), nil))
	if apitest.Str(expired, "state") != "expired" {
		t.Fatalf("到期后的仓库接入 = %s", py.Repr(expired))
	}
	lapsed := raObj(e, raCall(e, http.MethodGet, lookup, svcHeaders(e), nil))
	if apitest.Str(lapsed, "state") != "expired" {
		t.Fatalf("到期后接入层取到的 = %s", py.Repr(lapsed))
	}
	if _, has := lapsed.Get("secret"); has {
		t.Fatal("到期后接入层不应取到 secret")
	}
	e.Fail(raMakeKey(e, rid, "", nil), 409, "repository_not_active")
	// 列表按状态过滤
	raConnected(e, apitest.Plain, "ohpcd/other", nil)
	for _, c := range []struct {
		state string
		names []any
	}{
		{"expired", []any{"ohpcd/lifecycle"}},
		{"active", []any{"ohpcd/other"}},
		{"suspended", []any{}},
	} {
		got := raObj(e, raCall(e, http.MethodGet, "/v1/repo-access?state="+c.state, e.UserHeaders(apitest.Admin), nil))
		apitest.Want(t, "state="+c.state+" 的仓库列表", raPick(raItems(t, got), "full_name"), c.names)
	}
	e.Fail(raCall(e, http.MethodGet, "/v1/repo-access?state=bogus", e.UserHeaders(apitest.Admin), nil), 422, "validation_error")
	// 到期后续期：从现在起算，原密钥恢复可用
	before := time.Now().UTC()
	revived := raObj(e, raCall(e, http.MethodPost, "/v1/repo-access/"+rid+"/renew", e.UserHeaders(apitest.Admin), py.NewOD("term_days", apitest.Num(90))))
	days := raParse(t, apitest.Str(revived, "expires_at")).Sub(before).Seconds() / 86400
	if !(89.99 < days && days < 90.01) || apitest.Str(revived, "state") != "active" || apitest.Str(revived, "updated_by") != apitest.Admin {
		t.Fatalf("到期后续期 = %.5f 天（应约为 90 天）：%s", days, py.Repr(revived))
	}
	if got := apitest.Str(raObj(e, raCall(e, http.MethodGet, lookup, svcHeaders(e), nil)), "secret"); got != apitest.Str(key, "secret") {
		t.Fatal("续期后接入层取到的应仍是原来那把密钥")
	}
	// 审计轨迹：这条仓库上发生过的接入事件，按先后
	raWantRows(t, "这条仓库的接入审计轨迹",
		e.Values("SELECT event_type, actor FROM audit_events WHERE event_type LIKE 'repository.%' "+
			"AND (payload->>'repo_id' = $1 OR payload->>'full_name' = 'ohpcd/lifecycle') ORDER BY seq", rid),
		[][]any{
			{"repository.access_requested", apitest.Plain},
			{"repository.registered", apitest.Admin},
			{"repository.access_granted", apitest.Admin},
			{"repository.webhook_key_created", apitest.Plain},
			{"repository.suspended", apitest.Admin},
			{"repository.resumed", apitest.Admin},
			{"repository.renewed", apitest.Plain},
			{"repository.renewed", apitest.Admin},
		})
	registered, ok := apitest.Int(e.Scalar("SELECT count(*) FROM audit_events WHERE event_type = 'repository.registered'"))
	if !ok || registered != 2 {
		t.Fatalf("repository.registered 应恰有 2 条，得到 %v", registered)
	}
}

func TestRA7_SettingsAndSearch(t *testing.T) {
	e := newRAEnv(t)
	repo := raConnected(e, apitest.Plain, "ohpcd/settings", nil)
	rid := apitest.Str(repo, "repo_id")
	path := "/v1/repo-access/" + rid
	// 降到 strong 以下要先有一台能接降级任务的工位：这里是一台平台运营的公共机器
	raPublicMachine(e, "host-public-ra7")
	changed := raObj(e, raCall(e, http.MethodPatch, path, e.UserHeaders(apitest.Admin), py.NewOD("min_isolation_level", "workspace")))
	if apitest.Str(changed, "min_isolation_level") != "workspace" || apitest.Str(changed, "updated_by") != apitest.Admin {
		t.Fatalf("改设置后的仓库接入 = %s", py.Repr(changed))
	}
	raWantRows(t, "repository.settings_updated 的审计行",
		e.Values("SELECT actor, payload->>'previous', payload->>'min_isolation_level' FROM audit_events WHERE event_type = $1 ORDER BY seq",
			"repository.settings_updated"),
		[][]any{{apitest.Admin, "strong", "workspace"}})
	for _, bad := range []string{"Strong", "none", ""} {
		e.Fail(raCall(e, http.MethodPatch, path, e.UserHeaders(apitest.Admin), py.NewOD("min_isolation_level", bad)),
			422, "validation_error")
	}
	e.Fail(raCall(e, http.MethodPatch, path, e.UserHeaders(apitest.Plain), py.NewOD("min_isolation_level", "workspace")),
		403, "forbidden")
	e.Fail(raCall(e, http.MethodPatch, "/v1/repo-access/"+pgtest.NewID(t), e.UserHeaders(apitest.Admin),
		py.NewOD("min_isolation_level", "workspace")), 404, "not_found")
	e.Fail(raCall(e, http.MethodPatch, "/v1/repo-access/not-a-uuid", e.UserHeaders(apitest.Admin),
		py.NewOD("min_isolation_level", "workspace")), 404, "not_found")
	e.Fail(raCall(e, http.MethodGet, "/v1/repo-access/not-a-uuid", e.UserHeaders(apitest.Admin), nil), 404, "not_found")
	// 前缀搜索与仓库登记接口同口径：下划线不当通配（当成通配的话 ohpcd/settings 也会被搜出来）
	raConnected(e, apitest.Plain, "ohpcd/set_thing", nil)
	for _, who := range []string{apitest.Admin, apitest.Plain} {
		got := raObj(e, raCall(e, http.MethodGet, "/v1/repo-access?q=OHPCD/SET_", e.UserHeaders(who), nil))
		apitest.Want(t, who+" 的搜索结果", raPick(raItems(t, got), "full_name"), []any{"ohpcd/set_thing"})
	}
	e.Fail(raCall(e, http.MethodGet, "/v1/repo-access?q=ohpcd%", e.UserHeaders(apitest.Admin), nil), 422, "validation_error")
}
