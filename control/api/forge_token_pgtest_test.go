package api_test

import (
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apitest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"net/http"
	"strings"
	"testing"
)

// 内核的测试（经接口层走 HTTP、真库）

const (
	ftTokenA = "ft-token-alpha-00001"
	ftTokenB = "ft-token-beta-000002"
)

// ftWantNoToken：一条门户应答的原文里不含令牌。
func ftWantNoToken(t *testing.T, what string, r apitest.Resp, token string) {
	t.Helper()
	if strings.Contains(r.Text, token) {
		t.Fatalf("%s：应答原文里出现了访问令牌", what)
	}
}

// TestForgeToken_WhoMayCallWhat：门户接口要登录（服务令牌不算用户）；给接入层的那一条只认服务令牌；
// 被拒的请求不留痕。
func TestForgeToken_WhoMayCallWhat(t *testing.T) {
	e := newRAEnv(t)
	before := runCount(e, "audit_events")
	rid := pgtest.NewID(t)
	qid := pgtest.NewID(t)
	body := py.NewOD("value", ftTokenA)

	// 没登录：五条门户接口都是 401
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/v1/repo-access/" + rid + "/forge-token"},
		{http.MethodPut, "/v1/repo-access/" + rid + "/forge-token"},
		{http.MethodDelete, "/v1/repo-access/" + rid + "/forge-token"},
		{http.MethodGet, "/v1/repo-access-requests/" + qid + "/forge-token"},
		{http.MethodPut, "/v1/repo-access-requests/" + qid + "/forge-token"},
	} {
		e.Fail(raCall(e, c.method, c.path, nil, nil), 401, "auth_required")
	}
	// 服务令牌不是门户用户
	e.Fail(raCall(e, http.MethodPut, "/v1/repo-access-requests/"+qid+"/forge-token", svcHeaders(e), body), 401, "auth_invalid_token")
	e.Fail(raCall(e, http.MethodPut, "/v1/repo-access/"+rid+"/forge-token", svcHeaders(e), body), 401, "auth_invalid_token")
	// 给接入层的那一条：管理员和普通用户都不行（不透露有这个接口）；服务令牌可以问
	for _, who := range []string{apitest.Admin, apitest.Plain} {
		e.Fail(raCall(e, http.MethodGet, "/v1/forge-token?provider=atomgit&full_name=ohpcd%2Fnobody",
			e.UserHeaders(who), nil), 401, "auth_invalid_token")
	}
	if got := raData(e, raCall(e, http.MethodGet, "/v1/forge-token?provider=atomgit&full_name=ohpcd%2Fnobody",
		svcHeaders(e), nil)); got != nil {
		t.Fatalf("没有令牌的仓库应答 data 应为 null，得到 %s", py.Repr(got))
	}
	// 路径上的编号不是 UUID：404
	e.Fail(raCall(e, http.MethodGet, "/v1/repo-access/not-a-uuid/forge-token", e.UserHeaders(apitest.Plain), nil), 404, "not_found")
	e.Fail(raCall(e, http.MethodGet, "/v1/repo-access-requests/not-a-uuid/forge-token", e.UserHeaders(apitest.Plain), nil), 404, "not_found")

	if n := runCount(e, "audit_events"); n != before {
		t.Fatalf("audit_events 多出 %d 行，这些请求不应留痕（基线 %d 行，现在 %d 行）", n-before, before, n)
	}
}

// TestForgeToken_RequestThenRepoOverHTTP：申请人在申请上写令牌 → 接入层审批之前就取得到 → 批准后转到仓库名下
// → 在设置里替换、删除。每一步的门户应答里都没有令牌原文。
func TestForgeToken_RequestThenRepoOverHTTP(t *testing.T) {
	e := newRAEnv(t)
	req := raRequest(e, apitest.Plain, "ohpcd/ft-http", nil)
	path := "/v1/repo-access-requests/" + apitest.Str(req, "request_id") + "/forge-token"

	// 还没有
	st := raObj(e, raCall(e, http.MethodGet, path, e.UserHeaders(apitest.Plain), nil))
	apitest.Want(t, "还没写令牌", st, py.NewOD("request_id", apitest.Str(req, "request_id"), "forge_token_set", false))
	// 别人看不到
	e.Fail(raCall(e, http.MethodGet, path, e.UserHeaders(raBob), nil), 404, "not_found")
	e.Fail(raCall(e, http.MethodPut, path, e.UserHeaders(raBob), py.NewOD("value", ftTokenA)), 404, "not_found")

	// 请求体：value 必填、是一整串
	for _, c := range []struct {
		name string
		body *py.OD
	}{
		{"没给 value", py.NewOD()},
		{"空串", py.NewOD("value", "")},
		{"全是空白", py.NewOD("value", "   ")},
		{"不是字符串", py.NewOD("value", 7)},
		{"中间有空白", py.NewOD("value", "ab cd")},
	} {
		e.Fail(raCall(e, http.MethodPut, path, e.UserHeaders(apitest.Plain), c.body), 422, "validation_error")
	}
	// 被拒的请求不留令牌
	if got := raData(e, raCall(e, http.MethodGet, "/v1/forge-token?provider=atomgit&full_name=ohpcd%2Fft-http", svcHeaders(e), nil)); got != nil {
		t.Fatalf("格式不对的请求不应落库，接入层却取到了 %s", py.Repr(got))
	}

	// 写入
	r := raCall(e, http.MethodPut, path, e.UserHeaders(apitest.Plain), py.NewOD("value", ftTokenA))
	set := raObj(e, r)
	ftWantNoToken(t, "写入令牌的应答", r, ftTokenA)
	apitest.Want(t, "写入令牌", set, py.NewOD("request_id", apitest.Str(req, "request_id"), "forge_token_set", true))
	r = raCall(e, http.MethodGet, path, e.UserHeaders(apitest.Admin), nil)
	apitest.Want(t, "管理员看到已设置", raObj(e, r), py.NewOD("request_id", apitest.Str(req, "request_id"), "forge_token_set", true))
	ftWantNoToken(t, "查看申请令牌状态的应答", r, ftTokenA)

	// 接入层：审批之前取到的是申请人附带的那一枚（repo_id 为 null）
	lookup := "/v1/forge-token?provider=ATOMGIT&full_name=OHPCD%2FFT-HTTP"
	r = raCall(e, http.MethodGet, lookup, svcHeaders(e), nil)
	apitest.Want(t, "审批之前接入层取到的", raObj(e, r), py.NewOD("repo_id", nil, "token", ftTokenA))

	// 撤回之后就没有了；已处理的申请不能再写
	raObj(e, raCall(e, http.MethodPost, "/v1/repo-access-requests/"+apitest.Str(req, "request_id")+"/cancel", e.UserHeaders(apitest.Plain), nil))
	if got := raData(e, raCall(e, http.MethodGet, lookup, svcHeaders(e), nil)); got != nil {
		t.Fatalf("撤回之后接入层不应再取到，得到 %s", py.Repr(got))
	}
	e.Fail(raCall(e, http.MethodPut, path, e.UserHeaders(apitest.Plain), py.NewOD("value", ftTokenA)), 409, "request_not_pending")

	// 重新申请 → 写入 → 批准：转到仓库名下，接入层取到的带仓库编号
	req = raRequest(e, apitest.Plain, "ohpcd/ft-http", nil)
	path = "/v1/repo-access-requests/" + apitest.Str(req, "request_id") + "/forge-token"
	raObj(e, raCall(e, http.MethodPut, path, e.UserHeaders(apitest.Plain), py.NewOD("value", ftTokenA)))
	decided := raDecide(e, apitest.Str(req, "request_id"), py.NewOD("approve", true))
	rid := apitest.Str(decided, "repo_id")
	apitest.Want(t, "批准之后接入层取到的", raObj(e, raCall(e, http.MethodGet, lookup, svcHeaders(e), nil)),
		py.NewOD("repo_id", rid, "token", ftTokenA))

	// 设置：申请人看得到状态（能改）；替换；只读成员能看不能改
	repo := "/v1/repo-access/" + rid + "/forge-token"
	r = raCall(e, http.MethodGet, repo, e.UserHeaders(apitest.Plain), nil)
	st = raObj(e, r)
	ftWantNoToken(t, "仓库令牌状态的应答", r, ftTokenA)
	apitest.Want(t, "批准之后的仓库令牌状态", raWithout(st, "updated_at"),
		py.NewOD("repo_id", rid, "forge_token_set", true, "updated_by", apitest.Plain, "can_manage", true))
	if apitest.Str(st, "updated_at") == "" {
		t.Fatal("批准之后 updated_at 应有值")
	}
	// 外人按不存在回答
	e.Fail(raCall(e, http.MethodPut, repo, e.UserHeaders(raBob), py.NewOD("value", ftTokenB)), 404, "not_found")
	e.Fail(raCall(e, http.MethodDelete, repo, e.UserHeaders(raBob), nil), 404, "not_found")
	// 只读成员：看得到（不能改），改与删都是 403
	raObj(e, raCall(e, http.MethodPost, "/v1/repo-access/"+rid+"/members", e.UserHeaders(apitest.Plain),
		py.NewOD("username", raBob, "role", "reader")))
	r = raCall(e, http.MethodGet, repo, e.UserHeaders(raBob), nil)
	st = raObj(e, r)
	ftWantNoToken(t, "只读成员看到的状态", r, ftTokenA)
	apitest.Want(t, "只读成员看到的状态", raWithout(st, "updated_at"),
		py.NewOD("repo_id", rid, "forge_token_set", true, "updated_by", apitest.Plain, "can_manage", false))
	ciWantRole(e, raCall(e, http.MethodPut, repo, e.UserHeaders(raBob), py.NewOD("value", ftTokenB)), "secrets")
	ciWantRole(e, raCall(e, http.MethodDelete, repo, e.UserHeaders(raBob), nil), "secrets")

	r = raCall(e, http.MethodPut, repo, e.UserHeaders(apitest.Admin), py.NewOD("value", ftTokenB))
	ftWantNoToken(t, "替换令牌的应答", r, ftTokenB)
	st = raObj(e, r)
	apitest.Want(t, "管理员替换之后的应答", raWithout(st, "updated_at"),
		py.NewOD("repo_id", rid, "forge_token_set", true, "updated_by", apitest.Admin, "can_manage", true))
	apitest.Want(t, "接入层取到换过的那一枚", raObj(e, raCall(e, http.MethodGet, lookup, svcHeaders(e), nil)),
		py.NewOD("repo_id", rid, "token", ftTokenB))

	// 删除：幂等；接入层取不到；状态回到「没有」
	for range 2 {
		r = raCall(e, http.MethodDelete, repo, e.UserHeaders(apitest.Plain), nil)
		apitest.Want(t, "删除之后的应答", raObj(e, r), py.NewOD(
			"repo_id", rid, "forge_token_set", false, "updated_at", nil, "updated_by", nil, "can_manage", true))
	}
	if got := raData(e, raCall(e, http.MethodGet, lookup, svcHeaders(e), nil)); got != nil {
		t.Fatalf("删除之后接入层不应再取到，得到 %s", py.Repr(got))
	}
	apitest.Want(t, "删除之后的状态", raObj(e, raCall(e, http.MethodGet, repo, e.UserHeaders(apitest.Plain), nil)), py.NewOD(
		"repo_id", rid, "forge_token_set", false, "updated_at", nil, "updated_by", nil, "can_manage", true))

	// 审计里只有编号与仓库名，没有令牌
	for _, eventType := range []string{"repo_forge_token_stored", "repo_forge_token_deleted"} {
		for _, row := range e.Values("SELECT actor, payload::text FROM audit_events WHERE event_type = $1", eventType) {
			for _, cell := range row {
				if text, _ := cell.(string); strings.Contains(text, ftTokenA) || strings.Contains(text, ftTokenB) {
					t.Fatalf("%s 的审计行里出现了访问令牌", eventType)
				}
			}
		}
	}
}
