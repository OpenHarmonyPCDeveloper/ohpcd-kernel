package api_test

import (
	"fmt"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apitest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"
)

// 内核的测试（经接口层走 HTTP、真库）

// rvVariablePath：某仓库的变量接口（列表）的路径；单个变量的路径在它后面接 /名字。
func rvVariablePath(rid string) string {
	return "/v1/repo-access/" + rid + "/variables"
}

// rvPut：PUT /v1/repo-access/{repo_id}/variables/{name}，请求体 {"value": value}。名字在路径里：与 httpx 一样先做
// 百分号编码（带空格的、非 ASCII 的名字），服务端解回来再核规则。
func rvPut(e *apitest.Env, rid, name string, value any, who string) apitest.Resp {
	return raCall(e, http.MethodPut, rvVariablePath(rid)+"/"+url.PathEscape(name), e.UserHeaders(who), py.NewOD("value", value))
}

// rvDelete：DELETE /v1/repo-access/{repo_id}/variables/{name}。
func rvDelete(e *apitest.Env, rid, name, who string) apitest.Resp {
	return raCall(e, http.MethodDelete, rvVariablePath(rid)+"/"+url.PathEscape(name), e.UserHeaders(who), nil)
}

// rvListed：列表里的全部项；顺带钉住应答只有 items 一个键。
func rvListed(e *apitest.Env, rid, who string) []*py.OD {
	e.T.Helper()
	listed := raObj(e, raCall(e, http.MethodGet, rvVariablePath(rid), e.UserHeaders(who), nil))
	if !apitest.HasKeys(listed, "items") {
		e.T.Fatalf("变量列表应只有 items 一个键：%v", listed.Keys)
	}
	return raItems(e.T, listed)
}

// rvPick：列表各项里的某几个键（名字、值、更新人……），按列表的顺序；拿来做逐项的相等断言。
func rvPick(items []*py.OD, keys ...string) []any {
	out := make([]any, 0, len(items))
	for _, item := range items {
		out = append(out, runPick(item, keys...))
	}
	return out
}

// rvVariableRows：repo_variables 表里有几行。
func rvVariableRows(e *apitest.Env) int64 {
	e.T.Helper()
	n, ok := apitest.Int(e.Scalar("SELECT count(*) FROM repo_variables"))
	if !ok {
		e.T.Fatal("repo_variables 表的行数不是整数")
	}
	return n
}

// test_rv1_who_may_manage_variables
func TestRV1_WhoMayManageVariables(t *testing.T) {
	e := newRAEnv(t)
	rid := rsConnect(e, apitest.Plain, "ohpcd/rv1")
	path := rvVariablePath(rid)
	e.Fail(raCall(e, http.MethodGet, path, nil, nil), 401, "auth_required")
	// 服务令牌不是门户用户
	e.Fail(raCall(e, http.MethodGet, path, svcHeaders(e), nil), 401, "auth_invalid_token")
	e.Fail(raCall(e, http.MethodPut, path+"/A", svcHeaders(e), py.NewOD("value", "x")), 401, "auth_invalid_token")
	e.Fail(raCall(e, http.MethodDelete, path+"/A", nil, nil), 401, "auth_required")
	if items := rvListed(e, rid, apitest.Plain); len(items) != 0 {
		t.Fatalf("刚接入的仓库不该有变量：%v", items)
	}
	// 申请人本人可以；管理员也可以（管理员对别人的仓库是 viewer=None）
	first := raObj(e, rvPut(e, rid, "one", "1", apitest.Plain))
	if !apitest.HasKeys(first, "name", "value", "created", "updated_at", "updated_by") || apitest.Str(first, "name") != "ONE" ||
		apitest.Val(first, "value") != "1" || apitest.Val(first, "created") != true || apitest.Str(first, "updated_by") != apitest.Plain ||
		apitest.Str(first, "updated_at") == "" {
		t.Fatalf("申请人新建变量的应答不对：%s", py.Repr(first))
	}
	raObj(e, rvPut(e, rid, "two", "2", apitest.Admin))
	for _, who := range []string{apitest.Plain, apitest.Admin} {
		items := rvListed(e, rid, who)
		apitest.Want(t, who+" 看到的变量（名字、值）", rvPick(items, "name", "value"),
			[]any{py.NewOD("name", "ONE", "value", "1"), py.NewOD("name", "TWO", "value", "2")})
		for _, item := range items {
			if !apitest.HasKeys(item, "name", "value", "updated_at", "updated_by") {
				t.Fatalf("%s 看到的变量项应只有 name / value / updated_at / updated_by 四个键：%v", who, item.Keys)
			}
		}
	}
	// 别人看不到这个仓库 → 404（与「仓库不存在」一个样子）
	e.Fail(raCall(e, http.MethodGet, path, e.UserHeaders(raBob), nil), 404, "not_found")
	e.Fail(rvPut(e, rid, "three", "3", raBob), 404, "not_found")
	e.Fail(rvDelete(e, rid, "one", raBob), 404, "not_found")
	missing := rvVariablePath(pgtest.NewID(t))
	e.Fail(raCall(e, http.MethodGet, missing, e.UserHeaders(apitest.Admin), nil), 404, "not_found")
	e.Fail(raCall(e, http.MethodPut, missing+"/A", e.UserHeaders(apitest.Admin), py.NewOD("value", "x")), 404, "not_found")
	e.Fail(raCall(e, http.MethodDelete, missing+"/A", e.UserHeaders(apitest.Admin), nil), 404, "not_found")
}

// test_rv2_name_and_value_rules
func TestRV2_NameAndValueRules(t *testing.T) {
	e := newRAEnv(t)
	rid := rsConnect(e, apitest.Plain, "ohpcd/rv2")
	const limit = 48 * 1024
	for _, name := range []string{"1abc", "GITHUB_TOKEN", "github_x", "a-b", "a b", "a.b", strings.Repeat("x", 65), "名字"} {
		e.Fail(rvPut(e, rid, name, "x", apitest.Admin), 422, "repo_variable_name")
	}
	// 纯 ASCII 的超长值先被请求体校验（按字符数）拦下
	e.Fail(rvPut(e, rid, "ok", strings.Repeat("v", limit+1), apitest.Admin), 422, "validation_error")
	// 16001 个三字节字符：字符数不到上限，字节数超了 → 服务层按字节数拦下
	e.Fail(rvPut(e, rid, "ok", strings.Repeat("字", limit/3+1), apitest.Admin), 422, "repo_variable_value")
	if n := rvVariableRows(e); n != 0 {
		t.Fatalf("不合规矩的请求不该落任何一行：repo_variables 表里有 %d 行", n)
	}
	// value 缺失 / 不是字符串：请求体校验就拦下了，都是 422
	for _, body := range []*py.OD{py.NewOD("value", apitest.Num(1)), py.NewOD("value", nil), py.NewOD()} {
		if r := raCall(e, http.MethodPut, rvVariablePath(rid)+"/another", e.UserHeaders(apitest.Admin), body); r.Status != 422 {
			t.Errorf("请求体 %s 应当 422，得到 %d %s", py.Repr(body), r.Status, r.Text)
		}
	}
	if n := rvVariableRows(e); n != 0 {
		t.Fatalf("不合规矩的请求不该落任何一行：repo_variables 表里有 %d 行", n)
	}
	// 与密钥不同：空值是一个合法的变量
	empty := raObj(e, rvPut(e, rid, "empty", "", apitest.Admin))
	if apitest.Val(empty, "value") != "" || apitest.Val(empty, "created") != true {
		t.Fatalf("空值的变量应能新建：%s", py.Repr(empty))
	}
	// 正好 48 KB 的字节数可以；下划线开头、大小写混写可以；GITHUB_ 只是不许出现在开头
	raObj(e, rvPut(e, rid, "ok", strings.Repeat("v", limit), apitest.Admin))
	raObj(e, rvPut(e, rid, "_Mixed_Name_9", "x", apitest.Admin))
	raObj(e, rvPut(e, rid, "githubx", "x", apitest.Admin))
	raObj(e, rvPut(e, rid, "my_github_token", "x", apitest.Admin))
	// 列表按名字排（顺序跟数据库的排序规则走，这里只看有哪些）
	got := make([]string, 0)
	for _, item := range rvListed(e, rid, apitest.Plain) {
		got = append(got, apitest.Str(item, "name"))
	}
	sort.Strings(got)
	apitest.Want(t, "仓库里的变量名（排序后）", got, []string{"EMPTY", "GITHUBX", "MY_GITHUB_TOKEN", "OK", "_MIXED_NAME_9"})
}

// test_rv3_put_is_upsert_and_the_value_is_plain_configuration
func TestRV3_PutIsUpsertAndTheValueIsPlainConfiguration(t *testing.T) {
	e := newRAEnv(t)
	rid := rsConnect(e, apitest.Plain, "ohpcd/rv3")
	first := raObj(e, rvPut(e, rid, "app_name", "shop", apitest.Admin))
	if !apitest.HasKeys(first, "name", "value", "created", "updated_at", "updated_by") || apitest.Str(first, "name") != "APP_NAME" ||
		apitest.Val(first, "value") != "shop" || apitest.Val(first, "created") != true || apitest.Str(first, "updated_by") != apitest.Admin {
		t.Fatalf("新建变量的应答不对：%s", py.Repr(first))
	}
	// 名字不分大小写：换个大小写再写是替换，不是新建
	again := raObj(e, rvPut(e, rid, "App_Name", "mall", apitest.Admin))
	if apitest.Val(again, "created") != false || apitest.Str(again, "name") != "APP_NAME" || apitest.Val(again, "value") != "mall" {
		t.Fatalf("替换变量的应答不对：%s", py.Repr(again))
	}
	items := rvListed(e, rid, apitest.Plain)
	apitest.Want(t, "列表里的变量（名字、值、更新人）", rvPick(items, "name", "value", "updated_by"),
		[]any{py.NewOD("name", "APP_NAME", "value", "mall", "updated_by", apitest.Admin)})
	// 列表里的更新时间就是替换那一次写入的时刻
	if len(items) != 1 || apitest.Val(items[0], "updated_at") != apitest.Val(again, "updated_at") {
		t.Errorf("列表里的更新时间是 %s，替换的应答里是 %s", py.Repr(rvPick(items, "updated_at")), py.Repr(apitest.Val(again, "updated_at")))
	}
	// 库里只有一行；变量是配置，明文存放（同 GitHub 的配置变量）
	raWantRows(t, "repo_variables 表里的行", e.Values("SELECT name, value, updated_by FROM repo_variables"),
		[][]any{{"APP_NAME", "mall", apitest.Admin}})
}

// test_rv4_at_most_500_variables_and_256_kb_per_repository
func TestRV4_AtMost500VariablesAnd256KBPerRepository(t *testing.T) {
	e := newRAEnv(t)
	rid := rsConnect(e, apitest.Plain, "ohpcd/rv4a")
	// 先直接在库里铺 499 个（省得走 499 次接口），第 500 个走接口
	e.Exec("INSERT INTO repo_variables (repo_id, name, value, updated_by) "+
		"SELECT CAST($1 AS uuid), 'V' || g, 'x', $2 FROM generate_series(1, 499) AS g", pgtest.MustUUID(e.T, rid), apitest.Admin)
	raObj(e, rvPut(e, rid, "s500", "x", apitest.Admin))
	if n := len(rvListed(e, rid, apitest.Plain)); n != 500 {
		t.Fatalf("第 500 个建完之后列表里应仍是 500 项，得到 %d 项", n)
	}
	e.Fail(rvPut(e, rid, "s501", "x", apitest.Admin), 409, "repo_variable_limit")
	// 满了之后替换已有的可以；删掉一个就能再建一个
	raObj(e, rvPut(e, rid, "V1", "y", apitest.Admin))
	raObj(e, rvDelete(e, rid, "v1", apitest.Admin))
	raObj(e, rvPut(e, rid, "s501", "x", apitest.Admin))

	// 合计最大 256 KB：5 个 48 KB 正好 240 KB，再加一个就超了
	other := rsConnect(e, apitest.Plain, "ohpcd/rv4b")
	const size = 48 * 1024
	for i := 0; i < 5; i++ {
		raObj(e, rvPut(e, other, fmt.Sprintf("big%d", i), strings.Repeat("v", size), apitest.Admin))
	}
	e.Fail(rvPut(e, other, "big5", strings.Repeat("v", size), apitest.Admin), 409, "repo_variable_total_limit")
	apitest.Want(t, "另一个仓库的变量名", raPick(rvListed(e, other, apitest.Plain), "name"),
		[]any{"BIG0", "BIG1", "BIG2", "BIG3", "BIG4"})
	// 把一个缩短之后放得下
	raObj(e, rvPut(e, other, "BIG4", "short", apitest.Admin))
	raObj(e, rvPut(e, other, "big5", strings.Repeat("v", size), apitest.Admin))
	// 替换不重复计：把同一个换成同样大小不算超限
	raObj(e, rvPut(e, other, "BIG5", strings.Repeat("w", size), apitest.Admin))
	// 上限按仓库算：另一个仓库的合计不受影响
	third := rsConnect(e, apitest.Plain, "ohpcd/rv4c")
	raObj(e, rvPut(e, third, "big0", strings.Repeat("v", size), apitest.Admin))
}

// test_rv5_suspended_repository_can_list_and_delete_but_not_put
func TestRV5_SuspendedRepositoryCanListAndDeleteButNotPut(t *testing.T) {
	e := newRAEnv(t)
	rid := rsConnect(e, apitest.Plain, "ohpcd/rv5")
	raObj(e, rvPut(e, rid, "keep", "x", apitest.Admin))
	raObj(e, raCall(e, http.MethodPost, "/v1/repo-access/"+rid+"/suspend", e.UserHeaders(apitest.Admin), nil))
	e.Fail(rvPut(e, rid, "new", "x", apitest.Admin), 409, "repository_not_active")
	e.Fail(rvPut(e, rid, "keep", "y", apitest.Admin), 409, "repository_not_active")
	apitest.Want(t, "停用期间的变量（名字、值）", rvPick(rvListed(e, rid, apitest.Plain), "name", "value"),
		[]any{py.NewOD("name", "KEEP", "value", "x")})
	apitest.Want(t, "停用期间删除变量", raObj(e, rvDelete(e, rid, "keep", apitest.Plain)), py.NewOD("name", "KEEP", "deleted", true))
	if items := rvListed(e, rid, apitest.Plain); len(items) != 0 {
		t.Fatalf("删掉之后列表应为空：%v", items)
	}
	raObj(e, raCall(e, http.MethodPost, "/v1/repo-access/"+rid+"/resume", e.UserHeaders(apitest.Admin), nil))
	raObj(e, rvPut(e, rid, "new", "x", apitest.Admin))
	apitest.Want(t, "恢复之后的变量名", raPick(rvListed(e, rid, apitest.Plain), "name"), []any{"NEW"})
}

// test_rv6_audit_records_names_only
func TestRV6_AuditRecordsNamesOnly(t *testing.T) {
	e := newRAEnv(t)
	rid := rsConnect(e, apitest.Plain, "ohpcd/rv6")
	raObj(e, rvPut(e, rid, "one", "first", apitest.Plain))
	raObj(e, rvPut(e, rid, "one", "second", apitest.Plain))
	raWantAudit(t, "repository.variable_stored 的审计行", raAudit(e, audit.RepositoryVariableStored),
		py.NewOD("actor", apitest.Plain, "payload", py.NewOD("repo_id", rid, "name", "ONE", "created", true)),
		py.NewOD("actor", apitest.Plain, "payload", py.NewOD("repo_id", rid, "name", "ONE", "created", false)))
	apitest.Want(t, "第一次删除", raObj(e, rvDelete(e, rid, "one", apitest.Plain)), py.NewOD("name", "ONE", "deleted", true))
	apitest.Want(t, "重复删除", raObj(e, rvDelete(e, rid, "one", apitest.Plain)), py.NewOD("name", "ONE", "deleted", false))
	raWantAudit(t, "repository.variable_deleted 的审计行", raAudit(e, audit.RepositoryVariableDeleted),
		py.NewOD("actor", apitest.Plain, "payload", py.NewOD("repo_id", rid, "name", "ONE")))
	// 值不进审计（值读列表就有；审计只回答「谁在什么时候改了哪个变量」）
	everything := rsAuditText(e)
	if strings.Contains(everything, "first") || strings.Contains(everything, "second") {
		t.Fatal("变量的值不能进审计")
	}
	// 名字不合法的删除请求：422，不记审计
	e.Fail(rvDelete(e, rid, "1bad", apitest.Admin), 422, "repo_variable_name")
	if n, ok := apitest.Int(e.Scalar("SELECT count(*) FROM audit_events WHERE event_type LIKE 'repository.variable%'")); !ok || n != 3 {
		t.Fatalf("仓库变量的审计应恰有 3 条，得到 %v 条", n)
	}
}
