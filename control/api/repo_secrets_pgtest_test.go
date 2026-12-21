package api_test

import (
	"errors"
	"fmt"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apitest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	pgx "github.com/jackc/pgx/v5"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"
)

// 内核的测试（经接口层走 HTTP、真库）

// rsValue：一个像令牌的假值；断言它不出现在任何元数据与审计里。单元测试夹具值，不是凭证。
var rsValue = "ghp_" + strings.Repeat("v", 20)

// rsSecretPath：某仓库的密钥接口（列表）的路径；单把密钥的路径在它后面接 /名字。
func rsSecretPath(rid string) string {
	return "/v1/repo-access/" + rid + "/secrets"
}

// rsConnect：申请接入（用途 secrets、租期 30 天）+ 管理员批准；返回仓库编号（Python 的 connect）。
func rsConnect(e *apitest.Env, who, name string) string {
	e.T.Helper()
	return apitest.Str(raConnected(e, who, name, py.NewOD("purpose", "secrets", "term_days", apitest.Num(30))), "repo_id")
}

// rsPut：PUT /v1/repo-access/{repo_id}/secrets/{name}，请求体 {"value": value}。名字在路径里：与 httpx 一样先做
// 百分号编码（带空格的、非 ASCII 的名字），服务端解回来再核规则。
func rsPut(e *apitest.Env, rid, name string, value any, who string) apitest.Resp {
	return raCall(e, http.MethodPut, rsSecretPath(rid)+"/"+url.PathEscape(name), e.UserHeaders(who), py.NewOD("value", value))
}

// rsDelete：DELETE /v1/repo-access/{repo_id}/secrets/{name}。
func rsDelete(e *apitest.Env, rid, name, who string) apitest.Resp {
	return raCall(e, http.MethodDelete, rsSecretPath(rid)+"/"+url.PathEscape(name), e.UserHeaders(who), nil)
}

// rsNames：列表里的全部项；顺带钉住应答只有 items 一个键。
func rsNames(e *apitest.Env, rid, who string) []*py.OD {
	e.T.Helper()
	listed := raObj(e, raCall(e, http.MethodGet, rsSecretPath(rid), e.UserHeaders(who), nil))
	if !apitest.HasKeys(listed, "items") {
		e.T.Fatalf("密钥列表应只有 items 一个键：%v", listed.Keys)
	}
	return raItems(e.T, listed)
}

// rsRepoSecretRows：secrets 表里仓库密钥有几行（夹具自己放的那枚 git:read 不算）。
func rsRepoSecretRows(e *apitest.Env) int64 {
	e.T.Helper()
	n, ok := apitest.Int(e.Scalar("SELECT count(*) FROM secrets WHERE starts_with(label, 'repo:')"))
	if !ok {
		e.T.Fatal("secrets 表的行数不是整数")
	}
	return n
}

// rsAuditText：全部审计载荷拼成一串，用来断言「值没有进任何一条审计」。失败信息里不回显它。
func rsAuditText(e *apitest.Env) string {
	e.T.Helper()
	parts := make([]string, 0)
	for _, row := range e.Values("SELECT payload::text FROM audit_events") {
		parts = append(parts, accText(e.T, row[0], "审计载荷"))
	}
	return strings.Join(parts, " ")
}

// test_rs1_who_may_manage_secrets
func TestRS1_WhoMayManageSecrets(t *testing.T) {
	e := newRAEnv(t)
	rid := rsConnect(e, apitest.Plain, "ohpcd/rs1")
	path := rsSecretPath(rid)
	e.Fail(raCall(e, http.MethodGet, path, nil, nil), 401, "auth_required")
	// 服务令牌不是门户用户
	e.Fail(raCall(e, http.MethodGet, path, svcHeaders(e), nil), 401, "auth_invalid_token")
	e.Fail(raCall(e, http.MethodPut, path+"/A", svcHeaders(e), py.NewOD("value", "x")), 401, "auth_invalid_token")
	e.Fail(raCall(e, http.MethodDelete, path+"/A", nil, nil), 401, "auth_required")
	if items := rsNames(e, rid, apitest.Plain); len(items) != 0 {
		t.Fatalf("刚接入的仓库不该有密钥：%v", items)
	}
	// 申请人本人可以；管理员也可以（管理员对别人的仓库是 viewer=None）
	first := raObj(e, rsPut(e, rid, "one", "1", apitest.Plain))
	if !apitest.HasKeys(first, "name", "created", "updated_at", "updated_by") || apitest.Str(first, "name") != "ONE" ||
		apitest.Val(first, "created") != true || apitest.Str(first, "updated_at") == "" || apitest.Str(first, "updated_by") != apitest.Plain {
		t.Fatalf("申请人新建密钥的应答不对：%s", py.Repr(first))
	}
	raObj(e, rsPut(e, rid, "two", "2", apitest.Admin))
	for _, who := range []string{apitest.Plain, apitest.Admin} {
		items := rsNames(e, rid, who)
		apitest.Want(t, who+" 看到的密钥名", raPick(items, "name"), []any{"ONE", "TWO"})
		for _, item := range items {
			if !apitest.HasKeys(item, "name", "updated_at", "updated_by") {
				t.Fatalf("%s 看到的密钥项应只有 name / updated_at / updated_by 三个键：%v", who, item.Keys)
			}
		}
	}
	// 别人看不到这个仓库 → 404（与「仓库不存在」一个样子）
	e.Fail(raCall(e, http.MethodGet, path, e.UserHeaders(raBob), nil), 404, "not_found")
	e.Fail(rsPut(e, rid, "three", "3", raBob), 404, "not_found")
	e.Fail(rsDelete(e, rid, "one", raBob), 404, "not_found")
	missing := rsSecretPath(pgtest.NewID(t))
	e.Fail(raCall(e, http.MethodGet, missing, e.UserHeaders(apitest.Admin), nil), 404, "not_found")
	e.Fail(raCall(e, http.MethodPut, missing+"/A", e.UserHeaders(apitest.Admin), py.NewOD("value", "x")), 404, "not_found")
	e.Fail(raCall(e, http.MethodDelete, missing+"/A", e.UserHeaders(apitest.Admin), nil), 404, "not_found")
}

// test_rs2_name_and_value_rules
func TestRS2_NameAndValueRules(t *testing.T) {
	e := newRAEnv(t)
	rid := rsConnect(e, apitest.Plain, "ohpcd/rs2")
	const limit = 48 * 1024
	for _, name := range []string{"1abc", "GITHUB_TOKEN", "github_x", "a-b", "a b", "a.b", strings.Repeat("x", 65), "名字"} {
		e.Fail(rsPut(e, rid, name, "x", apitest.Admin), 422, "repo_secret_name")
	}
	// 纯 ASCII 的超长值先被请求体校验（按字符数）拦下
	e.Fail(rsPut(e, rid, "ok", strings.Repeat("v", limit+1), apitest.Admin), 422, "validation_error")
	// 16001 个三字节字符：字符数不到上限，字节数超了 → 服务层按字节数拦下
	e.Fail(rsPut(e, rid, "ok", strings.Repeat("字", limit/3+1), apitest.Admin), 422, "repo_secret_value")
	if n := rsRepoSecretRows(e); n != 0 {
		t.Fatalf("不合规矩的请求不该落任何一行：secrets 表里有 %d 行仓库密钥", n)
	}
	// 空值、value 缺失 / 不是字符串：请求体校验就拦下了，都是 422
	e.Fail(rsPut(e, rid, "ok", "", apitest.Admin), 422, "validation_error")
	for _, body := range []*py.OD{py.NewOD("value", apitest.Num(1)), py.NewOD("value", nil), py.NewOD()} {
		if r := raCall(e, http.MethodPut, rsSecretPath(rid)+"/another", e.UserHeaders(apitest.Admin), body); r.Status != 422 {
			t.Errorf("请求体 %s 应当 422，得到 %d %s", py.Repr(body), r.Status, r.Text)
		}
	}
	if n := rsRepoSecretRows(e); n != 0 {
		t.Fatalf("不合规矩的请求不该落任何一行：secrets 表里有 %d 行仓库密钥", n)
	}
	// 正好 48 KB 的字节数可以；下划线开头、大小写混写可以；GITHUB_ 只是不许出现在开头
	raObj(e, rsPut(e, rid, "ok", strings.Repeat("v", limit), apitest.Admin))
	raObj(e, rsPut(e, rid, "_Mixed_Name_9", "x", apitest.Admin))
	raObj(e, rsPut(e, rid, "githubx", "x", apitest.Admin))
	raObj(e, rsPut(e, rid, "my_github_token", "x", apitest.Admin))
	// 列表按名字排（顺序跟数据库的排序规则走，这里只看有哪些）
	got := make([]string, 0)
	for _, item := range rsNames(e, rid, apitest.Plain) {
		got = append(got, apitest.Str(item, "name"))
	}
	sort.Strings(got)
	apitest.Want(t, "仓库里的密钥名（排序后）", got, []string{"GITHUBX", "MY_GITHUB_TOKEN", "OK", "_MIXED_NAME_9"})
}

// test_rs3_put_is_upsert_and_value_never_comes_back
func TestRS3_PutIsUpsertAndValueNeverComesBack(t *testing.T) {
	e := newRAEnv(t)
	rid := rsConnect(e, apitest.Plain, "ohpcd/rs3")
	first := raObj(e, rsPut(e, rid, "deploy_token", rsValue, apitest.Admin))
	if apitest.Val(first, "created") != true || apitest.Str(first, "name") != "DEPLOY_TOKEN" ||
		apitest.Str(first, "updated_by") != apitest.Admin || apitest.Str(first, "updated_at") == "" {
		t.Fatalf("新建密钥的应答不对：%s", py.Repr(first))
	}
	// 名字不分大小写：换个大小写再写是替换，不是新建
	again := raObj(e, rsPut(e, rid, "Deploy_Token", "second-value", apitest.Admin))
	if apitest.Val(again, "created") != false || apitest.Str(again, "name") != "DEPLOY_TOKEN" {
		t.Fatalf("替换密钥的应答不对：%s", py.Repr(again))
	}
	items := rsNames(e, rid, apitest.Plain)
	if len(items) != 1 || apitest.Str(items[0], "name") != "DEPLOY_TOKEN" || apitest.Str(items[0], "updated_by") != apitest.Admin {
		t.Fatalf("替换后列表里应只有这一把：%v", items)
	}
	// 库里只有一行（夹具那枚 git:read 不算）、只有密文：明文不出现在 secrets 表的任何一列里
	rows := e.Values("SELECT label, ciphertext, iv, key_id, description, updated_by FROM secrets WHERE starts_with(label, 'repo:')")
	if len(rows) != 1 || rows[0][0] != fmt.Sprintf("repo:%s:DEPLOY_TOKEN", rid) {
		t.Fatalf("secrets 表里应恰有这一把仓库密钥：得到 %d 行", len(rows))
	}
	if len(raBytes(t, rows[0][1], "ciphertext")) == 0 || len(raBytes(t, rows[0][2], "iv")) == 0 {
		t.Fatal("密文与 iv 都不应为空")
	}
	if keyID, ok := rows[0][3].(string); !ok || keyID == "" {
		t.Fatalf("key_id 应有值，得到 %#v", rows[0][3])
	}
	dumped := fmt.Sprintf("%v", rows[0])
	if strings.Contains(dumped, "second-value") || strings.Contains(dumped, "ghp_") {
		t.Fatal("secrets 表的这一行里不能出现明文")
	}
	// 审计与接口应答里也没有值
	if strings.Contains(rsAuditText(e), "second-value") {
		t.Fatal("审计里不能出现密钥的值")
	}
	for what, resp := range map[string]*py.OD{"新建的应答": first, "替换的应答": again} {
		if strings.Contains(py.Repr(resp), "second-value") {
			t.Fatalf("%s里不能出现密钥的值", what)
		}
	}
	for _, item := range items {
		if strings.Contains(py.Repr(item), "second-value") {
			t.Fatalf("列表里不能出现密钥的值：%s", py.Repr(item))
		}
	}
}

// test_rs4_at_most_100_secrets_per_repository
func TestRS4_AtMost100SecretsPerRepository(t *testing.T) {
	e := newRAEnv(t)
	rid := rsConnect(e, apitest.Plain, "ohpcd/rs4")
	for i := 0; i < 100; i++ {
		raObj(e, rsPut(e, rid, fmt.Sprintf("s%d", i), "x", apitest.Admin))
	}
	e.Fail(rsPut(e, rid, "s100", "x", apitest.Admin), 409, "repo_secret_limit")
	// 满了之后替换已有的可以
	raObj(e, rsPut(e, rid, "S99", "y", apitest.Admin))
	if n := len(rsNames(e, rid, apitest.Plain)); n != 100 {
		t.Fatalf("满了之后列表里应仍是 100 项，得到 %d 项", n)
	}
	// 删掉一个就能再建一个
	raObj(e, rsDelete(e, rid, "s0", apitest.Admin))
	raObj(e, rsPut(e, rid, "s100", "x", apitest.Admin))
	// 另一个仓库不受影响
	other := rsConnect(e, apitest.Plain, "ohpcd/rs4b")
	raObj(e, rsPut(e, other, "s100", "x", apitest.Admin))
	if n := len(rsNames(e, other, apitest.Plain)); n != 1 {
		t.Fatalf("另一个仓库应只有 1 项，得到 %d 项", n)
	}
}

// test_rs5_suspended_repository_can_list_and_delete_but_not_put
func TestRS5_SuspendedRepositoryCanListAndDeleteButNotPut(t *testing.T) {
	e := newRAEnv(t)
	rid := rsConnect(e, apitest.Plain, "ohpcd/rs5")
	raObj(e, rsPut(e, rid, "keep", "x", apitest.Admin))
	raObj(e, raCall(e, http.MethodPost, "/v1/repo-access/"+rid+"/suspend", e.UserHeaders(apitest.Admin), nil))
	e.Fail(rsPut(e, rid, "new", "x", apitest.Admin), 409, "repository_not_active")
	e.Fail(rsPut(e, rid, "keep", "y", apitest.Admin), 409, "repository_not_active")
	apitest.Want(t, "停用期间的密钥名", raPick(rsNames(e, rid, apitest.Plain), "name"), []any{"KEEP"})
	apitest.Want(t, "停用期间删除密钥", raObj(e, rsDelete(e, rid, "keep", apitest.Plain)), py.NewOD("name", "KEEP", "deleted", true))
	if items := rsNames(e, rid, apitest.Plain); len(items) != 0 {
		t.Fatalf("删掉之后列表应为空：%v", items)
	}
	raObj(e, raCall(e, http.MethodPost, "/v1/repo-access/"+rid+"/resume", e.UserHeaders(apitest.Admin), nil))
	raObj(e, rsPut(e, rid, "new", "x", apitest.Admin))
	apitest.Want(t, "恢复之后的密钥名", raPick(rsNames(e, rid, apitest.Plain), "name"), []any{"NEW"})
}

// test_rs6_tenant_store_refuses_the_repo_prefix
func TestRS6_TenantStoreRefusesTheRepoPrefix(t *testing.T) {
	e := newRAEnv(t)
	_, err := pgtest.Run(e.DB, func(tx pgx.Tx) (struct{}, error) {
		_, err := e.Svc.Credentials.PutSecret(e.Ctx, tx, apitest.DefaultTenant, "repo:abc:TOKEN", "x", nil, nil)
		return struct{}{}, err
	})
	var de *domain.Error
	if !errors.As(err, &de) {
		t.Fatal("租户凭证库对 repo: 开头的标签应当报业务错误（Validation）")
	}
	if de.Code != "label_reserved" || de.Status != 422 {
		t.Fatalf("错误码 %q、状态 %d，应为 label_reserved / 422", de.Code, de.Status)
	}
	// 不是 repo: 开头的照旧可以存
	_, err = pgtest.Run(e.DB, func(tx pgx.Tx) (struct{}, error) {
		_, err := e.Svc.Credentials.PutSecret(e.Ctx, tx, apitest.DefaultTenant, "deploy-key", "x", nil, nil)
		return struct{}{}, err
	})
	e.DB.Must(err)
	// 夹具建环境时放了一枚 git:read（Python 这组用例的环境不放），所以比 Python 多一行
	raWantRows(t, "凭证库里的标签", e.Values("SELECT label FROM secrets ORDER BY label"),
		[][]any{{"deploy-key"}, {apitest.GitLabel}})
	if n, ok := apitest.Int(e.Scalar("SELECT count(*) FROM audit_events WHERE payload::text LIKE '%repo:%'")); !ok || n != 0 {
		t.Fatalf("审计里不应出现 repo: 开头的标签，得到 %v 条", n)
	}
}

// test_rs7_audit_records_names_only
func TestRS7_AuditRecordsNamesOnly(t *testing.T) {
	e := newRAEnv(t)
	rid := rsConnect(e, apitest.Plain, "ohpcd/rs7")
	raObj(e, rsPut(e, rid, "one", rsValue, apitest.Plain))
	raObj(e, rsPut(e, rid, "one", "second", apitest.Plain))
	raWantAudit(t, "repository.secret_stored 的审计行", raAudit(e, audit.RepositorySecretStored),
		py.NewOD("actor", apitest.Plain, "payload", py.NewOD("repo_id", rid, "name", "ONE", "created", true)),
		py.NewOD("actor", apitest.Plain, "payload", py.NewOD("repo_id", rid, "name", "ONE", "created", false)))
	apitest.Want(t, "第一次删除", raObj(e, rsDelete(e, rid, "one", apitest.Plain)), py.NewOD("name", "ONE", "deleted", true))
	apitest.Want(t, "重复删除", raObj(e, rsDelete(e, rid, "one", apitest.Plain)), py.NewOD("name", "ONE", "deleted", false))
	raWantAudit(t, "repository.secret_deleted 的审计行", raAudit(e, audit.RepositorySecretDeleted),
		py.NewOD("actor", apitest.Plain, "payload", py.NewOD("repo_id", rid, "name", "ONE")))
	// 值不进任何一条审计
	everything := rsAuditText(e)
	if strings.Contains(everything, rsValue) || strings.Contains(everything, "second") {
		t.Fatal("密钥的值不能进审计")
	}
	// 名字不合法的删除请求：422，不记审计
	e.Fail(rsDelete(e, rid, "1bad", apitest.Admin), 422, "repo_secret_name")
	if n, ok := apitest.Int(e.Scalar("SELECT count(*) FROM audit_events WHERE event_type LIKE 'repository.secret%'")); !ok || n != 3 {
		t.Fatalf("仓库密钥的审计应恰有 3 条，得到 %v 条", n)
	}
}
