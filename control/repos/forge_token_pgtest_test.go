package repos

// 每个仓库自己的平台访问令牌（ADR-009）的库测试：直接调服务函数。夹具里的令牌值不是任何平台的真实令牌。
// 没给 OHPCD_CONTROL_TEST_DB_URL 时整组跳过（本机 gate）；交叉测试带上 env 文件才跑。

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/authz"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	reqTokenA = "req-token-alpha-0001"
	reqTokenB = "req-token-beta-00002"
	repoToken = "repo-token-gamma-0003"
)

// ── 小件 ─────────────────────────────────────────────────────

// ftSetOnRequest：申请人 who 在自己的申请上写入令牌。
func (e *pgEnv) ftSetOnRequest(who, requestID, value string) (*py.OD, error) {
	e.t.Helper()
	return pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.SetRequestForgeToken(ctx, tx, requestID, value, who)
	})
}

// ftSetRequestOK：申请人 who 在自己的申请上写入令牌；不应出错。
func (e *pgEnv) ftSetRequestOK(who, requestID, value string) {
	e.t.Helper()
	pgDo(e, func(ctx context.Context, tx pgx.Tx) (struct{}, error) {
		_, err := e.svc.SetRequestForgeToken(ctx, tx, requestID, value, who)
		return struct{}{}, err
	})
}

// ftRequestInfo：某条申请有没有附带令牌。viewer nil = 管理员。
func (e *pgEnv) ftRequestInfo(requestID string, viewer *string) (*py.OD, error) {
	e.t.Helper()
	return pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.RequestForgeTokenInfo(ctx, tx, requestID, viewer)
	})
}

// ftRepoInfo：某个仓库的令牌状态。viewer nil = 管理员。
func (e *pgEnv) ftRepoInfo(rid string, viewer *string) (*py.OD, error) {
	e.t.Helper()
	return pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.ForgeTokenInfo(ctx, tx, rid, viewer)
	})
}

// ftActor：viewer 对应的操作者名字（nil = 平台管理员）。
func ftActor(viewer *string) string {
	if viewer == nil {
		return "admin"
	}
	return *viewer
}

// ftSetOnRepo：替换某个仓库的令牌。viewer nil = 管理员。
func (e *pgEnv) ftSetOnRepo(rid, value string, viewer *string) (*py.OD, error) {
	e.t.Helper()
	return pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.SetForgeToken(ctx, tx, rid, value, viewer, ftActor(viewer))
	})
}

// ftSetRepoOK：替换某个仓库的令牌；不应出错。
func (e *pgEnv) ftSetRepoOK(rid, value string, viewer *string) {
	e.t.Helper()
	pgDo(e, func(ctx context.Context, tx pgx.Tx) (struct{}, error) {
		_, err := e.svc.SetForgeToken(ctx, tx, rid, value, viewer, ftActor(viewer))
		return struct{}{}, err
	})
}

// ftDeleteOnRepo：删掉某个仓库的令牌。viewer nil = 管理员。
func (e *pgEnv) ftDeleteOnRepo(rid string, viewer *string) (*py.OD, error) {
	e.t.Helper()
	return pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.DeleteForgeToken(ctx, tx, rid, viewer, ftActor(viewer))
	})
}

// ftForIngress：接入层按平台与仓库名取令牌。
func (e *pgEnv) ftForIngress(provider, name string) (*py.OD, error) {
	e.t.Helper()
	return pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.ForgeTokenForIngress(ctx, tx, provider, name)
	})
}

// ftLookup：接入层按平台与仓库名取一次令牌。want 为空 = 取不到（data 为 null）；否则取到的正是 want，
// repo_id 与之相符（来自申请时为 nil）。
func (e *pgEnv) ftLookup(provider, name string, repoID any, want string) {
	e.t.Helper()
	got, err := e.ftForIngress(provider, name)
	pgtest.Check(e.t, err)
	if want == "" {
		if got != nil {
			e.t.Fatalf("%s/%s：应当取不到，得到 %s", provider, name, py.Repr(got))
		}
		return
	}
	if got == nil {
		e.t.Fatalf("%s/%s：没有取到令牌（要 %s）", provider, name, want)
	}
	pgWantFields(e, provider+"/"+name+"：接入层取到的令牌", got, map[string]any{"token": want, "repo_id": repoID})
	if len(got.Keys) != 2 {
		e.t.Fatalf("应答应当只有 repo_id 与 token 两个键：%v", got.Keys)
	}
}

// ftWantEncrypted：表里的密文字节都不是空的，也不含令牌的明文。
func (e *pgEnv) ftWantEncrypted(table, plain string) {
	e.t.Helper()
	rows := e.pgRows("SELECT ciphertext FROM " + table)
	if len(rows) == 0 {
		e.t.Fatalf("%s 应当有一行", table)
	}
	for i, row := range rows {
		raw, ok := row[0].([]byte)
		if !ok || len(raw) == 0 || bytes.Contains(raw, []byte(plain)) {
			e.t.Fatalf("%s 第 %d 行的密文不对", table, i)
		}
	}
}

// ─────────────────────────────────────────────────────────────
// 申请附带的令牌
// ─────────────────────────────────────────────────────────────

// TestService_RequestForgeTokenLifecycle：申请人在待审的申请上写入、替换；别人看不到也写不了；撤回时删掉。
// 接入层在审批之前就能按仓库名取到它（识别公开 / 私有用）；申请处理完之前它只在申请那一行。
func TestService_RequestForgeTokenLifecycle(t *testing.T) {
	e := newPGEnv(t)
	alice, bob := "alice", "bob"
	req := e.pgRequestAs(alice, "ohpcd/alpha")
	requestID := pgText(pgVal(e, req, "request_id"))

	// 还没有：申请人、管理员都看到 false；接入层取不到
	for _, who := range []*string{viewer(alice), nil} {
		info, err := e.ftRequestInfo(requestID, who)
		pgOK(e, info, err)
		pgWantFields(e, "还没写令牌的申请", info, map[string]any{"request_id": requestID, "forge_token_set": false})
	}
	e.ftLookup("atomgit", "ohpcd/alpha", nil, "")

	// 别人：写不了，也看不到（都按不存在回答，文案相同）
	if _, err := e.ftSetOnRequest(bob, requestID, reqTokenA); err == nil {
		t.Fatal("别人在申请上写令牌应报 404")
	} else {
		pgWantErr(e, err, 404, domain.CodeNotFound)
	}
	if _, err := e.ftRequestInfo(requestID, viewer(bob)); err == nil {
		t.Fatal("别人看申请有没有令牌应报 404")
	} else {
		pgWantErr(e, err, 404, domain.CodeNotFound)
	}
	// 不存在的申请：404
	if _, err := e.ftSetOnRequest(alice, pgtest.NewID(t), reqTokenA); err == nil {
		t.Fatal("给不存在的申请写令牌应报 404")
	} else {
		pgWantErr(e, err, 404, domain.CodeNotFound)
	}
	if n := e.pgCount("repo_access_request_tokens"); n != 0 {
		t.Fatalf("被拒的写入不应落库：%d 行", n)
	}

	// 写入：申请人本人；应答只有申请编号与「已设置」，没有令牌
	set, err := e.ftSetOnRequest(alice, requestID, "  "+reqTokenA+"\n")
	pgOK(e, set, err)
	pgWantFields(e, "写入令牌", set, map[string]any{"request_id": requestID, "forge_token_set": true})
	if len(set.Keys) != 2 {
		t.Fatalf("写入的应答只有两个键：%v", set.Keys)
	}
	info, err := e.ftRequestInfo(requestID, viewer(alice))
	pgOK(e, info, err)
	pgWantFields(e, "写入之后", info, map[string]any{"forge_token_set": true})
	// 平台与仓库名不分大小写、首尾的空白不算
	e.ftLookup(" AtomGit ", " OHPCD/Alpha ", nil, reqTokenA)
	e.ftWantEncrypted("repo_access_request_tokens", reqTokenA)
	pgWantRows(e, "申请上写入令牌的审计行（载荷里没有令牌）",
		e.pgAudit(audit.RepoForgeTokenStored, "request_id", "provider", "full_name"),
		[][]any{{alice, requestID, "atomgit", "ohpcd/alpha"}})

	// 替换：旧的抹掉，表里仍是一行；接入层立刻取到新的
	e.ftSetRequestOK(alice, requestID, reqTokenB)
	if n := e.pgCount("repo_access_request_tokens"); n != 1 {
		t.Fatalf("替换之后应仍是一行：%d", n)
	}
	e.ftLookup("atomgit", "ohpcd/alpha", nil, reqTokenB)

	// 撤回：令牌跟着申请作废
	cancelled := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.CancelRequest(ctx, tx, requestID, alice)
	})
	pgWantFields(e, "撤回后的申请", cancelled, map[string]any{"status": "cancelled"})
	if n := e.pgCount("repo_access_request_tokens"); n != 0 {
		t.Fatalf("撤回之后令牌应当删掉：%d 行", n)
	}
	e.ftLookup("atomgit", "ohpcd/alpha", nil, "")

	// 已处理的申请不能再写
	if _, err := e.ftSetOnRequest(alice, requestID, reqTokenA); err == nil {
		t.Fatal("已撤回的申请上写令牌应报 409")
	} else {
		pgWantErr(e, err, 409, "request_not_pending")
	}

	// 格式不对的值不落库
	req2 := e.pgRequestAs(alice, "ohpcd/beta")
	if _, err := e.ftSetOnRequest(alice, pgText(pgVal(e, req2, "request_id")), "ab cd"); err == nil {
		t.Fatal("带空白的令牌应报 422")
	} else {
		pgWantErr(e, err, 422, domain.CodeValidation)
	}
	if n := e.pgCount("repo_access_request_tokens"); n != 0 {
		t.Fatalf("格式不对的令牌不应落库：%d 行", n)
	}
}

// TestService_ForgeTokenMovesToTheRepositoryOnApproval：驳回时删掉；批准时转到仓库名下（申请那一行删掉），
// 接入层取到的带上仓库编号；仓库原来有一枚的被替换、记下是谁给的；申请没有附带令牌时仓库原有的不变。
func TestService_ForgeTokenMovesToTheRepositoryOnApproval(t *testing.T) {
	e := newPGEnv(t)
	alice := "alice"

	// 驳回：删掉
	req := e.pgRequestAs(alice, "ohpcd/reject")
	requestID := pgText(pgVal(e, req, "request_id"))
	rejectID := requestID
	e.ftSetRequestOK(alice, requestID, reqTokenA)
	e.pgDecide(requestID, false, "不要")
	if e.pgCount("repo_access_request_tokens") != 0 || e.pgCount("repo_forge_tokens") != 0 {
		t.Fatal("驳回之后两张表里都不应留有令牌")
	}
	e.ftLookup("atomgit", "ohpcd/reject", nil, "")

	// 批准：转到仓库名下
	req = e.pgRequestAs(alice, "ohpcd/alpha")
	requestID = pgText(pgVal(e, req, "request_id"))
	e.ftSetRequestOK(alice, requestID, reqTokenA)
	approved := e.pgDecide(requestID, true, nil)
	rid := pgText(pgVal(e, approved, "repo_id"))
	if e.pgCount("repo_access_request_tokens") != 0 || e.pgCount("repo_forge_tokens") != 1 {
		t.Fatal("批准之后令牌应当只在仓库那一行")
	}
	e.ftLookup("atomgit", "ohpcd/alpha", rid, reqTokenA)
	info, err := e.ftRepoInfo(rid, viewer(alice))
	pgOK(e, info, err)
	pgWantFields(e, "批准之后的仓库令牌状态", info, map[string]any{
		"repo_id": rid, "forge_token_set": true, "updated_by": alice, "can_manage": true,
	})
	if pgText(pgVal(e, info, "updated_at")) == "" {
		t.Fatal("批准之后 updated_at 应有值")
	}
	pgWantRows(e, "转存令牌的审计行（每次写入记一行：被驳回的那份、这一份；批准时转到仓库再记一行）",
		e.pgAudit(audit.RepoForgeTokenStored, "repo_id", "request_id", "via"),
		[][]any{{alice, nil, rejectID, nil}, {alice, nil, requestID, nil}, {"admin", rid, requestID, "approval"}})
	e.ftWantEncrypted("repo_forge_tokens", reqTokenA)

	// 系统早就登记过的仓库（原来有一枚）：批准时被申请人附带的替换，updated_by 是申请人
	e.pgRegister("ohpcd/pre")
	pre := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		repos, total, err := e.svc.ListRepos(ctx, tx, ListReposInput{Q: "ohpcd/pre"})
		if err != nil || total != 1 || len(repos) != 1 {
			return nil, err
		}
		return repos[0], nil
	})
	preID := pgText(pgVal(e, pre, "repo_id"))
	e.ftSetRepoOK(preID, repoToken, nil)
	e.ftLookup("atomgit", "ohpcd/pre", preID, repoToken)
	req = e.pgRequestAs(alice, "ohpcd/pre")
	requestID = pgText(pgVal(e, req, "request_id"))
	e.ftSetRequestOK(alice, requestID, reqTokenB)
	adopted := e.pgDecide(requestID, true, nil)
	if got := pgText(pgVal(e, adopted, "repo_id")); got != preID {
		t.Fatalf("批准应沿用系统登记的那一行：%s（要 %s）", got, preID)
	}
	e.ftLookup("atomgit", "ohpcd/pre", preID, reqTokenB)
	info, err = e.ftRepoInfo(preID, nil)
	pgOK(e, info, err)
	pgWantFields(e, "被替换之后", info, map[string]any{"forge_token_set": true, "updated_by": alice})

	// 申请没有附带令牌：批准后仓库没有令牌
	req = e.pgRequestAs(alice, "ohpcd/plain")
	plain := e.pgDecide(pgText(pgVal(e, req, "request_id")), true, nil)
	plainID := pgText(pgVal(e, plain, "repo_id"))
	e.ftLookup("atomgit", "ohpcd/plain", nil, "")
	info, err = e.ftRepoInfo(plainID, nil)
	pgOK(e, info, err)
	pgWantFields(e, "没有令牌的仓库", info, map[string]any{
		"forge_token_set": false, "updated_at": nil, "updated_by": nil, "can_manage": true,
	})
}

// ─────────────────────────────────────────────────────────────
// 已接入的仓库
// ─────────────────────────────────────────────────────────────

// TestService_RepoForgeTokenPermissions：看要 read，改要 secrets；不是成员按不存在回答；停用后不能改、仍可删。
func TestService_RepoForgeTokenPermissions(t *testing.T) {
	e := newPGEnv(t)
	alice, bob, carol, dave := "alice", "bob", "carol", "dave"
	rid := e.pgConnect(alice, "ohpcd/alpha")
	e.memberAdd(rid, bob, authz.RoleReader, viewer(alice))
	e.memberAdd(rid, carol, authz.RoleMaintainer, viewer(alice))

	// 状态：负责人、维护者能改；只读成员能看不能改；外人按不存在回答
	for _, c := range []struct {
		who     *string
		canEdit bool
	}{{viewer(alice), true}, {viewer(carol), true}, {viewer(bob), false}, {nil, true}} {
		info, err := e.ftRepoInfo(rid, c.who)
		pgOK(e, info, err)
		pgWantFields(e, "还没有令牌的仓库", info, map[string]any{
			"repo_id": rid, "forge_token_set": false, "updated_at": nil, "updated_by": nil, "can_manage": c.canEdit,
		})
	}
	if _, err := e.ftRepoInfo(rid, viewer(dave)); err == nil {
		t.Fatal("外人看仓库的令牌状态应报 404")
	} else {
		pgWantErr(e, err, 404, domain.CodeNotFound)
	}
	if _, err := e.ftSetOnRepo(rid, reqTokenA, viewer(dave)); err == nil {
		t.Fatal("外人改仓库的令牌应报 404")
	} else {
		pgWantErr(e, err, 404, domain.CodeNotFound)
	}
	if _, err := e.ftSetOnRepo(rid, reqTokenA, viewer(bob)); err == nil {
		t.Fatal("只读成员改仓库的令牌应报 403")
	} else {
		pgWantErr(e, err, 403, CodeRoleInsufficient)
	}
	if _, err := e.ftDeleteOnRepo(rid, viewer(bob)); err == nil {
		t.Fatal("只读成员删仓库的令牌应报 403")
	} else {
		pgWantErr(e, err, 403, CodeRoleInsufficient)
	}

	// 维护者替换：应答与之后的状态一致；审计的操作者是维护者，载荷里没有令牌
	set, err := e.ftSetOnRepo(rid, reqTokenA, viewer(carol))
	pgOK(e, set, err)
	pgWantFields(e, "维护者写入令牌", set, map[string]any{
		"repo_id": rid, "forge_token_set": true, "updated_by": "carol", "can_manage": true,
	})
	if len(set.Keys) != 5 {
		t.Fatalf("应答只有五个键：%v", set.Keys)
	}
	info, err := e.ftRepoInfo(rid, viewer(bob))
	pgOK(e, info, err)
	pgWantFields(e, "只读成员看到的状态", info, map[string]any{"forge_token_set": true, "updated_by": "carol", "can_manage": false})
	pgWantRows(e, "仓库上写入令牌的审计行",
		e.pgAudit(audit.RepoForgeTokenStored, "repo_id", "provider", "full_name"),
		[][]any{{"carol", rid, "atomgit", "ohpcd/alpha"}})
	e.ftLookup("atomgit", "ohpcd/alpha", rid, reqTokenA)

	// 管理员替换 → 负责人再替换；一行，记最后一次
	e.ftSetRepoOK(rid, repoToken, nil)
	e.ftSetRepoOK(rid, reqTokenB, viewer(alice))
	if n := e.pgCount("repo_forge_tokens"); n != 1 {
		t.Fatalf("替换之后应仍是一行：%d", n)
	}
	info, err = e.ftRepoInfo(rid, nil)
	pgOK(e, info, err)
	pgWantFields(e, "最后一次替换", info, map[string]any{"forge_token_set": true, "updated_by": alice})
	e.ftLookup("atomgit", "ohpcd/alpha", rid, reqTokenB)

	// 停用：不能改（409 repository_not_active）；接入层不再拿到这个仓库的令牌；仍可删除
	e.pgSuspend(rid, true)
	if _, err := e.ftSetOnRepo(rid, reqTokenA, nil); err == nil {
		t.Fatal("停用的仓库改令牌应报 409")
	} else {
		pgWantErr(e, err, 409, "repository_not_active")
	}
	e.ftLookup("atomgit", "ohpcd/alpha", nil, "")
	// 恢复之后又是原来那一枚（停用没有删它）
	e.pgSuspend(rid, false)
	e.ftLookup("atomgit", "ohpcd/alpha", rid, reqTokenB)

	// 删除：幂等；只在真删掉时记一次审计；删掉之后接入层取不到
	gone, err := e.ftDeleteOnRepo(rid, viewer(carol))
	pgOK(e, gone, err)
	pgWantFields(e, "删除之后的应答", gone, map[string]any{
		"repo_id": rid, "forge_token_set": false, "updated_at": nil, "updated_by": nil, "can_manage": true,
	})
	again, err := e.ftDeleteOnRepo(rid, nil)
	pgOK(e, again, err)
	pgWantFields(e, "再删一次", again, map[string]any{"forge_token_set": false})
	pgWantRows(e, "删除令牌的审计行（只有一次）",
		e.pgAudit(audit.RepoForgeTokenDeleted, "repo_id", "full_name"), [][]any{{"carol", rid, "ohpcd/alpha"}})
	if e.pgCount("repo_forge_tokens") != 0 {
		t.Fatal("删除之后表里不应有这一行")
	}
	e.ftLookup("atomgit", "ohpcd/alpha", nil, "")

	// 格式不对的值：422，不落库
	if _, err := e.ftSetOnRepo(rid, "", nil); err == nil {
		t.Fatal("空令牌应报 422")
	} else {
		pgWantErr(e, err, 422, domain.CodeValidation)
	}
	// 不存在的仓库：404
	if _, err := e.ftRepoInfo(pgtest.NewID(t), nil); err == nil {
		t.Fatal("不存在的仓库应报 404")
	} else {
		pgWantErr(e, err, 404, domain.CodeNotFound)
	}
}

// TestService_ForgeTokenForIngressLookupRules：按平台与仓库名找令牌——仓库名不分大小写；平台不同不认；
// 可用的仓库优先于待审的申请；到期的仓库不算可用；空参数直接回「没有」；批准之后带上了仓库编号。
func TestService_ForgeTokenForIngressLookupRules(t *testing.T) {
	e := newPGEnv(t)
	alice, carol := "alice", "carol"
	e.ftLookup("", "", nil, "")
	e.ftLookup("atomgit", "ohpcd/nobody", nil, "")

	// 到期的仓库：即使有令牌也不交出去；平台不同也不认
	rid := e.pgConnect(alice, "ohpcd/alpha")
	e.ftSetRepoOK(rid, repoToken, nil)
	e.db.ExecSQL("UPDATE repositories SET expires_at = now() - interval '1 second' WHERE repo_id = CAST($1 AS uuid)", rid)
	e.ftLookup("atomgit", "ohpcd/alpha", nil, "")
	e.db.ExecSQL("UPDATE repositories SET expires_at = NULL WHERE repo_id = CAST($1 AS uuid)", rid)
	e.ftLookup("github", "ohpcd/alpha", nil, "")
	e.ftLookup("ATOMGIT", "OHPCD/Alpha", rid, repoToken)

	// 同一个名字另有一条待审的申请（别的仓库）：审批之前交出去的是申请人附带的那一枚，不带仓库编号；
	// 平台不同也不认
	req := e.pgRequestAs(carol, "ohpcd/pending")
	requestID := pgText(pgVal(e, req, "request_id"))
	e.ftSetRequestOK(carol, requestID, reqTokenA)
	e.ftLookup("atomgit", "ohpcd/pending", nil, reqTokenA)
	e.ftLookup("github", "ohpcd/pending", nil, "")

	// 批准之后：同一枚令牌转到仓库名下，带上了仓库编号
	decided := e.pgDecide(requestID, true, nil)
	e.ftLookup("atomgit", "ohpcd/pending", pgText(pgVal(e, decided, "repo_id")), reqTokenA)
}

// TestService_ForgeTokenForGitHubRepository：平台名填 github 的仓库，令牌怎么存、怎么取与 AtomGit 的仓库是同一条路——
// 接入申请附带的令牌在审批之前接入层按 github 与仓库名取得到（不带仓库编号），按 atomgit 取不到；批准之后转到仓库
// 名下、带上仓库编号；同名仓库在两个平台上各有各的令牌，互不串；在仓库上替换之后接入层取到新的。夹具里的令牌值
// 不是 GitHub 上真实令牌的样子。
func TestService_ForgeTokenForGitHubRepository(t *testing.T) {
	e := newPGEnv(t)
	alice := "alice"
	req := e.pgRequest(CreateRequestInput{
		Provider: "GitHub", FullName: "octo/hello", TermDays: json.Number("30"), RequestedBy: alice,
	})
	requestID := pgText(pgVal(e, req, "request_id"))
	e.ftLookup("github", "octo/hello", nil, "")

	// 申请附带的令牌：平台与仓库名不分大小写；平台不同取不到
	e.ftSetRequestOK(alice, requestID, reqTokenA)
	e.ftLookup("github", "octo/hello", nil, reqTokenA)
	e.ftLookup(" GitHub ", " Octo/Hello ", nil, reqTokenA)
	e.ftLookup("atomgit", "octo/hello", nil, "")
	e.ftWantEncrypted("repo_access_request_tokens", reqTokenA)

	// 批准：转到仓库名下，带上仓库编号
	approved := e.pgDecide(requestID, true, nil)
	rid := pgText(pgVal(e, approved, "repo_id"))
	if e.pgCount("repo_access_request_tokens") != 0 || e.pgCount("repo_forge_tokens") != 1 {
		t.Fatal("批准之后令牌应当只在仓库那一行")
	}
	e.ftLookup("github", "octo/hello", rid, reqTokenA)
	e.ftLookup("atomgit", "octo/hello", nil, "")

	// 同名仓库在 AtomGit 上另有一条登记、有自己的令牌：两个平台各存各的
	other := e.pgConnect(alice, "octo/hello")
	e.ftSetRepoOK(other, repoToken, nil)
	e.ftLookup("atomgit", "octo/hello", other, repoToken)
	e.ftLookup("github", "octo/hello", rid, reqTokenA)

	// 在 GitHub 的仓库上替换：接入层取到新的
	e.ftSetRepoOK(rid, reqTokenB, nil)
	e.ftLookup("github", "octo/hello", rid, reqTokenB)
	e.ftLookup("atomgit", "octo/hello", other, repoToken)
}
