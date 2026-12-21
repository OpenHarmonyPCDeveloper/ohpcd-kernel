package repos

// 仓库的最低隔离级别在服务层的连库测试：谁能改仓库的最低隔离级别、降到 strong 以下的前提，
// 以及接入进度里的 isolation.can_change / isolation.lowerable。规则见 service_pg.go 的 UpdateSettings 与
// delegation_pg.go。

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/authz"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/registry"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// pgRegisteredWorker：以 registrant 的名义开一张登记票据、登记一台工位——这台工位的登记人就是 registrant
// （登记人所用的票据的签发人）。不指定工位组时落进租户的默认组（对全部仓库可用，第一个工位登记时自动建立）。
func (e *pgEnv) pgRegisteredWorker(registrant, isolation string, groupID *string) *registry.RegisteredWorker {
	e.t.Helper()
	by := registrant
	ticket := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*credential.JoinTicket, error) {
		return e.svc.Credential.CreateJoinTicket(ctx, tx, e.tenant, 1, credential.DefaultTicketTTL, &by, groupID, nil)
	})
	return pgDo(e, func(ctx context.Context, tx pgx.Tx) (*registry.RegisteredWorker, error) {
		return e.svc.Registry.RegisterWorker(ctx, tx, registry.RegisterInput{
			TicketSecret: ticket.Secret, Hostname: "host-" + registrant, OS: "linux", Capabilities: []any{"shell"},
			MaxConcurrentTasks: 1, Version: "runner-protocol/1.0", IsolationLevel: isolation,
		})
	})
}

// pgDelegatedWorker：给仓库 rid 登记一台能接降级任务的工位——由负责人 registrant（申请人或 owner 成员）登记，strong 的。
func (e *pgEnv) pgDelegatedWorker(rid, registrant, isolation string) *registry.RegisteredWorker {
	e.t.Helper()
	return e.pgRegisteredWorker(registrant, isolation, nil)
}

// pgSetLevel：以 who 的身份（nil = 平台管理员）把仓库 rid 的最低隔离级别改成 level，带回结果与错误。
func (e *pgEnv) pgSetLevel(rid string, who *string, level string) (*py.OD, error) {
	e.t.Helper()
	return pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.UpdateSettings(ctx, tx, rid, UpdateSettingsInput{MinIsolationLevel: level, Viewer: who, Actor: pgActor(who)})
	})
}

// pgSetLevelOK：同 pgSetLevel，不应出错（出错即测试失败），返回改后的仓库接入。
func (e *pgEnv) pgSetLevelOK(rid string, who *string, level string) *py.OD {
	e.t.Helper()
	out, err := e.pgSetLevel(rid, who, level)
	pgtest.Check(e.t, err)
	return out
}

// pgIsolation：以 who 的身份取接入进度里的 isolation 那一段。
func (e *pgEnv) pgIsolation(rid string, who *string) *py.OD {
	e.t.Helper()
	setup := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) { return e.svc.Setup(ctx, tx, rid, who) })
	isolation, ok := setup.Get("isolation")
	if !ok {
		e.t.Fatalf("接入进度里没有 isolation：%v", setup.Keys)
	}
	return isolation.(*py.OD)
}

// TestDelegation_LoweringBelowStrongNeedsADelegatedWorker：把最低隔离级别降到 strong 以下时，仓库要先有一台能接降级
// 任务的工位——登记人是这个仓库负责人的，或者平台运营的公共机器；只有能接目标级别的才算。没有就拒绝
// （409 no_delegated_worker），不记审计。往上收紧不受这个限制。
func TestDelegation_LoweringBelowStrongNeedsADelegatedWorker(t *testing.T) {
	e := newPGEnv(t)
	alice := "alice"
	rid := e.pgConnect(alice, "org/delegation")

	// 还没有工位：降到 strong 以下的两级都被拒，文案指向「先登记一台自己的工位」；审计里什么都没多
	for _, level := range []string{"workspace", "degraded"} {
		_, err := e.pgSetLevel(rid, nil, level)
		pgWantErr(e, err, 409, CodeNoDelegatedWorker)
		if !strings.Contains(err.Error(), "先登记一台自己的工位，或者等平台提供公共机器") {
			t.Fatalf("拒绝的文案应提示先登记工位，实际是 %v", err)
		}
	}
	if n := len(e.pgAudit(audit.RepositorySettingsUpdated)); n != 0 {
		t.Fatalf("被拒的修改不应记审计，实际 %d 条", n)
	}
	// 收紧不受限：本来就在 strong 上，再写一次成功
	pgWantFields(e, "收紧后的仓库接入", e.pgSetLevelOK(rid, nil, "strong"),
		map[string]any{"min_isolation_level": "strong"})
	pgWantRows(e, "收紧记的审计", e.pgAudit(audit.RepositorySettingsUpdated, "repo_id", "min_isolation_level", "previous"),
		[][]any{{"admin", rid, "strong", "strong"}})

	// 登记人不是这个仓库的负责人：不算。不是成员不算，是只读成员也不算
	e.pgRegisteredWorker("mallory", "strong", nil)
	_, err := e.pgSetLevel(rid, nil, "workspace")
	pgWantErr(e, err, 409, CodeNoDelegatedWorker)
	e.memberAdd(rid, "mallory", authz.RoleReader, viewer(alice))
	_, err = e.pgSetLevel(rid, nil, "workspace")
	pgWantErr(e, err, 409, CodeNoDelegatedWorker)

	// 负责人（申请人）自己登记的工位：降得下去了，审计照旧带改之前的值
	e.pgDelegatedWorker(rid, alice, "strong")
	pgWantFields(e, "负责人登记工位之后", e.pgSetLevelOK(rid, nil, "workspace"),
		map[string]any{"min_isolation_level": "workspace", "updated_by": "admin"})
	pgWantFields(e, "再降到 degraded", e.pgSetLevelOK(rid, nil, "degraded"),
		map[string]any{"min_isolation_level": "degraded"})
	pgWantRows(e, "两次下调的审计", e.pgAudit(audit.RepositorySettingsUpdated, "min_isolation_level", "previous"),
		[][]any{{"admin", "strong", "strong"}, {"admin", "workspace", "strong"}, {"admin", "degraded", "workspace"}})

	// 工位的隔离级别够不上目标级别：只登记了一台 degraded 的工位时，降到 workspace 不行（它接不了 workspace 的任务）；
	// 直接降到 degraded 可以——够得上目标级别的工位才算
	low := e.pgConnect("bob", "org/degraded-only")
	e.pgDelegatedWorker(low, "bob", "degraded")
	_, err = e.pgSetLevel(low, nil, "workspace")
	pgWantErr(e, err, 409, CodeNoDelegatedWorker)
	pgWantFields(e, "够得上的那一级", e.pgSetLevelOK(low, nil, "degraded"), map[string]any{"min_isolation_level": "degraded"})
	// 反过来，workspace 的工位接得了 degraded 的任务：先降到 workspace 可以，再降到 degraded 也可以
	// （换一位申请人：同一主机名重新登记要用为它签发的票据，这里各登记各的新工位）
	ws := e.pgConnect("ben", "org/workspace-only")
	e.pgDelegatedWorker(ws, "ben", "workspace")
	pgWantFields(e, "workspace 的工位：降到 workspace", e.pgSetLevelOK(ws, nil, "workspace"),
		map[string]any{"min_isolation_level": "workspace"})
	pgWantFields(e, "workspace 的工位：再降到 degraded", e.pgSetLevelOK(ws, nil, "degraded"),
		map[string]any{"min_isolation_level": "degraded"})

	// 平台运营的公共机器：登记人是平台管理员、所在的组对全部仓库可用。名单里没有这个人，或者组只给选定的仓库用，都不算
	pub := e.pgConnect("carol", "org/public")
	e.pgRegisteredWorker("ops", "strong", nil)
	_, err = e.pgSetLevel(pub, nil, "workspace")
	pgWantErr(e, err, 409, CodeNoDelegatedWorker)
	limited := e.pgGroup(e.tenant, "zz-limited", false)
	limitedID := pgText(pgVal(e, limited, "group_id"))
	e.db.ExecSQL("UPDATE worker_groups SET visibility = 'selected' WHERE group_id = CAST($1 AS uuid)", limitedID)
	e.pgRegisteredWorker("ops2", "strong", &limitedID)
	e.svc.PlatformAdmins = map[string]bool{"ops2": true}
	_, err = e.pgSetLevel(pub, nil, "workspace")
	pgWantErr(e, err, 409, CodeNoDelegatedWorker)
	e.svc.PlatformAdmins = map[string]bool{"OPS": true} // 名单不分大小写
	pgWantFields(e, "有了公共机器之后", e.pgSetLevelOK(pub, nil, "degraded"),
		map[string]any{"min_isolation_level": "degraded"})
}

// TestDelegation_WhoMayChangeTheMinIsolationLevel：平台管理员可以改任何仓库；仓库负责人（申请人，或者角色为 owner 的
// 成员）可以改自己的仓库；维护者、只读成员 403，不是成员 404。审计里的操作者是实际改的人。
// 接入进度的 isolation.can_change 与之一致，isolation.lowerable 列出现在真降得下去的级别。
func TestDelegation_WhoMayChangeTheMinIsolationLevel(t *testing.T) {
	e := newPGEnv(t)
	alice := "alice"
	rid := e.pgConnect(alice, "org/owners")
	e.memberAdd(rid, "owner2", authz.RoleOwner, viewer(alice))
	e.memberAdd(rid, "maint", authz.RoleMaintainer, viewer(alice))
	e.memberAdd(rid, "read", authz.RoleReader, viewer(alice))
	lowerable := func(who *string) []any {
		e.t.Helper()
		v, _ := e.pgIsolation(rid, who).Get("lowerable")
		items, _ := v.([]any)
		return items
	}
	canChange := func(who *string) bool {
		e.t.Helper()
		v, _ := e.pgIsolation(rid, who).Get("can_change")
		flag, _ := v.(bool)
		return flag
	}

	// 还没有能接降级任务的工位：能改的人也降不下去，lowerable 是空的
	for _, who := range []*string{nil, viewer(alice), viewer("owner2"), viewer("maint"), viewer("read")} {
		if got := lowerable(who); len(got) != 0 {
			t.Fatalf("没有工位时 lowerable 应为空，%v 得到 %v", pgActor(who), got)
		}
	}
	// 负责人（owner 成员）自己登记一台工位
	e.pgDelegatedWorker(rid, "owner2", "strong")
	if got := lowerable(viewer("read")); len(got) != 2 || got[0] != "workspace" || got[1] != "degraded" {
		t.Fatalf("有 strong 工位时 lowerable 应为 [workspace degraded]，得到 %v", got)
	}

	// 维护者、只读成员：403；不是成员：404（文案与仓库不存在时一字不差）
	_, err := e.pgSetLevel(rid, viewer("maint"), "workspace")
	pgWantRole(e, err, authz.PermAdmin, rid)
	_, err = e.pgSetLevel(rid, viewer("read"), "workspace")
	pgWantRole(e, err, authz.PermAdmin, rid)
	_, err = e.pgSetLevel(rid, viewer("stranger"), "workspace")
	pgWantHidden(e, err, "repository not found: "+rid, rid)
	if n := len(e.pgAudit(audit.RepositorySettingsUpdated)); n != 0 {
		t.Fatalf("被拒的修改不应记审计，实际 %d 条", n)
	}

	// owner 成员改自己的仓库：成功，updated_by 与审计里的操作者是他
	pgWantFields(e, "owner 成员改的", e.pgSetLevelOK(rid, viewer("owner2"), "workspace"),
		map[string]any{"min_isolation_level": "workspace", "updated_by": "owner2"})
	pgWantRows(e, "owner 成员的审计", e.pgAudit(audit.RepositorySettingsUpdated, "repo_id", "min_isolation_level", "previous"),
		[][]any{{"owner2", rid, "workspace", "strong"}})
	// 申请人也是负责人；降到 degraded 之后 lowerable 空了（已经在最低一级）
	pgWantFields(e, "申请人改的", e.pgSetLevelOK(rid, viewer(alice), "degraded"),
		map[string]any{"min_isolation_level": "degraded", "updated_by": "alice"})
	if got := lowerable(viewer(alice)); len(got) != 0 {
		t.Fatalf("已经在 degraded 时 lowerable 应为空，得到 %v", got)
	}
	// 平台管理员照旧
	pgWantFields(e, "平台管理员改的", e.pgSetLevelOK(rid, nil, "strong"), map[string]any{"updated_by": "admin"})

	// can_change：平台管理员与负责人为真，维护者、只读成员为假
	for who, want := range map[*string]bool{nil: true, viewer(alice): true, viewer("owner2"): true,
		viewer("maint"): false, viewer("read"): false} {
		if got := canChange(who); got != want {
			t.Fatalf("%s 的 can_change = %v，应为 %v", pgActor(who), got, want)
		}
	}
	if _, ok := e.pgIsolation(rid, viewer("read")).Get("required"); !ok {
		t.Fatal("接入进度的 isolation 里应有 required")
	}
	// 平台管理员把级别调回 strong：审计照旧
	if got := len(e.pgAudit(audit.RepositorySettingsUpdated)); got != 3 {
		t.Fatalf("成功的修改共 3 次，审计应有 3 条，实际 %d 条", got)
	}
}
