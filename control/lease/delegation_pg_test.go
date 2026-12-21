package lease

// 降级任务派给谁：认领语句里的闸门（delegation.go 的 pickDelegation）在真库上的全组合，
// 每一条都与 domain.TakesDelegatedTask 对照——闸门与规则是同一条。

import (
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// seedRepo：造一个仓库行；applicant 是申请人（空 = 系统登记的仓库，没有申请人）。
func seedRepo(d *testDB, tx pgx.Tx, tenantID, applicant string) string {
	d.t.Helper()
	id := d.newID()
	_, err := tx.Exec(d.ctx,
		"INSERT INTO repositories (repo_id, tenant_id, provider, full_name, requested_by) VALUES ($1, $2, 'atomgit', $3, NULLIF($4, ''))",
		mustUUID(d.t, id), mustUUID(d.t, tenantID), "owner/repo-"+id[:8], applicant)
	d.must(err)
	return id
}

// seedRepoTask：造一条属于某个仓库的排队任务（其余同 seedTask）。repoID 为空 = 不属于任何仓库。
func seedRepoTask(d *testDB, tx pgx.Tx, tenantID, repoID string, o taskOpts) string {
	d.t.Helper()
	caps := o.caps
	if len(caps) == 0 {
		caps = []string{"shell"}
	}
	isolation := o.isolation
	if isolation == "" {
		isolation = "strong"
	}
	payload := o.payload
	if payload == "" {
		payload = "{}"
	}
	id := d.newID()
	capsJSON, err := control.JSONArg(caps)
	d.must(err)
	_, err = tx.Exec(d.ctx,
		"INSERT INTO tasks (task_id, tenant_id, capabilities_required, payload, isolation_requirement, priority, repo_id) "+
			"VALUES ($1, $2, CAST($3 AS jsonb), CAST($5 AS jsonb), $4, $6, NULLIF($7, '')::uuid)",
		mustUUID(d.t, id), mustUUID(d.t, tenantID), capsJSON, isolation, payload, o.priority, repoID)
	d.must(err)
	return id
}

// setRegistrant：给工位写登记人（空串 = 清空）。
func setRegistrant(d *testDB, tx pgx.Tx, workerID, registrant string) {
	d.t.Helper()
	_, err := tx.Exec(d.ctx, "UPDATE workers SET registered_by = NULLIF($2, '') WHERE worker_id = $1",
		mustUUID(d.t, workerID), registrant)
	d.must(err)
}

// addMember：给仓库加一个成员。
func addMember(d *testDB, tx pgx.Tx, repoID, username, role string) {
	d.t.Helper()
	_, err := tx.Exec(d.ctx,
		"INSERT INTO repo_members (repo_id, username, username_lower, role, added_by) VALUES ($1, $2, lower($2), $3, 'test')",
		mustUUID(d.t, repoID), username, role)
	d.must(err)
}

// moveToSelectedGroup：造一个只给这个仓库用的工位组，把工位挪进去。
func moveToSelectedGroup(d *testDB, tx pgx.Tx, tenantID, repoID, workerID string) {
	d.t.Helper()
	group := d.newID()
	_, err := tx.Exec(d.ctx,
		"INSERT INTO worker_groups (group_id, tenant_id, name, visibility, is_default, created_by, updated_by) "+
			"VALUES ($1, $2, $3, 'selected', FALSE, 'test', 'test')",
		mustUUID(d.t, group), mustUUID(d.t, tenantID), "g-"+group[:8])
	d.must(err)
	_, err = tx.Exec(d.ctx,
		"INSERT INTO worker_group_repositories (tenant_id, group_id, repo_id, granted_by) VALUES ($1, $2, $3, 'test')",
		mustUUID(d.t, tenantID), mustUUID(d.t, group), mustUUID(d.t, repoID))
	d.must(err)
	_, err = tx.Exec(d.ctx, "UPDATE workers SET worker_group_id = $1 WHERE worker_id = $2",
		mustUUID(d.t, group), mustUUID(d.t, workerID))
	d.must(err)
}

// 认领语句的闸门：属于某个仓库、隔离要求不是 strong 的任务只派给仓库负责人自己登记的工位，或者平台运营的公共机器。
// 每条用例先让 domain.TakesDelegatedTask 给出期望，再在真库上认领——两边一致才算过；表里的 want 是规则本身的期望。
func TestClaimDelegationGateMatchesTheDomainRule(t *testing.T) {
	db := newDB(t)
	const applicant = "zhang-san"
	admins := map[string]bool{"ops-person": true}
	for _, c := range []struct {
		name        string
		workerLevel string
		requirement string
		repoBound   bool
		registrant  string
		memberRole  string // 登记人在成员表里的角色；空 = 不是成员
		selectedGrp bool   // 工位在一个只给这个仓库用的组里
		withAdmins  bool   // 认领时带不带平台管理员名单
		want        bool
	}{
		{"没有登记人的工位领不到仓库的降级任务", "degraded", "degraded", true, "", "", false, true, false},
		{"申请人登记的工位能领", "degraded", "degraded", true, applicant, "", false, true, true},
		{"成员表里角色为 owner 的成员登记的工位能领（用户名不分大小写）", "degraded", "degraded", true, "Li-Si", "owner", false, true, true},
		{"成员表里角色为 maintainer 的成员登记的工位领不到", "degraded", "degraded", true, "Li-Si", "maintainer", false, true, false},
		{"成员表里角色为 reader 的成员登记的工位领不到", "degraded", "degraded", true, "Li-Si", "reader", false, true, false},
		{"平台管理员登记、组对全部仓库开放：公共机器能领（用户名不分大小写）", "degraded", "degraded", true, "Ops-Person", "", false, true, true},
		{"平台管理员登记、组只给这个仓库用：不是公共机器，领不到", "degraded", "degraded", true, "Ops-Person", "", true, true, false},
		{"别的用户登记的工位领不到", "degraded", "degraded", true, "Wang-Wu", "", false, true, false},
		{"隔离要求是 strong 的任务不受限制", "strong", "strong", true, "Wang-Wu", "", false, true, true},
		{"不属于任何仓库的降级任务不受限制", "degraded", "degraded", false, "", "", false, true, true},
		{"workspace 任务：负责人登记的 workspace 工位能领", "workspace", "workspace", true, applicant, "", false, true, true},
		{"workspace 任务：别人登记的 workspace 工位领不到", "workspace", "workspace", true, "Wang-Wu", "", false, true, false},
		{"认领时不带平台管理员名单：没有工位算公共机器", "degraded", "degraded", true, "Ops-Person", "", false, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := db.forCase(t)
			d.tx(func(tx pgx.Tx) {
				tid := seedTenant(d, tx)
				repoID := ""
				if c.repoBound {
					repoID = seedRepo(d, tx, tid, applicant)
					if c.memberRole != "" {
						addMember(d, tx, repoID, c.registrant, c.memberRole)
					}
				}
				worker := seedWorker(d, tx, tid, workerOpts{isolation: c.workerLevel})
				setRegistrant(d, tx, worker, c.registrant)
				if c.selectedGrp {
					moveToSelectedGroup(d, tx, tid, repoID, worker)
				}
				seedRepoTask(d, tx, tid, repoID, taskOpts{isolation: c.requirement})

				// 规则（Go）的答案：先与表里的期望对一遍，再去库里认领
				owners := []string(nil)
				if c.memberRole == "owner" {
					owners = []string{c.registrant}
				}
				facts := domain.DelegationFacts{
					RegisteredBy:  c.registrant,
					RepoOwner:     domain.RegistrantOwnsRepo(c.registrant, applicant, owners),
					PlatformAdmin: c.withAdmins && admins[py.Lower(c.registrant)],
					OpenGroup:     !c.selectedGrp,
				}
				if got := domain.TakesDelegatedTask(c.requirement, c.repoBound, facts); got != c.want {
					t.Fatalf("规则 TakesDelegatedTask(%s, 仓库任务=%v, %+v) = %v，与期望 %v 不一致",
						c.requirement, c.repoBound, facts, got, c.want)
				}
				var opts ClaimOptions
				if c.withAdmins {
					opts.PlatformAdmins = admins
				}
				got, runtime, err := ClaimWithState(d.ctx, tx, tid, worker, opts)
				d.must(err)
				if runtime == nil || runtime.Cleaning || (runtime.RegisteredBy == nil) != (c.registrant == "") {
					t.Fatalf("应带回工位的状态（登记人 %q，不在清理中），得到 %+v", c.registrant, runtime)
				}
				if (got != nil) != c.want {
					t.Fatalf("工位（登记人 %q）领要求 %s 的任务：得到 %s，期望领到 = %v",
						c.registrant, c.requirement, claimedRepr(got), c.want)
				}
			})
		})
	}
}

// 认领应答要带的版本号：认领时读到的 version 与工位行上的一致。
func TestClaimWithStateReturnsTheWorkersVersion(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		worker := seedWorker(d, tx, tid, workerOpts{})
		_, runtime, err := ClaimWithState(d.ctx, tx, tid, worker, ClaimOptions{})
		d.must(err)
		if runtime == nil || runtime.Version != "test" {
			t.Fatalf("认领应答带的版本号应是工位行上的 test，得到 %+v", runtime)
		}
	})
}
