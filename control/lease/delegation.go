package lease

// 降级任务派给谁：认领语句里的闸门。
//
// 规则在 domain/isolation.go（TakesDelegatedTask）：属于某个仓库、隔离要求不是 strong 的任务只派给两类工位——
// 仓库负责人自己登记的，或者平台运营的公共机器（平台管理员登记、所在的组对全部仓库开放）。
//
// pickTask 的原文被金样逐字钉着（golden_flows_test.go），一个字不改；认领走的是由它派生的两条语句
// （tree.go 的 deriveClaim），闸门加在那两条上，接在工位组条件之后。登记人、清理状态两列也不在
// lockWorker 里，锁住工位行之后单独读一句——工位行已经锁住，读到的值在这次认领里不会再变。
// 不属于任何仓库的任务（平台内部的任务）与隔离要求是 strong 的任务不设限。

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// pickGroupTail：pickTask 原文里工位组条件的结尾——闸门接在它后面。
const pickGroupTail = "                OR t.worker_group_id = CAST(:worker_group_id AS uuid)\n          )\n"

// pickDelegation：闸门本身。四个条件里满足任何一个就放行：隔离要求是 strong；任务不属于任何仓库；
// 这台工位是平台运营的公共机器（由控制面算好传进来，见 publicMachine）；登记人是这个仓库的负责人。
// 登记人为空的工位后两条都不满足，领不到任何仓库的降级任务。
var pickDelegation = "          AND (\n" +
	"                t.isolation_requirement = 'strong'\n" +
	"                OR t.repo_id IS NULL\n" +
	"                OR CAST(:public_machine AS boolean)\n" +
	"                OR (\n" +
	"                    CAST(:registered_by AS text) IS NOT NULL\n" +
	"                    AND " + RegistrantOwnsRepoSQL("t.repo_id", "CAST(:registered_by AS text)") + "\n" +
	"                )\n" +
	"          )\n"

// RegistrantOwnsRepoSQL：「登记人是这个仓库的负责人」的 SQL 片段——登记人是仓库的申请人（repositories.requested_by），
// 或者成员表里角色为 owner 的成员（repo_members）。用户名不分大小写。认领语句的闸门、修改最低隔离级别的前提、
// 排队原因三处共用这一段，与 domain.RegistrantOwnsRepo 是同一条规则。
//
// repoIDExpr 是仓库编号的 SQL 表达式（uuid），registrantExpr 是登记人的 SQL 表达式（text，可以为 NULL）。
func RegistrantOwnsRepoSQL(repoIDExpr, registrantExpr string) string {
	return "EXISTS (\n" +
		"                        SELECT 1 FROM repositories ro\n" +
		"                        WHERE ro.repo_id = " + repoIDExpr + "\n" +
		"                          AND (\n" +
		"                                lower(ro.requested_by) = lower(" + registrantExpr + ")\n" +
		"                                OR EXISTS (\n" +
		"                                    SELECT 1 FROM repo_members m\n" +
		"                                    WHERE m.repo_id = ro.repo_id AND m.role = 'owner'\n" +
		"                                      AND m.username_lower = lower(" + registrantExpr + ")\n" +
		"                                )\n" +
		"                          )\n" +
		"                    )"
}

// DelegatedWorkerSQL：一台工位能不能接某个仓库的降级任务的 SQL 片段（工位的表别名是 w，它所在工位组的别名是 g）。
// 两类工位：登记人是仓库的负责人；或者是平台运营的公共机器——登记人在平台管理员名单里，并且所在的组对全部仓库开放。
// platformAdminsExpr 是平台管理员用户名（小写）的 SQL 表达式（text[]）。
func DelegatedWorkerSQL(repoIDExpr, platformAdminsExpr string) string {
	return "(" + RegistrantOwnsRepoSQL(repoIDExpr, "w.registered_by") + "\n" +
		"                 OR (w.registered_by IS NOT NULL AND lower(w.registered_by) = ANY(" + platformAdminsExpr + ")\n" +
		"                     AND g.visibility = 'all'))"
}

// workerDelegationStmt：锁住工位行之后读登记人、清理状态与 Runner 的版本号。lockWorker 的原文被金样
// 逐字钉着，这三列单独读一句。
var workerDelegationStmt = control.MustCompile(
	"SELECT registered_by, cleaning, version FROM workers WHERE worker_id = :worker_id")

// ClaimOptions：认领时只有控制面知道、Runner 不提供的事实。
type ClaimOptions struct {
	// PlatformAdmins：平台管理员的用户名（小写；control.Settings.AdminSet）。登记人在名单里、所在的组又对全部仓库
	// 开放的工位是平台运营的公共机器，能接各个仓库的降级任务。不给名单时没有工位算公共机器。
	PlatformAdmins map[string]bool
}

// WorkerRuntime：认领时从锁住的工位行上读到的几项状态——协议 1.4 的认领应答要带清理状态与 Runner 的版本号。
type WorkerRuntime struct {
	RegisteredBy *string // 登记人；没有就是 nil
	Cleaning     bool    // 清理未完成：这样的工位不派任务
	Version      string  // Runner 的版本号（协议 1.4：随心跳更新）
}

// publicMachine：这台工位是不是平台运营的公共机器——登记人是平台管理员，并且所在的组对全部仓库开放。
func (o ClaimOptions) publicMachine(registrant *string, groupVisibility string) bool {
	if registrant == nil || o.PlatformAdmins == nil || groupVisibility != "all" {
		return false
	}
	return o.PlatformAdmins[py.Lower(*registrant)]
}

// ClaimWithState：认领一个任务，把工位的登记人、清理状态与版本号读出来交给调用方（协议 1.4 的认领应答用），
// 并按 ClaimOptions 判断这台工位是不是平台运营的公共机器。
//
// 处于「清理未完成」的工位不派任务：与 available=false 同样处理，返回 (nil, 工位状态, nil)。
// 没有可领的返回 (nil, 工位状态, nil)。认领到的任务只带内核自己的列；功能包要在应答里补的字段，由它们在
// 认领之后的补充给出（接口层）。
func ClaimWithState(ctx context.Context, tx pgx.Tx, tenantID, workerID string, opts ClaimOptions) (*ClaimedTask, *WorkerRuntime, error) {
	worker, err := parseID(workerID, "worker_id")
	if err != nil {
		return nil, nil, err
	}
	tenant, err := parseID(tenantID, "tenant_id")
	if err != nil {
		return nil, nil, err
	}
	values, err := lockWorker.Args(map[string]any{"worker_id": worker})
	if err != nil {
		return nil, nil, err
	}
	var (
		running, maxTasks int
		caps, types       string
		isolation         string
		available         bool
		groupID           control.UUID
		groupVisibility   string
	)
	err = tx.QueryRow(ctx, lockWorker.SQL, values...).Scan(&running, &maxTasks, &caps, &types, &isolation, &available,
		&groupID, &groupVisibility)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, LeaseError("worker not registered: " + workerID)
	}
	if err != nil {
		return nil, nil, err
	}
	// ADR-003：锁了工位行之后再读容量，读到的才是并发安全的值
	if !available {
		return nil, nil, nil
	}
	if running >= maxTasks {
		return nil, nil, WorkerAtCapacity(fmt.Sprintf("%s at capacity %d/%d", workerID, running, maxTasks))
	}
	// 登记人、清理状态与版本号：工位行已经锁住，这里读到的值在这次认领里不会再变
	values, err = workerDelegationStmt.Args(map[string]any{"worker_id": worker})
	if err != nil {
		return nil, nil, err
	}
	runtime := &WorkerRuntime{}
	if err := tx.QueryRow(ctx, workerDelegationStmt.SQL, values...).Scan(
		&runtime.RegisteredBy, &runtime.Cleaning, &runtime.Version); err != nil {
		return nil, nil, err
	}
	// 清理未完成的工位不派任务：Runner 自己会停，控制面再拦一道（协议 1.4）
	if runtime.Cleaning {
		return nil, runtime, nil
	}
	var registrant any // 登记人；没有就是不带类型的 nil（SQL 里是 NULL）
	if runtime.RegisteredBy != nil {
		registrant = *runtime.RegisteredBy
	}

	args := map[string]any{
		"tenant_id":        tenant,
		"worker_id":        worker,
		"isolation_level":  isolation,
		"worker_group_id":  groupID,
		"group_visibility": groupVisibility,
		"ttl_seconds":      ttlSeconds(),
		// capabilities / task_types 两列读回的 jsonb 文本原样送回去：CAST 成 jsonb 之后是同一个值
		"capabilities": caps,
		"task_types":   types,
		// 放权闸门（pickDelegation）的两个实参：登记人与「是不是平台运营的公共机器」
		"registered_by":  registrant,
		"public_machine": opts.publicMachine(runtime.RegisteredBy, groupVisibility),
	}
	// 先在排队的任务里选；队列里没有可领的，再在功能包登记为可认领的状态里选（没有这样的登记时没有第二条）
	stmts := claimStmt.Load()
	claimed, found, err := pickOne(ctx, tx, stmts.queued, args)
	if err != nil || found {
		return claimed, runtime, err
	}
	if stmts.claimable != nil {
		if claimed, found, err = pickOne(ctx, tx, stmts.claimable, args); err != nil || found {
			return claimed, runtime, err
		}
	}
	return nil, runtime, nil
}
