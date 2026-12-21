package repos

// 仓库的最低隔离级别放到 strong 以下的前提：仓库要先有一台能接降级任务的工位。
//
// 降级任务（隔离要求不是 strong）只派给两类工位——仓库负责人自己登记的，或者平台运营的公共机器；规则在
// domain/isolation.go，认领语句里的闸门在 lease/delegation.go。这里用同一段 SQL（lease.DelegatedWorkerSQL）回答
// 「这个仓库现在有没有这样的工位」：
//
//   - HasDelegatedWorker：改最低隔离级别时往下降到 strong 以下之前的检查，没有就拒绝（409 no_delegated_worker）；
//   - LowerableLevels：接入进度里告诉门户「现在能降到哪几级」——当前级别以下的每一级各问一遍。
//
// 看的是工位的隔离级别够不够得上目标级别、所在的工位组用不用得上这个仓库，不看它此刻在不在线、在不在忙。

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
)

// CodeNoDelegatedWorker：仓库要降到 strong 以下，却没有一台能接降级任务的工位（409）。
const CodeNoDelegatedWorker = "no_delegated_worker"

// delegatedWorkerExistsStmt：这个租户里有没有一台工位，隔离级别够得上 :level、所在的组用得上这个仓库，并且是降级任务
// 可以派给的两类之一。隔离级别的匹配与 domain.Satisfies 是同一条规则。
var delegatedWorkerExistsStmt = control.MustCompile(`
    SELECT EXISTS (
        SELECT 1
        FROM workers w
        JOIN worker_groups g ON g.group_id = w.worker_group_id
        WHERE w.tenant_id = CAST(:tenant_id AS uuid)
          AND (
                :level = 'degraded'
                OR (:level = 'workspace' AND w.isolation_level IN ('workspace', 'strong'))
                OR (:level = 'strong' AND w.isolation_level = 'strong')
          )
          AND (
                g.visibility = 'all'
                OR EXISTS (
                    SELECT 1 FROM worker_group_repositories gr
                    WHERE gr.group_id = g.group_id AND gr.repo_id = CAST(:repo_id AS uuid)
                )
          )
          AND ` + lease.DelegatedWorkerSQL("CAST(:repo_id AS uuid)", "CAST(:platform_admins AS text[])") + `
    )
`)

// HasDelegatedWorker：把仓库的最低隔离级别改成 lvl 之后，有没有工位能接这个仓库的降级任务。
// repoID / tenantID / lvl 由调用方保证合法（uuid 与三个级别之一）。
func (s *Service) HasDelegatedWorker(ctx context.Context, tx pgx.Tx, repoID, tenantID control.UUID, lvl string) (bool, error) {
	values, err := delegatedWorkerExistsStmt.Args(map[string]any{
		"repo_id": repoID, "tenant_id": tenantID, "level": lvl, "platform_admins": s.adminNames(),
	})
	if err != nil {
		return false, err
	}
	var exists bool
	if err := tx.QueryRow(ctx, delegatedWorkerExistsStmt.SQL, values...).Scan(&exists); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	return exists, nil
}

// LowerableLevels：仓库的最低隔离级别现在是 current；往下降到 strong 以下的各级里，现在真有工位能接的有哪些
// （由高到低排列）。门户据此决定设置页里哪几级可以选、哪几级要灰掉并说明原因。往上收紧不受限制，不在这里。
func (s *Service) LowerableLevels(ctx context.Context, tx pgx.Tx, repoID, tenantID control.UUID, current string) ([]string, error) {
	out := []string{}
	for _, lvl := range []string{domain.IsolationWorkspace, domain.IsolationDegraded} {
		if !domain.LoweringBelowStrong(current, lvl) {
			continue
		}
		ok, err := s.HasDelegatedWorker(ctx, tx, repoID, tenantID, lvl)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, lvl)
		}
	}
	return out, nil
}
