package scheduler

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
)

// TaskTenant：任务所属的租户（tasks.tenant_id）。把任务的一次改动交给功能包时要带上它：接口层的处理器手里只有
// 任务编号时读一次（control/api 的 changeFor），周期循环登记了提交后的通知时也为每个改了状态的任务读一次。
var taskTenantStmt = control.MustCompile(`SELECT tenant_id FROM tasks WHERE task_id = CAST(:task_id AS uuid)`)

func TaskTenant(ctx context.Context, tx pgx.Tx, taskID string) (string, error) {
	values, err := taskTenantStmt.Args(map[string]any{"task_id": taskID})
	if err != nil {
		return "", err
	}
	var tenant control.UUID
	if err = tx.QueryRow(ctx, taskTenantStmt.SQL, values...).Scan(&tenant); err != nil {
		return "", err
	}
	return tenant.String(), nil
}
