package registry

// 工位的登记人与清理状态（协议 1.4）。
//
// workers 表的这两列都不在 workerSelect 里：那一条语句的原文、Worker 的形状都由 Python 金样逐字盯着
// （golden_flows_test.go）。与协议次版本（protocol_minor）同一做法——另写语句读写，接口层把它们另加成
// 应答里的键（见 api 包的 workers 处理器）。

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// ticketIssuerStmt：票据的签发人（join_tickets.created_by）。与 ticketHostnameStmt 同理单独发一条语句。
// 调用之前票据行已经 FOR UPDATE 锁住（lockTicket），读到的值不会再变。
var ticketIssuerStmt = control.MustCompile(
	"SELECT created_by FROM join_tickets WHERE ticket_id = CAST(:ticket_id AS uuid)")

// ticketIssuerOf：读票据的签发人。没有经手人的票据（脚本经服务层签发）回 nil。
func ticketIssuerOf(ctx context.Context, tx pgx.Tx, ticketID control.UUID) (*string, error) {
	values, err := ticketIssuerStmt.Args(map[string]any{"ticket_id": ticketID})
	if err != nil {
		return nil, err
	}
	var issuer *string
	if err := tx.QueryRow(ctx, ticketIssuerStmt.SQL, values...).Scan(&issuer); err != nil {
		return nil, err
	}
	return issuer, nil
}

// setWorkerRegistrant：首次登记时写登记人。重新登记不走这一句（登记人不随重新登记改变）。
var setWorkerRegistrant = control.MustCompile(
	"UPDATE workers SET registered_by = CAST(:registered_by AS text) WHERE worker_id = CAST(:worker_id AS uuid)")

// workerStateStmt：一台工位的登记人与清理状态。
var workerStateStmt = control.MustCompile(
	"SELECT registered_by, cleaning FROM workers WHERE worker_id = CAST(:worker_id AS uuid)")

// WorkerState：一台工位的登记人与清理状态。
type WorkerState struct {
	RegisteredBy *string // 登记人（用户名）；空 = 没有登记人（查不到签发人的工位）
	Cleaning     bool    // 清理未完成：这样的工位不派任务
}

// WorkerStateOf：一台工位的登记人与清理状态。工位不存在 → pgx.ErrNoRows。
func WorkerStateOf(ctx context.Context, tx pgx.Tx, workerID any) (WorkerState, error) {
	wid, err := uuidArg(workerID, "worker_id")
	if err != nil {
		return WorkerState{}, err
	}
	values, err := workerStateStmt.Args(map[string]any{"worker_id": wid})
	if err != nil {
		return WorkerState{}, err
	}
	var state WorkerState
	err = tx.QueryRow(ctx, workerStateStmt.SQL, values...).Scan(&state.RegisteredBy, &state.Cleaning)
	if errors.Is(err, pgx.ErrNoRows) {
		return WorkerState{}, domain.NotFound("worker not found: " + wid.String())
	}
	return state, err
}

// workerStatesStmt：一批工位的登记人与清理状态。
var workerStatesStmt = control.MustCompile(
	"SELECT worker_id, registered_by, cleaning FROM workers WHERE worker_id = ANY(CAST(:ids AS uuid[]))")

// WorkerStates：一批工位的登记人与清理状态，按工位编号查，一条语句查完。
//
// 列表为空时不查库。查不到的工位（列出之后被删掉）不在结果里。
func WorkerStates(ctx context.Context, tx pgx.Tx, workerIDs []string) (map[string]WorkerState, error) {
	if len(workerIDs) == 0 {
		return nil, nil
	}
	ids := make([]control.UUID, 0, len(workerIDs))
	for _, workerID := range workerIDs {
		id, err := uuidArg(workerID, "worker_id")
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	values, err := workerStatesStmt.Args(map[string]any{"ids": ids})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, workerStatesStmt.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	states := make(map[string]WorkerState, len(workerIDs))
	for rows.Next() {
		var id control.UUID
		var state WorkerState
		if err := rows.Scan(&id, &state.RegisteredBy, &state.Cleaning); err != nil {
			return nil, err
		}
		states[id.String()] = state
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return states, nil
}

// setWorkerRuntime：协议 1.4 的工位级心跳与认领请求带 Runner 的版本号与「清理未完成」状态，照它们更新这两列。
// 没带的项传 nil，那一列不动（旧 Runner 不带这两项，版本号保持登记时写入的值）。值没有变化的行不重写——讲 1.4 的
// Runner 每次工位级心跳都会走到这里，大多数时候两项都没变，不写可以免得工位行一直产生死元组。
var setWorkerRuntime = control.MustCompile(`
    UPDATE workers
    SET version = COALESCE(CAST(:runner_version AS text), version),
        cleaning = COALESCE(CAST(:cleaning AS boolean), cleaning)
    WHERE worker_id = CAST(:worker_id AS uuid)
      AND (
            (CAST(:runner_version AS text) IS NOT NULL AND version IS DISTINCT FROM CAST(:runner_version AS text))
         OR (CAST(:cleaning AS boolean) IS NOT NULL AND cleaning IS DISTINCT FROM CAST(:cleaning AS boolean))
      )
`)

// SetWorkerRuntime：按心跳（或认领请求）带来的 Runner 版本号与清理状态更新工位。两项都传 nil 时不查库。
func SetWorkerRuntime(ctx context.Context, tx pgx.Tx, workerID string, runnerVersion *string, cleaning *bool) error {
	if runnerVersion == nil && cleaning == nil {
		return nil
	}
	wid, err := uuidArg(workerID, "worker_id")
	if err != nil {
		return err
	}
	return run(ctx, tx, setWorkerRuntime, map[string]any{
		"worker_id": wid, "runner_version": runnerVersion, "cleaning": cleaning,
	})
}

// AssignRegistrant：平台管理员把一台工位指派给某位用户（补写登记人）。用户名原样保存；传 nil 是清空。
// 工位不存在 → 404。权限与审计由调用方负责。
func AssignRegistrant(ctx context.Context, tx pgx.Tx, workerID string, username *string) error {
	wid, err := uuidArg(workerID, "worker_id")
	if err != nil {
		return err
	}
	values, err := setWorkerRegistrant.Args(map[string]any{"worker_id": wid, "registered_by": username})
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, setWorkerRegistrant.SQL, values...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return domain.NotFound("worker not found: " + wid.String())
	}
	return nil
}
