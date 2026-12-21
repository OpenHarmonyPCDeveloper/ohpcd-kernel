package approval

// 审批服务的查询一半：落库、读回、分页、随任务取消。

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// requestRow：一条请求在库里的列（顺序即 _COLUMNS）。可空列读成指针；jsonb 读成文本。
type requestRow struct {
	id         control.UUID
	task       control.UUID
	worker     control.UUID
	fencing    int64
	action     string
	target     *string
	reason     *string
	risk       string
	signals    *string
	status     string
	requested  time.Time
	decidedAt  pgtype.Timestamptz
	decidedBy  *string
	note       *string
	taskStatus *string
}

func (r *requestRow) dests() []any {
	return []any{&r.id, &r.task, &r.worker, &r.fencing, &r.action, &r.target, &r.reason, &r.risk, &r.signals,
		&r.status, &r.requested, &r.decidedAt, &r.decidedBy, &r.note, &r.taskStatus}
}

// request：_request_of——库里的一行 → 请求对象。
func (r *requestRow) request() (*ApprovalRequest, error) {
	signals, err := signalsOf(r.signals)
	if err != nil {
		return nil, err
	}
	var decidedAt *string
	if r.decidedAt.Valid {
		at := r.decidedAt.Time
		decidedAt = iso(&at)
	}
	return &ApprovalRequest{
		RequestID:        r.id.String(),
		TaskID:           r.task.String(),
		WorkerID:         r.worker.String(),
		FencingToken:     r.fencing,
		Action:           r.action,
		Target:           r.target,
		Reason:           r.reason,
		Risk:             r.risk,
		InjectionSignals: signals,
		Status:           r.status,
		RequestedAt:      *iso(&r.requested),
		DecidedAt:        decidedAt,
		DecidedBy:        r.decidedBy,
		DecisionNote:     r.note,
		TaskStatus:       r.taskStatus,
	}, nil
}

// signalsOf：`[str(s) for s in (row["injection_signals"] or [])]`——NULL 与别的假值（false / 0 / 空串）是空列表；
// JSON 数组逐项转字符串。列里存的应当是字符串数组；不是数组时照 Python 迭代其余类型的规矩来（对象迭代键、
// 字符串迭代字符）。
func signalsOf(text *string) ([]string, error) {
	if text == nil {
		return []string{}, nil
	}
	value, err := py.DecodeJSONOrdered([]byte(*text))
	if err != nil {
		return nil, err
	}
	if !py.Truthy(value) {
		return []string{}, nil
	}
	switch x := value.(type) {
	case []any:
		out := make([]string, len(x))
		for i, item := range x {
			out[i] = py.Str(item)
		}
		return out, nil
	case *py.OD:
		out := make([]string, len(x.Keys))
		for i, key := range x.Keys {
			out[i] = key
		}
		return out, nil
	case string:
		runes := []rune(x)
		out := make([]string, len(runes))
		for i, r := range runes {
			out[i] = py.String([]rune{r})
		}
		return out, nil
	}
	return nil, &py.InternalError{Kind: "TypeError", Msg: "'" + py.TypeName(value) + "' object is not iterable"}
}

// textOrNull：可空文本列的实参——nil 指针要变成 NULL（不能把带类型的 nil 指针交给驱动）。
func textOrNull(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

// insert：_insert——把一条请求落库。status 决定它是待决还是已有结论（结论字段随之写入）。
func (s *Service) insert(ctx context.Context, tx pgx.Tx, req *ApprovalRequest, at time.Time) error {
	decided := ApprovalStatus(req.Status) != StatusPending
	parse := func(text string) (control.UUID, error) {
		id, err := control.ParseUUID(text)
		if err != nil {
			// 请求对象里的 ID 都是规范写法（uuidArg 或库里读回的），解不出来是这边拼错了
			return control.UUID{}, errors.New("approval: 请求里的 ID 不是 UUID：" + text)
		}
		return id, nil
	}
	requestID, err := parse(req.RequestID)
	if err != nil {
		return err
	}
	taskID, err := parse(req.TaskID)
	if err != nil {
		return err
	}
	workerID, err := parse(req.WorkerID)
	if err != nil {
		return err
	}
	// json.dumps(signals, ensure_ascii=False)：缺省的分隔符；asyncpg 不自动把 list 转成 jsonb，显式序列化再 CAST
	signals, err := py.DumpsSeps(idList(req.InjectionSignals), py.SpacedJSON)
	if err != nil {
		return err
	}
	var decidedAt, decidedBy, note any
	if decided {
		decidedAt, decidedBy, note = at, *req.DecidedBy, *req.DecisionNote
	}
	values, err := insertStmt.Args(map[string]any{
		"request_id": requestID, "task_id": taskID, "worker_id": workerID, "fencing_token": req.FencingToken,
		"action": req.Action, "target": textOrNull(req.Target), "reason": textOrNull(req.Reason), "risk": req.Risk,
		"signals": signals, "status": req.Status, "requested_at": at,
		"decided_at": decidedAt, "decided_by": decidedBy, "decision_note": note,
	})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, insertStmt.SQL, values...)
	return err
}

// cancelStalePending：_cancel_stale_pending——作废任务名下残留的 pending，返回被作废的 request_id。
func (s *Service) cancelStalePending(ctx context.Context, tx pgx.Tx, task control.UUID, at time.Time) ([]string, error) {
	values, err := cancelStaleStmt.Args(map[string]any{
		"task_id": task, "at": at, "by": SystemActor, "note": SupersededNote,
	})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, cancelStaleStmt.SQL, values...)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for rows.Next() {
		var id control.UUID
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id.String())
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	return ids, nil
}

// CancelForTask：cancel_for_task——任务被取消 / 终结时，作废它名下所有 pending 请求，返回被作废的 request_id。
//
// 调用方必须已持有任务行锁、且任务已不在 waiting_human（scheduler.Cancel 在 lease.Cancel 之后调用）——
// 此时残留的 pending 必然过期。
func (s *Service) CancelForTask(ctx context.Context, tx pgx.Tx, taskID any) ([]string, error) {
	task, err := uuidArg(taskID, "task_id")
	if err != nil {
		return nil, err
	}
	return s.cancelStalePending(ctx, tx, task, s.now())
}

// ─────────────────────────────────────────────────────────────
// 查询
// ─────────────────────────────────────────────────────────────

// PageInput：分页查询的关键字实参。Status / TenantID 为 nil 表示不过滤；Limit / Offset 为 nil 取缺省（100 / 0）。
type PageInput struct {
	Status   any
	TenantID any
	Limit    any
	Offset   any
}

// knownStatus：`status not in STATUSES`——字符串按值比；别的能哈希的值一律「不在里面」；列表 / 字典不可哈希，
// Python 抛 TypeError（那边没被 except，往上冒成 500）。
func knownStatus(value any) (bool, error) {
	switch x := value.(type) {
	case string:
		switch ApprovalStatus(x) {
		case StatusPending, StatusApproved, StatusRejected, StatusAutoRejected, StatusCancelled:
			return true, nil
		}
		return false, nil
	case []any:
		return false, &py.InternalError{Kind: "TypeError", Msg: "unhashable type: 'list'"}
	case *py.OD:
		return false, &py.InternalError{Kind: "TypeError", Msg: "unhashable type: 'dict'"}
	}
	return false, nil
}

// orDefault：Python 签名里带缺省值的参数（`limit: int = 100`）——没给（nil）取缺省；显式给了 None 不算没给。
func orDefault(value, def any) any {
	if value == nil {
		return def
	}
	return value
}

// ListPending：list_pending——待审队列（status = pending），先进先出。返回 (items, total)，total 供分页信封。
// tenant_id 过滤要经任务表（请求本身没有租户列）。每项含 task_status。
func (s *Service) ListPending(ctx context.Context, tx pgx.Tx, in PageInput) ([]*ApprovalRequest, int64, error) {
	return page(ctx, tx, string(StatusPending), in)
}

// ListAll：list_all——全部请求（可按 status / tenant_id 过滤），同样按申请时间升序。未知 status 报 422。
func (s *Service) ListAll(ctx context.Context, tx pgx.Tx, in PageInput) ([]*ApprovalRequest, int64, error) {
	if !isNone(in.Status) {
		ok, err := knownStatus(in.Status)
		if err != nil {
			return nil, 0, err
		}
		if !ok {
			return nil, 0, domain.Validation("未知的审批状态: " + py.Str(in.Status))
		}
	}
	return page(ctx, tx, in.Status, in)
}

// page：_page——按申请时间升序（先进先出）分页；request_id 作并列时的稳定次序。越界 offset 返回空页。
func page(ctx context.Context, tx pgx.Tx, status any, in PageInput) ([]*ApprovalRequest, int64, error) {
	limit, err := countArg(orDefault(in.Limit, int64(100)), "limit")
	if err != nil {
		return nil, 0, err
	}
	offset, err := countArg(orDefault(in.Offset, int64(0)), "offset")
	if err != nil {
		return nil, 0, err
	}
	params := map[string]any{}
	if !isNone(status) {
		params["status"] = status
	}
	if !isNone(in.TenantID) {
		tenant, err := uuidArg(in.TenantID, "tenant_id")
		if err != nil {
			return nil, 0, err
		}
		params["tenant_id"] = tenant
	}
	_, mask := whereClause(!isNone(status), !isNone(in.TenantID))
	stmts := &pageStmts[mask]
	values, err := stmts.count.Args(params)
	if err != nil {
		return nil, 0, err
	}
	var total int64
	if err = tx.QueryRow(ctx, stmts.count.SQL, values...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit == 0 || offset >= total {
		return []*ApprovalRequest{}, total, nil
	}
	// 两条语句各带各的实参（Stmt.Args 对多余的名字报错）：过滤条件 + 分页
	rowParams := map[string]any{"limit": limit, "offset": offset}
	for key, value := range params {
		rowParams[key] = value
	}
	values, err = stmts.rows.Args(rowParams)
	if err != nil {
		return nil, 0, err
	}
	rows, err := tx.Query(ctx, stmts.rows.SQL, values...)
	if err != nil {
		return nil, 0, err
	}
	items := []*ApprovalRequest{}
	for rows.Next() {
		var raw requestRow
		if err = rows.Scan(raw.dests()...); err != nil {
			rows.Close()
			return nil, 0, err
		}
		item, err := raw.request()
		if err != nil {
			rows.Close()
			return nil, 0, err
		}
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, 0, err
	}
	rows.Close()
	return items, total, nil
}

// Get：get——单条请求（规格 §7 形状，含 task_status）。不存在报 NotFound。
func (s *Service) Get(ctx context.Context, tx pgx.Tx, requestID any) (*ApprovalRequest, error) {
	id, err := uuidArg(requestID, "request_id")
	if err != nil {
		return nil, err
	}
	values, err := getStmt.Args(map[string]any{"request_id": id})
	if err != nil {
		return nil, err
	}
	var raw requestRow
	err = tx.QueryRow(ctx, getStmt.SQL, values...).Scan(raw.dests()...)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.NotFound("approval request not found: " + id.String())
	}
	if err != nil {
		return nil, err
	}
	return raw.request()
}
