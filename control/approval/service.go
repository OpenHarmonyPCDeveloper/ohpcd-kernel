package approval

// 人工审批的服务层：工位申请、人审批、查询、随任务取消。
//
// 流程：工位执行中要做有副作用的动作 → Request()：任务 running → waiting_human，请求以
// pending 落库，进审批人队列。Decide()：批准 → 任务回 running，由申请时那一代租约继续；拒绝 → 任务进
// dead_letter（终态）。申请文本疑似提示注入 → 不进人工队列：任务直接 dead_letter，请求记为 auto_rejected。
//
// 不变量（连库测试逐条覆盖）：
//
//	- 所有申请一律人工审批：没有 Decide() 之外的路能让任务从 waiting_human 回 running
//	- pending ⇔ 任务在 waiting_human；同一任务同一时刻至多一条 pending
//	  （申请前锁任务行串行化并发申请；任务离开 waiting_human 后再申请时旧 pending 作废）
//	- 未决前副作用执行次数 = 0：任务不在 running，租约仍在原工位手里（fencing 不变）
//	- decide 只推进 pending 请求，用的是请求行里记录的工位 / fencing_token（不信任调用方）；
//	  租约已换代则 FencingConflict（409），请求原样留在队列里
//	- 疑似注入的申请：任务终结、请求 auto_rejected、不进队列；审计只记规则名，申请原文不入链
//	- 每次状态变更都写任务审计链：requested + waiting_human / granted + approved /
//	  rejected + task.rejected / injection.blocked + approval.rejected + task.rejected
//
// 所有函数只执行语句、不 commit——事务边界由调用方负责（一律收 pgx.Tx）。中途任何一步报错，调用方回滚，
// 任务不会停在 waiting_human 却没有对应的请求。租约的读写只经 lease。锁的顺序固定为「先任务行、后请求行」，
// Request 与 Decide 并发时不会交叉等待。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	// SystemActor：自动拒绝与系统作废时写进 decided_by / 审计的名字。
	SystemActor = "system"
	// InjectionError：疑似注入的申请写进任务 error 的标记。
	InjectionError = "injection_suspected"
	// SupersededNote：任务离开 waiting_human 后，它名下残留的 pending 被作废时写的原因。
	SupersededNote = "superseded: task left waiting_human before this request was decided"

	// 文本字段上限：审批页要显示、审计链要入哈希，没有上限等于让工位任意撑大两者。
	MaxActionLen   = 200
	MaxTargetLen   = 1024
	MaxReasonLen   = 4000
	MaxNoteLen     = 2000
	MaxApproverLen = 200
)

// ApprovalStatus：审批请求的状态。
type ApprovalStatus string

const (
	StatusPending      ApprovalStatus = "pending"
	StatusApproved     ApprovalStatus = "approved"
	StatusRejected     ApprovalStatus = "rejected"
	StatusAutoRejected ApprovalStatus = "auto_rejected"
	StatusCancelled    ApprovalStatus = "cancelled"
)

// ApprovalRequest：一条审批请求。字段的顺序即 Dict() 给出的键序；时间已是 ISO8601 UTC（Z 结尾）。
// Target / Reason / DecidedAt / DecidedBy / DecisionNote / TaskStatus 的 nil 表示 None（JSON 的 null）。
type ApprovalRequest struct {
	RequestID        string
	TaskID           string
	WorkerID         string
	FencingToken     int64
	Action           string
	Target           *string
	Reason           *string
	Risk             string
	InjectionSignals []string
	Status           string
	RequestedAt      string
	DecidedAt        *string
	DecidedBy        *string
	DecisionNote     *string
	TaskStatus       *string // 任务当前状态；审批页据此判断这条还能不能审
}

// Dict：把这条请求写成对外字典（可直接作为 API 响应 data）。
// 可空的几列经 textOrNull 放进去：字典里的值是字符串或 nil，
// 不带指针——拿去入审计链或者按类型取值的调用方都认不出指针。
func (r *ApprovalRequest) Dict() *py.OD {
	signals := make([]any, len(r.InjectionSignals))
	for i, s := range r.InjectionSignals {
		signals[i] = s
	}
	return py.NewOD(
		"request_id", r.RequestID,
		"task_id", r.TaskID,
		"worker_id", r.WorkerID,
		"fencing_token", r.FencingToken,
		"action", r.Action,
		"target", textOrNull(r.Target),
		"reason", textOrNull(r.Reason),
		"risk", r.Risk,
		"injection_signals", signals,
		"status", r.Status,
		"requested_at", r.RequestedAt,
		"decided_at", textOrNull(r.DecidedAt),
		"decided_by", textOrNull(r.DecidedBy),
		"decision_note", textOrNull(r.DecisionNote),
		"task_status", textOrNull(r.TaskStatus),
	)
}

// Service：审批服务。零值可用（真函数 + time.Now）；同包的单测换 Now 与 deps。
type Service struct {
	// Now：应用时钟（requested_at / decided_at）。nil → time.Now。
	Now func() time.Time

	// deps：经手的别的模块的函数。每一项 nil = 真函数。
	deps serviceDeps
}

type serviceDeps struct {
	enterWaitingHuman func(ctx context.Context, tx pgx.Tx, f lease.Fenced) error
	resumeFromWaiting func(ctx context.Context, tx pgx.Tx, f lease.Fenced) error
	rejectFromWaiting func(ctx context.Context, tx pgx.Tx, f lease.Fenced, errorText string) error
	recordTask        func(ctx context.Context, tx pgx.Tx, taskID string, e audit.Entry) (*audit.Event, error)
	newUUID4          func() (control.UUID, error)
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) enterWaitingHuman(ctx context.Context, tx pgx.Tx, f lease.Fenced) error {
	if s != nil && s.deps.enterWaitingHuman != nil {
		return s.deps.enterWaitingHuman(ctx, tx, f)
	}
	return lease.EnterWaitingHuman(ctx, tx, f)
}

func (s *Service) resumeFromWaiting(ctx context.Context, tx pgx.Tx, f lease.Fenced) error {
	if s != nil && s.deps.resumeFromWaiting != nil {
		return s.deps.resumeFromWaiting(ctx, tx, f)
	}
	return lease.ResumeFromWaiting(ctx, tx, f)
}

func (s *Service) rejectFromWaiting(ctx context.Context, tx pgx.Tx, f lease.Fenced, errorText string) error {
	if s != nil && s.deps.rejectFromWaiting != nil {
		return s.deps.rejectFromWaiting(ctx, tx, f, errorText)
	}
	return lease.RejectFromWaiting(ctx, tx, f, errorText)
}

func (s *Service) recordTask(ctx context.Context, tx pgx.Tx, taskID string, e audit.Entry) (*audit.Event, error) {
	if s != nil && s.deps.recordTask != nil {
		return s.deps.recordTask(ctx, tx, taskID, e)
	}
	return audit.RecordTask(ctx, tx, taskID, e)
}

func (s *Service) newUUID4() (control.UUID, error) {
	if s != nil && s.deps.newUUID4 != nil {
		return s.deps.newUUID4()
	}
	return control.NewUUID4()
}

// ─────────────────────────────────────────────────────────────
// 入参校验（全部在访问数据库之前）
// ─────────────────────────────────────────────────────────────

// uuidArg：_uuid——必须是 UUID，返回规范写法（小写带连字符）。None 与别的非字符串一样报「必须是 UUID」。
//
// 非字符串一律不解析，直接报「必须是 UUID」。
func uuidArg(value any, name string) (control.UUID, error) {
	if s, ok := value.(string); ok {
		if u, err := control.ParseUUID(s); err == nil {
			return u, nil
		}
	}
	return control.UUID{}, domain.Validation(name + " 必须是 UUID")
}

// None：调用方显式给了 None（JSON 的 null），与「没给」（nil）区分开。
// 没有缺省值的参数（target / note / status …）给了 None 与没给一样；带缺省值的参数（limit / offset）只在没给时
// 取缺省，显式给了 None 报 422。
var None any = none{}

type none struct{}

// isNone：调用方给的是不是 None。JSON 解出来的值里没有带类型的 nil 指针；调用方手拼的 *string 为 nil 也当作没给。
func isNone(value any) bool {
	switch x := value.(type) {
	case nil, none:
		return true
	case *string:
		return x == nil
	}
	return false
}

// textArg：_text——没给就是 nil；给了必须是字符串，不能带 NUL，长度（码位数）不超上限；required 时不能是空白。
func textArg(value any, name string, limit int, required bool) (*string, error) {
	if isNone(value) {
		if required {
			return nil, domain.Validation(name + " 必填")
		}
		return nil, nil
	}
	s, ok := value.(string)
	if !ok {
		return nil, domain.Validation(name + " 必须是字符串")
	}
	if required && py.Strip(s) == "" {
		return nil, domain.Validation(name + " 不能为空")
	}
	if strings.ContainsRune(s, 0) {
		return nil, domain.Validation(name + " 不能包含 NUL 字符")
	}
	if py.Len(s) > limit {
		return nil, domain.Validation(fmt.Sprintf("%s 超过长度上限 %d", name, limit))
	}
	return &s, nil
}

// isPyInt：值是不是 int。JSON 解出来的数字保留原文（json.Number）：整数字面量才是 int，
// 带小数点或指数的是 float；bool 是单独的类型。
func isPyInt(value any) bool {
	switch x := value.(type) {
	case bool:
		return false
	case int, int32, int64:
		return true
	case json.Number:
		return !py.IsFloatLiteral(x.String())
	}
	return false
}

// tokenArg：_token——fencing_token 必须是非负整数。
func tokenArg(value any) (int64, error) {
	if !isPyInt(value) {
		return 0, domain.Validation("fencing_token 必须是非负整数")
	}
	// 超出 int64 的整数在转换时就报错
	n, err := py.Int(value)
	if err != nil {
		return 0, err
	}
	if n < 0 {
		return 0, domain.Validation("fencing_token 必须是非负整数")
	}
	return n, nil
}

// countArg：_count——分页参数必须是整数（负数按 0 算）。
func countArg(value any, name string) (int64, error) {
	if !isPyInt(value) {
		return 0, domain.Validation(name + " 必须是整数")
	}
	n, err := py.Int(value)
	if err != nil {
		return 0, err
	}
	return max(0, n), nil
}

// iso：_iso——时间 → ISO8601 UTC、Z 结尾、固定 6 位小数（isoformat(timespec="microseconds")）。
func iso(t *time.Time) *string {
	if t == nil {
		return nil
	}
	out := t.UTC().Format("2006-01-02T15:04:05.000000Z")
	return &out
}

// rejectionError：_rejection_error——拒绝时写进任务 error 的话。
func rejectionError(approver string, note *string) string {
	if note != nil {
		return fmt.Sprintf("rejected by %s: %s", approver, *note)
	}
	return "rejected by " + approver
}

// autoRejectedNote：_auto_rejected_note。
func autoRejectedNote(signals []string) string {
	return string(StatusAutoRejected) + ": " + InjectionError + " (" + strings.Join(signals, ", ") + ")"
}

// idList：request_id 的列表 → JSON 数组（空列表是 []，不是 null）。
func idList(ids []string) []any {
	out := make([]any, len(ids))
	for i, id := range ids {
		out[i] = id
	}
	return out
}

// ─────────────────────────────────────────────────────────────
// SQL（值一律绑定参数，可变值从不拼进语句；:name 由 control.Stmt 展开成 $n）
// ─────────────────────────────────────────────────────────────

// requestCols：_COLUMNS——请求的全部列 + 任务当前状态（LEFT JOIN，任务没了 task_status 为 NULL）。
const requestCols = "SELECT a.request_id, a.task_id, a.worker_id, a.fencing_token, a.action, a.target, a.reason, a.risk, " +
	"a.injection_signals, a.status, a.requested_at, a.decided_at, a.decided_by, a.decision_note, t.status AS task_status " +
	"FROM approval_requests a LEFT JOIN tasks t ON t.task_id = a.task_id"

var (
	// 申请前的任务行锁：串行化同一任务的并发申请，也挡住重复申请（不变量 P2）。
	lockTaskStmt = control.MustCompile(
		"SELECT status, lease_owner, fencing_token FROM tasks WHERE task_id = :task_id FOR UPDATE")

	pendingForTaskStmt = control.MustCompile(
		"SELECT request_id FROM approval_requests WHERE task_id = :task_id AND status = 'pending' " +
			"ORDER BY requested_at LIMIT 1")

	// 任务已不在 waiting_human：它名下还没决的请求都失去了意义，作废。只在已经持有任务行锁、且任务
	// 确实归当前调用方之后执行——此时残留的 pending 必然过期。
	cancelStaleStmt = control.MustCompile(
		"UPDATE approval_requests SET status = 'cancelled', decided_at = :at, decided_by = :by, " +
			"decision_note = :note WHERE task_id = :task_id AND status = 'pending' RETURNING request_id")

	insertStmt = control.MustCompile(
		"INSERT INTO approval_requests (request_id, task_id, worker_id, fencing_token, action, target, reason, risk, " +
			"injection_signals, status, requested_at, decided_at, decided_by, decision_note) VALUES (:request_id, " +
			":task_id, :worker_id, :fencing_token, :action, :target, :reason, :risk, CAST(:signals AS jsonb), :status, " +
			":requested_at, :decided_at, :decided_by, :decision_note)")

	// Decide 的第一把锁：按 request_id 找到任务并锁任务行（与 Request 同序：先任务后请求）。请求或任务不存在都
	// 返回空。
	lockTaskOfRequestStmt = control.MustCompile(
		"SELECT t.task_id FROM tasks t WHERE t.task_id = (SELECT a.task_id FROM approval_requests a WHERE " +
			"a.request_id = :request_id) FOR UPDATE")

	lockRequestStmt = control.MustCompile(requestCols + " WHERE a.request_id = :request_id FOR UPDATE OF a")
	getStmt         = control.MustCompile(requestCols + " WHERE a.request_id = :request_id")

	decideStmt = control.MustCompile(
		"UPDATE approval_requests SET status = :status, decided_at = :at, decided_by = :by, decision_note = :note " +
			"WHERE request_id = :request_id")

	// 分页的两条语句按过滤条件现拼（见 pageStmtsFor）。
	countPrefix = "SELECT count(*) FROM approval_requests a LEFT JOIN tasks t ON t.task_id = a.task_id"
	orderPage   = " ORDER BY a.requested_at, a.request_id LIMIT :limit OFFSET :offset"
)

// pageStmts：_page 的两条语句——按「有没有 status / tenant_id 过滤」四种组合各编一遍。
var pageStmts = func() [4]struct{ count, rows *control.Stmt } {
	var out [4]struct{ count, rows *control.Stmt }
	for mask := range out {
		where, _ := whereClause(mask&1 != 0, mask&2 != 0)
		out[mask].count = control.MustCompile(countPrefix + where)
		out[mask].rows = control.MustCompile(requestCols + where + orderPage)
	}
	return out
}()

// whereClause：_where 拼出的 WHERE 子句（没有过滤条件时是空串）。
func whereClause(hasStatus, hasTenant bool) (string, int) {
	var clauses []string
	if hasStatus {
		clauses = append(clauses, "a.status = :status")
	}
	if hasTenant {
		clauses = append(clauses, "t.tenant_id = CAST(:tenant_id AS uuid)")
	}
	mask := 0
	if hasStatus {
		mask |= 1
	}
	if hasTenant {
		mask |= 2
	}
	if len(clauses) == 0 {
		return "", mask
	}
	return " WHERE " + strings.Join(clauses, " AND "), mask
}

// ─────────────────────────────────────────────────────────────
// 申请
// ─────────────────────────────────────────────────────────────

// RequestInput：Request() 的关键字实参。值在访问数据库之前按类型校验（FencingToken 等可以是 JSON 解出来的任何值）。
type RequestInput struct {
	TaskID       any
	WorkerID     any
	FencingToken any
	Action       any
	Target       any // nil = 没给
	Reason       any // nil = 没给
}

// Request：工位申请审批。返回落库后的请求（pending 或 auto_rejected）。
//
// 正常申请：任务 running → waiting_human，请求 pending，审计 approval.requested + task.waiting_human。
// 疑似注入：任务 → dead_letter，请求 auto_rejected，审计 injection.blocked + approval.rejected +
// task.rejected，不进人工队列。
//
// 报错：任务已在 waiting_human 且是同一代租约再次申请 → Conflict（409）；租约不匹配 / 任务不在 running →
// FencingConflict（409）；任务不存在 → NotFound；入参不合法 → 422。报错时本函数还没有写过任何东西。
func (s *Service) Request(ctx context.Context, tx pgx.Tx, in RequestInput) (*ApprovalRequest, error) {
	taskID, err := uuidArg(in.TaskID, "task_id")
	if err != nil {
		return nil, err
	}
	workerID, err := uuidArg(in.WorkerID, "worker_id")
	if err != nil {
		return nil, err
	}
	fencing, err := tokenArg(in.FencingToken)
	if err != nil {
		return nil, err
	}
	action, err := textArg(in.Action, "action", MaxActionLen, true)
	if err != nil {
		return nil, err
	}
	target, err := textArg(in.Target, "target", MaxTargetLen, false)
	if err != nil {
		return nil, err
	}
	reason, err := textArg(in.Reason, "reason", MaxReasonLen, false)
	if err != nil {
		return nil, err
	}
	risk := Classify(*action, target)
	screen := Screen(action, target, reason)
	signals := make([]string, len(screen.Signals))
	for i, sig := range screen.Signals {
		signals[i] = string(sig)
	}
	at := s.now()
	requestID, err := s.newUUID4()
	if err != nil {
		return nil, err
	}

	var (
		status       string
		leaseOwner   control.UUID // 可空
		leaseFencing int64
	)
	values, err := lockTaskStmt.Args(map[string]any{"task_id": taskID})
	if err != nil {
		return nil, err
	}
	err = tx.QueryRow(ctx, lockTaskStmt.SQL, values...).Scan(&status, &leaseOwner, &leaseFencing)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.NotFound("task not found: " + taskID.String())
	}
	if err != nil {
		return nil, err
	}
	// 同一代租约重复申请 → Conflict。其余情况（别的工位 / 旧 token / 任务不在 running）落到 lease，
	// 由 EnterWaitingHuman 报 FencingConflict。
	if status == "waiting_human" && leaseOwner.String() == workerID.String() && leaseFencing == fencing {
		values, err = pendingForTaskStmt.Args(map[string]any{"task_id": taskID})
		if err != nil {
			return nil, err
		}
		var existing control.UUID
		err = tx.QueryRow(ctx, pendingForTaskStmt.SQL, values...).Scan(&existing)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		var existingID any
		if err == nil {
			existingID = existing.String()
		}
		return nil, domain.Conflict("task "+taskID.String()+" is already waiting for human approval").
			WithCode("approval_already_pending").
			WithDetailsOD("task_id", taskID.String(), "request_id", existingID)
	}

	f := lease.Fenced{TaskID: taskID.String(), WorkerID: workerID.String(), FencingToken: fencing}
	if err = s.enterWaitingHuman(ctx, tx, f); err != nil {
		return nil, err
	}
	superseded, err := s.cancelStalePending(ctx, tx, taskID, at)
	if err != nil {
		return nil, err
	}

	if len(signals) == 0 {
		req := newRequest(requestID, taskID, workerID, fencing, *action, target, reason, risk.Level, signals,
			StatusPending, at, "waiting_human", nil, nil)
		if err = s.insert(ctx, tx, req, at); err != nil {
			return nil, err
		}
		if _, err = s.recordTask(ctx, tx, taskID.String(), audit.Entry{
			Type:  audit.ApprovalRequested,
			Actor: workerID.String(),
			// 审计载荷里不能放 *string（规范化只认 JSON 形状的值：字符串或 null）：经过 textOrNull
			Payload: py.NewOD("request_id", requestID.String(), "worker_id", workerID.String(), "fencing_token", fencing,
				"action", *action, "target", textOrNull(target), "reason", textOrNull(reason), "risk", string(risk.Level),
				"superseded", idList(superseded)),
		}); err != nil {
			return nil, err
		}
		if _, err = s.recordTask(ctx, tx, taskID.String(), audit.Entry{
			Type:    audit.TaskWaitingHuman,
			Actor:   workerID.String(),
			Payload: py.NewOD("request_id", requestID.String(), "action", *action),
		}); err != nil {
			return nil, err
		}
		return req, nil
	}

	// 疑似注入：先 parking 再终结（RejectFromWaiting 只接受 waiting_human）。
	if err = s.rejectFromWaiting(ctx, tx, f, InjectionError+": "+strings.Join(signals, ", ")); err != nil {
		return nil, err
	}
	var note = autoRejectedNote(signals)
	system := SystemActor
	req := newRequest(requestID, taskID, workerID, fencing, *action, target, reason, risk.Level, signals,
		StatusAutoRejected, at, "dead_letter", &system, &note)
	if err = s.insert(ctx, tx, req, at); err != nil {
		return nil, err
	}
	// 申请原文疑似恶意，不进审计链：只记规则名。原文只留在 approval_requests 表里。
	if _, err = s.recordTask(ctx, tx, taskID.String(), audit.Entry{
		Type:    audit.InjectionBlocked,
		Actor:   SystemActor,
		Payload: py.NewOD("request_id", requestID.String(), "worker_id", workerID.String(), "signals", idList(signals)),
	}); err != nil {
		return nil, err
	}
	if _, err = s.recordTask(ctx, tx, taskID.String(), audit.Entry{
		Type:  audit.ApprovalRejected,
		Actor: SystemActor,
		Payload: py.NewOD("request_id", requestID.String(), "task_id", taskID.String(), "risk", string(risk.Level), "auto", true,
			"signals", idList(signals), "superseded", idList(superseded)),
	}); err != nil {
		return nil, err
	}
	if _, err = s.recordTask(ctx, tx, taskID.String(), audit.Entry{
		Type:    audit.TaskRejected,
		Actor:   SystemActor,
		Payload: py.NewOD("request_id", requestID.String(), "decided_by", SystemActor, "auto", true, "signals", idList(signals)),
	}); err != nil {
		return nil, err
	}
	return req, nil
}

// newRequest：_new_request——拼一条请求；status 不是 pending 的，结论字段随之写入。
func newRequest(requestID, taskID, workerID control.UUID, fencing int64, action string, target, reason *string,
	risk RiskLevel, signals []string, status ApprovalStatus, at time.Time, taskStatus string,
	decidedBy, decisionNote *string) *ApprovalRequest {
	decided := status != StatusPending
	out := &ApprovalRequest{
		RequestID:        requestID.String(),
		TaskID:           taskID.String(),
		WorkerID:         workerID.String(),
		FencingToken:     fencing,
		Action:           action,
		Target:           target,
		Reason:           reason,
		Risk:             string(risk),
		InjectionSignals: append([]string(nil), signals...),
		Status:           string(status),
		RequestedAt:      *iso(&at),
		TaskStatus:       &taskStatus,
	}
	if decided {
		out.DecidedAt = iso(&at)
		out.DecidedBy = decidedBy
		out.DecisionNote = decisionNote
	}
	return out
}

// ─────────────────────────────────────────────────────────────
// 审批
// ─────────────────────────────────────────────────────────────

// DecideInput：decide() 的关键字实参。
type DecideInput struct {
	RequestID any
	Approver  any
	Approve   any
	Note      any // nil = 没给
}

// Decide：审批一条 pending 请求。返回更新后的请求（approved / rejected）。
//
// 批准：任务 waiting_human → running，用的是请求行里记录的工位与 fencing_token。
// 拒绝：任务 → dead_letter，error 为「rejected by <approver>: <note>」（终态，不重试）。
// 两条路都写 approval.granted|rejected + task.approved|rejected。
//
// 报错：请求不存在 → NotFound；不在 pending → Conflict（409）；租约已换代 → FencingConflict（409，请求留在
// 队列里）；入参不合法 → 422。报错时没有写过任何东西。
func (s *Service) Decide(ctx context.Context, tx pgx.Tx, in DecideInput) (*ApprovalRequest, error) {
	requestID, err := uuidArg(in.RequestID, "request_id")
	if err != nil {
		return nil, err
	}
	approver, err := textArg(in.Approver, "approver", MaxApproverLen, true)
	if err != nil {
		return nil, err
	}
	approve, isBool := in.Approve.(bool)
	if !isBool {
		return nil, domain.Validation("approve 必须是布尔值")
	}
	note, err := textArg(in.Note, "note", MaxNoteLen, false)
	if err != nil {
		return nil, err
	}

	// 锁顺序与 Request 一致：先任务行、后请求行。拿到任务行锁之后再锁请求行并重读状态。
	values, err := lockTaskOfRequestStmt.Args(map[string]any{"request_id": requestID})
	if err != nil {
		return nil, err
	}
	var task control.UUID
	err = tx.QueryRow(ctx, lockTaskOfRequestStmt.SQL, values...).Scan(&task)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.NotFound("approval request not found: " + requestID.String())
	}
	if err != nil {
		return nil, err
	}
	values, err = lockRequestStmt.Args(map[string]any{"request_id": requestID})
	if err != nil {
		return nil, err
	}
	var raw requestRow
	err = tx.QueryRow(ctx, lockRequestStmt.SQL, values...).Scan(raw.dests()...)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.NotFound("approval request not found: " + requestID.String())
	}
	if err != nil {
		return nil, err
	}
	if raw.status != string(StatusPending) {
		return nil, domain.Conflict("approval request "+requestID.String()+" is "+raw.status+", not pending").
			WithCode("approval_not_pending").
			WithDetailsOD("request_id", requestID.String(), "status", raw.status)
	}

	req, err := raw.request()
	if err != nil {
		return nil, err
	}
	at := s.now()
	status := StatusRejected
	if approve {
		status = StatusApproved
	}
	f := lease.Fenced{TaskID: task.String(), WorkerID: req.WorkerID, FencingToken: req.FencingToken}
	taskStatus := "dead_letter"
	eventType, taskEvent := audit.ApprovalRejected, audit.TaskRejected
	if approve {
		if err = s.resumeFromWaiting(ctx, tx, f); err != nil {
			return nil, err
		}
		taskStatus = "running"
		eventType, taskEvent = audit.ApprovalGranted, audit.TaskApproved
	} else if err = s.rejectFromWaiting(ctx, tx, f, rejectionError(*approver, note)); err != nil {
		return nil, err
	}
	values, err = decideStmt.Args(map[string]any{
		"status": string(status), "at": at, "by": *approver, "note": textOrNull(note), "request_id": requestID,
	})
	if err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, decideStmt.SQL, values...); err != nil {
		return nil, err
	}
	if _, err = s.recordTask(ctx, tx, task.String(), audit.Entry{
		Type:  eventType,
		Actor: *approver,
		Payload: py.NewOD("request_id", requestID.String(), "task_id", task.String(), "worker_id", req.WorkerID,
			"action", req.Action, "target", textOrNull(req.Target), "risk", req.Risk, "auto", false,
			"note", textOrNull(note)),
	}); err != nil {
		return nil, err
	}
	if _, err = s.recordTask(ctx, tx, task.String(), audit.Entry{
		Type:    taskEvent,
		Actor:   *approver,
		Payload: py.NewOD("request_id", requestID.String(), "action", req.Action, "decided_by", *approver),
	}); err != nil {
		return nil, err
	}
	// replace(req, status=…, decided_at=…, decided_by=…, decision_note=…, task_status=…)
	updated := *req
	updated.Status = string(status)
	updated.DecidedAt = iso(&at)
	updated.DecidedBy = approver
	updated.DecisionNote = note
	updated.TaskStatus = &taskStatus
	return &updated, nil
}
