package lease

// Package lease 是任务租约内核，全系统
// **唯一**写 tasks 租约列的地方。业务模块只经由这里推进任务状态，不自己拼租约列的 SQL。
//
// SQL 按 ADR 修正：
//
//	ADR-003：认领事务先锁工位行，保证 running_tasks ≤ max_concurrent_tasks
//	ADR-001：基础设施失败不消耗 attempts
//	ADR-002：verifying 也持有租约
//	ADR-004：隔离级别三级（strong / workspace / degraded），认领按级别匹配
//
// 不变量（测试逐条覆盖）：
//
//	I1 同一任务任一时刻只有一个有效的 (lease_owner, fencing_token)
//	I2 任意工位 running_tasks ≤ max_concurrent_tasks
//	I3 旧 fencing_token 的任何写操作都被拒绝
//	I4 租约过期后 reaper 回收，fencing_token 递增（旧主从此失效）
//
// 所有函数只执行语句、不 commit——事务边界由调用方负责（一律收 pgx.Tx）。

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 三个时长是变量：集成测试把 LeaseTTL 改短来造「过期」。
var (
	LeaseTTL          = 5 * time.Minute
	HeartbeatInterval = 45 * time.Second
	WorkerDeadAfter   = 2 * time.Minute // 约 2× 心跳上限
)

// 租约类错误的三个错误码。这里直接造成带状态码与错误码的领域错误——API 层按业务错误那一条路转信封
// （文案原样，空串就是空串——domain.Plain 不做替换）：
//
//	FencingConflict   409 fencing_conflict      旧主的回写被拒：工位侧据此丢弃本地状态重新认领
//	WorkerAtCapacity  429 worker_at_capacity
//	LeaseError        409 lease_error
const (
	CodeLeaseError       = "lease_error"
	CodeFencingConflict  = "fencing_conflict"
	CodeWorkerAtCapacity = "worker_at_capacity"
)

// LeaseError：租约类错误的基类（工位没登记、任务不存在、SET 子句没过白名单）。
func LeaseError(message string) *domain.Error {
	return domain.Plain(409, CodeLeaseError, message)
}

// FencingConflict：fencing_token 过期，旧主回写被拒（不变量 I3）。
func FencingConflict(message string) *domain.Error {
	return domain.Plain(409, CodeFencingConflict, message)
}

// WorkerAtCapacity：工位满载。
func WorkerAtCapacity(message string) *domain.Error {
	return domain.Plain(429, CodeWorkerAtCapacity, message)
}

// IsLeaseError：是不是租约类错误，含 FencingConflict / WorkerAtCapacity 两种。
func IsLeaseError(err error) bool {
	e, ok := domain.AsError(err)
	return ok && (e.Code == CodeLeaseError || e.Code == CodeFencingConflict || e.Code == CodeWorkerAtCapacity)
}

// InfraFailureMultiplier：工位中途失联对任务是基础设施错误，不计 attempts；但 infra_failures 超过
// max_attempts × 这个倍数仍然终结——否则总被派到濒死工位的任务会永远循环。
const InfraFailureMultiplier = 3

// Fenced：工位侧的写操作都要带的三样东西——哪个任务、哪个工位、哪一代 token。
// 收成一个值：同类型的位置参数一多就容易传串。
type Fenced struct {
	TaskID       string
	WorkerID     string
	FencingToken int64
}

// Reaped：被回收的一条租约。
type Reaped struct {
	TaskID   string
	OldOwner string // 回收前持有租约的工位；没有就是空串
}

// Capacity：工位的 (running_tasks, max_concurrent_tasks)。
type Capacity struct {
	Running int
	Max     int
}

// Failure：失败处置的入参（MarkFailed 与 FailVerification 共用）。
type Failure struct {
	Fenced
	Error        string
	IsInfraError bool // 基础设施错误不计 attempts（ADR-001）；FailVerification 恒按 false 处理
	MaxAttempts  int
	DeadlineAt   *time.Time // nil = 没有截止时间
	Attempts     int        // 失败前已计入的尝试次数
}

// ─────────────────────────────────────────────────────────────
// SQL（:name 绑定，由 control.Stmt 展开成 $n）
// ─────────────────────────────────────────────────────────────

// ── 认领 ──

// 锁工位行（ADR-003），同时读出它所在的工位组与组的可见范围——选任务时要按组过滤。
// 只锁工位行（FOR UPDATE OF w）：组只有管理员能改，这里不用锁它。
var lockWorker = control.MustCompile("SELECT w.running_tasks, w.max_concurrent_tasks, w.capabilities, w.task_types, " +
	"w.isolation_level, w.available, w.worker_group_id, g.visibility AS group_visibility " +
	"FROM workers w LEFT JOIN worker_groups g ON g.group_id = w.worker_group_id " +
	"WHERE w.worker_id = :worker_id FOR UPDATE OF w")

// 选任务：能力子集匹配 + 任务类型在工位登记的类型里 + 隔离级别满足 + 退避到期 + 未过截止
// + 工位组用得上这个任务所属的仓库。
// FOR UPDATE OF t SKIP LOCKED：并发认领跳过已被别人锁住的行。
// 排序：优先级高的先、先建的先。同一次建出来的几条任务 created_at 相同（同一个事务里的 now()），
// 依次按「作业在 run 里的序号」
// （Actions 作业任务 payload 里的 job.position，Runner 不读它；别的任务类型没有这个键，排在有
// 序号的后面）、任务编号排——同一次构建的作业按工作流顺序开跑，与 GitHub 相同。
// 隔离匹配（ADR-004）：strong 工位可领一切；workspace 工位可领 workspace / degraded；
// degraded 工位只能领 degraded。与 domain.Satisfies 是同一条规则——改这里必须同步改那里，
// 集成测试在 3×3 全组合上钉住两边一致。
// 工位组（与 GitHub Actions 的 runner 组对应）：
//   - 工位只领「它所在的组用得上的仓库」的任务——组对全部仓库开放，或任务不属于任何仓库
//     （直接提交的任务，没有仓库），或任务的仓库授权给了这个组；
//   - 任务指定了组（runs-on 的 group:）时，只有这个组里的工位能领。
//
// 组与可见范围取自已锁住的工位行，不由 Runner 提供。
var pickTask = control.MustCompile(`
    WITH candidate AS (
        SELECT t.task_id
        FROM tasks t
        WHERE t.status = 'queued'
          AND t.tenant_id = :tenant_id
          AND (t.next_retry_at IS NULL OR t.next_retry_at <= now())
          AND (t.deadline_at IS NULL OR t.deadline_at > now())
          AND t.capabilities_required <@ CAST(:capabilities AS jsonb)
          AND (
                jsonb_array_length(CAST(:task_types AS jsonb)) = 0
                OR t.payload->>'type' IN (
                    SELECT jsonb_array_elements_text(CAST(:task_types AS jsonb))
                )
          )
          AND (
                :isolation_level = 'strong'
                OR t.isolation_requirement = 'degraded'
                OR (:isolation_level = 'workspace' AND t.isolation_requirement = 'workspace')
          )
          AND (
                :group_visibility = 'all'
                OR t.repo_id IS NULL
                OR EXISTS (
                    SELECT 1 FROM worker_group_repositories gr
                    WHERE gr.group_id = CAST(:worker_group_id AS uuid) AND gr.repo_id = t.repo_id
                )
          )
          AND (
                t.worker_group_id IS NULL
                OR t.worker_group_id = CAST(:worker_group_id AS uuid)
          )
        ORDER BY t.priority DESC, t.created_at ASC,
                 COALESCE(
                     CASE WHEN jsonb_typeof(t.payload->'job'->'position') = 'number'
                          THEN (t.payload->'job'->>'position')::int END,
                     2147483647),
                 t.task_id
        FOR UPDATE SKIP LOCKED
        LIMIT 1
    )
    UPDATE tasks t
    SET status = 'claimed',
        lease_owner = :worker_id,
        lease_expires_at = now() + :ttl_seconds * interval '1 second',
        fencing_token = t.fencing_token + 1,
        updated_at = now()
    FROM candidate c
    WHERE t.task_id = c.task_id
      AND t.status = 'queued'
    RETURNING t.task_id, t.fencing_token, t.lease_expires_at, t.payload
`)

var insertLease = control.MustCompile("INSERT INTO leases (lease_id, task_id, worker_id, fencing_token, expires_at) " +
	"VALUES (gen_random_uuid(), :task_id, :worker_id, :fencing_token, :expires_at)")

var bumpWorkerLoad = control.MustCompile("UPDATE workers SET running_tasks = running_tasks + 1, last_heartbeat_at = now() " +
	"WHERE worker_id = :worker_id")

// ── 心跳续租 ──

var renewLease = control.MustCompile(`
    UPDATE tasks
    SET lease_expires_at = now() + :ttl_seconds * interval '1 second',
        updated_at = now()
    WHERE task_id = :task_id
      AND lease_owner = :worker_id
      AND fencing_token = :fencing_token
      AND status IN ('claimed', 'running', 'verifying', 'waiting_human')
    RETURNING lease_expires_at
`)

var heartbeat = control.MustCompile("UPDATE workers SET last_heartbeat_at = now(), available = :available " +
	"WHERE worker_id = :worker_id")

var workerAlive = control.MustCompile(
	"SELECT running_tasks, max_concurrent_tasks FROM workers WHERE worker_id = :worker_id")

// ── Reaper：回收过期租约 ──

var expireLeases = control.MustCompile(`
    WITH expired AS (
        SELECT task_id, lease_owner
        FROM tasks
        WHERE status IN ('claimed', 'running', 'verifying', 'waiting_human')
          AND lease_expires_at <= now()
        FOR UPDATE SKIP LOCKED
    )
    UPDATE tasks t
    SET status = 'lease_expired',
        fencing_token = t.fencing_token + 1,
        lease_owner = NULL,
        lease_expires_at = NULL,
        updated_at = now()
    FROM expired e
    WHERE t.task_id = e.task_id
    RETURNING t.task_id, e.lease_owner AS old_owner
`)

var closeLease = control.MustCompile("UPDATE leases SET released_at = now() " +
	"WHERE task_id = :task_id AND released_at IS NULL")

var decWorkerLoad = control.MustCompile("UPDATE workers SET running_tasks = GREATEST(0, running_tasks - 1) " +
	"WHERE worker_id = :worker_id")

// ── 状态推进（带 fencing 校验）──

// 所有「工位侧」的写操作共用同一个 WHERE 守卫。
const fenced = "task_id = :task_id AND lease_owner = :worker_id AND fencing_token = :fencing_token " +
	"AND status = :expect_status"

// 传给 fencedUpdate 的 SET 子句——模块内的字面量。fencedUpdate 每次执行前仍按白名单校验。
const (
	setRunning      = "status = 'running', started_at = now(), updated_at = now()"
	setVerifying    = "status = 'verifying', result_ref = :result_ref, updated_at = now()"
	setCompleted    = "status = 'completed', finished_at = now(), lease_owner = NULL, lease_expires_at = NULL, updated_at = now()"
	setWaitingHuman = "status = 'waiting_human', updated_at = now()"
	setResumed      = "status = 'running', updated_at = now()"

	// failedSetExpr：失败处置的 SET 子句。任务离开本工位：清租约 +
	// fencing_token+1（旧 token 从此失效）。
	failedSetExpr = "status = :new_status, error = :error, attempts = :attempts, " +
		"infra_failures = infra_failures + :infra_inc, next_retry_at = :next_retry_at, " +
		"lease_owner = NULL, lease_expires_at = NULL, " +
		"fencing_token = fencing_token + 1, " +
		"updated_at = now()"
)

// moduleSetExprs：本包传给 fencedUpdate 的全部 SET 子句——单测逐条验白名单，并与金样里的那一组逐字对照（这里是
// 显式登记；新增 SET 子句时要加进来）。
var moduleSetExprs = []string{setRunning, setVerifying, setCompleted, setWaitingHuman, setResumed, failedSetExpr}

// 进度 / 检查点上报：claimed 或 running 都可以写；仍受 fencing 守卫。
// fenced 只认单个 expect_status，所以这里单写一条带 IN 的守卫。
var reportProgress = control.MustCompile(`
    UPDATE tasks
    SET progress = CAST(:progress AS jsonb),
        checkpoint_ref = COALESCE(CAST(:checkpoint_ref AS text), checkpoint_ref),
        updated_at = now()
    WHERE task_id = :task_id
      AND lease_owner = :worker_id
      AND fencing_token = :fencing_token
      AND status IN ('claimed', 'running')
`)

// ── 取消 / 过期重派 ──

var taskState = control.MustCompile("SELECT status, attempts, infra_failures, max_attempts, deadline_at, lease_owner, " +
	"cancel_requested_at, cancel_reason FROM tasks WHERE task_id = :task_id FOR UPDATE")

// heldPayload：_HELD_PAYLOAD——这个工位此刻是否持有这条任务（工位按任务取源码包之前的那一道核对）。
// 持有 = 状态在它手上（claimed / running / waiting_human）且租约的工位与这一代 token 都对得上。
var heldPayload = control.MustCompile(`
    SELECT payload
    FROM tasks
    WHERE task_id = CAST(:task_id AS uuid)
      AND lease_owner = :worker_id
      AND fencing_token = :fencing_token
      AND status IN ('claimed', 'running', 'waiting_human')
    `)

var cancelUnclaimed = control.MustCompile(`
    UPDATE tasks
    SET status = 'dead_letter', error = :error, next_retry_at = NULL,
        finished_at = now(), updated_at = now()
    WHERE task_id = :task_id AND status IN ('queued', 'lease_expired')
`)

// 取消一个已被认领的任务（直接收回）：旧主的 token 从此失效（fencing+1），工位负载计数回落。
// 只在 force=True 时用（预算熔断；请求取消后超过宽限期的兜底）。
var cancelLeased = control.MustCompile(`
    UPDATE tasks
    SET status = 'dead_letter', error = :error,
        lease_owner = NULL, lease_expires_at = NULL,
        fencing_token = fencing_token + 1,
        finished_at = now(), updated_at = now()
    WHERE task_id = :task_id
      AND status IN ('claimed', 'running', 'verifying', 'waiting_human')
`)

// 请求取消一个已被认领的任务：只记下时间与原因，租约、fencing 都不动——工位照常续租、上报，
// 把收尾步骤（if: always()）执行完，任务才终结。已经记过的不覆盖：宽限期从第一次请求时算起
var requestCancel = control.MustCompile(`
    UPDATE tasks
    SET cancel_requested_at = coalesce(cancel_requested_at, now()),
        cancel_reason = coalesce(cancel_reason, :reason),
        updated_at = now()
    WHERE task_id = :task_id
      AND status IN ('claimed', 'running', 'verifying', 'waiting_human')
`)

// CancelRequested：Cancel 对「已被认领」的任务的返回值——取消已请求（这一次记下的），任务还在工位手上。
const CancelRequested = "cancel_requested"

// CancelAlreadyRequested：同上，但取消请求之前已经记过——这一次没有新的请求（不覆盖第一次的时间与原因，
// 调用方也不重复记审计）。
const CancelAlreadyRequested = "cancel_requested_already"

// IsCancelRequest：Cancel 的返回值是不是「任务还在工位手上、取消已请求」。
func IsCancelRequest(final string) bool {
	return final == CancelRequested || final == CancelAlreadyRequested
}

// 请求取消后超过宽限期、任务仍在工位上的兜底：按请求时间扫（索引 idx_tasks_cancel_requested）。
// 只读：由周期循环对每个任务再调 Cancel(force=True)。
var cancelOverdue = control.MustCompile(`
    SELECT task_id, cancel_reason
    FROM tasks
    WHERE cancel_requested_at IS NOT NULL AND cancel_requested_at < :older_than
      AND status IN ('claimed', 'running', 'verifying', 'waiting_human')
    ORDER BY task_id
    FOR UPDATE SKIP LOCKED
`)

// cancelRequestReason：这条任务被请求取消时给的原因；没被请求取消 → 没有行。
var cancelRequestReason = control.MustCompile(
	"SELECT cancel_reason FROM tasks WHERE task_id = :task_id AND cancel_requested_at IS NOT NULL")

// finishCancelled：被请求取消的任务由工位收尾后上报——按取消终结。不重试、不计失败次数。四种「在工位手上」
// 的状态都认（工位可能还没调 /start，也可能正在等人工审批）。租约已失（token 不匹配）影响行数为 0。
// 这是模块内一条完整的语句（不经 set_expr）：守卫带 status IN，fenced 那种单个 expect_status 的守卫套不上。
var finishCancelled = control.MustCompile(`
    UPDATE tasks
    SET status = 'dead_letter', error = :error, next_retry_at = NULL,
        lease_owner = NULL, lease_expires_at = NULL,
        fencing_token = fencing_token + 1,
        finished_at = now(), updated_at = now()
    WHERE task_id = :task_id
      AND lease_owner = :worker_id AND fencing_token = :fencing_token
      AND status IN ('claimed', 'running', 'verifying', 'waiting_human')
`)

var requeueExpired = control.MustCompile(`
    UPDATE tasks
    SET status = :new_status, error = :error, next_retry_at = :next_retry_at,
        infra_failures = infra_failures + 1,
        finished_at = CASE WHEN :finish THEN now() ELSE finished_at END,
        updated_at = now()
    WHERE task_id = :task_id AND status = 'lease_expired'
`)

// 验收与人审期间工位不再续租（ADR-002）：由控制面的周期循环代续。
// 过了 deadline 的不续 → reaper 回收 → RequeueAfterExpiry 终结。
var systemRenew = control.MustCompile(`
    UPDATE tasks
    SET lease_expires_at = now() + :ttl_seconds * interval '1 second', updated_at = now()
    WHERE status IN ('verifying', 'waiting_human')
      AND (deadline_at IS NULL OR deadline_at > now())
`)

// ─────────────────────────────────────────────────────────────
// SET 子句白名单
// ─────────────────────────────────────────────────────────────

// safeSetExpr：只允许标识符、字面量、绑定参数名和基本运算——不允许引号字符串以外的任何引号嵌套、分号、
// 注释符。可变值一律走绑定参数。数字写成 \p{Nd}：认所有 Unicode 十进制数字（Nd），不只是 ASCII
// （金样里有含非 ASCII 数字的行钉着）。RE2 不需要前后顾，原样可用。整串耗尽：靠首尾的 ^ 与 $
// （非多行模式下 $ 就是文本末尾）。
var safeSetExpr = regexp.MustCompile(
	`^[a-z_]+ = (?:(?:'[^']*')|(?::[a-z_]+)|(?:[a-z_]+ \+ (?::[a-z_]+|\p{Nd}+))|(?:now\(\))|NULL)` +
		`(?:, [a-z_]+ = (?:(?:'[^']*')|(?::[a-z_]+)|(?:[a-z_]+ \+ (?::[a-z_]+|\p{Nd}+))|(?:now\(\))|NULL))*$`)

// ─────────────────────────────────────────────────────────────
// 小工具
// ─────────────────────────────────────────────────────────────

// parseID：uuid 入参的规范形态。不是 UUID 时不做成业务错误（到 API 层是 500）。
func parseID(value, name string) (control.UUID, error) {
	u, err := control.ParseUUID(value)
	if err != nil {
		return control.UUID{}, fmt.Errorf("lease: %s 不是 UUID", name)
	}
	return u, nil
}

// parse：Fenced 的两个 id 解析成规范形态（task_id 在前，先坏先报）。
func (f Fenced) parse() (task, worker control.UUID, err error) {
	if task, err = parseID(f.TaskID, "task_id"); err != nil {
		return
	}
	worker, err = parseID(f.WorkerID, "worker_id")
	return
}

// ttlSeconds：SQL 里乘 interval '1 second' 的那个数（服务端推断成 double）。
func ttlSeconds() float64 {
	return float64(int64(LeaseTTL / time.Second))
}

// optionalTime：可空的 timestamptz 列 → *time.Time。
func optionalTime(ts pgtype.Timestamptz) *time.Time {
	if !ts.Valid {
		return nil
	}
	t := ts.Time
	return &t
}

// utc：库里读回的 timestamptz 规范成 UTC。
func utc(t time.Time) time.Time { return t.UTC() }

// ─────────────────────────────────────────────────────────────
// 认领
// ─────────────────────────────────────────────────────────────

// Claim：工位认领一个任务。没有可领的返回 (nil, nil)；工位满载报 WorkerAtCapacity。
// 整个过程在调用方的事务里。实现在 ClaimWithState（delegation.go）：认领语句见 tree.go——选排队中的任务，
// 以及功能包登记为可认领的状态（任务树里可以续做的任务，协议 1.1）。
func Claim(ctx context.Context, tx pgx.Tx, tenantID, workerID string) (*ClaimedTask, error) {
	task, _, err := ClaimWithState(ctx, tx, tenantID, workerID, ClaimOptions{})
	return task, err
}

// ─────────────────────────────────────────────────────────────
// 心跳续租
// ─────────────────────────────────────────────────────────────

// Renew：心跳续租，返回新的到期时刻。fencing_token 不匹配（被回收过）报 FencingConflict（I3）。
func Renew(ctx context.Context, tx pgx.Tx, f Fenced) (time.Time, error) {
	task, worker, err := f.parse()
	if err != nil {
		return time.Time{}, err
	}
	values, err := renewLease.Args(map[string]any{
		"task_id": task, "worker_id": worker, "fencing_token": f.FencingToken, "ttl_seconds": ttlSeconds(),
	})
	if err != nil {
		return time.Time{}, err
	}
	var expires time.Time
	err = tx.QueryRow(ctx, renewLease.SQL, values...).Scan(&expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, FencingConflict(fmt.Sprintf(
			"lease lost for task %s (worker=%s, token=%d)", f.TaskID, f.WorkerID, f.FencingToken))
	}
	if err != nil {
		return time.Time{}, err
	}
	return utc(expires), nil
}

// HeartbeatWorker：工位级心跳（与任务续租分开：空闲工位也要报活）。
func HeartbeatWorker(ctx context.Context, tx pgx.Tx, workerID string, available bool) error {
	worker, err := parseID(workerID, "worker_id")
	if err != nil {
		return err
	}
	values, err := heartbeat.Args(map[string]any{"worker_id": worker, "available": available})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, heartbeat.SQL, values...)
	return err
}

// WorkerCapacity：工位的 (running, max)；未注册返回 (nil, nil)。供看板与调度器读取。
func WorkerCapacity(ctx context.Context, tx pgx.Tx, workerID string) (*Capacity, error) {
	worker, err := parseID(workerID, "worker_id")
	if err != nil {
		return nil, err
	}
	values, err := workerAlive.Args(map[string]any{"worker_id": worker})
	if err != nil {
		return nil, err
	}
	var c Capacity
	err = tx.QueryRow(ctx, workerAlive.SQL, values...).Scan(&c.Running, &c.Max)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ─────────────────────────────────────────────────────────────
// Reaper：回收过期租约
// ─────────────────────────────────────────────────────────────

// ReapExpired：回收所有过期租约，返回 [(task_id, old_owner)]。
//
// 回收时 fencing_token +1（I4）：旧主即使恢复也会因 token 不匹配被拒。
// 调用方拿到列表后决定每个任务是重派（RequeueAfterExpiry）还是终结。
func ReapExpired(ctx context.Context, tx pgx.Tx) ([]Reaped, error) {
	rows, err := tx.Query(ctx, expireLeases.SQL)
	if err != nil {
		return nil, err
	}
	type expiredRow struct {
		taskID   control.UUID
		oldOwner control.UUID
	}
	var expired []expiredRow
	for rows.Next() {
		var r expiredRow
		if err = rows.Scan(&r.taskID, &r.oldOwner); err != nil {
			rows.Close()
			return nil, err
		}
		expired = append(expired, r)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	// 行读完才往同一个事务里发后面的语句——结果集没读完就再发查询，pgx 会报 conn busy
	rows.Close()

	out := make([]Reaped, 0, len(expired))
	for _, r := range expired {
		reaped := Reaped{TaskID: r.taskID.String()}
		if values, err := closeLease.Args(map[string]any{"task_id": r.taskID}); err != nil {
			return nil, err
		} else if _, err = tx.Exec(ctx, closeLease.SQL, values...); err != nil {
			return nil, err
		}
		if r.oldOwner.Valid {
			reaped.OldOwner = r.oldOwner.String()
			if values, err := decWorkerLoad.Args(map[string]any{"worker_id": r.oldOwner}); err != nil {
				return nil, err
			} else if _, err = tx.Exec(ctx, decWorkerLoad.SQL, values...); err != nil {
				return nil, err
			}
		}
		out = append(out, reaped)
	}
	return out, nil
}

// ─────────────────────────────────────────────────────────────
// 状态推进（带 fencing 校验）
// ─────────────────────────────────────────────────────────────

// fencedUpdate：带 fencing 守卫的状态更新。影响行数不是 1 即视为租约已失（I3）。
//
// setExpr 必须是**模块内的字面量**——这里做白名单校验，杜绝以后有人把外部输入拼进 SET 子句。
// 可变的值一律走 params 绑定参数。
func fencedUpdate(ctx context.Context, tx pgx.Tx, setExpr string, params map[string]any, f Fenced, expectStatus string) error {
	if !safeSetExpr.MatchString(setExpr) {
		return LeaseError("set_expr rejected by whitelist: " + py.ReprStr(py.Trunc(setExpr, 60)))
	}
	task, worker, err := f.parse()
	if err != nil {
		return err
	}
	stmt, err := control.Compile("UPDATE tasks SET " + setExpr + " WHERE " + fenced)
	if err != nil {
		return err
	}
	args := make(map[string]any, len(params)+4)
	for k, v := range params {
		args[k] = v
	}
	args["task_id"] = task
	args["worker_id"] = worker
	args["fencing_token"] = f.FencingToken
	args["expect_status"] = expectStatus
	values, err := stmt.Args(args)
	if err != nil {
		return err
	}
	ct, err := tx.Exec(ctx, stmt.SQL, values...)
	if err != nil {
		return err
	}
	if ct.RowsAffected() != 1 {
		return FencingConflict(fmt.Sprintf("fenced update rejected: task=%s expect=%s token=%d",
			f.TaskID, expectStatus, f.FencingToken))
	}
	return nil
}

// MarkRunning：claimed → running。
func MarkRunning(ctx context.Context, tx pgx.Tx, f Fenced) error {
	return fencedUpdate(ctx, tx, setRunning, nil, f, domain.StatusClaimed)
}

// ReportProgress：工位上报进度 / 检查点。租约已失报 FencingConflict（I3）。
func ReportProgress(ctx context.Context, tx pgx.Tx, f Fenced, progress map[string]any, checkpointRef *string) error {
	task, worker, err := f.parse()
	if err != nil {
		return err
	}
	// 进度先序列化成 JSON 文本再 CAST 成 jsonb。
	// nil 的 map 序列化出来是 null；进度一律是对象，nil 当空对象。
	if progress == nil {
		progress = map[string]any{}
	}
	progressText, err := py.Dumps(progress)
	if err != nil {
		return err
	}
	values, err := reportProgress.Args(map[string]any{
		"task_id": task, "worker_id": worker, "fencing_token": f.FencingToken,
		"progress": progressText, "checkpoint_ref": checkpointRef,
	})
	if err != nil {
		return err
	}
	ct, err := tx.Exec(ctx, reportProgress.SQL, values...)
	if err != nil {
		return err
	}
	if ct.RowsAffected() != 1 {
		return FencingConflict(fmt.Sprintf("progress rejected: task=%s token=%d", f.TaskID, f.FencingToken))
	}
	return nil
}

// MarkVerifying：工位上报结果 → verifying。ADR-002：此后租约由验收器续，不由工位续。
func MarkVerifying(ctx context.Context, tx pgx.Tx, f Fenced, resultRef string) error {
	return markVerifying(ctx, tx, f, resultRef)
}

// MarkVerifyingRef：同 MarkVerifying，但 result_ref 可以为空——API 层把可空的 body.result_ref 原样传进来，
// None 绑成 NULL（存进去是 SQL NULL，不是空串）。
func MarkVerifyingRef(ctx context.Context, tx pgx.Tx, f Fenced, resultRef *string) error {
	return markVerifying(ctx, tx, f, resultRef)
}

// stampVerifying：Go 版独有——记下这一轮进入验收中的时间，验收时限从这里起算。
// 紧跟在置为 verifying 的那条语句之后、同一个事务里执行；守卫与那一条相同，任务若已不在这一代租约手上就不写。
var stampVerifying = control.MustCompile(`
    UPDATE tasks
    SET verifying_since = now()
    WHERE task_id = :task_id
      AND lease_owner = :worker_id AND fencing_token = :fencing_token
      AND status = 'verifying'
`)

// markVerifying：上面两个入口共用的实现。改完状态再登记一条「有任务上报了结果」的数据库事件通知——
// 验收器是独立进程，收到就开始验收，不用等下一轮扫描（control.ListenWake）。事务提交时才送达，回滚了就不发。
// 进入验收中的时间也在这一个事务里记下（stampVerifying）；验收不过被重排之后再进来，重新计时。
func markVerifying(ctx context.Context, tx pgx.Tx, f Fenced, resultRef any) error {
	if err := fencedUpdate(ctx, tx, setVerifying, map[string]any{"result_ref": resultRef}, f, domain.StatusRunning); err != nil {
		return err
	}
	task, worker, err := f.parse()
	if err != nil {
		return err
	}
	values, err := stampVerifying.Args(map[string]any{
		"task_id": task, "worker_id": worker, "fencing_token": f.FencingToken,
	})
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, stampVerifying.SQL, values...); err != nil {
		return err
	}
	return control.NotifyWake(ctx, tx, control.WakeTaskVerifying)
}

// release：任务离开某个工位——关掉它的租约记录，工位负载 -1。
func release(ctx context.Context, tx pgx.Tx, task, worker control.UUID) error {
	if values, err := closeLease.Args(map[string]any{"task_id": task}); err != nil {
		return err
	} else if _, err = tx.Exec(ctx, closeLease.SQL, values...); err != nil {
		return err
	}
	values, err := decWorkerLoad.Args(map[string]any{"worker_id": worker})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, decWorkerLoad.SQL, values...)
	return err
}

// failFrom：失败处置（工位上报与验收不过共用）：按退避策略决定重排或死信。返回最终状态名。
// ADR-001：基础设施错误不消耗 attempts；但超过 deadline 仍然终结。
func failFrom(ctx context.Context, tx pgx.Tx, in Failure, expectStatus string) (string, error) {
	decision := domain.DecideAfterFailure(in.Attempts, in.IsInfraError, in.MaxAttempts)
	now := time.Now().UTC()
	pastDeadline := in.DeadlineAt != nil && !now.Before(*in.DeadlineAt)
	var newStatus, errorCol string
	switch {
	case pastDeadline:
		newStatus, errorCol = domain.StatusDeadLetter, in.Error+" (deadline_exceeded)"
	case decision.Requeue:
		newStatus, errorCol = domain.StatusQueued, in.Error
	default:
		newStatus, errorCol = domain.StatusDeadLetter, in.Error
	}

	// 看的是 decision 是不是「重排」——重排时才有重试时间。所以过了截止时间、decision 仍是「重排」的那一条，
	// next_retry_at 照样会被写上（尽管状态已是 dead_letter）。
	var nextRetryAt *time.Time
	if decision.Requeue {
		t := now.Add(time.Duration(decision.DelaySec) * time.Second)
		nextRetryAt = &t
	}
	if err := fencedUpdate(ctx, tx, failedSetExpr, map[string]any{
		"new_status":    newStatus,
		"error":         errorCol,
		"attempts":      decision.Attempts,
		"infra_inc":     boolInt(in.IsInfraError),
		"next_retry_at": nextRetryAt,
	}, in.Fenced, expectStatus); err != nil {
		return "", err
	}
	task, worker, err := in.parse()
	if err != nil {
		return "", err
	}
	if err = release(ctx, tx, task, worker); err != nil {
		return "", err
	}
	return newStatus, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// MarkFailed：工位上报失败（running → queued 退避 / dead_letter）。
func MarkFailed(ctx context.Context, tx pgx.Tx, in Failure) (string, error) {
	return failFrom(ctx, tx, in, domain.StatusRunning)
}

// FailVerification：验收不过（verifying → queued 退避 / dead_letter）。
// 验收失败是任务自身的失败，**计入** attempts。只有验收器能调用。
//
// 这条任务已被请求取消时不走重试：按取消终结（dead_letter，error = 请求取消时给的原因），attempts 不动。
func FailVerification(ctx context.Context, tx pgx.Tx, in Failure) (string, error) {
	// 锁住任务行再判断：请求取消与验收不过同时发生时，只会落进其中一种结局，
	// 不会出现「带着取消请求被重排回队列」的任务
	task, _, err := in.parse()
	if err != nil {
		return "", err
	}
	state, found, err := taskStateOf(ctx, tx, task)
	if err != nil {
		return "", err
	}
	if found && state.status == domain.StatusVerifying && state.cancelRequestedAt != nil {
		if err = FinishCancelled(ctx, tx, in.Fenced, state.cancelReasonOr("cancelled")); err != nil {
			return "", err
		}
		return domain.StatusDeadLetter, nil
	}
	in.IsInfraError = false
	return failFrom(ctx, tx, in, domain.StatusVerifying)
}

// ─────────────────────────────────────────────────────────────
// 验收与审批：谁推进、怎么推进
// ─────────────────────────────────────────────────────────────

// Complete：验收通过 → completed。**只有验收器能调用**（工位没有这个入口）。
//
// 验收期间租约 owner 仍是原工位（ADR-002），所以这里校验的 owner 是工位 id，由验收器在调用时传入。
// 任务离开本工位：与失败 / 取消 / 拒绝 / 过期四条路径一样清掉租约列——否则已完成的任务仍挂在该工位名下
// （按工位筛选、详情页的租约栏都会误导）。
func Complete(ctx context.Context, tx pgx.Tx, f Fenced) error {
	if err := fencedUpdate(ctx, tx, setCompleted, nil, f, domain.StatusVerifying); err != nil {
		return err
	}
	task, worker, err := f.parse()
	if err != nil {
		return err
	}
	return release(ctx, tx, task, worker)
}

// 验收通过之后任务的两种结局（CompleteChecked 的返回值）。
const (
	// OutcomeCompleted：验收通过，任务完成。
	OutcomeCompleted = "completed"
	// OutcomeCancelled：验收通过，但任务此前已被请求取消——按取消终结（任务状态是 dead_letter）。
	OutcomeCancelled = "cancelled"
)

// CompleteChecked：验收通过 → 完成；任务已被请求取消时按取消终结（Go 版独有）。
//
// 与 FailVerification 对称：请求取消与验收通过同时发生时只能落进一种结局。Complete 只认「verifying → completed」，
// 取消请求拦不住它——一条用户已经要求取消的任务会以完成收场，收尾步骤白做。这里先锁住任务行再看有没有取消
// 请求：有就按取消终结（attempts 不动，error = 请求取消时给的原因），没有才走 Complete。
//
// 返回 OutcomeCompleted 或 OutcomeCancelled。租约已失（任务不在这一代租约手上）照旧报 FencingConflict（I3）。
func CompleteChecked(ctx context.Context, tx pgx.Tx, f Fenced) (string, error) {
	task, _, err := f.parse()
	if err != nil {
		return "", err
	}
	state, found, err := taskStateOf(ctx, tx, task)
	if err != nil {
		return "", err
	}
	if found && state.status == domain.StatusVerifying && state.cancelRequestedAt != nil {
		if err = FinishCancelled(ctx, tx, f, state.cancelReasonOr("cancelled")); err != nil {
			return "", err
		}
		return OutcomeCancelled, nil
	}
	if err = Complete(ctx, tx, f); err != nil {
		return "", err
	}
	return OutcomeCompleted, nil
}

// TerminateVerifying：验收阶段的显式终结（Go 版独有）。验收超过时限、或验收器连续出错达到上限的
// 任务由控制面的周期循环调它：直接进 dead_letter，不重试、attempts 不动、不计基础设施失败——这不是任务自己的
// 失败处置，也不是租约过期后的回收重派。任务离开工位：清租约、fencing_token + 1、工位负载 -1。
//
// 先锁住任务行再判断：任务已经不在验收中、或租约已易主，说明这一轮的判断过期了——什么都不动，返回空串。
// 任务被请求取消过则按取消终结（与 CompleteChecked / FailVerification 同一种处理）。
//
// 返回：最终状态名（dead_letter）、是否按取消终结；或者空串 = 没有终结。
func TerminateVerifying(ctx context.Context, tx pgx.Tx, f Fenced, errorText string) (final string, cancelled bool, err error) {
	task, worker, err := f.parse()
	if err != nil {
		return "", false, err
	}
	state, found, err := taskStateOf(ctx, tx, task)
	if err != nil {
		return "", false, err
	}
	if !found {
		return "", false, LeaseError("task not found: " + f.TaskID)
	}
	// 行状态里没有 fencing_token（读行状态的那条语句是金样钉住的）：租约的主人先在这里比对，令牌交给
	// 后面两条带守卫的语句——对不上就是「租约已易主」，按判断过期处理。
	if state.status != domain.StatusVerifying || !state.owner.Valid || state.owner != worker {
		return "", false, nil
	}
	if state.cancelRequestedAt != nil {
		if err = FinishCancelled(ctx, tx, f, state.cancelReasonOr("cancelled")); err != nil {
			return "", false, leaseGone(err)
		}
		return domain.StatusDeadLetter, true, nil
	}
	if err = fencedUpdate(ctx, tx, failedSetExpr, map[string]any{
		"new_status":    domain.StatusDeadLetter,
		"error":         errorText,
		"attempts":      state.attempts,
		"infra_inc":     0,
		"next_retry_at": nil,
	}, f, domain.StatusVerifying); err != nil {
		return "", false, leaseGone(err)
	}
	if err = release(ctx, tx, task, worker); err != nil {
		return "", false, err
	}
	return domain.StatusDeadLetter, false, nil
}

// leaseGone：带守卫的语句报「租约已失」时，对 TerminateVerifying 来说只是这一轮的判断过期——不是错误，返回 nil；
// 其余错误原样返回。
func leaseGone(err error) error {
	e, ok := domain.AsError(err)
	if ok && e.Code == CodeFencingConflict {
		return nil
	}
	return err
}

// EnterWaitingHuman：工位申请审批（running → waiting_human）。
func EnterWaitingHuman(ctx context.Context, tx pgx.Tx, f Fenced) error {
	return fencedUpdate(ctx, tx, setWaitingHuman, nil, f, domain.StatusRunning)
}

// ResumeFromWaiting：审批通过（waiting_human → running）。由 approval 模块带着请求里记录的工位与 token 调用。
func ResumeFromWaiting(ctx context.Context, tx pgx.Tx, f Fenced) error {
	return fencedUpdate(ctx, tx, setResumed, nil, f, domain.StatusWaitingHuman)
}

// RejectFromWaiting：审批拒绝（waiting_human → dead_letter）。拒绝是终态：不再重试。
func RejectFromWaiting(ctx context.Context, tx pgx.Tx, f Fenced, errorText string) error {
	task, worker, err := f.parse()
	if err != nil {
		return err
	}
	row, found, err := taskStateOf(ctx, tx, task)
	if err != nil {
		return err
	}
	if !found {
		return LeaseError("task not found: " + f.TaskID)
	}
	if err = fencedUpdate(ctx, tx, failedSetExpr, map[string]any{
		"new_status":    domain.StatusDeadLetter,
		"error":         errorText,
		"attempts":      row.attempts,
		"infra_inc":     0,
		"next_retry_at": nil,
	}, f, domain.StatusWaitingHuman); err != nil {
		return err
	}
	return release(ctx, tx, task, worker)
}

// ─────────────────────────────────────────────────────────────
// 取消 / 过期重派 / 代续租（控制面自身发起的状态变更）
// ─────────────────────────────────────────────────────────────

// taskRow：_TASK_STATE 读回的一行。
type taskRow struct {
	status            string
	attempts          int
	infraFailures     int
	maxAttempts       int
	deadlineAt        *time.Time
	owner             control.UUID // 可空
	cancelRequestedAt *time.Time   // 被请求取消的时间；没被请求过为 nil
	cancelReason      *string      // 请求取消时给的原因；可空（列允许 NULL）
}

// cancelReasonOr：请求取消时给的原因；没给过（NULL 或空串）就是 fallback。
func (row taskRow) cancelReasonOr(fallback string) string {
	if row.cancelReason != nil && *row.cancelReason != "" {
		return *row.cancelReason
	}
	return fallback
}

// taskStateOf：锁住任务行并读它的当前状态；任务不存在时 found 为 false。
func taskStateOf(ctx context.Context, tx pgx.Tx, task control.UUID) (row taskRow, found bool, err error) {
	values, err := taskState.Args(map[string]any{"task_id": task})
	if err != nil {
		return row, false, err
	}
	var deadline, cancelRequested pgtype.Timestamptz
	err = tx.QueryRow(ctx, taskState.SQL, values...).Scan(
		&row.status, &row.attempts, &row.infraFailures, &row.maxAttempts, &deadline, &row.owner,
		&cancelRequested, &row.cancelReason)
	if errors.Is(err, pgx.ErrNoRows) {
		return row, false, nil
	}
	if err != nil {
		return row, false, err
	}
	row.deadlineAt = optionalTime(deadline)
	row.cancelRequestedAt = optionalTime(cancelRequested)
	return row, true, nil
}

// HeldPayload：held_payload——这个工位此刻是否持有这条任务：持有 → 任务 payload（jsonb 列读回的值）；
// 没持有 → nil。没持有包括：不是它认领的、租约被回收过（fencing_token 已经变了，I3）、任务已经不在它手上。
// 只读，不改任何东西。task_id 须先由调用方规范成 UUID（坏字面量不进 SQL）。
func HeldPayload(ctx context.Context, tx pgx.Tx, f Fenced) (*py.OD, error) {
	values, err := heldPayload.Args(map[string]any{
		"task_id": f.TaskID, "worker_id": f.WorkerID, "fencing_token": f.FencingToken,
	})
	if err != nil {
		return nil, err
	}
	var payload string
	err = tx.QueryRow(ctx, heldPayload.SQL, values...).Scan(&payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	decoded, err := py.DecodeJSONOrdered([]byte(payload))
	if err != nil {
		return nil, err
	}
	// 读回的不是对象（jsonb 的 null / 数组 / 标量）→ nil
	od, _ := decoded.(*py.OD)
	return od, nil
}

// heldForUpload：上传产物、上传作业日志在读请求体之前的那一道只读核对用的语句。
// 判据与 reportProgress 的 WHERE 相同：任务在这个工位手上（claimed / running）、租约的工位与这一代 token 都对得上。
var heldForUpload = control.MustCompile(`
    SELECT 1
    FROM tasks
    WHERE task_id = :task_id
      AND lease_owner = :worker_id
      AND fencing_token = :fencing_token
      AND status IN ('claimed', 'running')
    `)

// CheckHeld：这个工位此刻是否还持有这条任务（任务归属、栅栏令牌、租约合在一个判据里）——只读，不改任何东西。
// 上传产物、上传作业日志在读请求体之前先调它：失去租约的工位不该先让服务端读完整个请求体再被拒。
// 没持有时报的错与 ReportProgress 被拒时是同一个（409 fencing_conflict，同一句文案）。
func CheckHeld(ctx context.Context, tx pgx.Tx, f Fenced) error {
	task, worker, err := f.parse()
	if err != nil {
		return err
	}
	values, err := heldForUpload.Args(map[string]any{
		"task_id": task, "worker_id": worker, "fencing_token": f.FencingToken,
	})
	if err != nil {
		return err
	}
	var one int
	err = tx.QueryRow(ctx, heldForUpload.SQL, values...).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return FencingConflict(fmt.Sprintf("progress rejected: task=%s token=%d", f.TaskID, f.FencingToken))
	}
	return err
}

// Cancel：取消任务（用户、run 编排或预算熔断调用）。返回最终状态名；终态任务原样返回其状态。
//
// 还没人认领的（queued / lease_expired）立即进 dead_letter。交还了工位的任务（domain.IsReturned：不持有租约、又不是
// 还没人认领的——停下等待的、等着续做的）也一样直接终结：没有工位要等。已被认领的默认（force=false）只是**请求取消**：
// 返回 CancelRequested（之前已经请求过则返回 CancelAlreadyRequested）——租约不动，工位从心跳应答里看到之后
// 自己收尾、上报（FinishCancelled）。
//
// force=true 不等工位收尾，直接收回租约（任务进 dead_letter）：预算熔断用；请求取消后超过宽限期任务仍在
// 工位上的兜底也走这里。
func Cancel(ctx context.Context, tx pgx.Tx, taskID, reason string, force bool) (string, error) {
	task, err := parseID(taskID, "task_id")
	if err != nil {
		return "", err
	}
	row, found, err := taskStateOf(ctx, tx, task)
	if err != nil {
		return "", err
	}
	if !found {
		return "", LeaseError("task not found: " + taskID)
	}
	if domain.IsTerminal(row.status) {
		return row.status, nil
	}
	if row.status == domain.StatusQueued || row.status == domain.StatusLeaseExpired {
		values, err := cancelUnclaimed.Args(map[string]any{"task_id": task, "error": reason})
		if err != nil {
			return "", err
		}
		if _, err = tx.Exec(ctx, cancelUnclaimed.SQL, values...); err != nil {
			return "", err
		}
		return domain.StatusDeadLetter, nil
	}
	if domain.IsReturned(row.status) {
		values, err := cancelReturned.Args(map[string]any{"task_id": task, "error": reason, "status": row.status})
		if err != nil {
			return "", err
		}
		if _, err = tx.Exec(ctx, cancelReturned.SQL, values...); err != nil {
			return "", err
		}
		return domain.StatusDeadLetter, nil
	}
	if !force {
		// 任务行已在本事务手里（_TASK_STATE 带行锁）：之前记过就不再写，宽限期从第一次请求时算起
		if row.cancelRequestedAt != nil {
			return CancelAlreadyRequested, nil
		}
		values, err := requestCancel.Args(map[string]any{"task_id": task, "reason": reason})
		if err != nil {
			return "", err
		}
		if _, err = tx.Exec(ctx, requestCancel.SQL, values...); err != nil {
			return "", err
		}
		return CancelRequested, nil
	}
	values, err := cancelLeased.Args(map[string]any{"task_id": task, "error": reason})
	if err != nil {
		return "", err
	}
	if _, err = tx.Exec(ctx, cancelLeased.SQL, values...); err != nil {
		return "", err
	}
	if row.owner.Valid {
		if err = release(ctx, tx, task, row.owner); err != nil {
			return "", err
		}
	}
	return domain.StatusDeadLetter, nil
}

// OverdueCancel：被请求取消已超过宽限期、却还没终结的一条任务。
type OverdueCancel struct {
	TaskID string
	Reason *string // 请求取消时给的原因；可空
}

// CancelOverdue：找出「被请求取消已超过宽限期、却还没终结」的任务，按 task_id 排序（FOR UPDATE SKIP LOCKED）。
// 不改任何东西：由周期循环对每个任务再调 Cancel(force=true)。olderThan 是「现在 - 宽限期」。
func CancelOverdue(ctx context.Context, tx pgx.Tx, olderThan time.Time) ([]OverdueCancel, error) {
	values, err := cancelOverdue.Args(map[string]any{"older_than": olderThan})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, cancelOverdue.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OverdueCancel{}
	for rows.Next() {
		var r OverdueCancel
		var task control.UUID
		if err = rows.Scan(&task, &r.Reason); err != nil {
			return nil, err
		}
		r.TaskID = task.String()
		out = append(out, r)
	}
	return out, rows.Err()
}

// CancelReason：任务被请求取消时给的原因；没被请求取消 → nil。
// 给调用方判断「这条任务的终结算不算取消」用：工位失联后被收回的已请求取消的任务，审计里记的是
// task.cancelled 而不是 task.dead_letter。
func CancelReason(ctx context.Context, tx pgx.Tx, taskID string) (*string, error) {
	task, err := parseID(taskID, "task_id")
	if err != nil {
		return nil, err
	}
	values, err := cancelRequestReason.Args(map[string]any{"task_id": task})
	if err != nil {
		return nil, err
	}
	var reason *string
	err = tx.QueryRow(ctx, cancelRequestReason.SQL, values...).Scan(&reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return reason, nil
}

// FinishCancelled：被请求取消的任务由工位收尾后上报失败——按取消终结（dead_letter）。attempts / infra_failures
// 都不动：这不是任务的失败。租约已失（token 不匹配）照旧报 FencingConflict（I3）。
func FinishCancelled(ctx context.Context, tx pgx.Tx, f Fenced, errorText string) error {
	task, worker, err := f.parse()
	if err != nil {
		return err
	}
	values, err := finishCancelled.Args(map[string]any{
		"task_id": task, "worker_id": worker, "fencing_token": f.FencingToken, "error": errorText,
	})
	if err != nil {
		return err
	}
	ct, err := tx.Exec(ctx, finishCancelled.SQL, values...)
	if err != nil {
		return err
	}
	if ct.RowsAffected() != 1 {
		return FencingConflict(fmt.Sprintf("fenced update rejected: task=%s cancel finish token=%d",
			f.TaskID, f.FencingToken))
	}
	return release(ctx, tx, task, worker)
}

// RequeueAfterExpiry：lease_expired → queued 或 dead_letter。reaper 回收后由调度循环对每个任务调用。
func RequeueAfterExpiry(ctx context.Context, tx pgx.Tx, taskID string) (string, error) {
	task, err := parseID(taskID, "task_id")
	if err != nil {
		return "", err
	}
	row, found, err := taskStateOf(ctx, tx, task)
	if err != nil {
		return "", err
	}
	if !found {
		return "", LeaseError("task not found: " + taskID)
	}
	if row.status != domain.StatusLeaseExpired {
		return row.status, nil
	}
	now := time.Now().UTC()
	pastDeadline := row.deadlineAt != nil && !now.Before(*row.deadlineAt)
	limit := row.maxAttempts * InfraFailureMultiplier
	var newStatus, errorCol string
	switch {
	case row.cancelRequestedAt != nil:
		// 用户已经要求取消：工位失联就不再重派，直接按取消终结
		newStatus, errorCol = domain.StatusDeadLetter, row.cancelReasonOr("cancelled")
	case pastDeadline:
		newStatus, errorCol = domain.StatusDeadLetter, "deadline_exceeded after lease expiry"
	case row.infraFailures >= limit:
		newStatus, errorCol = domain.StatusDeadLetter, fmt.Sprintf("lease expired %d times", row.infraFailures)
	default:
		newStatus, errorCol = domain.StatusQueued, "lease_expired"
	}
	var nextRetryAt *time.Time
	if newStatus == domain.StatusQueued {
		t := now.Add(30 * time.Second)
		nextRetryAt = &t
	}
	values, err := requeueExpired.Args(map[string]any{
		"task_id":       task,
		"new_status":    newStatus,
		"error":         errorCol,
		"next_retry_at": nextRetryAt,
		"finish":        newStatus == domain.StatusDeadLetter,
	})
	if err != nil {
		return "", err
	}
	if _, err = tx.Exec(ctx, requeueExpired.SQL, values...); err != nil {
		return "", err
	}
	return newStatus, nil
}

// SystemRenew：给处于 verifying / waiting_human 的任务续租。返回续了多少条。
func SystemRenew(ctx context.Context, tx pgx.Tx) (int, error) {
	values, err := systemRenew.Args(map[string]any{"ttl_seconds": ttlSeconds()})
	if err != nil {
		return 0, err
	}
	ct, err := tx.Exec(ctx, systemRenew.SQL, values...)
	if err != nil {
		return 0, err
	}
	return int(ct.RowsAffected()), nil
}
