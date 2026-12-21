package lease

// 认领，以及任务交还工位（Runner 协议 1.1）。repo.go 里被 Python 金样逐字钉着的语句（选任务、锁工位行、取消未认领的
// 任务……）一个字不改，普通 CI 任务走的就是它们。这里的内容：
//
//   - 选任务：两条语句都由 pickTask 的原文派生（deriveClaim），只查内核自己的表。第一条在排队的任务里选，状态条件、
//     行锁子句与原文相同；队列里没有可领的，第二条再在功能包登记为可认领的状态里选，
//     没有功能包登记可认领的状态时没有这一条。功能包登记的附加条件（ClaimRule）两条里都有，功能包的表只出现在它们
//     自己登记的条件里。认领到的任务只带内核自己的列；应答里任务树的几项（task.tree、resume）由功能包在认领之后补充；
//   - Park：任务交还工位（等子任务、等回答），租约就此结束。交还后的状态、续做内容记在载荷的哪一块，都按登记来；
//   - RejectRunning：任务在执行中被控制面终结（文本疑似提示词注入），租约就此结束；
//   - cancelReturned：交还了工位的任务被取消时直接终结（没有工位要等），由 Cancel 调用。

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// pickQueuedFrom：派生时替换进 pickTask 原文的「从哪张表里选」，连同状态条件一起换掉。
const pickQueuedFrom = "FROM tasks t\n        WHERE t.status = 'queued'"

// pickGate：加在排序之前的闸门：工位讲的协议次版本不低于任务要求的。工位的协议版本在锁着工位行的时候读，与认领同一把锁。
const pickGate = " AND t.min_protocol_minor <= (SELECT w.protocol_minor FROM workers w WHERE w.worker_id = :worker_id)"

// pickExtra：RETURNING 里多带出来的一列——任务要求的最低协议次版本（给认领之后的补充用）。
const pickExtra = ", t.min_protocol_minor"

const (
	pickOrderBy     = "ORDER BY t.priority DESC"
	pickReturning   = "RETURNING t.task_id, t.fencing_token, t.lease_expires_at, t.payload"
	pickUpdateGuard = "AND t.status = 'queued'"
	pickLockClause  = "        FOR UPDATE SKIP LOCKED\n"
)

// ClaimRule：一个功能包登记的认领规则（设计文档 docs/server-split.md 第 6.3 节）。
type ClaimRule struct {
	// Owner：登记的功能包的名字。
	Owner string
	// Condition：针对任务行（别名 t）的 SQL 条件，随认领语句一起执行。可以引用本功能包自己的表和认领的参数
	// （:worker_id 等）。它对每一次认领都要能求值，所以「不属于本功能包的任务」也要写成成立。
	Condition string
}

// claimStmts：当前生效的认领语句。按功能包的登记生成（RegisterClaimRule）：queued 在排队的任务里选；
// claimable 在功能包登记为可认领的状态里选，没有功能包登记可认领的状态时为 nil。
type claimStmts struct {
	queued    *control.Stmt
	claimable *control.Stmt
}

var claimStmt atomic.Pointer[claimStmts]

// claimRules：各功能包登记的认领规则，按登记的先后。
var (
	claimRulesMu sync.Mutex
	claimRules   []ClaimRule
)

func init() {
	stmts, err := buildClaim(nil)
	if err != nil {
		panic(err)
	}
	claimStmt.Store(stmts)
}

// RegisterClaimRule：登记一个功能包的认领规则，按全部登记重新生成认领语句并换上（同一个功能包再次登记时换掉它
// 之前的那一条）。条件写错的在这里报错（还来得及不换）；引用的表、列、参数对不对，由 ValidateClaim 对数据库核对。
// 功能包登记的任务状态要先登记（domain.RegisterStatuses），可认领的状态才会进认领语句。
func RegisterClaimRule(rule ClaimRule) error {
	claimRulesMu.Lock()
	defer claimRulesMu.Unlock()
	rules := slices.Clone(claimRules)
	if i := slices.IndexFunc(rules, func(r ClaimRule) bool { return r.Owner == rule.Owner }); i >= 0 {
		rules = slices.Delete(rules, i, i+1)
	}
	stmts, err := buildClaim(append(rules, rule))
	if err != nil {
		return err
	}
	claimRules = append(rules, rule)
	claimStmt.Store(stmts)
	return nil
}

// claimableStatuses：功能包登记为可认领的状态（不含排队中）。
func claimableStatuses() []string {
	var statuses []string
	for _, s := range domain.ClaimableStatuses() {
		if s != domain.StatusQueued {
			statuses = append(statuses, s)
		}
	}
	return statuses
}

// buildClaim：按登记的规则和功能包登记为可认领的状态生成两条认领语句。
func buildClaim(rules []ClaimRule) (*claimStmts, error) {
	return deriveClaims(rules, claimableStatuses())
}

// deriveClaims：由 pickTask 的原文派生出两条认领语句。状态条件分别是「排队中」和「给出的可认领的状态」（为空就没有
// 第二条）；排序之前加协议版本的闸门和各功能包登记的条件，RETURNING 多带一列，工位组条件之后加放权的闸门
// （pickDelegation）。其余的条件（能力、任务类型、隔离级别、退避、截止时间、工位组）原样保留。
func deriveClaims(rules []ClaimRule, statuses []string) (*claimStmts, error) {
	var gate strings.Builder
	gate.WriteString(pickGate)
	for _, r := range rules {
		if strings.TrimSpace(r.Condition) == "" {
			return nil, fmt.Errorf("lease: %s 登记的认领条件是空的", r.Owner)
		}
		gate.WriteString(" AND (" + r.Condition + ")")
	}
	queued, err := deriveClaim("t.status = 'queued'", gate.String())
	if err != nil {
		return nil, err
	}
	stmts := &claimStmts{queued: queued}
	if len(statuses) > 0 {
		quoted := make([]string, len(statuses))
		for i, s := range statuses {
			quoted[i] = "'" + s + "'"
		}
		if stmts.claimable, err = deriveClaim("t.status IN ("+strings.Join(quoted, ", ")+")", gate.String()); err != nil {
			return nil, err
		}
	}
	return stmts, nil
}

// deriveClaim：把 pickTask 的原文换成按 status（SQL 的条件）选任务的语句。
func deriveClaim(status, gate string) (*control.Stmt, error) {
	repl := [][2]string{
		{pickQueuedFrom, "FROM tasks t\n        WHERE " + status},
		{pickUpdateGuard, "AND " + status},
		{pickGroupTail, pickGroupTail + pickDelegation},
		{pickOrderBy, gate + "\n        " + pickOrderBy},
		{pickReturning, pickReturning + pickExtra},
	}
	src := pickTask.Src
	for _, r := range repl {
		if strings.Count(src, r[0]) != 1 {
			return nil, fmt.Errorf("lease: pickTask 的原文变了，派生认领语句要对齐：%q", r[0])
		}
		src = strings.Replace(src, r[0], r[1], 1)
	}
	return control.Compile(src)
}

// claimParams：认领语句里内核自己的参数，以及给执行计划核对用的空值。
var claimParams = map[string]any{
	"tenant_id": control.NullUUID(), "worker_id": control.NullUUID(), "isolation_level": "",
	"worker_group_id": control.NullUUID(), "group_visibility": "", "ttl_seconds": 0,
	"capabilities": "[]", "task_types": "[]", "registered_by": nil, "public_machine": false,
}

// ValidateClaim：对数据库核对当前生效的认领语句——各做一次执行计划（EXPLAIN）。功能包登记的条件里引用了不存在的
// 表或列、用了认领参数之外的名字，都在这里报错。调用方给一条随后回滚的事务。
func ValidateClaim(ctx context.Context, tx pgx.Tx) error {
	stmts := claimStmt.Load()
	for _, stmt := range []*control.Stmt{stmts.queued, stmts.claimable} {
		if stmt == nil {
			continue
		}
		if err := validateClaimStmt(ctx, tx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func validateClaimStmt(ctx context.Context, tx pgx.Tx, stmt *control.Stmt) error {
	values, err := claimValues(stmt)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "EXPLAIN "+stmt.SQL, values...); err != nil {
		return fmt.Errorf("lease: 认领语句数据库解析不了: %w", err)
	}
	return nil
}

// claimValues：给执行计划核对用的实参——认领语句用到的每个名字都要是内核自己的认领参数，值用空的。
func claimValues(stmt *control.Stmt) ([]any, error) {
	args := map[string]any{}
	for _, name := range stmt.ArgsOf() {
		v, ok := claimParams[name]
		if !ok {
			return nil, fmt.Errorf("lease: 认领语句用到了认领参数之外的名字 :%s", name)
		}
		args[name] = v
	}
	return stmt.Args(args)
}

// ClaimedTask：认领到的任务。
type ClaimedTask struct {
	TaskID           string
	FencingToken     int64
	LeaseExpiresAt   time.Time // UTC
	Payload          any       // jsonb 列读回的值（对象 → *py.OD，键序照 PG 的输出）
	MinProtocolMinor int       // 任务要求的最低协议次版本（10 = 1.0，11 = 1.1）
}

// pickOne：用一条选任务的语句试着认领。选到了就写租约记录、工位占用 +1，把任务读回来；没有可领的 found 是 false。
func pickOne(ctx context.Context, tx pgx.Tx, stmt *control.Stmt, args map[string]any) (*ClaimedTask, bool, error) {
	values, err := stmt.Args(args)
	if err != nil {
		return nil, false, err
	}
	var (
		taskID  control.UUID
		fencing int64
		expires time.Time
		payload string
		minor   int
	)
	err = tx.QueryRow(ctx, stmt.SQL, values...).Scan(&taskID, &fencing, &expires, &payload, &minor)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}

	if values, err = insertLease.Args(map[string]any{
		"task_id": taskID, "worker_id": args["worker_id"], "fencing_token": fencing, "expires_at": expires,
	}); err != nil {
		return nil, false, err
	}
	if _, err = tx.Exec(ctx, insertLease.SQL, values...); err != nil {
		return nil, false, err
	}
	if values, err = bumpWorkerLoad.Args(map[string]any{"worker_id": args["worker_id"]}); err != nil {
		return nil, false, err
	}
	if _, err = tx.Exec(ctx, bumpWorkerLoad.SQL, values...); err != nil {
		return nil, false, err
	}
	decoded, err := py.DecodeJSONOrdered([]byte(payload))
	if err != nil {
		return nil, false, err
	}
	return &ClaimedTask{
		TaskID:           taskID.String(),
		FencingToken:     fencing,
		LeaseExpiresAt:   utc(expires),
		Payload:          decoded,
		MinProtocolMinor: minor,
	}, true, nil
}

// payloadBlock：载荷里某个功能包那一块（JSON 对象）；不是对象时当作空对象。owner 是功能包的名字。
const payloadBlock = "(CASE WHEN jsonb_typeof(payload -> CAST(:owner AS text)) = 'object'" +
	" THEN payload -> CAST(:owner AS text) ELSE '{}'::jsonb END)"

// parkTask：任务交还工位——running → 交还后的状态，续做要带的内容写进载荷里登记了这个状态的功能包那一块的 resume 键
// （没有内容就把这个键去掉）。租约就此结束：清租约列、fencing_token+1（旧 token 从此失效），租约记录与工位占用由
// release 收尾。
var parkTask = control.MustCompile(`
    UPDATE tasks
    SET status = :status,
        payload = jsonb_set(payload, ARRAY[CAST(:owner AS text)],
            (` + payloadBlock + ` - 'resume')
            || CASE WHEN CAST(:resume AS jsonb) IS NULL THEN '{}'::jsonb
                    ELSE jsonb_build_object('resume', CAST(:resume AS jsonb)) END,
            true),
        lease_owner = NULL, lease_expires_at = NULL,
        fencing_token = fencing_token + 1,
        updated_at = now()
    WHERE task_id = :task_id
      AND lease_owner = :worker_id AND fencing_token = :fencing_token
      AND status = 'running'
`)

// Park：任务交还工位（协议 1.1：等子任务、等回答）。任务必须 running 且租约属于本工位本代，否则报 FencingConflict（I3）。
// status 必须是某个功能包登记为「停下等待」的状态；resume 是续做时要带的内容（JSON 对象的文本；没有就是 nil），
// 记进载荷里这个功能包那一块。调用方负责审计与它自己的收尾。
func Park(ctx context.Context, tx pgx.Tx, f Fenced, status string, resume *string) error {
	if domain.StatusOwner(status) == "" || !domain.IsParked(status) {
		return LeaseError("lease: 交还工位之后的状态没有登记为停下等待：" + status)
	}
	task, worker, err := f.parse()
	if err != nil {
		return err
	}
	values, err := parkTask.Args(map[string]any{
		"task_id": task, "worker_id": worker, "fencing_token": f.FencingToken, "status": status, "resume": resume,
		"owner": domain.StatusOwner(status),
	})
	if err != nil {
		return err
	}
	ct, err := tx.Exec(ctx, parkTask.SQL, values...)
	if err != nil {
		return err
	}
	if ct.RowsAffected() != 1 {
		return FencingConflict(fmt.Sprintf("fenced update rejected: task=%s park token=%d", f.TaskID, f.FencingToken))
	}
	return release(ctx, tx, task, worker)
}

// cancelReturned：交还了工位的任务被取消——直接终结（domain.IsReturned：不持有租约，没有工位要等）。调用方已经锁着
// 任务这一行、读到了它的状态；语句只再看一次状态没有变。
var cancelReturned = control.MustCompile(`
    UPDATE tasks
    SET status = 'dead_letter', error = :error, next_retry_at = NULL,
        finished_at = now(), updated_at = now()
    WHERE task_id = :task_id
      AND status = CAST(CAST(:status AS text) AS task_status)
`)

// rejectRunning：任务在执行中被控制面直接终结（协议 1.1：提问或申请审批的文本疑似提示词注入，按 3.9 的做法处理）
// ——running → dead_letter，租约就此结束：清租约列、fencing_token+1（旧 token 从此失效），租约记录与工位占用由
// release 收尾。
var rejectRunning = control.MustCompile(`
    UPDATE tasks
    SET status = 'dead_letter', error = :error, next_retry_at = NULL,
        lease_owner = NULL, lease_expires_at = NULL,
        fencing_token = fencing_token + 1,
        finished_at = now(), updated_at = now()
    WHERE task_id = :task_id
      AND lease_owner = :worker_id AND fencing_token = :fencing_token
      AND status = 'running'
`)

// RejectRunning：任务在执行中被控制面终结（文本疑似提示词注入）。任务必须 running 且租约属于本工位本代，
// 否则报 FencingConflict（I3）。调用方负责审计、凭证与它自己的收尾。
func RejectRunning(ctx context.Context, tx pgx.Tx, f Fenced, errorText string) error {
	task, worker, err := f.parse()
	if err != nil {
		return err
	}
	values, err := rejectRunning.Args(map[string]any{
		"task_id": task, "worker_id": worker, "fencing_token": f.FencingToken, "error": errorText,
	})
	if err != nil {
		return err
	}
	ct, err := tx.Exec(ctx, rejectRunning.SQL, values...)
	if err != nil {
		return err
	}
	if ct.RowsAffected() != 1 {
		return FencingConflict(fmt.Sprintf("fenced update rejected: task=%s reject token=%d", f.TaskID, f.FencingToken))
	}
	return release(ctx, tx, task, worker)
}
