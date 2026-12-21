package lease

// 「请求取消」这套取消流程里不连库就能钉住的部分。
//
// 真流程（工位执行完 always() 步骤再上报、run 跟着收尾、宽限期兜底）在 pg 测试（lifecycle_pg_test.go）里。
// 这里用小假事务：按语句回预设的结果，并记下每条语句与参数，只验判定与发出去的语句。
//
//   - 已被认领的任务只记下请求（不动租约）；force 才收回
//   - 失联后被请求取消的任务不重排
//   - 验收不过时已被请求取消的任务按取消终结

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	cancelTestTask   = "3f2a9c4e-5b1d-4e6f-8a7b-9c0d1e2f3a4b"
	cancelTestWorker = "0b1c2d3e-4f50-4a6b-8c7d-8e9f0a1b2c3d"
)

var cancelTestNow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

// fakeTaskState：_TASK_STATE 回的那一行（Python 的 task_state(**over)）。指针字段 nil = NULL。
type fakeTaskState struct {
	status            string
	attempts          int
	infraFailures     int
	maxAttempts       int
	deadlineAt        *time.Time
	owner             *string
	cancelRequestedAt *time.Time
	cancelReason      *string
}

func runningTaskState() fakeTaskState {
	owner := cancelTestWorker
	return fakeTaskState{
		status: "running", attempts: 0, infraFailures: 0, maxAttempts: 1, owner: &owner,
	}
}

func fakeTS(t *time.Time) pgtype.Timestamptz {
	if t == nil {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Valid: true, Time: *t}
}

// cancelCall：发出去的一条语句与它的实参（按绑定名）。
type cancelCall struct {
	stmt   *control.Stmt // 认不出是哪一条模块语句时为 nil（SQL 原文仍留在 sql 里）
	sql    string
	params map[string]any
}

// cancelFakeTx：Python 单测里 LeaseSession 的 Go 版——_TASK_STATE 回 state（nil = 没有这个任务），
// _CANCEL_OVERDUE 回 overdue，UPDATE 回 rowcount；其余语句都是「影响 1 行」。记下每条语句与参数。
type cancelFakeTx struct {
	pgx.Tx    // 其余方法不该被调到：调到就是 nil 指针，测试当场崩
	state     *fakeTaskState
	overdue   [][]any
	lostLease bool // _FINISH_CANCELLED 影响行数为 0（租约已失）
	calls     []cancelCall
}

// cancelStmts：按展开后的 SQL 认语句。fencedUpdate 拼出来的那几条不在这里（SQL 带着具体的 SET 子句）。
var cancelStmts = []*control.Stmt{
	lockWorker, pickTask, insertLease, bumpWorkerLoad, renewLease, heartbeat, workerAlive, expireLeases,
	closeLease, decWorkerLoad, reportProgress, taskState, heldPayload, cancelUnclaimed, cancelReturned, cancelLeased,
	requestCancel, cancelOverdue, cancelRequestReason, finishCancelled, requeueExpired, systemRenew,
}

func (tx *cancelFakeTx) record(sql string, args []any) *control.Stmt {
	call := cancelCall{sql: sql, params: map[string]any{}}
	for _, stmt := range cancelStmts {
		if stmt.SQL == sql {
			call.stmt = stmt
			for i, name := range stmt.Names {
				call.params[name] = args[i]
			}
			break
		}
	}
	tx.calls = append(tx.calls, call)
	return call.stmt
}

func (tx *cancelFakeTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	stmt := tx.record(sql, args)
	affected := int64(1)
	if stmt == finishCancelled && tx.lostLease {
		affected = 0
	}
	return pgconn.NewCommandTag("UPDATE " + strconv.FormatInt(affected, 10)), nil
}

func (tx *cancelFakeTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	tx.record(sql, args)
	return cancelFakeRow{st: tx.state}
}

func (tx *cancelFakeTx) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	tx.record(sql, args)
	return &cancelFakeRows{rows: tx.overdue}, nil
}

// ran：这条语句有没有被发出去（Python 的 s.ran(stmt)）。
func (tx *cancelFakeTx) ran(stmt *control.Stmt) bool {
	return slices.ContainsFunc(tx.calls, func(c cancelCall) bool { return c.stmt == stmt })
}

// paramsOf：这条语句第一次被发出时的实参（Python 的 s.params_of(stmt)）。
func (tx *cancelFakeTx) paramsOf(t *testing.T, stmt *control.Stmt) map[string]any {
	t.Helper()
	for _, c := range tx.calls {
		if c.stmt == stmt {
			return c.params
		}
	}
	t.Fatalf("没有发出去这条语句：%s", stmt.Src)
	return nil
}

func (tx *cancelFakeTx) ranSQLContaining(fragment string) bool {
	return slices.ContainsFunc(tx.calls, func(c cancelCall) bool { return strings.Contains(c.sql, fragment) })
}

type cancelFakeRow struct{ st *fakeTaskState }

// Scan：按 taskStateOf 实际扫的类型逐列赋值。没有这个任务 → pgx.ErrNoRows（与真事务一致）。
func (r cancelFakeRow) Scan(dest ...any) error {
	if r.st == nil {
		return pgx.ErrNoRows
	}
	st := r.st
	if len(dest) != 8 {
		return errWrongFakeColumns
	}
	*(dest[0].(*string)) = st.status
	*(dest[1].(*int)) = st.attempts
	*(dest[2].(*int)) = st.infraFailures
	*(dest[3].(*int)) = st.maxAttempts
	*(dest[4].(*pgtype.Timestamptz)) = fakeTS(st.deadlineAt)
	owner := control.NullUUID()
	if st.owner != nil {
		owner, _ = control.ParseUUID(*st.owner)
	}
	*(dest[5].(*control.UUID)) = owner
	*(dest[6].(*pgtype.Timestamptz)) = fakeTS(st.cancelRequestedAt)
	*(dest[7].(**string)) = st.cancelReason
	return nil
}

var errWrongFakeColumns = errors.New("假行的列数与语句要扫的列数不一致")

type cancelFakeRows struct {
	pgx.Rows
	rows [][]any
	i    int
}

func (r *cancelFakeRows) Next() bool {
	r.i++
	return r.i <= len(r.rows)
}

func (r *cancelFakeRows) Scan(dest ...any) error {
	vals := r.rows[r.i-1]
	if len(dest) != len(vals) {
		return errWrongFakeColumns
	}
	*(dest[0].(*control.UUID)) = vals[0].(control.UUID)
	*(dest[1].(**string)) = vals[1].(*string)
	return nil
}

func (*cancelFakeRows) Close()     {}
func (*cancelFakeRows) Err() error { return nil }

// ─────────────────────────────────────────────────────────────
// lease：请求取消不动租约
// ─────────────────────────────────────────────────────────────

// Python：TestLeaseCancel::test_a_claimed_task_only_records_the_request
func TestLeaseCancelAClaimedTaskOnlyRecordsTheRequest(t *testing.T) {
	st := runningTaskState()
	tx := &cancelFakeTx{state: &st}
	final, err := Cancel(context.Background(), tx, cancelTestTask, "run_cancelled", false)
	if err != nil || final != CancelRequested {
		t.Fatalf("取消结果是 %q（%v），应为 %q", final, err, CancelRequested)
	}
	if !tx.ran(requestCancel) {
		t.Error("没有发出 _REQUEST_CANCEL")
	}
	if tx.ran(cancelLeased) {
		t.Error("请求取消不应发出 _CANCEL_LEASED")
	}
	// 租约没动：既没有关租约，也没有回落工位的负载计数
	if tx.ran(closeLease) || tx.ran(decWorkerLoad) {
		t.Errorf("请求取消不应动租约：_CLOSE_LEASE=%v _DEC_WORKER_LOAD=%v", tx.ran(closeLease), tx.ran(decWorkerLoad))
	}
	params := tx.paramsOf(t, requestCancel)
	if got, _ := params["task_id"].(control.UUID); got.String() != cancelTestTask {
		t.Errorf("_REQUEST_CANCEL 的 task_id 是 %v，应为 %s", params["task_id"], cancelTestTask)
	}
	if params["reason"] != "run_cancelled" || len(params) != 2 {
		t.Errorf("_REQUEST_CANCEL 的实参是 %v", params)
	}
}

// Python：TestLeaseCancel::test_force_takes_the_lease_back
func TestLeaseCancelForceTakesTheLeaseBack(t *testing.T) {
	st := runningTaskState()
	tx := &cancelFakeTx{state: &st}
	final, err := Cancel(context.Background(), tx, cancelTestTask, "budget_exceeded", true)
	if err != nil || final != "dead_letter" {
		t.Fatalf("取消结果是 %q（%v），应为 \"dead_letter\"", final, err)
	}
	if !tx.ran(cancelLeased) {
		t.Error("强制取消应发出 _CANCEL_LEASED")
	}
	if tx.ran(requestCancel) {
		t.Error("强制取消不应发出 _REQUEST_CANCEL")
	}
}

// 之前已经请求过取消：不再写（第一次的时间与原因保留），返回「之前已请求过」。
func TestLeaseCancelARepeatedRequestIsNotRecordedAgain(t *testing.T) {
	st := runningTaskState()
	st.cancelRequestedAt = &cancelTestNow
	first := "first"
	st.cancelReason = &first
	tx := &cancelFakeTx{state: &st}
	final, err := Cancel(context.Background(), tx, cancelTestTask, "second", false)
	if err != nil || final != CancelAlreadyRequested {
		t.Fatalf("取消结果是 %q（%v），应为 %q", final, err, CancelAlreadyRequested)
	}
	if !IsCancelRequest(final) {
		t.Error("CANCEL_ALREADY_REQUESTED 应被认成「取消已请求」")
	}
	if tx.ran(requestCancel) {
		t.Error("之前已经请求过：不应再写 _REQUEST_CANCEL")
	}
}

// Python：TestLeaseCancel::test_an_unclaimed_task_ends_immediately
func TestLeaseCancelAnUnclaimedTaskEndsImmediately(t *testing.T) {
	for _, status := range []string{"queued", "lease_expired"} {
		st := runningTaskState()
		st.status, st.owner = status, nil
		tx := &cancelFakeTx{state: &st}
		final, err := Cancel(context.Background(), tx, cancelTestTask, "run_cancelled", false)
		if err != nil || final != "dead_letter" {
			t.Fatalf("%s：取消结果是 %q（%v），应为 \"dead_letter\"", status, final, err)
		}
		if !tx.ran(cancelUnclaimed) {
			t.Errorf("%s：应发出 _CANCEL_UNCLAIMED", status)
		}
		if tx.ran(requestCancel) {
			t.Errorf("%s：没被认领的任务不应发出 _REQUEST_CANCEL", status)
		}
	}
}

// 交还了工位的任务被取消：直接终结，不发出「请求取消」，也不收回租约。停下等待的、等着续做的都一样——等着续做的
// 任务登记为「可认领」，按登记的类别判断时不能漏掉它（漏掉时取消不生效，任务还能被认领）。force 与否结果相同。
func TestLeaseCancelAReturnedTaskEndsImmediately(t *testing.T) {
	if err := domain.RegisterStatuses(pgtest.SampleOwner, pgtest.SampleStatuses()); err != nil {
		t.Fatalf("登记样例功能包的任务状态失败：%v", err)
	}
	for _, force := range []bool{false, true} {
		for _, status := range []string{pgtest.SampleParked, pgtest.SampleClaimable} {
			st := runningTaskState()
			st.status, st.owner = status, nil
			tx := &cancelFakeTx{state: &st}
			final, err := Cancel(context.Background(), tx, cancelTestTask, "cancelled", force)
			if err != nil || final != "dead_letter" {
				t.Fatalf("%s（force=%v）：取消结果是 %q（%v），应为 \"dead_letter\"", status, force, final, err)
			}
			if !tx.ran(cancelReturned) {
				t.Errorf("%s（force=%v）：应直接终结交还了工位的任务", status, force)
				continue
			}
			if got := tx.paramsOf(t, cancelReturned)["status"]; got != status {
				t.Errorf("%s（force=%v）：终结语句带的状态是 %v", status, force, got)
			}
			if tx.ran(requestCancel) || tx.ran(cancelLeased) {
				t.Errorf("%s（force=%v）：交还了工位的任务不在任何工位手上，不应发出请求取消或收回租约的语句", status, force)
			}
		}
	}
}

// Python：TestLeaseCancel::test_a_finished_task_is_returned_untouched
func TestLeaseCancelAFinishedTaskIsReturnedUntouched(t *testing.T) {
	st := runningTaskState()
	st.status = "completed"
	tx := &cancelFakeTx{state: &st}
	final, err := Cancel(context.Background(), tx, cancelTestTask, "x", false)
	if err != nil || final != "completed" {
		t.Fatalf("取消结果是 %q（%v），应为 \"completed\"", final, err)
	}
	if len(tx.calls) != 1 {
		t.Errorf("发了 %d 条语句，应只读 1 次状态", len(tx.calls))
	}
}

// Python：TestLeaseCancel::test_a_missing_task_is_an_error
func TestLeaseCancelAMissingTaskIsAnError(t *testing.T) {
	_, err := Cancel(context.Background(), &cancelFakeTx{}, cancelTestTask, "x", false)
	if !isLeaseErrorCode(err, CodeLeaseError) {
		t.Fatalf("应当是 LeaseError，得到 %v", err)
	}
	// FencingConflict 是 LeaseError 的子类：这里是「恰好是」LeaseError
	if want := "task not found: " + cancelTestTask; err == nil || err.Error() != want {
		t.Errorf("文案：得到 %q，应为 %q", err, want)
	}
}

func isLeaseErrorCode(err error, code string) bool {
	e, ok := domain.AsError(err)
	return ok && e.Code == code && IsLeaseError(err)
}

// ─────────────────────────────────────────────────────────────
// 请求取消之后
// ─────────────────────────────────────────────────────────────

// Python：TestLeaseAfterRequest::test_overdue_requests_are_listed_for_the_loop
func TestLeaseAfterRequestOverdueRequestsAreListedForTheLoop(t *testing.T) {
	task, _ := control.ParseUUID(cancelTestTask)
	reason := "run_cancelled"
	tx := &cancelFakeTx{overdue: [][]any{{task, &reason}}}
	found, err := CancelOverdue(context.Background(), tx, cancelTestNow.Add(-600*time.Second))
	if err != nil {
		t.Fatalf("CancelOverdue：%v", err)
	}
	if len(found) != 1 || found[0].TaskID != cancelTestTask || found[0].Reason == nil || *found[0].Reason != "run_cancelled" {
		t.Fatalf("列出的是 %+v，应为 [%s run_cancelled]", found, cancelTestTask)
	}
	want := cancelTestNow.Add(-600 * time.Second)
	if got, _ := tx.paramsOf(t, cancelOverdue)["older_than"].(time.Time); !got.Equal(want) {
		t.Errorf("_CANCEL_OVERDUE 的 older_than 是 %v，应为 %v", got, want)
	}
	// 没有超时的：空列表（不是 nil 的话调用方 range 也无妨，但 Python 回的是 []）
	tx = &cancelFakeTx{}
	found, err = CancelOverdue(context.Background(), tx, want)
	if err != nil || found == nil || len(found) != 0 {
		t.Errorf("没有超时的请求时得到 %+v（%v），应为空列表", found, err)
	}
}

// Python：TestLeaseAfterRequest::test_finishing_as_cancelled_rejects_a_lost_lease
func TestLeaseAfterRequestFinishingAsCancelledRejectsALostLease(t *testing.T) {
	tx := &cancelFakeTx{lostLease: true}
	err := FinishCancelled(context.Background(), tx,
		Fenced{TaskID: cancelTestTask, WorkerID: cancelTestWorker, FencingToken: 3}, "run_cancelled")
	if !isLeaseErrorCode(err, CodeFencingConflict) {
		t.Fatalf("租约已失应是 FencingConflict，得到 %v", err)
	}
	if want := "fenced update rejected: task=" + cancelTestTask + " cancel finish token=3"; err.Error() != want {
		t.Errorf("文案：得到 %q，应为 %q", err, want)
	}
	// 租约已失：没有去关租约，也没有去回落任何工位的负载
	if tx.ran(closeLease) || tx.ran(decWorkerLoad) {
		t.Errorf("租约已失时不应动租约：_CLOSE_LEASE=%v _DEC_WORKER_LOAD=%v", tx.ran(closeLease), tx.ran(decWorkerLoad))
	}
}

// Python：TestLeaseAfterRequest::test_finishing_as_cancelled_releases_the_worker
func TestLeaseAfterRequestFinishingAsCancelledReleasesTheWorker(t *testing.T) {
	tx := &cancelFakeTx{}
	err := FinishCancelled(context.Background(), tx,
		Fenced{TaskID: cancelTestTask, WorkerID: cancelTestWorker, FencingToken: 3}, "run_cancelled")
	if err != nil {
		t.Fatalf("FinishCancelled：%v", err)
	}
	params := tx.paramsOf(t, finishCancelled)
	want := map[string]any{
		"task_id": cancelTestTask, "worker_id": cancelTestWorker, "fencing_token": int64(3), "error": "run_cancelled",
	}
	if len(params) != len(want) {
		t.Fatalf("_FINISH_CANCELLED 的实参是 %v", params)
	}
	for name, want := range want {
		got := params[name]
		if id, ok := want.(string); ok && (name == "task_id" || name == "worker_id") {
			got = got.(control.UUID).String()
			want = id
		}
		if got != want {
			t.Errorf("_FINISH_CANCELLED 的 %s 是 %v，应为 %v", name, got, want)
		}
	}
	// 任务离开了工位：关租约、回落它的负载计数
	if !tx.ran(closeLease) || !tx.ran(decWorkerLoad) {
		t.Errorf("应关租约并回落负载：_CLOSE_LEASE=%v _DEC_WORKER_LOAD=%v", tx.ran(closeLease), tx.ran(decWorkerLoad))
	}
}

// Python：TestLeaseAfterRequest::test_a_task_cancelled_then_lost_is_not_requeued
func TestLeaseAfterRequestATaskCancelledThenLostIsNotRequeued(t *testing.T) {
	st := runningTaskState()
	st.status, st.owner = "lease_expired", nil
	st.cancelRequestedAt, st.cancelReason = &cancelTestNow, py.Strp("run_cancelled")
	tx := &cancelFakeTx{state: &st}
	final, err := RequeueAfterExpiry(context.Background(), tx, cancelTestTask)
	if err != nil || final != "dead_letter" {
		t.Fatalf("重派结果是 %q（%v），应为 \"dead_letter\"", final, err)
	}
	if got := tx.paramsOf(t, requeueExpired)["error"]; got != "run_cancelled" {
		t.Errorf("_REQUEUE 的 error 是 %v，应为 \"run_cancelled\"", got)
	}
}

// Python：TestLeaseAfterRequest::test_an_ordinary_expired_task_is_still_requeued
func TestLeaseAfterRequestAnOrdinaryExpiredTaskIsStillRequeued(t *testing.T) {
	st := runningTaskState()
	st.status, st.owner = "lease_expired", nil
	tx := &cancelFakeTx{state: &st}
	final, err := RequeueAfterExpiry(context.Background(), tx, cancelTestTask)
	if err != nil || final != "queued" {
		t.Fatalf("重派结果是 %q（%v），应为 \"queued\"", final, err)
	}
}

// Python：TestLeaseAfterRequest::test_verification_failure_on_a_cancelled_task_ends_as_cancelled
func TestLeaseAfterRequestVerificationFailureOnACancelledTaskEndsAsCancelled(t *testing.T) {
	st := runningTaskState()
	st.status = "verifying"
	st.cancelRequestedAt, st.cancelReason = &cancelTestNow, py.Strp("run_cancelled")
	tx := &cancelFakeTx{state: &st}
	final, err := FailVerification(context.Background(), tx, failureForCancelTest())
	if err != nil || final != "dead_letter" {
		t.Fatalf("验收不过的结果是 %q（%v），应为 \"dead_letter\"", final, err)
	}
	if !tx.ran(finishCancelled) {
		t.Error("应发出 _FINISH_CANCELLED")
	}
	if tx.ranSQLContaining("attempts = $") {
		t.Error("已请求取消的任务按取消终结：不应走失败处置（不动 attempts）")
	}
	if got := tx.paramsOf(t, finishCancelled)["error"]; got != "run_cancelled" {
		t.Errorf("_FINISH_CANCELLED 的 error 是 %v，应为请求取消时给的原因 \"run_cancelled\"", got)
	}
}

// Python：TestLeaseAfterRequest::test_an_ordinary_verification_failure_keeps_the_retry_policy
func TestLeaseAfterRequestAnOrdinaryVerificationFailureKeepsTheRetryPolicy(t *testing.T) {
	st := runningTaskState()
	st.status = "verifying"
	tx := &cancelFakeTx{state: &st}
	final, err := FailVerification(context.Background(), tx, failureForCancelTest())
	if err != nil || final != "queued" {
		t.Fatalf("验收不过的结果是 %q（%v），应为 \"queued\"", final, err)
	}
	if tx.ran(finishCancelled) {
		t.Error("没被请求取消的任务不应发出 _FINISH_CANCELLED")
	}
}

func failureForCancelTest() Failure {
	return Failure{
		Fenced:       Fenced{TaskID: cancelTestTask, WorkerID: cancelTestWorker, FencingToken: 3},
		Error:        "artifact missing",
		MaxAttempts:  3,
		Attempts:     1,
		IsInfraError: true, // FailVerification 恒按非基础设施错误处理
	}
}
