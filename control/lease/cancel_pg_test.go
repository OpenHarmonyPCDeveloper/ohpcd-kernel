package lease

// 「请求取消」在 lease 这一边的连库用例。不连库的那一半在 cancel_test.go。

import (
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// cancelReasonOf：cancel_reason 列。
func cancelReasonOf(d *testDB, tx pgx.Tx, taskID string) *string {
	d.t.Helper()
	var reason *string
	d.must(tx.QueryRow(d.ctx, "SELECT cancel_reason FROM tasks WHERE task_id = $1", mustUUID(d.t, taskID)).Scan(&reason))
	return reason
}

// expectOverdue：CancelOverdue 列出的正是 want 这些（task_id → 请求取消时给的原因）。
func expectOverdue(t *testing.T, found []OverdueCancel, want ...OverdueCancel) {
	t.Helper()
	if len(found) != len(want) {
		t.Fatalf("列出 %d 条（%+v），应为 %d 条", len(found), found, len(want))
	}
	for i := range want {
		got := found[i]
		if got.TaskID != want[i].TaskID || (got.Reason == nil) != (want[i].Reason == nil) ||
			(got.Reason != nil && *got.Reason != *want[i].Reason) {
			t.Fatalf("第 %d 条是 {%s %v}，应为 {%s %v}", i, got.TaskID, got.Reason, want[i].TaskID, want[i].Reason)
		}
	}
}

// 请求取消已被认领的任务：租约、fencing、负载都不动，工位照常续租与上报；重复请求不覆盖原因。
func TestP1LifecycleCancelLeasedTaskOnlyRequests(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		seedTask(d, tx, tid, taskOpts{})
		task, token := claimAndStart(d, tx, tid, wid)
		status, err := Cancel(d.ctx, tx, task, "run_cancelled", false)
		d.must(err)
		if status != CancelRequested {
			t.Fatalf("取消结果是 %q，应为 %q", status, CancelRequested)
		}
		st := readTaskState(d, tx, task)
		if st.status != "running" || st.leaseOwner.String() != wid {
			t.Fatalf("任务状态 %q、租约持有者 %s，应为 \"running\"、%s", st.status, st.leaseOwner.String(), wid)
		}
		// attempts 只在尝试以失败告终时累加：请求取消不动它
		if st.fencingToken != token || st.attempts != 0 || st.errText.Valid {
			t.Fatalf("fencing_token = %d（应为 %d），attempts = %d（应为 0），error 非空 = %v（应为 false）",
				st.fencingToken, token, st.attempts, st.errText.Valid)
		}
		if !taskTime(d, tx, "cancel_requested_at", task).Valid {
			t.Fatal("cancel_requested_at 应有值")
		}
		if have := rowInt(t, getWorker(d, tx, wid), "running_tasks"); have != 1 {
			t.Fatalf("工位 running_tasks = %d，应为 1（请求取消不动负载）", have)
		}
		reason, err := CancelReason(d.ctx, tx, task)
		d.must(err)
		if reason == nil || *reason != "run_cancelled" {
			t.Fatalf("cancel_reason 是 %v，应为 \"run_cancelled\"", reason)
		}
		// 已经记过请求：再请求返回「之前已请求过」，原因不被覆盖
		status, err = Cancel(d.ctx, tx, task, "other", false)
		d.must(err)
		if status != CancelAlreadyRequested {
			t.Fatalf("再次请求的结果是 %q，应为 %q", status, CancelAlreadyRequested)
		}
		if reason := cancelReasonOf(d, tx, task); reason == nil || *reason != "run_cancelled" {
			t.Fatalf("再次请求后 cancel_reason 是 %v，应仍是 \"run_cancelled\"", reason)
		}
		// 工位照常续租、上报
		_, err = Renew(d.ctx, tx, fencedAt(task, wid, token))
		d.must(err)
		d.must(ReportProgress(d.ctx, tx, fencedAt(task, wid, token), map[string]any{"step": "cleanup"}, nil))
		if step, _ := readTaskState(d, tx, task).progressOf(t).Get("step"); step != "cleanup" {
			t.Fatalf("progress.step = %v，应为 \"cleanup\"", step)
		}
	})
}

// 工位收到取消请求后上报：任务按取消终结（attempts 不动），旧 token 失效、负载回落；重复上报被拒。
func TestP1LifecycleFinishCancelledEndsTheTaskWhereItStands(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		seedTask(d, tx, tid, taskOpts{})
		task, token := claimAndStart(d, tx, tid, wid)
		_, err := Cancel(d.ctx, tx, task, "run_cancelled", false)
		d.must(err)
		d.must(FinishCancelled(d.ctx, tx, fencedAt(task, wid, token), "run_cancelled"))
		st := readTaskState(d, tx, task)
		if st.status != "dead_letter" || !st.errText.Valid || st.errText.String != "run_cancelled" {
			t.Fatalf("任务状态 %q、error %q，应为 \"dead_letter\"、\"run_cancelled\"", st.status, st.errText.String)
		}
		if st.attempts != 0 || st.infraFailures != 0 {
			t.Fatalf("attempts = %d、infra_failures = %d，都应为 0（按取消终结不计失败）", st.attempts, st.infraFailures)
		}
		if st.leaseOwner.Valid {
			t.Fatalf("lease_owner 应为空，却是 %s", st.leaseOwner.String())
		}
		if st.fencingToken != token+1 {
			t.Fatalf("fencing_token = %d，应为 %d", st.fencingToken, token+1)
		}
		if have := rowInt(t, getWorker(d, tx, wid), "running_tasks"); have != 0 {
			t.Fatalf("工位 running_tasks = %d，应为 0", have)
		}
		// 「被请求过取消」是留下的事实；已终结的任务再取消原样返回终态
		if reason := cancelReasonOf(d, tx, task); reason == nil || *reason != "run_cancelled" {
			t.Fatalf("终结后 cancel_reason 是 %v，应仍是 \"run_cancelled\"", reason)
		}
		status, err := Cancel(d.ctx, tx, task, "again", false)
		d.must(err)
		if status != "dead_letter" {
			t.Fatalf("已终结的任务再取消得到 %q，应为 \"dead_letter\"", status)
		}
		err = FinishCancelled(d.ctx, tx, fencedAt(task, wid, token), "again")
		expectFencing(t, err)
	})
}

// 被请求取消的任务工位失联：回收后直接按取消终结，不重派。认领与回收分两个事务（PG 的 now() 是事务开始时间）。
func TestP1LifecycleCancelRequestThenLeaseExpiryDoesNotRequeue(t *testing.T) {
	d := newDB(t)
	var task string
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		seedTask(d, tx, tid, taskOpts{})
		task, _ = claimAndStart(d, tx, tid, wid)
		_, err := Cancel(d.ctx, tx, task, "by_user", false)
		d.must(err)
	})

	time.Sleep(1500 * time.Millisecond) // TTL=1s

	d.tx(func(tx pgx.Tx) {
		reaped, err := ReapExpired(d.ctx, tx)
		d.must(err)
		if want := []string{task}; !slices.Equal(reapedTasks(reaped), want) {
			t.Fatalf("回收到的任务是 %v，应为 %v", reapedTasks(reaped), want)
		}
		status, err := RequeueAfterExpiry(d.ctx, tx, task)
		d.must(err)
		if status != "dead_letter" {
			t.Fatalf("过期重派的结果是 %q，应为 \"dead_letter\"（已被请求取消，不重派）", status)
		}
		st := readTaskState(d, tx, task)
		if st.status != "dead_letter" || !st.errText.Valid || st.errText.String != "by_user" {
			t.Fatalf("任务状态 %q、error %q，应为 \"dead_letter\"、\"by_user\"", st.status, st.errText.String)
		}
		if st.attempts != 0 || st.nextRetryAt.Valid {
			t.Fatalf("attempts = %d（应为 0），next_retry_at 非空 = %v（应为 false）", st.attempts, st.nextRetryAt.Valid)
		}
	})
}

// 过了宽限期仍在工位上的已请求取消的任务才被列出来；任务终结后不再列出。
func TestP1LifecycleCancelOverdueListsUnfinishedRequestsPastTheGrace(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		seedTask(d, tx, tid, taskOpts{})
		task, _ := claimAndStart(d, tx, tid, wid)
		_, err := Cancel(d.ctx, tx, task, "slow worker", false)
		d.must(err)
		now := time.Now().UTC()
		slow := OverdueCancel{TaskID: task, Reason: py.Strp("slow worker")}
		found, err := CancelOverdue(d.ctx, tx, now)
		d.must(err)
		expectOverdue(t, found, slow)
		found, err = CancelOverdue(d.ctx, tx, now.Add(-30*time.Second))
		d.must(err)
		expectOverdue(t, found)
		_, err = tx.Exec(d.ctx,
			"UPDATE tasks SET cancel_requested_at = now() - interval '2 hours' WHERE task_id = $1", mustUUID(d.t, task))
		d.must(err)
		found, err = CancelOverdue(d.ctx, tx, now.Add(-30*time.Second))
		d.must(err)
		expectOverdue(t, found, slow)
		_, err = tx.Exec(d.ctx, "UPDATE tasks SET status = 'dead_letter' WHERE task_id = $1", mustUUID(d.t, task))
		d.must(err)
		found, err = CancelOverdue(d.ctx, tx, now.Add(-3*time.Hour))
		d.must(err)
		expectOverdue(t, found)
	})
}

// 验收不过时任务已被请求取消：不重试，按取消终结，attempts 不动。
func TestP1LifecycleVerificationFailureAfterACancelRequestIsACancel(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		task := seedTask(d, tx, tid, taskOpts{})
		claimAndStart(d, tx, tid, wid)
		_, err := Cancel(d.ctx, tx, task, "by_user", false)
		d.must(err)
		// 直接构造 verifying 态（owner = 工位）
		_, err = tx.Exec(d.ctx, "UPDATE tasks SET status = 'verifying', lease_owner = $1, "+
			"fencing_token = fencing_token + 1 WHERE task_id = $2", mustUUID(d.t, wid), mustUUID(d.t, task))
		d.must(err)
		token := readTaskState(d, tx, task).fencingToken
		out, err := FailVerification(d.ctx, tx, Failure{
			Fenced: Fenced{TaskID: task, WorkerID: wid, FencingToken: token},
			Error:  "assertion failed", MaxAttempts: 3,
		})
		d.must(err)
		if out != "dead_letter" {
			t.Fatalf("验收不过的结果是 %q，应为 \"dead_letter\"", out)
		}
		st := readTaskState(d, tx, task)
		if !st.errText.Valid || st.errText.String != "by_user" || st.attempts != 0 {
			t.Fatalf("error %q、attempts %d，应为 \"by_user\"、0", st.errText.String, st.attempts)
		}
		if st.leaseOwner.Valid || st.fencingToken != token+1 {
			t.Fatalf("lease_owner 应为空（实际非空 = %v），fencing_token = %d，应为 %d",
				st.leaseOwner.Valid, st.fencingToken, token+1)
		}
	})
}
