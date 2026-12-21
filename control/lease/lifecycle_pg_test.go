package lease

// 审批等待 / 验收收尾 / 取消 / 过期重派 / 代续租。
// 状态断言一律写字面量（"queued" / "dead_letter" / "waiting_human" …）。

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// 审批等待 → 批准回到 running；再次等待 → 拒绝进死信，工位负载归零。
func TestP1LifecycleWaitingHumanRoundtrip(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		seedTask(d, tx, tid, taskOpts{})
		task, token := claimAndStart(d, tx, tid, wid)

		d.must(EnterWaitingHuman(d.ctx, tx, fencedAt(task, wid, token)))
		if have := readTaskState(d, tx, task).status; have != "waiting_human" {
			t.Fatalf("任务状态 %q，应为 \"waiting_human\"", have)
		}
		d.must(ResumeFromWaiting(d.ctx, tx, fencedAt(task, wid, token)))
		if have := readTaskState(d, tx, task).status; have != "running" {
			t.Fatalf("任务状态 %q，应为 \"running\"", have)
		}

		d.must(EnterWaitingHuman(d.ctx, tx, fencedAt(task, wid, token)))
		d.must(RejectFromWaiting(d.ctx, tx, fencedAt(task, wid, token), "denied"))
		st := readTaskState(d, tx, task)
		if st.status != "dead_letter" {
			t.Fatalf("任务状态 %q，应为 \"dead_letter\"", st.status)
		}
		if !st.errText.Valid || st.errText.String != "denied" {
			t.Fatalf("error 是 %v（非空 = %v），应为 \"denied\"", st.errText.String, st.errText.Valid)
		}
		if have := rowInt(t, getWorker(d, tx, wid), "running_tasks"); have != 0 {
			t.Fatalf("工位 running_tasks = %d，应为 0", have)
		}
	})
}

func TestP1LifecycleStaleTokenCannotResumeAfterRejection(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		seedTask(d, tx, tid, taskOpts{})
		task, token := claimAndStart(d, tx, tid, wid)
		d.must(EnterWaitingHuman(d.ctx, tx, fencedAt(task, wid, token)))
		d.must(RejectFromWaiting(d.ctx, tx, fencedAt(task, wid, token), "x"))
		err := ResumeFromWaiting(d.ctx, tx, fencedAt(task, wid, token))
		expectFencing(t, err)
	})
}

func TestP1LifecycleCancelQueuedTask(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		task := seedTask(d, tx, tid, taskOpts{})
		status, err := Cancel(d.ctx, tx, task, "by_user", false)
		d.must(err)
		if status != "dead_letter" {
			t.Fatalf("取消结果是 %q，应为 \"dead_letter\"", status)
		}
		expectNoTask(t, mustClaim(d, tx, tid, wid))
	})
}

// 强制取消已被认领的任务（预算熔断 / 宽限期兜底）：旧主 token 失效、负载回落；重复取消幂等。
// 请求取消（不 force）的路径在 cancel_pg_test.go。
func TestP1LifecycleForceCancelLeasedTaskInvalidatesWorker(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		seedTask(d, tx, tid, taskOpts{})
		task, token := claimAndStart(d, tx, tid, wid)
		for range 2 {
			status, err := Cancel(d.ctx, tx, task, "by_user", true)
			d.must(err)
			if status != "dead_letter" {
				t.Fatalf("取消结果是 %q，应为 \"dead_letter\"", status)
			}
		}
		st := readTaskState(d, tx, task)
		if st.status != "dead_letter" {
			t.Fatalf("任务状态 %q，应为 \"dead_letter\"", st.status)
		}
		if st.leaseOwner.Valid {
			t.Fatalf("lease_owner 应为空，却是 %s", st.leaseOwner.String())
		}
		if st.fencingToken <= token {
			t.Fatalf("fencing_token = %d，应大于 %d", st.fencingToken, token)
		}
		if have := rowInt(t, getWorker(d, tx, wid), "running_tasks"); have != 0 {
			t.Fatalf("工位 running_tasks = %d，应为 0", have)
		}
		_, err := Renew(d.ctx, tx, fencedAt(task, wid, token))
		expectFencing(t, err)
	})
}

// 工位失联 = 基础设施错误：attempts 不动，退避后重入队（ADR-001）。
// 认领与回收要分两个事务：PG 的 now() 是事务开始时间，同一事务里等再久也不会"过期"。
func TestP1LifecycleExpiryRequeuesWithoutCountingAttempt(t *testing.T) {
	d := newDB(t)
	var tid, wid, task string
	d.tx(func(tx pgx.Tx) {
		tid = seedTenant(d, tx)
		wid = seedWorker(d, tx, tid, workerOpts{})
		seedTask(d, tx, tid, taskOpts{})
		task, _ = claimAndStart(d, tx, tid, wid)
	})

	time.Sleep(1500 * time.Millisecond) // TTL=1s

	d.tx(func(tx pgx.Tx) {
		reaped, err := ReapExpired(d.ctx, tx)
		d.must(err)
		if want := []string{task}; !slices.Equal(reapedTasks(reaped), want) {
			t.Fatalf("回收到的任务是 %v，应为 %v", reapedTasks(reaped), want)
		}
		if have := readTaskState(d, tx, task).status; have != "lease_expired" {
			t.Fatalf("任务状态 %q，应为 \"lease_expired\"", have)
		}
		status, err := RequeueAfterExpiry(d.ctx, tx, task)
		d.must(err)
		if status != "queued" {
			t.Fatalf("过期重排的结果是 %q，应为 \"queued\"", status)
		}
		st := readTaskState(d, tx, task)
		if st.attempts != 0 || !st.nextRetryAt.Valid {
			t.Fatalf("attempts = %d（应为 0），next_retry_at 非空 = %v（应为 true）", st.attempts, st.nextRetryAt.Valid)
		}
		expectNoTask(t, mustClaim(d, tx, tid, wid)) // 退避未到
	})
}

func TestP1LifecycleExpiryExhaustsAfterRepeatedInfraFailures(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		seedWorker(d, tx, tid, workerOpts{})
		task := seedTask(d, tx, tid, taskOpts{})
		_, err := tx.Exec(d.ctx,
			"UPDATE tasks SET status = 'lease_expired', infra_failures = 9 WHERE task_id = $1", mustUUID(t, task))
		d.must(err)
		status, err := RequeueAfterExpiry(d.ctx, tx, task)
		d.must(err)
		if status != "dead_letter" {
			t.Fatalf("过期重排的结果是 %q，应为 \"dead_letter\"", status)
		}
	})
}

func TestP1LifecycleExpiryPastDeadlineDeadLetters(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		task := seedTask(d, tx, tid, taskOpts{})
		_, err := tx.Exec(d.ctx,
			"UPDATE tasks SET status = 'lease_expired', deadline_at = now() - interval '1 hour' WHERE task_id = $1",
			mustUUID(t, task))
		d.must(err)
		status, err := RequeueAfterExpiry(d.ctx, tx, task)
		d.must(err)
		if status != "dead_letter" {
			t.Fatalf("过期重排的结果是 %q，应为 \"dead_letter\"", status)
		}
	})
}

// 验收/人审期间由控制面代续租；过了 deadline 的不续，交给 reaper 终结。
func TestP1LifecycleSystemRenewKeepsWaitingTasksAlive(t *testing.T) {
	d := newDB(t)
	var waiting, overdue string
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{maxConcurrent: 2})
		seedTask(d, tx, tid, taskOpts{})
		// 赋值给外层的 waiting：写成 `waiting, t1 := …` 会在闭包里另建一个同名变量，外层的留空
		var t1 int64
		waiting, t1 = claimAndStart(d, tx, tid, wid)
		d.must(EnterWaitingHuman(d.ctx, tx, fencedAt(waiting, wid, t1)))
		seedTask(d, tx, tid, taskOpts{})
		overdue, _ = claimAndStart(d, tx, tid, wid)
		_, err := tx.Exec(d.ctx,
			"UPDATE tasks SET deadline_at = now() - interval '1 second' WHERE task_id = $1", mustUUID(t, overdue))
		d.must(err)
	})

	time.Sleep(1500 * time.Millisecond) // TTL=1s：两条租约都已过期

	d.tx(func(tx pgx.Tx) {
		n, err := SystemRenew(d.ctx, tx)
		d.must(err)
		if n != 1 { // waiting 那条被续；过 deadline 的不续
			t.Fatalf("system_renew 续了 %d 条，应为 1", n)
		}
		reaped, err := ReapExpired(d.ctx, tx)
		d.must(err)
		if want := []string{overdue}; !slices.Equal(reapedTasks(reaped), want) {
			t.Fatalf("回收到的任务是 %v，应为 %v", reapedTasks(reaped), want)
		}
		status, err := RequeueAfterExpiry(d.ctx, tx, overdue)
		d.must(err)
		if status != "dead_letter" {
			t.Fatalf("过期重排的结果是 %q，应为 \"dead_letter\"", status)
		}
		if have := readTaskState(d, tx, waiting).status; have != "waiting_human" {
			t.Fatalf("人审中的任务状态 %q，应为 \"waiting_human\"", have)
		}
	})
}

// completed 只能从 verifying 进入，且只有验收器这条路（工位没有入口）。
func TestP1LifecycleCompleteOnlyFromVerifying(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		seedTask(d, tx, tid, taskOpts{})
		task, token := claimAndStart(d, tx, tid, wid)
		if !readTaskState(d, tx, task).startedAt.Valid {
			t.Fatal("running 中任务的 started_at 应非空")
		}
		err := Complete(d.ctx, tx, fencedAt(task, wid, token))
		expectFencing(t, err)
		d.must(MarkVerifying(d.ctx, tx, fencedAt(task, wid, token), "r/1"))
		d.must(Complete(d.ctx, tx, fencedAt(task, wid, token)))
		st := readTaskState(d, tx, task)
		if st.status != "completed" || !st.finishedAt.Valid {
			t.Fatalf("任务状态 %q（应为 \"completed\"），finished_at 非空 = %v（应为 true）", st.status, st.finishedAt.Valid)
		}
		if have := rowInt(t, getWorker(d, tx, wid), "running_tasks"); have != 0 {
			t.Fatalf("工位 running_tasks = %d，应为 0", have)
		}
	})
}

// 验收不过计入 attempts：两次退避重入队，第三次进死信。
func TestP1LifecycleVerificationFailureCountsAndDeadLettersOnThird(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		task := seedTask(d, tx, tid, taskOpts{})

		// 直接构造 verifying 态（owner = 工位）；返回新 token
		forceVerifying := func() int64 {
			_, err := tx.Exec(d.ctx,
				"UPDATE tasks SET status = 'verifying', lease_owner = $1, "+
					"fencing_token = fencing_token + 1 WHERE task_id = $2",
				mustUUID(t, wid), mustUUID(t, task))
			d.must(err)
			return readTaskState(d, tx, task).fencingToken
		}
		failVerification := func(attemptsBefore int) string {
			status, err := FailVerification(d.ctx, tx, Failure{
				Fenced: fencedAt(task, wid, forceVerifying()),
				Error:  "assertion failed", MaxAttempts: 3, DeadlineAt: nil, Attempts: attemptsBefore,
			})
			d.must(err)
			return status
		}

		// 前两次退避重入队；第三次（attempts 达到 max_attempts）进死信
		for _, attemptsBefore := range []int{0, 1} {
			expectDecided(t, failVerification(attemptsBefore), "queued", domain.DecideAfterFailure(attemptsBefore, false, 3))
			if have := readTaskState(d, tx, task).attempts; have != attemptsBefore+1 {
				t.Fatalf("attempts = %d，应为 %d", have, attemptsBefore+1)
			}
		}
		expectDecided(t, failVerification(2), "dead_letter", domain.DecideAfterFailure(2, false, 3))
	})
}

func TestP1LifecycleReportProgressIsFenced(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		seedTask(d, tx, tid, taskOpts{})
		task, token := claimAndStart(d, tx, tid, wid)
		checkpoint := "cp/1"
		d.must(ReportProgress(d.ctx, tx, fencedAt(task, wid, token),
			map[string]any{"step": 3, "note": "running tests"}, &checkpoint))
		st := readTaskState(d, tx, task)
		if step, _ := st.progressOf(t).Get("step"); step != json.Number("3") {
			t.Fatalf("progress.step = %v，应为 3", step)
		}
		if !st.checkpointRef.Valid || st.checkpointRef.String != "cp/1" {
			t.Fatalf("checkpoint_ref 是 %q（非空 = %v），应为 \"cp/1\"", st.checkpointRef.String, st.checkpointRef.Valid)
		}
		// 强制取消：旧 token 从此失效，带旧 token 的上报被拒
		_, err := Cancel(d.ctx, tx, task, "x", true)
		d.must(err)
		err = ReportProgress(d.ctx, tx, fencedAt(task, wid, token), map[string]any{}, nil)
		expectFencing(t, err)
	})
}
