package lease

// 失败与退避（ADR-001）。
// 处置结果断言字面量（"queued" / "dead_letter"），不引用被测包与 domain 的状态常量；
// 另与 domain.DecideAfterFailure 对同一组入参的判定互核（expectDecided）。

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// runningTask：造一个 running 中的任务，
// 返回 (tenant_id, worker_id, task_id, fencing_token)。
func runningTask(d *testDB) (tid, wid, task string, token int64) {
	d.t.Helper()
	d.tx(func(tx pgx.Tx) {
		tid = seedTenant(d, tx)
		wid = seedWorker(d, tx, tid, workerOpts{})
		task = seedTask(d, tx, tid, taskOpts{})
		token = claimedToken(d.t, mustClaim(d, tx, tid, wid))
		d.must(MarkRunning(d.ctx, tx, fencedAt(task, wid, token)))
	})
	return
}

func TestFailureUserErrorCountsAndRequeuesWithBackoff(t *testing.T) {
	d := newDB(t)
	_, wid, task, token := runningTask(d)
	var status string
	d.tx(func(tx pgx.Tx) {
		var err error
		status, err = MarkFailed(d.ctx, tx, Failure{
			Fenced: fencedAt(task, wid, token),
			Error:  "assertion failed", IsInfraError: false,
			MaxAttempts: 3, DeadlineAt: nil, Attempts: 0,
		})
		d.must(err)
	})
	expectDecided(t, status, "queued", domain.DecideAfterFailure(0, false, 3))
	d.tx(func(tx pgx.Tx) {
		row := getTask(d, tx, task)
		if have := rowInt(t, row, "attempts"); have != 1 {
			t.Fatalf("attempts = %d，应为 1", have)
		}
		if have := rowInt(t, row, "infra_failures"); have != 0 {
			t.Fatalf("infra_failures = %d，应为 0", have)
		}
		nextRetry := taskTime(d, tx, "next_retry_at", task)
		if !nextRetry.Valid || !nextRetry.Time.UTC().After(time.Now().UTC().Add(20*time.Second)) {
			t.Fatalf("next_retry_at 应晚于 20 秒之后：非空 = %v，值 %v", nextRetry.Valid, nextRetry.Time.UTC())
		}
		if !rowNull(t, row, "lease_owner") {
			t.Fatalf("lease_owner 应被清空，却是 %s", rowText(t, row, "lease_owner"))
		}
	})
}

// ADR-001：基础设施错误不消耗 attempts。
func TestFailureInfraErrorDoesNotCount(t *testing.T) {
	d := newDB(t)
	_, wid, task, token := runningTask(d)
	d.tx(func(tx pgx.Tx) {
		_, err := MarkFailed(d.ctx, tx, Failure{
			Fenced: fencedAt(task, wid, token),
			Error:  "gateway 503", IsInfraError: true,
			MaxAttempts: 3, DeadlineAt: nil, Attempts: 2,
		})
		d.must(err)
	})
	d.tx(func(tx pgx.Tx) {
		row := getTask(d, tx, task)
		expectDecided(t, rowText(t, row, "status"), "queued", domain.DecideAfterFailure(2, true, 3))
		if have := rowInt(t, row, "attempts"); have != 2 { // 不变
			t.Fatalf("attempts = %d，应保持 2", have)
		}
		if have := rowInt(t, row, "infra_failures"); have != 1 {
			t.Fatalf("infra_failures = %d，应为 1", have)
		}
	})
}

func TestFailureThirdUserFailureGoesDeadLetter(t *testing.T) {
	d := newDB(t)
	_, wid, task, token := runningTask(d)
	var status string
	d.tx(func(tx pgx.Tx) {
		var err error
		status, err = MarkFailed(d.ctx, tx, Failure{
			Fenced: fencedAt(task, wid, token),
			Error:  "bad", IsInfraError: false,
			MaxAttempts: 3, DeadlineAt: nil, Attempts: 2,
		})
		d.must(err)
	})
	expectDecided(t, status, "dead_letter", domain.DecideAfterFailure(2, false, 3))
}

// ADR-001 的兜底：不计数但超 deadline 要终结。
func TestFailureInfraErrorPastDeadlineStillTerminates(t *testing.T) {
	d := newDB(t)
	_, wid, task, token := runningTask(d)
	deadline := time.Now().UTC().Add(-time.Second)
	var status string
	d.tx(func(tx pgx.Tx) {
		var err error
		status, err = MarkFailed(d.ctx, tx, Failure{
			Fenced: fencedAt(task, wid, token),
			Error:  "gateway 503", IsInfraError: true,
			MaxAttempts: 3, DeadlineAt: &deadline, Attempts: 0,
		})
		d.must(err)
	})
	// 过了 deadline 的兜底：规则本身会说重排，这里只比字面量
	if status != "dead_letter" {
		t.Fatalf("处置结果是 %q，应为 \"dead_letter\"", status)
	}
	d.tx(func(tx pgx.Tx) {
		errText := rowText(t, getTask(d, tx, task), "error")
		if !strings.Contains(errText, "deadline_exceeded") {
			t.Fatalf("error 是 %q，应包含 \"deadline_exceeded\"", errText)
		}
	})
}

func TestFailureFailureInvalidatesTokenAndFreesCapacity(t *testing.T) {
	d := newDB(t)
	_, wid, task, token := runningTask(d)
	d.tx(func(tx pgx.Tx) {
		_, err := MarkFailed(d.ctx, tx, Failure{
			Fenced: fencedAt(task, wid, token),
			Error:  "x", IsInfraError: false,
			MaxAttempts: 3, DeadlineAt: nil, Attempts: 0,
		})
		d.must(err)
		if have := rowInt(t, getWorker(d, tx, wid), "running_tasks"); have != 0 {
			t.Fatalf("工位 running_tasks = %d，应为 0", have)
		}
		if have := rowInt(t, getTask(d, tx, task), "fencing_token"); have != token+1 {
			t.Fatalf("fencing_token = %d，应为 %d", have, token+1)
		}
	})
}

// 退避期间任务不会被领走。
func TestFailureFailedTaskIsNotClaimableUntilBackoffElapses(t *testing.T) {
	d := newDB(t)
	tid, wid, task, token := runningTask(d)
	d.tx(func(tx pgx.Tx) {
		_, err := MarkFailed(d.ctx, tx, Failure{
			Fenced: fencedAt(task, wid, token),
			Error:  "x", IsInfraError: false,
			MaxAttempts: 3, DeadlineAt: nil, Attempts: 0,
		})
		d.must(err)
	})
	d.tx(func(tx pgx.Tx) {
		expectNoTask(t, mustClaim(d, tx, tid, wid))
		// 手动把退避时间拨到过去
		_, err := tx.Exec(d.ctx,
			"UPDATE tasks SET next_retry_at = now() - interval '1 second' WHERE task_id=$1", mustUUID(t, task))
		d.must(err)
		// 下一次认领要在新的会话里：这里出了会话再领
	})
	d.tx(func(tx pgx.Tx) {
		expectClaimed(t, mustClaim(d, tx, tid, wid), task)
	})
}
