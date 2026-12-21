package lease

// I4：reaper 回收 + 旧主失效。
// 认领与回收分两个事务：PG 的 now() 是事务开始时间，同一事务里等再久也不会「过期」。

import (
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Python：TestReaper::test_expired_lease_is_reaped_and_fencing_bumped
// I4：过期租约被回收，fencing_token 递增，lease_owner 清空。
func TestReaperExpiredLeaseIsReapedAndFencingBumped(t *testing.T) {
	d := newDB(t)
	var wid, task string
	var token int64
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid = seedWorker(d, tx, tid, workerOpts{})
		task = seedTask(d, tx, tid, taskOpts{})
		token = claimedToken(t, mustClaim(d, tx, tid, wid))
		d.must(MarkRunning(d.ctx, tx, fencedAt(task, wid, token)))
	})

	time.Sleep(1500 * time.Millisecond) // TTL=1s

	d.tx(func(tx pgx.Tx) {
		reaped, err := ReapExpired(d.ctx, tx)
		d.must(err)
		if want := []string{task}; !slices.Equal(reapedTasks(reaped), want) {
			t.Fatalf("回收到的任务是 %v，应为 %v", reapedTasks(reaped), want)
		}
		row := getTask(d, tx, task)
		if have := rowText(t, row, "status"); have != "lease_expired" {
			t.Fatalf("任务状态 %q，应为 \"lease_expired\"", have)
		}
		if !rowNull(t, row, "lease_owner") {
			t.Fatalf("lease_owner 应被清空，却是 %s", rowText(t, row, "lease_owner"))
		}
		if !rowNull(t, row, "lease_expires_at") {
			t.Fatalf("lease_expires_at 应被清空，却是 %s", rowText(t, row, "lease_expires_at"))
		}
		if have := rowInt(t, row, "fencing_token"); have != token+1 { // 递增→旧主失效
			t.Fatalf("fencing_token = %d，应为 %d", have, token+1)
		}
		if have := rowInt(t, getWorker(d, tx, wid), "running_tasks"); have != 0 { // 容量回补
			t.Fatalf("工位 running_tasks = %d，应为 0", have)
		}
	})
}

// Python：TestReaper::test_renewed_lease_is_not_reaped
// 心跳续租的任务不会被回收。
func TestReaperRenewedLeaseIsNotReaped(t *testing.T) {
	d := newDB(t)
	var wid, task string
	var token int64
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid = seedWorker(d, tx, tid, workerOpts{})
		task = seedTask(d, tx, tid, taskOpts{})
		token = claimedToken(t, mustClaim(d, tx, tid, wid))
		d.must(MarkRunning(d.ctx, tx, fencedAt(task, wid, token)))
	})

	time.Sleep(600 * time.Millisecond)
	d.tx(func(tx pgx.Tx) {
		_, err := Renew(d.ctx, tx, fencedAt(task, wid, token))
		d.must(err)
	})
	time.Sleep(800 * time.Millisecond) // 距首次认领 1.4s > TTL，但中途续过

	d.tx(func(tx pgx.Tx) {
		reaped, err := ReapExpired(d.ctx, tx)
		d.must(err)
		if len(reaped) != 0 {
			t.Fatalf("续过租的任务不该被回收，却回收了 %v", reapedTasks(reaped))
		}
		if have := rowText(t, getTask(d, tx, task), "status"); have != "running" {
			t.Fatalf("任务状态 %q，应为 \"running\"", have)
		}
	})
}

// Python：TestReaper::test_stale_owner_cannot_write_after_reap
// 核心场景：工位被杀→租约过期被回收→旧主恢复后回写被拒。
// 模拟：工位 A 认领→"被杀"（不再心跳）→过期回收→A 带着旧 token 回来写。
func TestReaperStaleOwnerCannotWriteAfterReap(t *testing.T) {
	d := newDB(t)
	var wid, task string
	var token int64
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid = seedWorker(d, tx, tid, workerOpts{})
		task = seedTask(d, tx, tid, taskOpts{})
		token = claimedToken(t, mustClaim(d, tx, tid, wid))
		d.must(MarkRunning(d.ctx, tx, fencedAt(task, wid, token)))
	})

	time.Sleep(1500 * time.Millisecond)

	d.tx(func(tx pgx.Tx) {
		_, err := ReapExpired(d.ctx, tx)
		d.must(err)
	})

	// A "恢复"了，拿着旧 token 试图续租和上报——全部被拒
	d.tx(func(tx pgx.Tx) {
		_, err := Renew(d.ctx, tx, fencedAt(task, wid, token))
		expectFencing(t, err)
	})
	d.tx(func(tx pgx.Tx) {
		err := MarkVerifying(d.ctx, tx, fencedAt(task, wid, token), "r")
		expectFencing(t, err)
	})
}

// Python：TestReaper::test_task_returns_to_queue_and_new_owner_gets_new_token
// 回收→重排→新工位认领：新工位拿到递增后的 token。
func TestReaperTaskReturnsToQueueAndNewOwnerGetsNewToken(t *testing.T) {
	d := newDB(t)
	var tid, wA, wB, task string
	var first int64
	d.tx(func(tx pgx.Tx) {
		tid = seedTenant(d, tx)
		wA = seedWorker(d, tx, tid, workerOpts{})
		wB = seedWorker(d, tx, tid, workerOpts{})
		task = seedTask(d, tx, tid, taskOpts{})
		first = claimedToken(t, mustClaim(d, tx, tid, wA))
	})

	time.Sleep(1500 * time.Millisecond)

	var second *ClaimedTask
	d.tx(func(tx pgx.Tx) {
		_, err := ReapExpired(d.ctx, tx)
		d.must(err)
		// 调度器把 lease_expired 改回 queued（领域层 transition 的 REQUEUE）
		_, err = tx.Exec(d.ctx, "UPDATE tasks SET status='queued' WHERE task_id=$1 AND status='lease_expired'",
			mustUUID(t, task))
		d.must(err)
		second = mustClaim(d, tx, tid, wB)
	})

	if second == nil {
		t.Fatal("新工位应当领到重新入队的任务，得到 None")
	}
	if second.TaskID != task {
		t.Fatalf("新工位领到 %s，应为 %s", second.TaskID, task)
	}
	if second.FencingToken != first+2 { // 回收+1，再认领+1
		t.Fatalf("新工位的 fencing_token = %d，应为 %d", second.FencingToken, first+2)
	}
	d.tx(func(tx pgx.Tx) {
		if have := rowText(t, getTask(d, tx, task), "lease_owner"); have != wB {
			t.Fatalf("lease_owner 是 %s，应为 %s", have, wB)
		}
	})
}

// Python：TestReaper::test_reaper_skips_locked_rows
// reaper 用 SKIP LOCKED——正在被别的交易处理的行不会被它抢锁。
func TestReaperReaperSkipsLockedRows(t *testing.T) {
	d := newDB(t)
	var task string
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		task = seedTask(d, tx, tid, taskOpts{})
		mustClaim(d, tx, tid, wid) // 先认领一次；领到的是哪一个这里不检查
	})

	time.Sleep(1500 * time.Millisecond)

	// 持有一个未提交事务，锁住这行
	locker := d.shared().Begin()
	rows, err := locker.Tx.Query(d.ctx, "SELECT * FROM tasks WHERE task_id=$1 FOR UPDATE", mustUUID(t, task))
	d.must(err)
	for rows.Next() { // FOR UPDATE：取到这一行即持锁
	}
	d.must(rows.Err())
	rows.Close()

	d.tx(func(tx pgx.Tx) {
		reaped, err := ReapExpired(d.ctx, tx)
		d.must(err)
		if len(reaped) != 0 { // 被锁住的行跳过，不阻塞
			t.Fatalf("被锁住的行应当跳过，却回收了 %v", reapedTasks(reaped))
		}
	})
	locker.Rollback() // 上面中途失败时，由 Begin 登记的 Cleanup 回滚

	d.tx(func(tx pgx.Tx) {
		reaped, err := ReapExpired(d.ctx, tx)
		d.must(err)
		if len(reaped) != 1 { // 锁释放后可回收
			t.Fatalf("锁释放后应回收 1 条，得到 %d", len(reaped))
		}
	})
}
