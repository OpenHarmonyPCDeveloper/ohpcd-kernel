package lease

// 并发上限（ADR-003）与并发认领无重复。
// 并发用例里的 goroutine 只把结果 / 错误带回主 goroutine，断言全在 Wait 之后。

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// ─────────────────────────────────────────────────────────────
// 并发上限（ADR-003）
// ─────────────────────────────────────────────────────────────

// Python：TestConcurrencyCap::test_same_worker_cannot_exceed_max_concurrent
// 同一工位并发发起多个认领，最终持有数不得超过 max_concurrent_tasks。
// 这正是 ADR-003 描述的竞态：没有 FOR UPDATE 锁工位行时，两个并发请求都会读到 running_tasks=0 而双双通过。
func TestConcurrencyCapSameWorkerCannotExceedMaxConcurrent(t *testing.T) {
	d := newDB(t)
	d, cancel := d.withTimeout(time.Minute)
	defer cancel()

	const nParallel = 8
	var tid, wid string
	d.tx(func(tx pgx.Tx) {
		tid = seedTenant(d, tx)
		wid = seedWorker(d, tx, tid, workerOpts{maxConcurrent: 2})
		for range nParallel {
			seedTask(d, tx, tid, taskOpts{})
		}
	})

	// Python 的 results：("ok", got is not None) / ("capacity", None) / ("error", repr(e))
	type attempt struct {
		kind    string
		claimed bool
		fault   string
	}
	attempts := make([]attempt, nParallel)
	gather(nParallel, func(i int) error {
		got, err := d.claimAlone(d.ctx, tid, wid)
		switch {
		case err == nil:
			attempts[i] = attempt{kind: "ok", claimed: got != nil}
		case isCapacity(err):
			attempts[i] = attempt{kind: "capacity"}
		default:
			attempts[i] = attempt{kind: "error", fault: faultRepr(err)}
		}
		return nil
	})

	var running, held int64
	d.tx(func(tx pgx.Tx) {
		running = rowInt(t, getWorker(d, tx, wid), "running_tasks")
		d.must(tx.QueryRow(d.ctx, "SELECT COUNT(*) FROM tasks WHERE lease_owner = $1", mustUUID(t, wid)).Scan(&held))
	})
	if running > 2 {
		t.Fatalf("running_tasks=%d 超过上限", running)
	}
	if held > 2 {
		t.Fatalf("实际持有 %d 个任务，超过上限", held)
	}
	if running != held {
		t.Fatalf("计数与实际持有不一致：running_tasks=%d，实际持有 %d", running, held)
	}
	for i, a := range attempts {
		if a.kind == "error" {
			t.Fatalf("第 %d 个并发认领报错：%s", i, a.fault)
		}
	}
}

// Python：TestConcurrencyCap::test_different_workers_do_not_block_each_other
// 不同工位锁不同的 workers 行——互不阻塞，各自都能领到。
func TestConcurrencyCapDifferentWorkersDoNotBlockEachOther(t *testing.T) {
	d := newDB(t)
	d, cancel := d.withTimeout(time.Minute)
	defer cancel()

	var tid string
	var wids []string
	d.tx(func(tx pgx.Tx) {
		tid = seedTenant(d, tx)
		for range 4 {
			wids = append(wids, seedWorker(d, tx, tid, workerOpts{maxConcurrent: 1}))
		}
		for range 4 {
			seedTask(d, tx, tid, taskOpts{})
		}
	})

	gots := make([]*ClaimedTask, len(wids))
	expectGatherOK(t, "认领", gather(len(wids), func(i int) error {
		var err error
		gots[i], err = d.claimAlone(d.ctx, tid, wids[i])
		return err
	}))
	for i, got := range gots {
		if got == nil {
			t.Fatalf("第 %d 个工位没领到任务——不同工位不该互相阻塞", i)
		}
	}
}

// ─────────────────────────────────────────────────────────────
// 并发认领无重复
// ─────────────────────────────────────────────────────────────

// 并发认领下同一任务不会被两个工位同时持有。
func TestNoDuplicateClaimManyWorkersRushSameTaskExactlyOneWins(t *testing.T) {
	d := newDB(t)
	d, cancel := d.withTimeout(time.Minute)
	defer cancel()

	const rushers = 12
	var tid, task string
	var wids []string
	d.tx(func(tx pgx.Tx) {
		tid = seedTenant(d, tx)
		for range rushers {
			wids = append(wids, seedWorker(d, tx, tid, workerOpts{}))
		}
		task = seedTask(d, tx, tid, taskOpts{})
	})

	winners := make([]string, rushers) // 空串 = 没赢
	expectGatherOK(t, "抢领", gather(rushers, func(i int) error {
		got, err := d.claimAlone(d.ctx, tid, wids[i])
		if err != nil {
			return err
		}
		if got != nil && got.TaskID == task {
			winners[i] = wids[i]
		}
		return nil
	}))

	var won []string
	for _, w := range winners {
		if w != "" {
			won = append(won, w)
		}
	}
	if len(won) != 1 {
		t.Fatalf("有 %d 个工位同时持有同一任务：%v", len(won), won)
	}
}

// N 个工位抢 N 个任务——每个任务恰好一个主人，没有重复也没有漏。
func TestNoDuplicateClaimManyWorkersManyTasksNoDuplicates(t *testing.T) {
	d := newDB(t)
	d, cancel := d.withTimeout(time.Minute)
	defer cancel()

	const n = 10
	var tid string
	var wids, taskIDs []string
	d.tx(func(tx pgx.Tx) {
		tid = seedTenant(d, tx)
		for range n {
			wids = append(wids, seedWorker(d, tx, tid, workerOpts{maxConcurrent: n}))
		}
		for range n {
			taskIDs = append(taskIDs, seedTask(d, tx, tid, taskOpts{}))
		}
	})

	// 每次认领各开一个事务（Python 的 drain：领到空为止，最多 N 次）
	taken := make([][]string, n)
	expectGatherOK(t, "领任务", gather(n, func(i int) error {
		for range n {
			got, err := d.claimAlone(d.ctx, tid, wids[i])
			if err != nil {
				return err
			}
			if got == nil {
				return nil
			}
			taken[i] = append(taken[i], got.TaskID)
		}
		return nil
	}))

	var all []string
	takenSet := map[string]bool{}
	for _, ids := range taken {
		for _, id := range ids {
			all = append(all, id)
			takenSet[id] = true
		}
	}
	if len(all) != n {
		t.Fatalf("认领总数 %d != 任务数 %d", len(all), n)
	}
	if len(takenSet) != n {
		t.Fatalf("存在被重复认领的任务：%d 个任务号被认领了 %d 次", len(takenSet), len(all))
	}
	taskSet := map[string]bool{}
	for _, id := range taskIDs {
		taskSet[id] = true
	}
	if !maps.Equal(takenSet, taskSet) {
		var missing, stranger int
		for id := range taskSet {
			if !takenSet[id] {
				missing++
			}
		}
		for id := range takenSet {
			if !taskSet[id] {
				stranger++
			}
		}
		t.Fatalf("被认领的任务集合与入队的任务集合不同：入队却没被领走 %d 个，领走了不在名单里的 %d 个", missing, stranger)
	}
}

// Python：TestNoDuplicateClaim::test_priority_order_respected
// 高优先级先被领走。
func TestNoDuplicateClaimPriorityOrderRespected(t *testing.T) {
	d := newDB(t)
	var order []string
	var high, mid, low string
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		w := seedWorker(d, tx, tid, workerOpts{})
		low = seedTask(d, tx, tid, taskOpts{priority: 1})
		high = seedTask(d, tx, tid, taskOpts{priority: 9})
		mid = seedTask(d, tx, tid, taskOpts{priority: 5})
		for range 3 {
			got := mustClaim(d, tx, tid, w)
			if got != nil {
				order = append(order, got.TaskID)
				// 立刻释放以便领下一个（模拟执行完）
				_, err := tx.Exec(d.ctx,
					"UPDATE tasks SET status='completed', lease_owner=NULL, lease_expires_at=NULL WHERE task_id=$1",
					mustUUID(t, got.TaskID))
				d.must(err)
				_, err = tx.Exec(d.ctx, "UPDATE workers SET running_tasks = running_tasks - 1 WHERE worker_id=$1",
					mustUUID(t, w))
				d.must(err)
			}
		}
	})
	if want := []string{high, mid, low}; !slices.Equal(order, want) {
		t.Fatalf("认领顺序是 %v，应为 %v", order, want)
	}
}
