package lease

// 边界与不变量。

import (
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
)

// Python：TestInvariants::test_no_task_ever_has_two_active_leases
// 随机并发压力后检查：没有任何任务被两个 lease 同时持有。
// tasks 表的 lease_owner 是单值列，结构上不可能「两个主人」；真正要验的是 leases 历史表——同一 task 的所有
// 未释放 lease 至多一条。
func TestInvariantsNoTaskEverHasTwoActiveLeases(t *testing.T) {
	d := newDB(t)
	d, cancel := d.withTimeout(time.Minute)
	defer cancel()

	const workers, tasks = 6, 15
	var tid string
	var wids []string
	d.tx(func(tx pgx.Tx) {
		tid = seedTenant(d, tx)
		for range workers {
			wids = append(wids, seedWorker(d, tx, tid, workerOpts{maxConcurrent: 3}))
		}
		for i := range tasks {
			seedTask(d, tx, tid, taskOpts{priority: i % 4})
		}
	})

	// Python 的 burst：每个工位尝试若干次；领满（WorkerAtCapacity）或队列空就停
	expectGatherOK(t, "认领", gather(workers, func(i int) error {
		for range 5 {
			got, err := d.claimAlone(d.ctx, tid, wids[i])
			if err != nil {
				if isCapacity(err) {
					return nil
				}
				return err
			}
			if got == nil {
				return nil
			}
		}
		return nil
	}))

	var dupes []string
	var active int64
	var overloaded []string
	d.tx(func(tx pgx.Tx) {
		rows, err := tx.Query(d.ctx,
			"SELECT task_id, COUNT(*) AS n FROM leases WHERE released_at IS NULL GROUP BY task_id HAVING COUNT(*) > 1")
		d.must(err)
		for rows.Next() {
			var taskID control.UUID
			var n int64
			d.must(rows.Scan(&taskID, &n))
			dupes = append(dupes, fmt.Sprintf("%s×%d", taskID.String(), n))
		}
		d.must(rows.Err())
		rows.Close()

		// 6 工位 × 上限 3 = 18 容量 > 15 个任务 → 应全部被领走，每个恰好一个主人
		d.must(tx.QueryRow(d.ctx, "SELECT COUNT(*) FROM leases WHERE released_at IS NULL").Scan(&active))

		// 并发下不保证每个工位都抢到（不断言分布均匀），但每个工位都不超上限
		rows, err = tx.Query(d.ctx, "SELECT worker_id FROM workers WHERE running_tasks > max_concurrent_tasks")
		d.must(err)
		for rows.Next() {
			var wid control.UUID
			d.must(rows.Scan(&wid))
			overloaded = append(overloaded, wid.String())
		}
		d.must(rows.Err())
		rows.Close()
	})
	if len(dupes) != 0 {
		t.Fatalf("存在多重持有：%v", dupes)
	}
	if active != tasks {
		t.Fatalf("未释放的 lease 有 %d 条，应为 %d", active, tasks)
	}
	if len(overloaded) != 0 {
		t.Fatalf("有工位超上限：%v", overloaded)
	}
}

// Python：TestInvariants::test_capacity_counter_matches_reality_after_chaos
// 一轮认领/失败/回收混合操作后，每个工位的 running_tasks == 它实际持有的任务数。
func TestInvariantsCapacityCounterMatchesRealityAfterChaos(t *testing.T) {
	d := newDB(t)
	var tid, wid string
	d.tx(func(tx pgx.Tx) {
		tid = seedTenant(d, tx)
		wid = seedWorker(d, tx, tid, workerOpts{maxConcurrent: 4})
		for range 4 {
			seedTask(d, tx, tid, taskOpts{})
		}
	})

	var claimed []*ClaimedTask
	d.tx(func(tx pgx.Tx) {
		for range 4 {
			got := mustClaim(d, tx, tid, wid)
			if got == nil {
				t.Fatal("4 个任务在队列里，认领却得到 None")
			}
			claimed = append(claimed, got)
		}
		// 两个标失败（释放），两个保持 running（持有）
		for _, got := range claimed[:2] {
			d.must(MarkRunning(d.ctx, tx, fencedAt(got.TaskID, wid, got.FencingToken)))
			_, err := MarkFailed(d.ctx, tx, Failure{
				Fenced: fencedAt(got.TaskID, wid, got.FencingToken),
				Error:  "x", IsInfraError: false,
				MaxAttempts: 3, DeadlineAt: nil, Attempts: 0,
			})
			d.must(err)
		}
		for _, got := range claimed[2:] {
			d.must(MarkRunning(d.ctx, tx, fencedAt(got.TaskID, wid, got.FencingToken)))
		}
	})

	var running, held int64
	d.tx(func(tx pgx.Tx) {
		running = rowInt(t, getWorker(d, tx, wid), "running_tasks")
		d.must(tx.QueryRow(d.ctx,
			"SELECT COUNT(*) FROM tasks WHERE lease_owner = $1 "+
				"AND status IN ('claimed','running','verifying','waiting_human')",
			mustUUID(t, wid)).Scan(&held))
	})
	if running != 2 || held != 2 {
		t.Fatalf("running_tasks = %d，实际持有 %d，两者都应为 2", running, held)
	}
}
