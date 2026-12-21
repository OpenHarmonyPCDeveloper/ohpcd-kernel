package verifier

// 验收通过时任务已被请求取消，以及每一轮的清单上限的连库用例。
// 两条都是「验收器一轮跑完之后任务落在哪个状态、工位的并发位有没有还回去」——只有真库能回答。
// 没给连接串时整组跳过（pgtest.Open 自己 Skip）。

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
)

// runningTasks：工位此刻占着的并发位。
func runningTasks(d *vDB, tx pgx.Tx, workerID string) int {
	d.t.Helper()
	var n int
	d.must(tx.QueryRow(d.ctx, "SELECT running_tasks FROM workers WHERE worker_id = $1", mustUUID(d.t, workerID)).Scan(&n))
	return n
}

// lastType：任务链上最后一条事件的类型与记它的人。
func lastType(d *vDB, tx pgx.Tx, taskID string) (string, string) {
	d.t.Helper()
	events := eventsOf(d, tx, taskID)
	if len(events) == 0 {
		d.t.Fatalf("任务 %s 的链上没有事件", taskID)
	}
	last := events[len(events)-1]
	return last.EventType, last.Actor
}

// 验收通过时任务已经被请求取消：任务按取消收场，不是完成——取消的原因写进 error，工位的并发位还回去，
// 任务链上记的是 task.cancelled。验收结论本身是通过的，所以统计里仍算在 passed 里。
func TestVerify_PG_APassAfterACancelRequestEndsAsCancelled(t *testing.T) {
	d := newDB(t)
	store := newStore(t)
	var (
		cancelled, completed string
		cancelWorker         string
	)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, 1)
		cancelWorker = wid
		cancelled, _, _ = makeVerifying(d, tx, tid, wid, store, verifyingSpec{summary: goodSummary()})
		// 验收结论还没交付，用户请求了取消
		d.must(execSQL(d, tx, "UPDATE tasks SET cancel_requested_at = now(), cancel_reason = $2 WHERE task_id = $1",
			mustUUID(d.t, cancelled), "用户取消"))

		// 对照：没有被请求取消的任务，验收通过照常完成
		other := seedWorker(d, tx, tid, 1)
		completed, _, _ = makeVerifying(d, tx, tid, other, store, verifyingSpec{summary: goodSummary()})

		stats, err := d.svc.RunOnce(d.ctx, tx, store, pyVerifier, nil)
		d.must(err)
		expectStats(t, "这一轮的统计", stats, 2, 2, 0, 0)

		row := getTask(d, tx, cancelled)
		expectEq(t, "被请求取消的任务的结局", col(t, row, "status"), "dead_letter")
		expectEq(t, "被请求取消的任务的 error", col(t, row, "error"), "用户取消")
		if !isNilValue(col(t, row, "lease_owner")) {
			t.Errorf("按取消终结之后任务应离开工位，租约主人是 %s", showVal(col(t, row, "lease_owner")))
		}
		if typ, actor := lastType(d, tx, cancelled); typ != "task.cancelled" || actor != ActorPrefix+":"+pyVerifier {
			t.Errorf("被请求取消的任务最后一条事件应是验收器记的 task.cancelled，得到 %s（%s）", typ, actor)
		}
		for _, e := range eventsOf(d, tx, cancelled) {
			if e.EventType == "task.completed" {
				t.Error("被请求取消的任务不该记 task.completed")
			}
		}
		chainOK(d, tx, cancelled)

		row = getTask(d, tx, completed)
		expectEq(t, "没有被请求取消的任务的结局", col(t, row, "status"), "completed")
		if typ, _ := lastType(d, tx, completed); typ != "task.completed" {
			t.Errorf("没有被请求取消的任务最后一条事件应是 task.completed，得到 %s", typ)
		}
		chainOK(d, tx, completed)
	})
	d.tx(func(tx pgx.Tx) {
		if got := runningTasks(d, tx, cancelWorker); got != 0 {
			t.Errorf("按取消终结之后工位的并发位应还回去：现在占 %d 个", got)
		}
	})
}

// isNilValue：JSON 的 null（整行取出来之后，空的列就是这个样子）。
func isNilValue(v any) bool { return v == nil }

// 没有取消请求时验收通过照常完成（上面一条的对照组单独成条，失败时一眼看得出是哪一半坏了）。
func TestVerify_PG_APassWithoutACancelRequestCompletes(t *testing.T) {
	d := newDB(t)
	store := newStore(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, 1)
		task, _, _ := makeVerifying(d, tx, tid, wid, store, verifyingSpec{summary: goodSummary()})
		stats, err := d.svc.RunOnce(d.ctx, tx, store, pyVerifier, nil)
		d.must(err)
		expectStats(t, "这一轮的统计", stats, 1, 1, 0, 0)
		expectEq(t, "任务的结局", col(t, getTask(d, tx, task), "status"), "completed")
		if got := runningTasks(d, tx, wid); got != 0 {
			t.Errorf("完成之后工位的并发位应还回去：现在占 %d 个", got)
		}
	})
}

// 每一轮最多处理 BatchLimit 条：多出来的留到下一轮，不会丢。
func TestVerify_PG_EveryRoundHandlesAtMostTheBatchLimit(t *testing.T) {
	d := newDB(t)
	store := newStore(t)
	d.svc.BatchLimit = 2
	var tasks []string
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, 3)
		for i := 0; i < 3; i++ {
			task, _, _ := makeVerifying(d, tx, tid, wid, store, verifyingSpec{summary: goodSummary()})
			tasks = append(tasks, task)
		}
		// 第一轮：只处理上限那么多
		stats, err := d.svc.RunOnce(d.ctx, tx, store, pyVerifier, nil)
		d.must(err)
		if stats.Checked != 2 {
			t.Errorf("上限 2 的第一轮应处理 2 条，统计是 %s", showVal(stats))
		}
		left := 0
		for _, task := range tasks {
			if colText(t, getTask(d, tx, task), "status") == "verifying" {
				left++
			}
		}
		if left != 1 {
			t.Errorf("第一轮之后应剩 1 条还在验收中，剩 %d 条", left)
		}
		// 第二轮：把剩下的处理完
		stats, err = d.svc.RunOnce(d.ctx, tx, store, pyVerifier, nil)
		d.must(err)
		if stats.Checked != 1 {
			t.Errorf("第二轮应处理剩下的 1 条，统计是 %s", showVal(stats))
		}
		for _, task := range tasks {
			if status := colText(t, getTask(d, tx, task), "status"); status != "completed" {
				t.Errorf("两轮之后任务 %s 是 %s，应为 completed", task, status)
			}
		}
	})
}

// 验收器自己出错：任务留在验收中，任务链上多一条带原因键的 verification.failed——控制面的验收时限
// 数的就是这种事件。
func TestVerify_PG_AVerifierErrorIsRecordedWithAReason(t *testing.T) {
	d := newDB(t)
	store := newStore(t)
	d.svc.Evaluate = func(any, []byte, any, any) (*Verdict, error) { return nil, errors.New("boom") }
	var task string
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, 1)
		task, _, _ = makeVerifying(d, tx, tid, wid, store, verifyingSpec{summary: goodSummary()})
		before := len(eventsOf(d, tx, task))

		for round := 1; round <= 2; round++ {
			stats, err := d.svc.RunOnce(d.ctx, tx, store, pyVerifier, nil)
			d.must(err)
			expectStats(t, "这一轮的统计", stats, 1, 0, 0, 1)
		}
		expectEq(t, "出错之后的任务", col(t, getTask(d, tx, task), "status"), "verifying")

		events := eventsOf(d, tx, task)
		if got := len(events) - before; got != 2 {
			t.Fatalf("出错两次应在任务链上记 2 条事件，记了 %d 条", got)
		}
		for _, e := range events[before:] {
			if e.EventType != "verification.failed" {
				t.Errorf("验收器出错应记 verification.failed，记了 %s", e.EventType)
			}
			if e.Payload == nil {
				t.Fatal("事件没有载荷")
			}
			reason, ok := e.Payload.Get("reason")
			if !ok || reason != "error" {
				t.Errorf("验收器出错的事件应带原因键 reason=error，得到 %v", reason)
			}
		}
	})
}
