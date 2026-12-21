package lease

// 工位上报结果时登记一条数据库事件通知（第 14 项：验收器是独立进程，靠它立刻开始验收，不等下一轮扫描）。
// 原实现的库测试里「上报结果」那一段的移植。

import (
	"os"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
)

func TestReportingAResultNotifiesTheVerifierOnceTheTransactionCommits(t *testing.T) {
	d := newDB(t)
	var tid, wid, task string
	d.tx(func(tx pgx.Tx) {
		tid = seedTenant(d, tx)
		wid = seedWorker(d, tx, tid, workerOpts{})
		task = seedTask(d, tx, tid, taskOpts{})
	})
	got, stop := pgtest.ListenWake(t, os.Getenv("OHPCD_CONTROL_TEST_DB_URL"))
	defer stop()

	// 事务还没提交：通知送达不了
	manual := d.shared().Begin()
	claimed := mustClaim(d, manual.Tx, tid, wid)
	expectClaimed(t, claimed, task)
	f := Fenced{TaskID: task, WorkerID: wid, FencingToken: claimed.FencingToken}
	d.must(MarkRunning(d.ctx, manual.Tx, f))
	d.must(MarkVerifying(d.ctx, manual.Tx, f, "r/1"))
	pgtest.ExpectNoWake(t, got)
	manual.Commit()
	pgtest.ExpectWake(t, got, control.WakeTaskVerifying)

	// 状态推进被拒绝（旧令牌）时事务里没有登记通知
	err := MarkVerifying(d.ctx, mustOpenTx(d), Fenced{TaskID: task, WorkerID: wid, FencingToken: 99}, "r/2")
	expectFencing(t, err)
	pgtest.ExpectNoWake(t, got)
}

// mustOpenTx：开一个用完自动回滚的事务（只用来发一条注定被拒绝的写操作）。
func mustOpenTx(d *testDB) pgx.Tx {
	d.t.Helper()
	tx, err := d.pool.Begin(d.ctx)
	d.must(err)
	d.t.Cleanup(func() { _ = tx.Rollback(d.ctx) })
	return tx
}
