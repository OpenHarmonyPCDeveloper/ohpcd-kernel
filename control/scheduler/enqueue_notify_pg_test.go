package scheduler

// 任务入库时登记一条数据库事件通知（第 14 项）：接口进程里等着认领的工位靠它醒来——任务由调度器进程入库
// （并发组排队的运行被放行）或接口进程多实例时，进程内的唤醒信号收不到，这一条是跨进程的。
// 原实现的库测试里「任务入库」那一段的移植。

import (
	"os"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

func TestEnqueueingATaskNotifiesTheInterfaceProcessOnceTheTransactionCommits(t *testing.T) {
	d := newDB(t)
	var tid string
	d.tx(func(tx pgx.Tx) { tid = seedTenant(d, tx) })
	got, stop := pgtest.ListenWake(t, os.Getenv("OHPCD_CONTROL_TEST_DB_URL"))
	defer stop()

	manual := d.shared().Begin()
	_, _, err := d.svc.SubmitEx(d.ctx, manual.Tx, SubmitInput{TenantID: tid, Payload: wishPayload(), CreatedBy: py.Strp("alice")})
	d.must(err)
	pgtest.ExpectNoWake(t, got) // 事务还没提交：通知送达不了，认领的工位也还看不见这一行
	manual.Commit()
	pgtest.ExpectWake(t, got, control.WakeTaskEnqueued)
}
