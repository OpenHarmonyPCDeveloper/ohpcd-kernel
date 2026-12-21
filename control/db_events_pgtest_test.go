package control_test

// 跨进程的事件通知在真库上的行为（原实现的库测试的移植）：事务提交之后才送达、
// 回滚了不发；接口进程与验收器用的是同一个监听函数，真的收得到。
// 没给 OHPCD_CONTROL_TEST_DB_URL 时整组跳过（本机 gate）；交叉测试带上 env 文件才跑。
// 「入库任务」「上报结果」这两处真的发了通知在 scheduler / lease 包各自的连库测试里。
// 用外部测试包（control_test）：连库夹具 pgtest 自己导入了 control，放在包内会成环。

import (
	"errors"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
)

func TestNotifyWakeIsDeliveredOnCommitAndNotOnRollback(t *testing.T) {
	db := pgtest.Open(t)
	got, stop := pgtest.ListenWake(t, os.Getenv("OHPCD_CONTROL_TEST_DB_URL"))
	defer stop()

	manual := db.Begin()
	if err := control.NotifyWake(db.Ctx, manual.Tx, control.WakeTaskEnqueued); err != nil {
		t.Fatal(err)
	}
	pgtest.ExpectNoWake(t, got) // 提交之前送达不了
	manual.Commit()
	pgtest.ExpectWake(t, got, control.WakeTaskEnqueued)

	rolled := db.Begin()
	if err := control.NotifyWake(db.Ctx, rolled.Tx, control.WakeTaskVerifying); err != nil {
		t.Fatal(err)
	}
	rolled.Rollback()
	pgtest.ExpectNoWake(t, got) // 回滚了的事务不发

	// InTx 的事务：fn 返回错误就回滚，同样不发
	err := control.InTx(db.Ctx, db.Pool, func(tx pgx.Tx) error {
		if err := control.NotifyWake(db.Ctx, tx, control.WakeTaskVerifying); err != nil {
			return err
		}
		return errors.New("changed my mind")
	})
	if err == nil {
		t.Fatal("InTx 应当把 fn 的错误带出来")
	}
	pgtest.ExpectNoWake(t, got)

	// 通道上别的名字不转交（控制面只发这两个种类，这里只是钉住监听自己会筛）
	db.ExecSQL("SELECT pg_notify($1, $2)", control.WakeChannel, "something-else")
	pgtest.ExpectNoWake(t, got)

	// 正常提交的事务照常送达
	db.Tx(func(tx pgx.Tx) { db.Must(control.NotifyWake(db.Ctx, tx, control.WakeTaskVerifying)) })
	pgtest.ExpectWake(t, got, control.WakeTaskVerifying)
}
