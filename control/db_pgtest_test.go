package control_test

// 事务边界在真库上的那一条：回调里 panic 之后，事务已经回滚、连接已经还回连接池。
// 没给 OHPCD_CONTROL_TEST_DB_URL 时跳过（本机门禁）；交叉测试带上 env 文件才跑。
// 用外部测试包（control_test）：连库夹具 pgtest 自己导入了 control，放在包内会成环。
// 这一条必须连库：归还连接是连接池的行为，假的池测不出来（不连库的那部分见 db_test.go）。

import (
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
)

func TestInTxPanickingCallbackReleasesConnectionAndRollsBack(t *testing.T) {
	db := pgtest.Open(t)
	db.Exec("DROP TABLE IF EXISTS auditfix_intx_probe", "CREATE TABLE auditfix_intx_probe (n int)")
	t.Cleanup(func() { db.Exec("DROP TABLE IF EXISTS auditfix_intx_probe") })

	idle := db.Pool.Stat().AcquiredConns()
	var pid uint32
	boom := errors.New("回调里出了事")
	func() {
		defer func() {
			if r := recover(); r != boom {
				t.Fatalf("panic 没有原样继续抛出：拿到 %v", r)
			}
		}()
		_ = control.InTx(db.Ctx, db.Pool, func(tx pgx.Tx) error {
			pid = tx.Conn().PgConn().PID()
			if _, err := tx.Exec(db.Ctx, "INSERT INTO auditfix_intx_probe (n) VALUES (1)"); err != nil {
				return err
			}
			panic(boom)
		})
	}()

	// 连接已经还回连接池：占用数回到开事务之前
	if got := db.Pool.Stat().AcquiredConns(); got != idle {
		t.Errorf("回调 panic 之后连接池仍占用 %d 条连接（开事务之前是 %d）", got, idle)
	}
	// 事务已经回滚：那条连接上没有开着的事务，写进去的行没有落库
	var state string
	err := db.Pool.QueryRow(db.Ctx, "SELECT coalesce(state, '') FROM pg_stat_activity WHERE pid = $1", int(pid)).Scan(&state)
	if err != nil {
		t.Fatalf("读连接 %d 的状态：%v", pid, err)
	}
	if strings.Contains(state, "in transaction") {
		t.Errorf("连接 %d 上的事务还开着（状态 %q）", pid, state)
	}
	var rows int
	if err = db.Pool.QueryRow(db.Ctx, "SELECT count(*) FROM auditfix_intx_probe").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Errorf("没有提交的写入却留在了库里：%d 行", rows)
	}
}
