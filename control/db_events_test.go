package control

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// execTx：只记下执行过的语句与实参的事务（其余方法这些用例里没人调）。
type execTx struct {
	pgx.Tx
	sqls []string
	args [][]any
}

func (x *execTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	x.sqls = append(x.sqls, sql)
	x.args = append(x.args, args)
	return pgconn.CommandTag{}, nil
}

// 登记通知只是事务里的一条语句：通道名与种类作为参数绑定，通知由数据库在事务提交时送达。
func TestNotifyWakeIsOneParameterisedStatementOnTheTransaction(t *testing.T) {
	tx := &execTx{}
	if err := NotifyWake(context.Background(), tx, WakeTaskVerifying); err != nil {
		t.Fatal(err)
	}
	if len(tx.sqls) != 1 || tx.sqls[0] != "SELECT pg_notify($1, $2)" {
		t.Fatalf("执行的语句 = %q，应为一条 SELECT pg_notify($1, $2)", tx.sqls)
	}
	if len(tx.args) != 1 || len(tx.args[0]) != 2 || tx.args[0][0] != WakeChannel || tx.args[0][1] != "verifying" {
		t.Fatalf("绑定的实参 = %v，应为 [ohpcd_wake verifying]", tx.args)
	}
	if WakeTaskEnqueued != "task" || WakeChannel != "ohpcd_wake" {
		t.Fatalf("通道名 / 种类改了：%q %q——Python 版监听的是同一组名字（db_events.py），两边要一致", WakeChannel, WakeTaskEnqueued)
	}
}

// 监听中断的原因只给粗分类：错误原文里可能带着地址、账号，不进日志。
func TestWakeErrorKindIsAClassWithoutTheAddressOrTheAccount(t *testing.T) {
	parseErr := &pgconn.ParseConfigError{ConnString: "postgresql://u:placeholder@" + "10.9.8.7:5432/x"}
	pgErr := &pgconn.PgError{Code: "28P01", Message: `password authentication failed for user "someone"`}
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, "none"},
		{context.DeadlineExceeded, "timeout"},
		{fmt.Errorf("wait: %w", context.DeadlineExceeded), "timeout"},
		{context.Canceled, "canceled"},
		{parseErr, "bad dsn"},
		{fmt.Errorf("connect: %w", pgErr), "postgres error 28P01"},
		{pgconn.ErrConnClosed, "connection closed"},
		{errors.New("dial tcp 10.9.8.7:5432: connect: connection refused"), "connection failed"},
	} {
		got := wakeErrorKind(c.err)
		if got != c.want {
			t.Errorf("wakeErrorKind(%v) = %q，应为 %q", c.err, got, c.want)
		}
		for _, secret := range []string{"10.9.8.7", "placeholder", "someone", "password authentication"} {
			if strings.Contains(got, secret) {
				t.Errorf("分类 %q 里带出了 %q", got, secret)
			}
		}
	}
}
