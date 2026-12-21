package control

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
)

// 事务边界不连库的那一部分：回调里 panic 时先回滚、再原样抛出。真连接上的「连接归还」
// 在 db_pgtest_test.go 里（要真库）。

// fakeTx：只记提交 / 回滚次数的事务。别的方法用不到，留给内嵌的空接口（调到就 panic，正好暴露接线错误）。
type fakeTx struct {
	pgx.Tx
	rollbacks int
	commits   int
}

func (f *fakeTx) Rollback(context.Context) error { f.rollbacks++; return nil }
func (f *fakeTx) Commit(context.Context) error   { f.commits++; return nil }

// TestRunTxPanickingCallbackIsRolledBackAndRethrown：回调 panic → 回滚一次、不提交、panic 的值原样往外抛。
func TestRunTxPanickingCallbackIsRolledBackAndRethrown(t *testing.T) {
	tx := &fakeTx{}
	boom := errors.New("回调里出了事")
	var rethrown any
	func() {
		defer func() { rethrown = recover() }()
		_ = runTx(context.Background(), &commitTx{Tx: tx}, func(pgx.Tx) error { panic(boom) })
	}()
	if rethrown != boom {
		t.Fatalf("panic 没有原样继续抛出：拿到 %v", rethrown)
	}
	if tx.rollbacks != 1 || tx.commits != 0 {
		t.Fatalf("回调 panic 之后：回滚 %d 次、提交 %d 次；要 1 次回滚、0 次提交", tx.rollbacks, tx.commits)
	}
}

// TestRunTxPanickingCallbackSkipsAfterCommitHooks：登记的「提交之后再做」在 panic 时不做（事务没有提交）。
func TestRunTxPanickingCallbackSkipsAfterCommitHooks(t *testing.T) {
	tx := &fakeTx{}
	ran := 0
	func() {
		defer func() { _ = recover() }()
		_ = runTx(context.Background(), &commitTx{Tx: tx}, func(opened pgx.Tx) error {
			AfterCommit(opened, func() { ran++ })
			panic("boom")
		})
	}()
	if ran != 0 {
		t.Fatalf("没有提交的事务却执行了提交后的动作 %d 次", ran)
	}
}

// TestRunTxCommitsWhenCallbackReturns：回调正常返回 → 提交一次、不回滚；提交后的动作执行一次。
func TestRunTxCommitsWhenCallbackReturns(t *testing.T) {
	tx := &fakeTx{}
	ran := 0
	err := runTx(context.Background(), &commitTx{Tx: tx}, func(opened pgx.Tx) error {
		AfterCommit(opened, func() { ran++ })
		return nil
	})
	if err != nil || tx.commits != 1 || tx.rollbacks != 0 || ran != 1 {
		t.Fatalf("正常返回：err=%v 提交 %d 次、回滚 %d 次、提交后的动作 %d 次", err, tx.commits, tx.rollbacks, ran)
	}
}

// TestRunTxRollsBackWhenCallbackFails：回调返回错误 → 回滚一次、不提交，错误原样返回。
func TestRunTxRollsBackWhenCallbackFails(t *testing.T) {
	tx := &fakeTx{}
	want := errors.New("业务错误")
	if err := runTx(context.Background(), &commitTx{Tx: tx}, func(pgx.Tx) error { return want }); !errors.Is(err, want) {
		t.Fatalf("错误没有原样返回：%v", err)
	}
	if tx.rollbacks != 1 || tx.commits != 0 {
		t.Fatalf("回调返回错误之后：回滚 %d 次、提交 %d 次", tx.rollbacks, tx.commits)
	}
}
