package control

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

// drainTaskEnqueued：把留着的信号收走，免得上一个用例的叫醒串到这一个里。
func drainTaskEnqueued() {
	for {
		select {
		case <-taskEnqueued:
		default:
			return
		}
	}
}

func TestTaskEnqueuedSignalDoesNotPileUp(t *testing.T) {
	drainTaskEnqueued()
	for i := 0; i < 5; i++ {
		NotifyTaskEnqueued()
	}
	select {
	case <-TaskEnqueued():
	default:
		t.Fatal("叫了 5 回，一个信号都没有")
	}
	select {
	case <-TaskEnqueued():
		t.Fatal("信号叠加了：第二回不应该收得到")
	default:
	}
}

// hookTx：只记提交 / 回滚次数的事务（其余方法这些用例里没人调）。
type hookTx struct {
	pgx.Tx
	commits, rollbacks int
}

func (x *hookTx) Commit(context.Context) error   { x.commits++; return nil }
func (x *hookTx) Rollback(context.Context) error { x.rollbacks++; return nil }

func TestAfterCommitRunsOnlyAfterACommit(t *testing.T) {
	base := &hookTx{}
	tx := &commitTx{Tx: base}
	ran := 0
	AfterCommit(tx, func() { ran++ })
	AfterCommit(tx, func() { ran += 10 })
	if ran != 0 {
		t.Fatalf("还没提交就执行了：%d", ran)
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ran != 11 || base.commits != 1 {
		t.Fatalf("提交后 ran = %d（应为 11），提交次数 %d", ran, base.commits)
	}

	rolled := &commitTx{Tx: &hookTx{}}
	ran = 0
	AfterCommit(rolled, func() { ran++ })
	if err := rolled.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ran != 0 {
		t.Fatalf("回滚了也执行了：%d", ran)
	}
}

func TestAfterCommitOnOtherTransactionsRunsAtOnce(t *testing.T) {
	// 不是 InTx 开的事务（测试里自己开的、保存点）没有提交之后那一档：登记的事立刻做
	ran := 0
	AfterCommit(&hookTx{}, func() { ran++ })
	if ran != 1 {
		t.Fatalf("ran = %d，应为 1", ran)
	}
}
