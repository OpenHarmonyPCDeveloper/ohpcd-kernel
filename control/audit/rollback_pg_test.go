package audit

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
)

// 事务回滚（场景 7）：Record / CreateAnchor 只追加、不提交；回滚后一点痕迹都不留，
// 回滚释放的 seq 可以被下一条正常复用。

func TestPGRollback_RolledBackAppendLeavesNoHalfEvent(t *testing.T) {
	d := newDB(t)
	task := newChainID()
	var first *Event
	d.tx(func(tx pgx.Tx) {
		var err error
		first, err = RecordTask(d.ctx, tx, task, Entry{Type: TaskCreated, Actor: "a"})
		d.must(err)
	})

	// 第二个事务写入 seq 2：事务内可见，然后回滚
	s := d.beginManual()
	second, err := RecordTask(d.ctx, s.tx, task, Entry{Type: TaskStarted, Actor: "a"})
	d.must(err)
	if h, _ := headOf(d, s.tx, task); second.Seq != 2 || h.lastSeq != 2 {
		t.Fatalf("事务内应当看到 seq 2：事件 %d，链头 %d", second.Seq, h.lastSeq)
	}
	s.rollback()

	d.tx(func(tx pgx.Tx) {
		head, _ := headOf(d, tx, task)
		rows := eventsOf(d, tx, task)
		if head.lastSeq != 1 || head.lastHash != first.EntryHash {
			t.Fatalf("回滚后链头 seq=%d，应停在 seq 1 且指向首条", head.lastSeq)
		}
		if len(rows) != 1 || rows[0].seq != 1 {
			t.Fatalf("回滚后事件 %d 行（seq %v），应只剩 seq 1", len(rows), rowSeqs(rows))
		}
		verifyOK(d, tx, task, 1)
		// 回滚释放的 seq 可以被下一条正常复用
		again, err := RecordTask(d.ctx, tx, task, Entry{Type: TaskProgress, Actor: "a"})
		d.must(err)
		if again.Seq != 2 || again.PrevHash != first.EntryHash {
			t.Fatalf("下一条拿到 seq=%d prev=%.12s，应为 2 且接在首条之后", again.Seq, again.PrevHash)
		}
	})
}

// 首条事件回滚：链行（genesis）也一起消失——不会留下一条「有头没尾」的空链。
func TestPGRollback_RolledBackFirstEventLeavesNoChainRow(t *testing.T) {
	d := newDB(t)
	task := newChainID()
	s := d.beginManual()
	_, err := RecordTask(d.ctx, s.tx, task, Entry{Type: TaskCreated, Actor: "a"})
	d.must(err)
	s.rollback()

	d.tx(func(tx pgx.Tx) {
		if _, ok := headOf(d, tx, task); ok {
			t.Fatal("回滚后不该留下链行")
		}
		if rows := eventsOf(d, tx, task); len(rows) != 0 {
			t.Fatalf("回滚后不该留下事件：%d 行", len(rows))
		}
		fresh, err := RecordTask(d.ctx, tx, task, Entry{Type: TaskCreated, Actor: "a"})
		d.must(err)
		if fresh.Seq != 1 || fresh.PrevHash != genesis() {
			t.Fatalf("重新写入拿到 seq=%d prev=%.12s，应为 1 且是创世哨兵", fresh.Seq, fresh.PrevHash)
		}
		verifyOK(d, tx, task, 1)
	})
}

// control.InTx：fn 返回错误时整体回滚，并把错误原样交回调用方。
func TestPGRollback_InTxRollsBackEverythingOnError(t *testing.T) {
	d := newDB(t)
	task := newChainID()
	boom := errBoom{}
	err := control.InTx(d.ctx, d.pool, func(tx pgx.Tx) error {
		if _, err := RecordTask(d.ctx, tx, task, Entry{Type: TaskCreated, Actor: "a"}); err != nil {
			return err
		}
		if _, err := CreateAnchor(d.ctx, tx, time.Time{}); err != nil {
			return err
		}
		return boom
	})
	if err != boom {
		t.Fatalf("InTx 应原样返回 fn 的错误，得到 %v", err)
	}
	d.tx(func(tx pgx.Tx) {
		if _, ok := headOf(d, tx, task); ok {
			t.Fatal("出错的事务回滚后不该留下链行")
		}
		assertCountsEmpty(d, tx)
	})
}

type errBoom struct{}

func (errBoom) Error() string { return "boom" }

// 同一事务里先后写两条链：回滚时两条一起消失，不会只剩前一条。
func TestPGRollback_TwoEventsInOneTransactionRollBackTogether(t *testing.T) {
	d := newDB(t)
	task, other := newChainID(), newChainID()
	err := control.InTx(d.ctx, d.pool, func(tx pgx.Tx) error {
		if _, err := RecordTask(d.ctx, tx, task, Entry{Type: TaskCreated, Actor: "a"}); err != nil {
			return err
		}
		if _, err := RecordTask(d.ctx, tx, other, Entry{Type: TaskCreated, Actor: "a"}); err != nil {
			return err
		}
		return errBoom{}
	})
	if err == nil {
		t.Fatal("本该因 fn 返回错误而失败")
	}
	d.tx(func(tx pgx.Tx) {
		if _, ok := headOf(d, tx, task); ok {
			t.Fatal("第一条链不该留下")
		}
		if _, ok := headOf(d, tx, other); ok {
			t.Fatal("第二条链不该留下")
		}
	})
}
