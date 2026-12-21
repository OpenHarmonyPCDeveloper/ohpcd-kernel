package audit

import (
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// 并发（场景 4 / A5）：并发调用方各自开事务，同一条链的追加在链行的行锁上排队。

// 场景 4：20 个任务 × 5 条事件共 100 个并发事务。每条链 seq 连续 1..5。
func TestPGConcurrency_TwentyTasksFiveEventsEach(t *testing.T) {
	d := newDB(t)
	d, cancel := d.withTimeout(2 * time.Minute)
	defer cancel()

	tasks := make([]string, 20)
	var jobs []recordJob
	for i := range tasks {
		tasks[i] = newChainID()
		for j := 0; j < 5; j++ {
			step := lifecycle[j]
			payload := make(map[string]any, len(step.payload)+1)
			for k, v := range step.payload {
				payload[k] = v
			}
			payload["i"] = j
			jobs = append(jobs, recordJob{
				chainID: tasks[i], kind: "task", entry: Entry{Type: step.typ, Actor: "runner", Payload: payload}})
		}
	}
	if written := d.gather(jobs); len(written) != 100 {
		t.Fatalf("写入 %d 条，应为 100 条", len(written))
	}

	d.tx(func(tx pgx.Tx) {
		for _, task := range tasks {
			rows := eventsOf(d, tx, task)
			if len(rows) != 5 {
				t.Fatalf("链 %s 有 %d 条事件", task, len(rows))
			}
			for i, r := range rows {
				if r.seq != int64(i+1) {
					t.Fatalf("链 %s 的 seq 序列不对：第 %d 行是 seq %d", task, i, r.seq)
				}
			}
			// seq 顺序 == 事件写入的真实先后：prev_hash 必须按 seq 串起来
			for i := 1; i < len(rows); i++ {
				if rows[i].prev != rows[i-1].entry {
					t.Fatalf("链 %s：seq %d 的 prev_hash 不是上一条的 entry_hash", task, rows[i].seq)
				}
			}
			if h, _ := headOf(d, tx, task); h.lastSeq != 5 {
				t.Fatalf("链 %s 的链头 seq=%d", task, h.lastSeq)
			}
			verifyOK(d, tx, task, 5)
		}
		var total int64
		d.must(tx.QueryRow(d.ctx, "SELECT COUNT(*) FROM audit_events").Scan(&total))
		if total != 100 {
			t.Fatalf("事件总数 %d，应为 100", total)
		}
	})
}

func TestPGConcurrency_TwelveWritersOnOneChainGetUniqueSeqs(t *testing.T) {
	d := newDB(t)
	d, cancel := d.withTimeout(time.Minute)
	defer cancel()

	chain := newChainID()
	jobs := make([]recordJob, 12)
	for i := range jobs {
		jobs[i] = recordJob{chainID: chain, kind: "task",
			entry: Entry{Type: TaskCreated, Actor: "runner", Payload: map[string]any{"w": i}}}
	}
	out := d.gather(jobs)
	seqs := make([]int64, len(out))
	for i, e := range out {
		seqs[i] = e.Seq
	}
	if got := sortedSeqs(seqs); got != "1,2,3,4,5,6,7,8,9,10,11,12" {
		t.Fatalf("12 个写者拿到的 seq：%s", got)
	}
	d.tx(func(tx pgx.Tx) {
		rows := eventsOf(d, tx, chain)
		if n := len(rows); n != 12 || sortedSeqs(rowSeqs(rows)) != "1,2,3,4,5,6,7,8,9,10,11,12" {
			t.Fatalf("库内 %d 条，seq %v", n, rowSeqs(rows))
		}
		if rows[0].prev != genesis() {
			t.Fatalf("首条 prev_hash = %s，应为创世哨兵", rows[0].prev)
		}
		verifyOK(d, tx, chain, 12)
	})
}

func rowSeqs(rows []eventRow) []int64 {
	out := make([]int64, len(rows))
	for i, r := range rows {
		out[i] = r.seq
	}
	return out
}

// sortedSeqs：seq 升序排好后拼成一行（1,2,3…），用来和期望值整体比较。
func sortedSeqs(seqs []int64) string {
	sorted := append([]int64(nil), seqs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	parts := make([]string, len(sorted))
	for i, n := range sorted {
		parts[i] = strconv.FormatInt(n, 10)
	}
	return strings.Join(parts, ",")
}

// 链还不存在时 8 个首写同时到达：只能诞生一行链，且只有 seq 1 的 prev 是 genesis。
func TestPGConcurrency_ConcurrentFirstWritersCreateExactlyOneGenesis(t *testing.T) {
	d := newDB(t)
	d, cancel := d.withTimeout(time.Minute)
	defer cancel()

	chain := newChainID()
	jobs := make([]recordJob, 8)
	for i := range jobs {
		jobs[i] = recordJob{chainID: chain, kind: "task",
			entry: Entry{Type: TaskCreated, Actor: "runner", Payload: map[string]any{"w": i}}}
	}
	d.gather(jobs)
	d.tx(func(tx pgx.Tx) {
		var chains int64
		d.must(tx.QueryRow(d.ctx, "SELECT COUNT(*) FROM audit_chains WHERE chain_id = $1", chain).Scan(&chains))
		if chains != 1 {
			t.Fatalf("链行 %d 行，应为 1 行", chains)
		}
		rows := eventsOf(d, tx, chain)
		if len(rows) != 8 {
			t.Fatalf("事件 %d 行，应为 8 行", len(rows))
		}
		for i, r := range rows {
			isGenesis := r.prev == genesis()
			if isGenesis != (i == 0) {
				t.Fatalf("第 %d 条的 prev 是不是 genesis：%v", i, isGenesis)
			}
		}
	})
}

// A5 的精确形态：持锁事务未提交时，同链追加卡住，异链追加立刻完成。
func TestPGConcurrency_SameChainWaitsForLockOtherChainsDoNot(t *testing.T) {
	d := newDB(t)
	x, y := newChainID(), newChainID()
	d.tx(func(tx pgx.Tx) {
		_, err := RecordTask(d.ctx, tx, x, Entry{Type: TaskCreated, Actor: "a"})
		d.must(err)
	})

	// 持锁事务：没提交就结束测试的话 Cleanup 里回滚，不会留下一个打开的事务把后面所有测试的 TRUNCATE 堵死
	holder := d.beginManual()
	_, err := RecordTask(d.ctx, holder.tx, x, Entry{Type: TaskStarted, Actor: "holder"})
	d.must(err)

	quick, cancelQuick := d.withTimeout(5 * time.Second)
	defer cancelQuick()
	other, err := quick.recordOne(y, "task", Entry{
		Type: TaskCreated, Actor: "runner", Payload: map[string]any{"who": "y"}})
	d.must(err)
	if other.Seq != 1 {
		t.Fatalf("异链不该被阻塞：seq = %d", other.Seq)
	}

	type outcome struct {
		ev  *Event
		err error
	}
	waiter := make(chan outcome, 1)
	go func() {
		ev, err := d.recordOne(x, "task", Entry{
			Type: TaskProgress, Actor: "runner", Payload: map[string]any{"who": "x"}})
		waiter <- outcome{ev, err}
	}()
	select {
	case <-waiter:
		t.Fatal("同链追加必须在行锁上等待，却直接完成了")
	case <-time.After(300 * time.Millisecond):
	}

	holder.commit()
	select {
	case got := <-waiter:
		d.must(got.err)
		// a=1（已提交）、holder=2（刚提交）、等待者=3：它读到的必须是提交后的新链头
		if got.ev.Seq != 3 {
			t.Fatalf("持锁者提交后，等待者拿到的 seq = %d，应为 3", got.ev.Seq)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("持锁者提交后，等待者 5 秒内没有完成")
	}

	d.tx(func(tx pgx.Tx) {
		verifyOK(d, tx, x, 3)
		var actors []string
		for _, r := range eventsOf(d, tx, x) {
			actors = append(actors, r.actor)
		}
		if strings.Join(actors, ",") != "a,holder,runner" {
			t.Fatalf("链上的 actor 序列 %v", actors)
		}
	})
}
