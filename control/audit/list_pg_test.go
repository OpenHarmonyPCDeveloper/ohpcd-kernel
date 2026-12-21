package audit

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// 事件列表（场景 8）。

func pageSeqs(page *EventPage) []int64 {
	out := make([]int64, len(page.Items))
	for i, e := range page.Items {
		out[i] = e.Seq
	}
	return out
}

// joinSeqs：按原顺序拼成一行（4,5）——不排序，页内顺序正是要验的东西。
func joinSeqs(seqs []int64) string {
	parts := make([]string, len(seqs))
	for i, n := range seqs {
		parts[i] = strconv.FormatInt(n, 10)
	}
	return strings.Join(parts, ",")
}

// 按 seq 升序返回，字段与库里逐项一致；total 是链的事件总数。
func TestPGListEvents_ReturnsAscendingBySeq(t *testing.T) {
	d := newDB(t)
	task := newChainID()
	d.tx(func(tx pgx.Tx) {
		recordChain(d, tx, task, "task", 5)
		page, err := ListEvents(d.ctx, tx, task, DefaultEventPageSize, 0)
		d.must(err)
		rows := eventsOf(d, tx, task)
		if page.Total != 5 || len(page.Items) != 5 || len(rows) != 5 {
			t.Fatalf("total=%d items=%d rows=%d，应为 5", page.Total, len(page.Items), len(rows))
		}
		for i, e := range page.Items {
			r := rows[i]
			if e.ChainID != task || e.Seq != r.seq || e.EventType != r.eventType || e.Actor != r.actor ||
				e.PayloadDigest != r.digest || e.PrevHash != r.prev || e.EntryHash != r.entry ||
				e.CreatedAt != r.createdAtISO {
				t.Fatalf("第 %d 条与库内不一致：\n 列表 %+v\n 库内 seq=%d type=%s actor=%s entry=%.12s iso=%s",
					i, e, r.seq, r.eventType, r.actor, r.entry, r.createdAtISO)
			}
			if got, want := refCanonical(t, e.Payload), refCanonical(t, r.payload); got != want {
				t.Fatalf("第 %d 条 payload 不一致：\n 列表 %s\n 库内 %s", i, got, want)
			}
		}
	})
}

// offset 从最新一端往前翻：每页内部仍按 seq 升序，页与页之间不重不漏。
func TestPGListEvents_PagesWalkBackwardsFromNewest(t *testing.T) {
	d := newDB(t)
	task := newChainID()
	var newest, older, oldest, beyond, everything, zero, missing *EventPage
	d.tx(func(tx pgx.Tx) {
		recordChain(d, tx, task, "task", 5)
		list := func(limit, offset int64) *EventPage {
			page, err := ListEvents(d.ctx, tx, task, limit, offset)
			d.must(err)
			return page
		}
		newest, older, oldest = list(2, 0), list(2, 2), list(2, 4)
		beyond, everything, zero = list(2, 50), list(100, 0), list(0, 0)
		var err error
		missing, err = ListEvents(d.ctx, tx, "no-such-chain", DefaultEventPageSize, 0)
		d.must(err)
	})
	for _, c := range []struct {
		name string
		page *EventPage
		seqs string
	}{
		{"最新一页", newest, "4,5"}, {"再往前一页", older, "2,3"}, {"最早一页", oldest, "1"},
		{"越界的 offset", beyond, ""}, {"整链", everything, "1,2,3,4,5"}, {"limit=0", zero, ""},
	} {
		if got := joinSeqs(pageSeqs(c.page)); got != c.seqs || c.page.Total != 5 {
			t.Errorf("%s：seq [%s] total %d，应为 [%s] total 5", c.name, got, c.page.Total, c.seqs)
		}
	}
	// 链不存在：空页、total=0，不抛错
	if len(missing.Items) != 0 || missing.Total != 0 {
		t.Fatalf("不存在的链 %+v", missing)
	}
}

// 缺省 limit 是 200：205 条的系统链返回最新的 200 条（seq 6..205）。
func TestPGListEvents_DefaultLimitIs200(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		for i := 0; i < 205; i++ {
			_, err := RecordSystem(d.ctx, tx, Entry{Type: RepositorySettingsUpdated, Actor: SystemActor, Payload: map[string]any{"i": i}})
			d.must(err)
		}
		page, err := ListEvents(d.ctx, tx, SystemChainID, DefaultEventPageSize, 0)
		d.must(err)
		verifyOK(d, tx, SystemChainID, 205)
		want := make([]string, 0, 200)
		for n := int64(6); n <= 205; n++ {
			want = append(want, strconv.FormatInt(n, 10))
		}
		seqs := pageSeqs(page)
		if page.Total != 205 || joinSeqs(seqs) != strings.Join(want, ",") {
			var first, last int64
			if len(seqs) > 0 {
				first, last = seqs[0], seqs[len(seqs)-1]
			}
			t.Fatalf("total=%d 返回 %d 条（%d..%d），应为 200 条 seq 6..205", page.Total, len(seqs), first, last)
		}
	})
}

// 锚列表最新在前，分页不重不漏。
func TestPGListEvents_AnchorsPagesNewestFirst(t *testing.T) {
	d := newDB(t)
	var made []*AnchorResult
	var first, second *AnchorPage
	d.tx(func(tx pgx.Tx) {
		for i := 0; i < 3; i++ {
			a, err := CreateAnchor(d.ctx, tx, time.Time{})
			d.must(err)
			made = append(made, a)
		}
		var err error
		first, err = ListAnchors(d.ctx, tx, 2, 0)
		d.must(err)
		second, err = ListAnchors(d.ctx, tx, 2, 2)
		d.must(err)
	})
	if first.Total != 3 || len(first.Items) != 2 ||
		first.Items[0].AnchorID != made[2].AnchorID || first.Items[1].AnchorID != made[1].AnchorID {
		t.Fatalf("第一页 total=%d items=%+v", first.Total, first.Items)
	}
	if second.Total != 3 || len(second.Items) != 1 || second.Items[0].AnchorID != made[0].AnchorID {
		t.Fatalf("第二页 total=%d items=%+v", second.Total, second.Items)
	}
}
