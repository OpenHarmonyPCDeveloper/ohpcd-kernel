package audit

import (
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// Merkle 锚（场景 5 / A6）。

func anchorOK(d *testDB, tx pgx.Tx, anchorID string) {
	d.t.Helper()
	res, err := VerifyAnchor(d.ctx, tx, mustUUID(d.t, anchorID))
	d.must(err)
	if res.AnchorID != anchorID || !res.OK || res.Reason != "" {
		d.t.Fatalf("锚 %s 应当通过，得到 %+v", anchorID, res)
	}
}

func anchorBroken(d *testDB, tx pgx.Tx, anchorID, reason string) {
	d.t.Helper()
	res, err := VerifyAnchor(d.ctx, tx, mustUUID(d.t, anchorID))
	d.must(err)
	if res.AnchorID != anchorID || res.OK || !strings.HasPrefix(res.Reason, reason) {
		d.t.Fatalf("锚 %s 应当报 %s 开头的问题，得到 %+v", anchorID, reason, res)
	}
}

// 场景 5：无链时也能打锚：chain_count=0，根 = sha256(b"")，校验通过。
func TestPGAnchor_AnchorOnEmptyDB(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		a, err := CreateAnchor(d.ctx, tx, time.Time{})
		d.must(err)
		if a.ChainCount != 0 || a.MerkleRoot != sha256Hex(nil) {
			t.Fatalf("空库的锚：chain_count=%d root=%s", a.ChainCount, a.MerkleRoot)
		}
		if a.PrevAnchorHash != nil {
			t.Fatalf("首锚不该有 prev：%s", *a.PrevAnchorHash)
		}
		if a.WindowStart != epochISO || a.WindowEnd != a.CreatedAt || !isoRe.MatchString(a.CreatedAt) {
			t.Fatalf("窗口 %s ~ %s（created_at %s）", a.WindowStart, a.WindowEnd, a.CreatedAt)
		}
		anchorOK(d, tx, a.AnchorID)
		if leaves := leavesOf(d, tx, a.AnchorID); len(leaves) != 0 {
			t.Fatalf("空库的锚不该有叶子：%d 片", len(leaves))
		}
		// 锚本身往系统链记了一条 anchor.created——这是库里唯一的链
		page, err := ListEvents(d.ctx, tx, SystemChainID, DefaultEventPageSize, 0)
		d.must(err)
		if page.Total != 1 || len(page.Items) != 1 || page.Items[0].EventType != AnchorCreated {
			t.Fatalf("系统链应有且只有一条 anchor.created：total=%d items=%+v", page.Total, page.Items)
		}
		if got := payloadValue(t, page.Items[0].Payload, "anchor_id"); got != a.AnchorID {
			t.Fatalf("anchor.created 的 anchor_id = %v，应为 %s", got, a.AnchorID)
		}
		if got := refCanonical(t, payloadValue(t, page.Items[0].Payload, "chain_count")); got != "0" {
			t.Fatalf("anchor.created 的 chain_count = %s", got)
		}
	})
}

func TestPGAnchor_AnchorCoversEveryChainTail(t *testing.T) {
	d := newDB(t)
	task, worker := newChainID(), newChainID()
	chains := []string{task, worker, SystemChainID}
	tails := map[string]string{}
	var a *AnchorResult
	var leaves []leafRowRef
	d.tx(func(tx pgx.Tx) {
		recordChain(d, tx, task, "task", 2)
		recordChain(d, tx, worker, "worker", 1)
		recordChain(d, tx, SystemChainID, "system", 1)
		for _, c := range chains {
			h, ok := headOf(d, tx, c)
			if !ok {
				t.Fatalf("链 %s 没有链行", c)
			}
			tails[c] = h.lastHash
		}
		var err error
		a, err = CreateAnchor(d.ctx, tx, time.Time{})
		d.must(err)
		leaves = leavesOf(d, tx, a.AnchorID)
		anchorOK(d, tx, a.AnchorID)
		// 系统链在快照**之后**多了一条 anchor.created，链头前移到 2
		if h, _ := headOf(d, tx, SystemChainID); h.lastSeq != 2 {
			t.Fatalf("系统链链头 seq=%d，应为 2", h.lastSeq)
		}
	})
	if a.ChainCount != 3 {
		t.Fatalf("chain_count = %d，应为 3", a.ChainCount)
	}
	if want := refMerkleRoot([]string{tails[task], tails[worker], tails[SystemChainID]}); a.MerkleRoot != want {
		t.Fatalf("merkle_root = %s，叶子重算是 %s", a.MerkleRoot, want)
	}
	// anchor_hash 按规格书公式独立重算（首锚的 prev 用创世哨兵）
	if want := refAnchorHash(a.MerkleRoot, "", a.CreatedAt); a.AnchorHash != want {
		t.Fatalf("anchor_hash = %s，重算是 %s", a.AnchorHash, want)
	}
	type tail struct {
		hash string
		seq  int64
	}
	want := map[string]tail{
		task: {tails[task], 2}, worker: {tails[worker], 1}, SystemChainID: {tails[SystemChainID], 1},
	}
	got := map[string]tail{}
	for _, l := range leaves {
		got[l.chainID] = tail{l.entry, l.seq}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("叶子 %v，应为 %v", got, want)
	}
}

// 链在锚之后继续长：已打的锚仍然有效（它证明的是「那时的链尾」）。
func TestPGAnchor_AnchorStaysValidAfterChainsGrow(t *testing.T) {
	d := newDB(t)
	task := newChainID()
	var a *AnchorResult
	d.tx(func(tx pgx.Tx) {
		recordChain(d, tx, task, "task", 2)
		var err error
		a, err = CreateAnchor(d.ctx, tx, time.Time{})
		d.must(err)
	})
	d.tx(func(tx pgx.Tx) {
		recordChain(d, tx, task, "task", 3)
		res, err := VerifyChain(d.ctx, tx, task)
		d.must(err)
		if !res.OK || res.Checked != 5 {
			t.Fatalf("链校验 %+v，应为 5 条全过", res)
		}
		anchorOK(d, tx, a.AnchorID)
	})
}

// 场景 5：篡改某链链尾后 verify_anchor 失败。六种手法各一。
//
// chainSees 是链校验对这种手法的表现：yes = 链校验也报错；no = 链校验通过（所以必须有锚）；
// gone = 链被整个删掉（NotFound）。
func TestPGAnchor_TamperedTailFailsAnchor(t *testing.T) {
	cases := []struct {
		name, reason, chainSees string
	}{
		{"只改 payload", "leaf_entry_tampered", "yes"},
		{"entry_hash 与链头一起改", "leaf_hash_mismatch", "yes"},
		{"只改链头哈希", "chain_head_mismatch", "yes"},
		// 截尾 + 拨回链头 = 一条合法的短链：链校验看不出来，只有锚知道它曾更长
		{"截尾并拨回链头", "leaf_missing", "no"},
		{"删掉整条链", "chain_missing", "gone"},
		// 自洽重算同理：整条链都「对」，但重写后的链尾对不上历史锚
		{"自洽重写链尾", "leaf_hash_mismatch", "no"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newDB(t)
			task := newChainID()
			var a *AnchorResult
			var victim eventRow
			d.tx(func(tx pgx.Tx) {
				recordChain(d, tx, task, "task", 3)
				rows := eventsOf(d, tx, task)
				victim = rows[len(rows)-1]
				var err error
				a, err = CreateAnchor(d.ctx, tx, time.Time{})
				d.must(err)
				anchorOK(d, tx, a.AnchorID)
			})

			switch c.name {
			case "只改 payload":
				d.execSQL(`UPDATE audit_events SET payload = '{"pwned": true}' WHERE chain_id = $1 AND seq = 3`, task)
			case "entry_hash 与链头一起改":
				d.tx(func(tx pgx.Tx) {
					_, err := tx.Exec(d.ctx,
						"UPDATE audit_events SET entry_hash = repeat('f', 64) WHERE chain_id = $1 AND seq = 3", task)
					d.must(err)
					_, err = tx.Exec(d.ctx,
						"UPDATE audit_chains SET last_entry_hash = repeat('f', 64) WHERE chain_id = $1", task)
					d.must(err)
				})
			case "只改链头哈希":
				d.execSQL("UPDATE audit_chains SET last_entry_hash = repeat('f', 64) WHERE chain_id = $1", task)
			case "截尾并拨回链头":
				d.tx(func(tx pgx.Tx) {
					_, err := tx.Exec(d.ctx, "DELETE FROM audit_events WHERE chain_id = $1 AND seq = 3", task)
					d.must(err)
					_, err = tx.Exec(d.ctx, "UPDATE audit_chains SET last_seq = 2, last_entry_hash = "+
						"(SELECT entry_hash FROM audit_events WHERE chain_id = $1 AND seq = 2) WHERE chain_id = $1", task)
					d.must(err)
				})
			case "删掉整条链":
				d.tx(func(tx pgx.Tx) {
					_, err := tx.Exec(d.ctx, "DELETE FROM audit_events WHERE chain_id = $1", task)
					d.must(err)
					_, err = tx.Exec(d.ctx, "DELETE FROM audit_chains WHERE chain_id = $1", task)
					d.must(err)
				})
			default: // 自洽重写：摘要、entry_hash、链头全部重算，链校验看不出来
				newPayload := map[string]any{"i": 2, "pwned": true}
				rewritten := eventRow{prev: victim.prev, digest: refPayloadDigest(t, newPayload), actor: victim.actor,
					eventType: victim.eventType, seq: victim.seq, createdAtISO: victim.createdAtISO}
				newHash := refEntryHash(t, &rewritten)
				payloadJSON, err := py.Dumps(newPayload)
				if err != nil {
					t.Fatalf("payload 写不成 JSON：%v", err)
				}
				d.tx(func(tx pgx.Tx) {
					_, err := tx.Exec(d.ctx, "UPDATE audit_events SET payload = CAST($2 AS jsonb), payload_digest = $3, "+
						"entry_hash = $4 WHERE chain_id = $1 AND seq = 3", task, payloadJSON, rewritten.digest, newHash)
					d.must(err)
					_, err = tx.Exec(d.ctx, "UPDATE audit_chains SET last_entry_hash = $2 WHERE chain_id = $1", task, newHash)
					d.must(err)
				})
			}

			d.tx(func(tx pgx.Tx) {
				switch c.chainSees {
				case "gone":
					_, err := VerifyChain(d.ctx, tx, task)
					expectCode(t, err, "not_found", 404)
				case "yes":
					res, err := VerifyChain(d.ctx, tx, task)
					d.must(err)
					if res.OK {
						t.Fatalf("链校验本该也看出这种篡改：%+v", res)
					}
				default:
					n := int64(2)
					if c.name == "自洽重写链尾" {
						n = 3
					}
					verifyOK(d, tx, task, n)
				}
				anchorBroken(d, tx, a.AnchorID, c.reason)
			})
		})
	}
}

// 连续两个锚首尾相接，窗口相接且不重叠。
func TestPGAnchor_AnchorChainLinksAndWindows(t *testing.T) {
	d := newDB(t)
	task := newChainID()
	t1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(10 * time.Minute)
	var a1, a2 *AnchorResult
	var listed *AnchorPage
	type link struct {
		id   string
		prev *string
	}
	var stored []link
	d.tx(func(tx pgx.Tx) {
		recordChain(d, tx, task, "task", 1)
		var err error
		a1, err = CreateAnchor(d.ctx, tx, t1)
		d.must(err)
		a2, err = CreateAnchor(d.ctx, tx, t2)
		d.must(err)
		rows, err := tx.Query(d.ctx, "SELECT anchor_id, prev_anchor_hash FROM audit_anchors ORDER BY anchor_seq")
		d.must(err)
		for rows.Next() {
			var l link
			var id control.UUID
			var prev pgtype.Text
			d.must(rows.Scan(&id, &prev))
			l.id = id.String()
			if prev.Valid {
				s := prev.String
				l.prev = &s
			}
			stored = append(stored, l)
		}
		d.must(rows.Err())
		rows.Close()
		listed, err = ListAnchors(d.ctx, tx, DefaultAnchorPageSize, 0)
		d.must(err)
		anchorOK(d, tx, a1.AnchorID)
		anchorOK(d, tx, a2.AnchorID)
	})
	if listed.Total != 2 || len(listed.Items) != 2 ||
		listed.Items[0].AnchorID != a2.AnchorID || listed.Items[1].AnchorID != a1.AnchorID {
		t.Fatalf("锚列表 total=%d items=%+v，应为最新在前的两个", listed.Total, listed.Items)
	}
	if a1.PrevAnchorHash != nil {
		t.Fatalf("a1.prev = %s，应为空", *a1.PrevAnchorHash)
	}
	if a2.PrevAnchorHash == nil || *a2.PrevAnchorHash != a1.AnchorHash {
		t.Fatalf("连续两个锚的 prev_anchor_hash 没串上：%v", a2.PrevAnchorHash)
	}
	want := []link{{a1.AnchorID, nil}, {a2.AnchorID, &a1.AnchorHash}}
	if len(stored) != 2 || stored[0].id != want[0].id || stored[0].prev != nil ||
		stored[1].id != want[1].id || stored[1].prev == nil || *stored[1].prev != a1.AnchorHash {
		t.Fatalf("库内的锚链 %+v，应为 %+v", stored, want)
	}
	if a2.WindowStart != a1.WindowEnd || a1.WindowEnd != "2026-12-01T10:00:00.000000Z" {
		t.Fatalf("窗口不相接：a1 %s ~ %s，a2 %s ~ %s", a1.WindowStart, a1.WindowEnd, a2.WindowStart, a2.WindowEnd)
	}
	if a2.WindowEnd != "2026-12-01T10:10:00.000000Z" {
		t.Fatalf("a2.window_end = %s", a2.WindowEnd)
	}
	if a2.MerkleRoot == a1.MerkleRoot {
		t.Fatal("系统链在两个锚之间长了（anchor.created），两个锚的根不该相同")
	}
}

// 中间删掉一个锚，下一个锚的 prev 就接不上——锚链在这里断。
func TestPGAnchor_DeletingFirstAnchorBreaksLinkOfSecond(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		a1, err := CreateAnchor(d.ctx, tx, time.Time{})
		d.must(err)
		a2, err := CreateAnchor(d.ctx, tx, time.Time{})
		d.must(err)
		if a2.PrevAnchorHash == nil || *a2.PrevAnchorHash != a1.AnchorHash {
			t.Fatalf("a2.prev = %v，应等于 a1.anchor_hash", a2.PrevAnchorHash)
		}
		_, err = tx.Exec(d.ctx, "DELETE FROM audit_anchor_leaves WHERE anchor_id = $1", mustUUID(t, a1.AnchorID))
		d.must(err)
		_, err = tx.Exec(d.ctx, "DELETE FROM audit_anchors WHERE anchor_id = $1", mustUUID(t, a1.AnchorID))
		d.must(err)
		anchorBroken(d, tx, a2.AnchorID, "prev_anchor_link_mismatch")
	})
}

// 锚行自己被改：五道检查各报各的。
func TestPGAnchor_TamperedAnchorRowItself(t *testing.T) {
	cases := []struct{ name, sql, reason string }{
		{"merkle_root 被改", "UPDATE audit_anchors SET merkle_root = repeat('f', 64) WHERE anchor_id = $1",
			"merkle_root_mismatch"},
		{"anchor_hash 被改", "UPDATE audit_anchors SET anchor_hash = repeat('f', 64) WHERE anchor_id = $1",
			"anchor_hash_mismatch"},
		{"prev_anchor_hash 被改", "UPDATE audit_anchors SET prev_anchor_hash = repeat('f', 64) WHERE anchor_id = $1",
			"anchor_hash_mismatch"},
		{"chain_count 被改", "UPDATE audit_anchors SET chain_count = chain_count + 1 WHERE anchor_id = $1",
			"chain_count_mismatch"},
		{"叶子被删光", "DELETE FROM audit_anchor_leaves WHERE anchor_id = $1", "merkle_root_mismatch"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newDB(t)
			task := newChainID()
			var a *AnchorResult
			d.tx(func(tx pgx.Tx) {
				recordChain(d, tx, task, "task", 2)
				var err error
				a, err = CreateAnchor(d.ctx, tx, time.Time{})
				d.must(err)
			})
			d.execSQL(c.sql, mustUUID(t, a.AnchorID))
			d.tx(func(tx pgx.Tx) { anchorBroken(d, tx, a.AnchorID, c.reason) })
		})
	}
}

// A6：3 个 CreateAnchor 同时到达，仍然严格串成一条链（advisory 锁）。
func TestPGAnchor_ConcurrentAnchorCreationIsSerialized(t *testing.T) {
	d := newDB(t)
	d, cancel := d.withTimeout(time.Minute)
	defer cancel()

	task := newChainID()
	d.tx(func(tx pgx.Tx) { recordChain(d, tx, task, "task", 1) })

	type outcome struct {
		anchor *AnchorResult
		err    error
	}
	done := make(chan outcome, 3)
	for i := 0; i < 3; i++ {
		go func() {
			var a *AnchorResult
			err := control.InTx(d.ctx, d.pool, func(tx pgx.Tx) error {
				var err error
				a, err = CreateAnchor(d.ctx, tx, time.Time{})
				return err
			})
			done <- outcome{a, err}
		}()
	}
	anchors := make([]*AnchorResult, 0, 3)
	for i := 0; i < 3; i++ {
		select {
		case got := <-done:
			d.must(got.err)
			anchors = append(anchors, got.anchor)
		case <-time.After(30 * time.Second):
			t.Fatal("3 个并发锚 30 秒内没有全部完成")
		}
	}

	type row struct {
		id, hash string
		prev     *string
	}
	var rows []row
	var ids []string
	d.tx(func(tx pgx.Tx) {
		res, err := tx.Query(d.ctx,
			"SELECT anchor_id, prev_anchor_hash, anchor_hash FROM audit_anchors ORDER BY anchor_seq")
		d.must(err)
		for res.Next() {
			var r row
			var id control.UUID
			var prev pgtype.Text
			d.must(res.Scan(&id, &prev, &r.hash))
			r.id = id.String()
			if prev.Valid {
				s := prev.String
				r.prev = &s
			}
			rows = append(rows, r)
		}
		d.must(res.Err())
		res.Close()
		// 结果集读完、连接空出来之后才能在同一事务里再发查询（pgx 的连接一次只跑一个语句）
		for _, r := range rows {
			anchorOK(d, tx, r.id)
		}
		verifyOK(d, tx, SystemChainID, 3)
	})
	if len(rows) != 3 || rows[0].prev != nil {
		t.Fatalf("锚行 %+v，应为 3 行且首行的 prev 为空", rows)
	}
	for i := 1; i < len(rows); i++ {
		if rows[i].prev == nil || *rows[i].prev != rows[i-1].hash {
			t.Fatalf("锚链没有串起来：第 %d 个锚的 prev %v，上一个的 hash %s", i, rows[i].prev, rows[i-1].hash)
		}
	}
	for _, a := range anchors {
		ids = append(ids, a.AnchorID)
	}
	if sortedSeqsText(ids) != sortedSeqsText([]string{rows[0].id, rows[1].id, rows[2].id}) {
		t.Fatalf("返回的锚 %v 与库里的 %v 不是同一批", ids, rows)
	}
}

// 文本排序后拼一行（给「集合相等」的比较用）。
func sortedSeqsText(items []string) string {
	sorted := append([]string(nil), items...)
	sort.Strings(sorted)
	return strings.Join(sorted, ",")
}

// CreateAnchor 只拿 advisory 锁、不锁任何链行：打锚期间任务照常写审计
// （它只在最后写 anchor.created 时短暂持有 system 链行锁）。
// 这条测试里一条链都没有——曾经正是 create_anchor 的空叶子分支在这里抛错。
func TestPGAnchor_OpenAnchorTransactionDoesNotBlockTaskRecords(t *testing.T) {
	d := newDB(t)
	task := newChainID()

	holder := d.beginManual()
	a, err := CreateAnchor(d.ctx, holder.tx, time.Time{})
	d.must(err)

	quick, cancelQuick := d.withTimeout(5 * time.Second)
	defer cancelQuick()
	ev, err := quick.recordOne(task, "task", Entry{Type: TaskCreated, Actor: "runner"})
	d.must(err)
	if ev.Seq != 1 {
		t.Fatalf("打锚期间任务写入的 seq = %d，应为 1", ev.Seq)
	}
	holder.commit()

	d.tx(func(tx pgx.Tx) { anchorOK(d, tx, a.AnchorID) })
}
