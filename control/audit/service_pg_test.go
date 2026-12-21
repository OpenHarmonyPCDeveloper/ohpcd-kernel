package audit

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// ─────────────────────────────────────────────────────────────
// 表结构
// ─────────────────────────────────────────────────────────────

// 进 hash 的字符串原样入库；「上一个锚」靠 anchor_seq 排序。
func TestPGSchema_HashInputColumnsExist(t *testing.T) {
	d := newDB(t)
	type colKey struct{ table, column string }
	got := map[colKey][2]string{}
	d.tx(func(tx pgx.Tx) {
		rows, err := tx.Query(d.ctx, "SELECT table_name, column_name, data_type, is_identity "+
			"FROM information_schema.columns WHERE table_schema = 'public' "+
			"AND table_name LIKE 'audit_%' AND column_name IN "+
			"('created_at_iso', 'anchor_seq', 'created_at') ORDER BY 1, 2")
		d.must(err)
		defer rows.Close()
		for rows.Next() {
			var table, column, dataType, isIdentity string
			d.must(rows.Scan(&table, &column, &dataType, &isIdentity))
			got[colKey{table, column}] = [2]string{dataType, isIdentity}
		}
		d.must(rows.Err())
	})
	want := map[colKey][2]string{
		{"audit_events", "created_at_iso"}:  {"text", "NO"},
		{"audit_anchors", "created_at_iso"}: {"text", "NO"},
		{"audit_events", "created_at"}:      {"timestamp with time zone", "NO"},
		{"audit_anchors", "anchor_seq"}:     {"bigint", "YES"},
	}
	for key, w := range want {
		if g := got[key]; g != w {
			t.Errorf("%s.%s 是 (%s)，应为 (%s)", key.table, key.column, strings.Join(g[:], ", "), strings.Join(w[:], ", "))
		}
	}
}

func TestPGSchema_ChainKindIsConstrained(t *testing.T) {
	d := newDB(t)
	err := d.execExpectErr("INSERT INTO audit_chains (chain_id, chain_kind, last_entry_hash) " +
		"VALUES ('x', 'bogus', 'h')")
	if !strings.Contains(err.Error(), "violates check constraint") {
		t.Fatalf("链种类的 CHECK 没拦住：%s", err)
	}
}

func TestPGSchema_EventsRequireChainRow(t *testing.T) {
	d := newDB(t)
	err := d.execExpectErr("INSERT INTO audit_events (chain_id, seq, event_type, actor, payload, " +
		"payload_digest, prev_hash, entry_hash, created_at, created_at_iso) " +
		"VALUES ('nope', 1, 'task.created', 'a', '{}', 'd', 'p', 'e', now(), 'x')")
	if !strings.Contains(err.Error(), "violates foreign key constraint") {
		t.Fatalf("事件到链的外键没拦住：%s", err)
	}
}

// ─────────────────────────────────────────────────────────────
// 写入与整链校验（A1 / A2 / A3）
// ─────────────────────────────────────────────────────────────

// 场景 3：链首 prev_hash 是约定的创世哨兵；链行同时诞生；写入时的哈希 == 库内字段重算的哈希。
func TestPGRecord_FirstEventIsGenesis(t *testing.T) {
	d := newDB(t)
	task := newChainID()
	var ev *Event
	d.tx(func(tx pgx.Tx) {
		var err error
		ev, err = RecordTask(d.ctx, tx, task, Entry{Type: TaskCreated, Actor: "alice", Payload: map[string]any{"n": 1}})
		d.must(err)
		if ev.ChainID != task || ev.Seq != 1 {
			t.Fatalf("chain_id / seq：%q %d", ev.ChainID, ev.Seq)
		}
		if ev.PrevHash != genesis() {
			t.Fatalf("链首 prev_hash = %s，应为创世哨兵 %s", ev.PrevHash, genesis())
		}
		if !isoRe.MatchString(ev.CreatedAt) {
			t.Fatalf("created_at %q 不是微秒精度的 UTC ISO 串", ev.CreatedAt)
		}
		head, ok := headOf(d, tx, task)
		if !ok || head.kind != "task" || head.lastSeq != 1 || head.lastHash != ev.EntryHash {
			t.Fatalf("链头：%+v（存在 %v）", head, ok)
		}
	})
	d.tx(func(tx pgx.Tx) {
		rows := eventsOf(d, tx, task)
		if len(rows) != 1 {
			t.Fatalf("事件 %d 行，应为 1 行", len(rows))
		}
		row := rows[0]
		if row.prev != genesis() || row.entry != ev.EntryHash {
			t.Fatalf("库内 prev / entry：%s / %s", row.prev, row.entry)
		}
		// A3：进 hash 的字符串原样入库
		if row.createdAtISO != ev.CreatedAt || row.isoMicro() != ev.CreatedAt {
			t.Fatalf("created_at：%s / %s，进 hash 的是 %s", row.createdAtISO, row.isoMicro(), ev.CreatedAt)
		}
		if got := refCanonical(t, row.payload); got != `{"n":1}` {
			t.Fatalf("库内 payload %s", got)
		}
		// A3：只用库内读回的字段独立重算，逐字节相等
		if refPayloadDigest(t, row.payload) != row.digest || row.digest != ev.PayloadDigest {
			t.Fatalf("payload 摘要对不上")
		}
		if refEntryHash(t, &row) != row.entry {
			t.Fatalf("entry_hash 对不上")
		}
	})
}

func TestPGRecord_ChainLinksEachEventToPrevious(t *testing.T) {
	d := newDB(t)
	task := newChainID()
	var out []*Event
	d.tx(func(tx pgx.Tx) { out = recordChain(d, tx, task, "task", 4) })
	seqs := make([]int64, len(out))
	for i, e := range out {
		seqs[i] = e.Seq
	}
	if len(seqs) != 4 || seqs[0] != 1 || seqs[3] != 4 {
		t.Fatalf("seq 序列 %v，应为 [1 2 3 4]", seqs)
	}
	d.tx(func(tx pgx.Tx) {
		rows := eventsOf(d, tx, task)
		if len(rows) != 4 {
			t.Fatalf("事件 %d 行", len(rows))
		}
		for i := 1; i < len(rows); i++ {
			if rows[i].prev != rows[i-1].entry {
				t.Fatalf("seq %d 的 prev_hash 不是上一条的 entry_hash", rows[i].seq)
			}
		}
		head, _ := headOf(d, tx, task)
		if head.lastSeq != 4 || head.lastHash != rows[3].entry {
			t.Fatalf("链头 seq=%d，应为 4 且指向最后一条", head.lastSeq)
		}
		if !head.updatedAt.Equal(rows[3].createdAt) {
			t.Fatalf("链头 updated_at %s ≠ 链尾事件时间 %s", head.updatedAt, rows[3].createdAt)
		}
	})
}

func TestPGRecord_WorkerAndSystemChains(t *testing.T) {
	d := newDB(t)
	worker := newChainID()
	d.tx(func(tx pgx.Tx) {
		w, err := RecordWorker(d.ctx, tx, worker, Entry{
			Type: WorkerRegistered, Actor: "system", Payload: map[string]any{"hostname": "h1"}})
		d.must(err)
		sysEv, err := RecordSystem(d.ctx, tx, Entry{Type: RepositorySettingsUpdated, Actor: SystemActor, Payload: map[string]any{"task": "t"}})
		d.must(err)
		if w.ChainID != worker {
			t.Fatalf("工位链 chain_id = %q", w.ChainID)
		}
		if h, ok := headOf(d, tx, worker); !ok || h.kind != "worker" {
			t.Fatalf("工位链的链行：%+v（存在 %v）", h, ok)
		}
		if sysEv.ChainID != SystemChainID || sysEv.Actor != "system" {
			t.Fatalf("系统事件 chain_id / actor：%q / %q", sysEv.ChainID, sysEv.Actor)
		}
		if h, ok := headOf(d, tx, SystemChainID); !ok || h.kind != "system" {
			t.Fatalf("系统链的链行：%+v（存在 %v）", h, ok)
		}
		// 三条链各有自己的 seq，互不影响
		if w.Seq != 1 || sysEv.Seq != 1 {
			t.Fatalf("工位链 / 系统链的首条 seq：%d / %d", w.Seq, sysEv.Seq)
		}
	})
}

func TestPGRecord_PayloadDefaultsToEmptyObject(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		ev, err := RecordSystem(d.ctx, tx, Entry{Type: VerificationFailed, Actor: SystemActor})
		d.must(err)
		if got := refCanonical(t, ev.Payload); got != "{}" {
			t.Fatalf("缺省 payload 是 %s", got)
		}
		rows := eventsOf(d, tx, SystemChainID)
		if len(rows) != 1 || refCanonical(t, rows[0].payload) != "{}" {
			t.Fatalf("库内的缺省 payload 不对：%d 行", len(rows))
		}
	})
}

// 传进来的 id 是字符串：它的文本形式原样成为 chain_id。
func TestPGRecord_IDTextBecomesChainID(t *testing.T) {
	d := newDB(t)
	task, worker := newChainID(), newChainID()
	d.tx(func(tx pgx.Tx) {
		a, err := RecordTask(d.ctx, tx, task, Entry{Type: TaskCreated, Actor: "u", Payload: map[string]any{}})
		d.must(err)
		b, err := RecordWorker(d.ctx, tx, worker, Entry{Type: WorkerRegistered, Actor: "u", Payload: map[string]any{}})
		d.must(err)
		if a.ChainID != task || b.ChainID != worker {
			t.Fatalf("chain_id：%q / %q", a.ChainID, b.ChainID)
		}
	})
}

// 注入的时间就是进 hash、也入库的那个时刻（微秒精度）。
func TestPGRecord_InjectedNowIsHashedAndStored(t *testing.T) {
	d := newDB(t)
	at := time.Date(2026, 12, 1, 10, 20, 30, 123456000, time.UTC)
	var ev *Event
	d.tx(func(tx pgx.Tx) {
		var err error
		ev, err = RecordSystem(d.ctx, tx, Entry{Type: RepositorySettingsUpdated, Actor: SystemActor, At: at})
		d.must(err)
		rows := eventsOf(d, tx, SystemChainID)
		if len(rows) != 1 {
			t.Fatalf("事件 %d 行", len(rows))
		}
		if !rows[0].createdAt.Equal(at) || rows[0].createdAtISO != ev.CreatedAt {
			t.Fatalf("库内 created_at %s / %s，应为 %s", rows[0].createdAt, rows[0].createdAtISO, at)
		}
	})
	if ev.CreatedAt != "2026-12-01T10:20:30.123456Z" {
		t.Fatalf("created_at = %s", ev.CreatedAt)
	}
}

// created_at 取应用侧时钟。PG 的 now() 是事务开始时间，同一事务里不会走——
// 所以不能用它，否则一条链里所有事件的时间都一样。
func TestPGRecord_CreatedAtAdvancesInsideOneTransaction(t *testing.T) {
	d := newDB(t)
	var stamps []string
	d.tx(func(tx pgx.Tx) {
		for i := 0; i < 3; i++ {
			ev, err := RecordSystem(d.ctx, tx, Entry{Type: RepositorySettingsUpdated, Actor: SystemActor, Payload: map[string]any{"i": i}})
			d.must(err)
			stamps = append(stamps, ev.CreatedAt)
		}
	})
	sorted := append([]string(nil), stamps...)
	sort.Strings(sorted)
	if len(stamps) != 3 || strings.Join(stamps, ",") != strings.Join(sorted, ",") ||
		stamps[0] == stamps[1] || stamps[1] == stamps[2] || stamps[0] == stamps[2] {
		t.Fatalf("同一事务里三条事件的时间 %v，应当递增且互不相同", stamps)
	}
}

// 场景 1：任务链、工位链、系统链各一条完整链，校验通过。
func TestPGRecord_FullChainVerifies(t *testing.T) {
	for _, kind := range []string{"task", "worker", "system"} {
		t.Run(kind, func(t *testing.T) {
			d := newDB(t)
			chainID := newChainID()
			if kind == "system" {
				chainID = SystemChainID
			}
			d.tx(func(tx pgx.Tx) {
				recordChain(d, tx, chainID, kind, 6)
				got, err := VerifyChain(d.ctx, tx, chainID)
				d.must(err)
				want := &ChainVerifyResult{ChainID: chainID, OK: true, Checked: 6}
				if got.ChainID != want.ChainID || got.OK != want.OK || got.Checked != want.Checked ||
					got.BrokenAtSeq != nil || got.BrokenReason != "" {
					t.Fatalf("得到 %+v，应为 %+v", got, want)
				}
			})
		})
	}
}

// 一条任务从头到尾的真实事件序列 + 工位链 + 系统链，三条链全部校验通过。
func TestPGRecord_LifecycleAcrossThreeChains(t *testing.T) {
	d := newDB(t)
	task, worker := newChainID(), newChainID()
	var results []*ChainVerifyResult
	var types [][]string
	chains := []string{task, worker, SystemChainID}
	d.tx(func(tx pgx.Tx) {
		for _, step := range lifecycle {
			_, err := RecordTask(d.ctx, tx, task, Entry{Type: step.typ, Actor: "runner", Payload: step.payload})
			d.must(err)
		}
		_, err := RecordWorker(d.ctx, tx, worker, Entry{
			Type: WorkerRegistered, Actor: "system", Payload: map[string]any{"os": "linux"}})
		d.must(err)
		_, err = RecordWorker(d.ctx, tx, worker, Entry{
			Type: WorkerRevoked, Actor: "reaper", Payload: map[string]any{"silent_for_sec": 90}})
		d.must(err)
		_, err = RecordSystem(d.ctx, tx, Entry{
			Type: RepositorySettingsUpdated, Actor: SystemActor, Payload: map[string]any{"repo_id": task}})
		d.must(err)
		_, err = RecordSystem(d.ctx, tx, Entry{Type: VerificationPassed, Actor: SystemActor, Payload: map[string]any{"task_id": task}})
		d.must(err)
		for _, c := range chains {
			r, err := VerifyChain(d.ctx, tx, c)
			d.must(err)
			results = append(results, r)
		}
		for _, c := range chains {
			page, err := ListEvents(d.ctx, tx, c, DefaultEventPageSize, 0)
			d.must(err)
			names := make([]string, len(page.Items))
			for i, e := range page.Items {
				names[i] = e.EventType
			}
			types = append(types, names)
		}
	})
	checked := make([]int64, len(results))
	for i, r := range results {
		if !r.OK {
			t.Fatalf("链 %s 没通过：%+v", r.ChainID, r)
		}
		checked[i] = r.Checked
	}
	if checked[0] != 6 || checked[1] != 2 || checked[2] != 2 {
		t.Fatalf("三条链的通过条数 %v，应为 [6 2 2]", checked)
	}
	wantTask := make([]string, len(lifecycle))
	for i, step := range lifecycle {
		wantTask[i] = step.typ
	}
	if strings.Join(types[0], ",") != strings.Join(wantTask, ",") {
		t.Fatalf("任务链的事件序列 %v", types[0])
	}
	if strings.Join(types[1], ",") != "worker.registered,worker.revoked" {
		t.Fatalf("工位链的事件序列 %v", types[1])
	}
}

// A3 的难例：Unicode、转义、浮点、大整数、嵌套——读回后摘要必须一字不差。
// 超出 int64 的大整数用 json.Number 携带（写出来就是整数的字面量）。
func TestPGRecord_TrickyPayloadSurvivesJSONBRoundTrip(t *testing.T) {
	d := newDB(t)
	payload := map[string]any{
		"f":    0.1,
		"g":    1e-7,
		"tiny": 5e-324,
		"big":  json.Number("1000000000000000000000000000000"),
		"neg":  -42,
		"u":    "中文😀é\u2028",
		"esc":  "a\"b\\c\n\t\x01",
		"nested": map[string]any{"k": []any{1.0, true, nil, -0.5, map[string]any{
			"deep": []any{json.Number("10000000000000000000000000000000000000000"), 0.30000000000000004}}}},
		"z":     1.0,
		"empty": map[string]any{},
		"list":  []any{},
		"":      "空键也是合法的键",
	}
	var ev *Event
	var row eventRow
	d.tx(func(tx pgx.Tx) {
		var err error
		ev, err = RecordSystem(d.ctx, tx, Entry{Type: RepositorySettingsUpdated, Actor: SystemActor, Payload: payload})
		d.must(err)
		rows := eventsOf(d, tx, SystemChainID)
		if len(rows) != 1 {
			t.Fatalf("事件 %d 行", len(rows))
		}
		row = rows[0]
		verifyOK(d, tx, SystemChainID, 1)
	})
	if got, want := refCanonical(t, row.payload), refCanonical(t, payload); got != want {
		t.Fatalf("JSONB 往返后 payload 变了：\n 读回 %s\n 写入 %s", got, want)
	}
	if want := refPayloadDigest(t, payload); row.digest != want || ev.PayloadDigest != want {
		t.Fatalf("payload 摘要：写入 %s，库内 %s，重算 %s", ev.PayloadDigest, row.digest, want)
	}
}

// ─────────────────────────────────────────────────────────────
// 入参不合法：任何问题都在碰库之前返回，四张表一行不留
// ─────────────────────────────────────────────────────────────

// expectCode：err 必须是业务错误，code / 状态码相符；返回它供进一步断言。
func expectCode(t *testing.T, err error, code string, status int) *domain.Error {
	t.Helper()
	e, ok := domain.AsError(err)
	if !ok {
		t.Fatalf("应当是业务错误，得到 %T：%v", err, err)
	}
	if e.Code != code || e.Status != status {
		t.Fatalf("code / 状态是 (%s, %d)，应为 (%s, %d)——%s", e.Code, e.Status, code, status, e.Message)
	}
	return e
}

// assertCountsEmpty：四张 audit 表都必须是 0 行。
func assertCountsEmpty(d *testDB, tx pgx.Tx) {
	d.t.Helper()
	for table, n := range tableCounts(d, tx) {
		if n != 0 {
			d.t.Fatalf("没落库的写入却留下了行：%s 有 %d 行", table, n)
		}
	}
}

func TestPGRecordRejects_UnknownEventType(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		_, err := RecordSystem(d.ctx, tx, Entry{Type: "task.creaed", Actor: SystemActor}) // 拼错
		expectCode(t, err, CodeUnknownEventType, 422)
		assertCountsEmpty(d, tx)
	})
}

func TestPGRecordRejects_InvalidChainKindAndActor(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		_, err := Record(d.ctx, tx, "c", "bogus", Entry{Type: TaskCreated, Actor: "a"})
		if e := expectCode(t, err, CodeInvalidChainKind, 422); !strings.Contains(e.Message, "chain_kind") {
			t.Fatalf("文案里应说明是 chain_kind 的问题：%s", e.Message)
		}
		_, err = Record(d.ctx, tx, "c", "task", Entry{Type: TaskCreated, Actor: "  "})
		expectCode(t, err, CodeInvalidActor, 422)
		_, err = Record(d.ctx, tx, "", "task", Entry{Type: TaskCreated, Actor: "a"})
		expectCode(t, err, CodeInvalidChainID, 422)
		// RecordSystem 的 actor 留空同样被拒：留空不是「用缺省」，不默认落到 system 名下
		_, err = RecordSystem(d.ctx, tx, Entry{Type: RepositorySettingsUpdated})
		expectCode(t, err, CodeInvalidActor, 422)
		assertCountsEmpty(d, tx)
	})
}

// 同一个 chain_id 不能既当任务链又当系统链；被拒的调用不动已有的链。
func TestPGRecordRejects_SameChainIDCannotSwitchKind(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		_, err := RecordSystem(d.ctx, tx, Entry{Type: RepositorySettingsUpdated, Actor: SystemActor})
		d.must(err)
		_, err = Record(d.ctx, tx, SystemChainID, "task", Entry{Type: TaskCreated, Actor: "a"})
		expectCode(t, err, CodeChainKindMismatch, 409)
		verifyOK(d, tx, SystemChainID, 1)
	})
}

func TestPGRecordRejects_VerifyUnknownChainIsNotFound(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		_, err := VerifyChain(d.ctx, tx, "no-such-chain")
		expectCode(t, err, "not_found", 404)
	})
}
