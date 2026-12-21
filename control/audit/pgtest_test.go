package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 真 PG 的测试设施——*_pg_test.go 共用。场景与下面六条不变量一一对应：
//
//	A1 seq 从 1 起连续，链首 prev_hash == GENESIS_HASH
//	A2 链头 (last_seq, last_entry_hash) 恒等于最后一条事件
//	A3 写入时的 hash == 用库内读回字段重算的 hash
//	A4 敏感键在触碰数据库之前被拒，事件表 / 链表不留痕
//	A5 同链追加由行锁串行化；不同链互不阻塞
//	A6 同一时刻只有一个 CreateAnchor，锚链串联
//
// 连接池、库名闸门（*_test）、造数与篡改这些通用设施在 internal/control/pgtest（控制面各包共用）；
// 这里只留本包测试用惯的小写名字，和读表 / 独立重算 / 写入三类辅助。
// 每个测试开头 TRUNCATE 全部 audit 表（连带租户 / 任务 / 工位 / 仓库 / 租约）——绝不要指向有数据的库。

const (
	// SECRET：单元测试夹具，不是真实凭证
	neverInChain = "sk-live-NEVER-IN-CHAIN-0123456789"
	epochISO     = "1970-01-01T00:00:00.000000Z"
	// 创世哨兵的域分隔串：测试里自己算一遍，不经过被测包的常量
	genesisDomain = "ohpcd-control/audit/genesis/v1"
)

// auditTables：每个测试开头清空的表。租户 / 任务 / 工位 / 仓库 / 租约一并清掉——链的 chain_id 多数是它们的主键。
var auditTables = []string{
	"audit_anchor_leaves", "audit_events", "audit_anchors", "audit_chains",
	"leases", "tasks", "workers", "repositories", "tenants",
}

var isoRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$`)

// lifecycle：一条任务链的典型生命周期。recordChain 给每条另加 "i"。
var lifecycle = []struct {
	typ     string
	payload map[string]any
}{
	{TaskCreated, map[string]any{"type": "wish.adapt", "tenant": "acme"}},
	{TaskClaimed, map[string]any{"worker_id": "w-1", "fencing_token": 1}},
	{TaskStarted, map[string]any{"isolation": "strong"}},
	{TaskProgress, map[string]any{"step": 2, "note": "编译中"}},
	{TaskResultReported, map[string]any{"result_ref": "artifacts/abc/1"}},
	{TaskCompleted, map[string]any{"money": 0.42, "token_in": 1200, "token_out": 300}},
}

func TestMain(m *testing.M) {
	code := m.Run()
	pgtest.Close()
	os.Exit(code)
}

type testDB struct {
	t    *testing.T
	ctx  context.Context
	pool *pgxpool.Pool
}

// shared：把本包的 testDB 包成 pgtest.DB，调它的通用方法。
func (d *testDB) shared() *pgtest.DB {
	return &pgtest.DB{T: d.t, Ctx: d.ctx, Pool: d.pool}
}

// newDB：取共享连接池（控制面同款配置），清空全部表。
func newDB(t *testing.T) *testDB {
	t.Helper()
	d := pgtest.Open(t)
	db := &testDB{t: t, ctx: d.Ctx, pool: d.Pool}
	d.Reset(auditTables...)
	return db
}

// withTimeout：派生一个带期限的副本——并发用例靠它在死锁时明确失败，而不是挂到测试超时。
func (d *testDB) withTimeout(timeout time.Duration) (*testDB, context.CancelFunc) {
	inner, cancel := d.shared().WithTimeout(timeout)
	return &testDB{t: d.t, ctx: inner.Ctx, pool: inner.Pool}, cancel
}

func (d *testDB) must(err error) {
	d.t.Helper()
	pgtest.Check(d.t, err)
}

func (d *testDB) exec(sqls ...string) {
	d.t.Helper()
	d.shared().Exec(sqls...)
}

// execSQL：独立事务里执行一条带参语句（篡改用）。
func (d *testDB) execSQL(sql string, args ...any) {
	d.t.Helper()
	d.shared().ExecSQL(sql, args...)
}

// execExpectErr：执行一条数据库应当拒绝的语句，返回数据库给的错误。
func (d *testDB) execExpectErr(sql string, args ...any) error {
	d.t.Helper()
	return d.shared().ExecExpectErr(sql, args...)
}

// tx：开一个事务跑 fn，正常结束提交。
func (d *testDB) tx(fn func(tx pgx.Tx)) {
	d.t.Helper()
	d.shared().Tx(fn)
}

// manualTx：由测试自己提交 / 回滚的事务。
type manualTx struct {
	tx    pgx.Tx
	inner *pgtest.ManualTx
}

func (d *testDB) beginManual() *manualTx {
	d.t.Helper()
	m := d.shared().Begin()
	return &manualTx{tx: m.Tx, inner: m}
}

func (m *manualTx) rollback() { m.inner.Rollback() }
func (m *manualTx) commit()   { m.inner.Commit() }

// ─────────────────────────────────────────────────────────────
// 读表辅助（只用来取证，不经过被测包）
// ─────────────────────────────────────────────────────────────

type chainHeadRow struct {
	kind      string
	lastSeq   int64
	lastHash  string
	updatedAt time.Time
}

func headOf(d *testDB, tx pgx.Tx, chainID string) (chainHeadRow, bool) {
	d.t.Helper()
	var h chainHeadRow
	err := tx.QueryRow(d.ctx,
		"SELECT chain_kind, last_seq, last_entry_hash, updated_at FROM audit_chains WHERE chain_id = $1",
		chainID).Scan(&h.kind, &h.lastSeq, &h.lastHash, &h.updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return chainHeadRow{}, false
	}
	d.must(err)
	return h, true
}

type eventRow struct {
	chainID      string
	seq          int64
	eventType    string
	actor        string
	payload      any // JSONB 解码后的对象（*py.OD）
	digest       string
	prev, entry  string
	createdAt    time.Time
	createdAtISO string
}

func (r *eventRow) isoMicro() string {
	return r.createdAt.UTC().Format("2006-01-02T15:04:05.000000") + "Z"
}

func eventsOf(d *testDB, tx pgx.Tx, chainID string) []eventRow {
	d.t.Helper()
	rows, err := tx.Query(d.ctx, "SELECT chain_id, seq, event_type, actor, payload, payload_digest, "+
		"prev_hash, entry_hash, created_at, created_at_iso FROM audit_events WHERE chain_id = $1 ORDER BY seq",
		chainID)
	d.must(err)
	defer rows.Close()
	var out []eventRow
	for rows.Next() {
		var r eventRow
		var payload string
		d.must(rows.Scan(&r.chainID, &r.seq, &r.eventType, &r.actor, &payload, &r.digest,
			&r.prev, &r.entry, &r.createdAt, &r.createdAtISO))
		r.payload = decodePayload(d.t, payload)
		out = append(out, r)
	}
	d.must(rows.Err())
	return out
}

// tableCounts：四张 audit 表各自的行数——证明「被拒 / 回滚的写入一点都没落库」。
func tableCounts(d *testDB, tx pgx.Tx) map[string]int64 {
	d.t.Helper()
	out := map[string]int64{}
	for _, table := range []string{"audit_chains", "audit_events", "audit_anchors", "audit_anchor_leaves"} {
		var n int64
		d.must(tx.QueryRow(d.ctx, "SELECT COUNT(*) FROM "+table).Scan(&n))
		out[table] = n
	}
	return out
}

type leafRowRef struct {
	chainID string
	seq     int64
	entry   string
}

func leavesOf(d *testDB, tx pgx.Tx, anchorID string) []leafRowRef {
	d.t.Helper()
	rows, err := tx.Query(d.ctx,
		"SELECT chain_id, entry_hash, seq FROM audit_anchor_leaves WHERE anchor_id = $1 ORDER BY chain_id",
		pgtest.MustUUID(d.t, anchorID))
	d.must(err)
	defer rows.Close()
	var out []leafRowRef
	for rows.Next() {
		var l leafRowRef
		d.must(rows.Scan(&l.chainID, &l.entry, &l.seq))
		out = append(out, l)
	}
	d.must(rows.Err())
	return out
}

// ─────────────────────────────────────────────────────────────
// 独立重算（只用读回的字段 + sha256 + py.Dumps，不经过 domain / audit 的哈希代码）
// ─────────────────────────────────────────────────────────────

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func genesis() string { return sha256Hex([]byte(genesisDomain)) }

func decodePayload(t *testing.T, text string) any {
	t.Helper()
	v, err := py.DecodeJSONOrdered([]byte(text))
	if err != nil {
		t.Fatalf("JSONB 文本解不开：%v", err)
	}
	return v
}

func newChainID() string { return pgtest.NewIDOrPanic() }

func mustUUID(t *testing.T, s string) control.UUID { return pgtest.MustUUID(t, s) }

// refSorted：把读回的对象转成 map / 切片，让 py.Dumps 走键名排序——等价于 json.dumps(sort_keys=True)。
func refSorted(v any) any {
	switch p := v.(type) {
	case *py.OD:
		if p == nil {
			return nil
		}
		out := make(map[string]any, len(p.Keys))
		for _, k := range p.Keys {
			out[k] = refSorted(p.Vals[k])
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(p))
		for k, item := range p {
			out[k] = refSorted(item)
		}
		return out
	case []any:
		out := make([]any, len(p))
		for i, item := range p {
			out[i] = refSorted(item)
		}
		return out
	}
	return v
}

func refCanonical(t *testing.T, v any) string {
	t.Helper()
	out, err := py.Dumps(refSorted(v))
	if err != nil {
		t.Fatalf("规范 JSON 写不出来：%v", err)
	}
	return out
}

func refPayloadDigest(t *testing.T, v any) string {
	return sha256Hex([]byte(refCanonical(t, v)))
}

// refEntryHash：预映像是 [prev_hash, payload_digest, actor, event_type, seq, created_at_iso] 的紧凑 JSON。
func refEntryHash(t *testing.T, r *eventRow) string {
	t.Helper()
	preimage, err := py.Dumps([]any{r.prev, r.digest, r.actor, r.eventType, r.seq, r.createdAtISO})
	if err != nil {
		t.Fatalf("预映像写不出来：%v", err)
	}
	return sha256Hex([]byte(preimage))
}

// refMerkleRoot：排序、两两拼接、奇数末位自配对；空集是空串的 sha256。
func refMerkleRoot(leaves []string) string {
	if len(leaves) == 0 {
		return sha256Hex(nil)
	}
	level := append([]string(nil), leaves...)
	sort.Strings(level)
	for len(level) > 1 {
		var parents []string
		for i := 0; i < len(level); i += 2 {
			if i+1 < len(level) {
				parents = append(parents, sha256Hex([]byte(level[i]+level[i+1])))
			} else {
				parents = append(parents, sha256Hex([]byte(level[i]+level[i])))
			}
		}
		level = parents
	}
	return level[0]
}

func refAnchorHash(merkleRoot, prevAnchorHash, createdAtISO string) string {
	if prevAnchorHash == "" {
		prevAnchorHash = genesis()
	}
	return sha256Hex([]byte(merkleRoot + prevAnchorHash + createdAtISO))
}

// ─────────────────────────────────────────────────────────────
// 写入辅助
// ─────────────────────────────────────────────────────────────

// recordKind：按链种类分派到便捷函数（系统链的 chain_id 固定，忽略 chainID）。
func recordKind(ctx context.Context, tx pgx.Tx, chainID, kind string, e Entry) (*Event, error) {
	switch kind {
	case "task":
		return RecordTask(ctx, tx, chainID, e)
	case "worker":
		return RecordWorker(ctx, tx, chainID, e)
	case "system":
		return RecordSystem(ctx, tx, e)
	}
	return RecordRun(ctx, tx, chainID, e)
}

// recordChain：往一条链写 n 条事件，actor 都是 "tester"，每条 payload 另加 "i"。
func recordChain(d *testDB, tx pgx.Tx, chainID, kind string, n int) []*Event {
	d.t.Helper()
	var out []*Event
	for i := 0; i < n; i++ {
		step := lifecycle[i%len(lifecycle)]
		payload := make(map[string]any, len(step.payload)+1)
		for k, v := range step.payload {
			payload[k] = v
		}
		payload["i"] = i
		ev, err := recordKind(d.ctx, tx, chainID, kind, Entry{Type: step.typ, Actor: "tester", Payload: payload})
		d.must(err)
		out = append(out, ev)
	}
	return out
}

// recordOne：独立事务里写一条——模拟一个并发的调用方。
func (d *testDB) recordOne(chainID, kind string, e Entry) (*Event, error) {
	var ev *Event
	err := control.InTx(d.ctx, d.pool, func(tx pgx.Tx) error {
		var err error
		ev, err = recordKind(d.ctx, tx, chainID, kind, e)
		return err
	})
	return ev, err
}

type recordJob struct {
	chainID, kind string
	entry         Entry
}

// gather：并发跑一批 recordOne，全部返回后按提交顺序给出结果（asyncio.gather）。任一失败即测试失败。
func (d *testDB) gather(jobs []recordJob) []*Event {
	d.t.Helper()
	out := make([]*Event, len(jobs))
	errs := make([]error, len(jobs))
	var wg sync.WaitGroup
	for i, job := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i], errs[i] = d.recordOne(job.chainID, job.kind, job.entry)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			d.t.Fatalf("第 %d 个并发写入失败：%s", i, pgtest.Redact(err.Error()))
		}
	}
	return out
}

// payloadValue：从 Record 的返回值（map）或 ListEvents 的条目（*py.OD）里取一个键。
func payloadValue(t *testing.T, payload any, key string) any {
	t.Helper()
	switch p := payload.(type) {
	case *py.OD:
		v, ok := p.Get(key)
		if !ok {
			t.Fatalf("payload 里没有键 %q", key)
		}
		return v
	case map[string]any:
		return p[key]
	}
	t.Fatalf("payload 不是对象：%T", payload)
	return nil
}

// verifyOK：整链校验必须通过，且通过条数等于 n。
func verifyOK(d *testDB, tx pgx.Tx, chainID string, n int64) {
	d.t.Helper()
	res, err := VerifyChain(d.ctx, tx, chainID)
	d.must(err)
	if !res.OK || res.Checked != n || res.BrokenAtSeq != nil || res.BrokenReason != "" {
		d.t.Fatalf("链 %s 应当校验通过（%d 条），得到 %+v", chainID, n, res)
	}
}

// verifyBroken：整链校验必须失败在 seq、原因以此开头，且断点之前通过了 checked 条。
func verifyBroken(d *testDB, tx pgx.Tx, chainID string, checked, seq int64, reason string) {
	d.t.Helper()
	res, err := VerifyChain(d.ctx, tx, chainID)
	d.must(err)
	if res.ChainID != chainID || res.OK || res.Checked != checked || res.BrokenAtSeq == nil || *res.BrokenAtSeq != seq ||
		!strings.HasPrefix(res.BrokenReason, reason) {
		d.t.Fatalf("链 %s 应当断在 seq=%d（已通过 %d 条，%s），得到 %+v", chainID, seq, checked, reason, res)
	}
}
