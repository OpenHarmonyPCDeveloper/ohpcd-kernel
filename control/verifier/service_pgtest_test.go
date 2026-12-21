package verifier

// 真 PG 的验收服务测试。场景七个类：表结构、通过、自报成功不算、三次不过、产物缺失、
// 独立进程形态、隔离。
//
// 跑法：OHPCD_CONTROL_TEST_DB_URL 指向一个**可丢弃**的 *_test 库（迁移已全部应用）。
// 每个测试开头 TRUNCATE 夹具用到的那十张表——绝不要指向有数据的库。
//
// 夹具不能跨包复用（lease / scheduler 包的那几份在它们自己的 _test.go 里），这里照它们的语义重写一份；
// 连接池、库名闸门这些通用设施在 internal/control/pgtest。
//
// 核心不变量：执行侧没有任何写验收结论的入口；completed 只能由 verifier 经 lease 包进入。

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/storage"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// pyVerifier：Python 的 VERIFIER。
const pyVerifier = "v-test"

// verifierTables：Python engine 夹具里的 TRUNCATE，表与顺序原样照抄。
var verifierTables = []string{
	"verifications", "audit_anchor_leaves", "audit_events", "audit_anchors", "audit_chains",
	"leases", "tasks", "workers", "repositories", "tenants",
}

// allRuleNames：Python 的 ALL_RULES = list(rules.CHECK_NAMES)——规则名的固定顺序。这里按字面写内核的四条（预算规则的用例在
// AI 的仓库里），不引用被测包的常量拼顺序：常量的值被改错了，测试要跟着红。
var allRuleNames = []string{"artifact_exists", "format", "test", "assertion"}

func TestMain(m *testing.M) {
	code := m.Run()
	pgtest.Close()
	os.Exit(code)
}

// vDB：一个测试的库，加上被测的 Service。
type vDB struct {
	t    *testing.T
	ctx  context.Context
	pool *pgxpool.Pool
	svc  *Service
}

// shared：把本包的 vDB 包成 pgtest.DB，调它的通用方法。
func (d *vDB) shared() *pgtest.DB {
	return &pgtest.DB{T: d.t, Ctx: d.ctx, Pool: d.pool}
}

// newDB：取共享连接池（控制面同款配置），清空全部表。没给连接串时整组跳过（pgtest.Open 自己 Skip）。
func newDB(t *testing.T) *vDB {
	t.Helper()
	d := pgtest.Open(t)
	db := &vDB{t: t, ctx: d.Ctx, pool: d.Pool, svc: &Service{}}
	d.Reset(verifierTables...)
	return db
}

// forCase：参数化用例各用各的干净库。Python 里每条参数化用例是一个独立的测试函数、各自拿一个 TRUNCATE 过的
// engine；Go 里是同一个测试函数下的子测试，所以每个子测试自己清表。顶层先 newDB：没给连接串时整个测试按预期
// SKIP，而不是「父测试 PASS、子测试全 SKIP」。
func (d *vDB) forCase(t *testing.T) *vDB {
	t.Helper()
	c := &vDB{t: t, ctx: d.ctx, pool: d.pool, svc: &Service{}}
	c.shared().Reset(verifierTables...)
	return c
}

func (d *vDB) must(err error) {
	d.t.Helper()
	pgtest.Check(d.t, err)
}

// newID：一个新的 uuid4 的字符串写法（Python 的 str(uuid.uuid4())）。
func (d *vDB) newID() string { return pgtest.NewID(d.t) }

func mustUUID(t *testing.T, s string) control.UUID { return pgtest.MustUUID(t, s) }

// tx：开一个事务跑 fn，正常结束提交。fn 里看到的未提交数据都在这一个事务里，
// 出了 fn（下一个 tx）就是提交之后的数据。
func (d *vDB) tx(fn func(tx pgx.Tx)) {
	d.t.Helper()
	d.shared().Tx(fn)
}

// newStore：临时目录下的一份产物库（store 夹具）。
func newStore(t *testing.T) *storage.ArtifactStore {
	t.Helper()
	store, err := storage.NewArtifactStore(t.TempDir())
	pgtest.Check(t, err)
	return store
}

// ─────────────────────────────────────────────────────────────
// 造数
// ─────────────────────────────────────────────────────────────

// seedTenant：造一个租户（Python 的 seed_tenant）：名字取 id 的前 8 位。
func seedTenant(d *vDB, tx pgx.Tx) string {
	d.t.Helper()
	id := d.newID()
	_, err := tx.Exec(d.ctx, "INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)",
		mustUUID(d.t, id), "t-"+id[:8])
	d.must(err)
	return id
}

// seedWorker：造一行工位（Python 的 seed_worker）：os 是 linux、主机名 h、版本 test、capabilities 是
// ["shell", "python"]、隔离级别 strong；maxConcurrent 是 Python 的关键字参数 max_concurrent（0 = 缺省 1）。
func seedWorker(d *vDB, tx pgx.Tx, tenantID string, maxConcurrent int) string {
	d.t.Helper()
	if maxConcurrent == 0 {
		maxConcurrent = 1
	}
	id := d.newID()
	capsJSON, err := control.JSONArg([]string{"shell", "python"})
	d.must(err)
	// 每个工位都必须在一个工位组里：放进租户的默认组
	group := pgtest.DefaultGroup(d.t, d.ctx, tx, tenantID)
	_, err = tx.Exec(d.ctx,
		"INSERT INTO workers (worker_id, tenant_id, hostname, os, capabilities, max_concurrent_tasks, version, "+
			"isolation_level, worker_group_id) VALUES ($1, $2, 'h', 'linux', CAST($3 AS jsonb), $4, 'test', 'strong', $5)",
		mustUUID(d.t, id), mustUUID(d.t, tenantID), capsJSON, maxConcurrent, mustUUID(d.t, group))
	d.must(err)
	return id
}

// taskOpts：seedTask 的关键字参数，零值即 Python 的缺省（capabilities=["shell"]、priority=0、isolation=strong）。
type taskOpts struct {
	caps      []string
	priority  int
	isolation string
}

// seedTask：造一条排队中的任务（Python test_lease_pg 的 seed_task）。
func seedTask(d *vDB, tx pgx.Tx, tenantID string, o taskOpts) string {
	d.t.Helper()
	caps := o.caps
	if len(caps) == 0 {
		caps = []string{"shell"}
	}
	isolation := o.isolation
	if isolation == "" {
		isolation = "strong"
	}
	id := d.newID()
	capsJSON, err := control.JSONArg(caps)
	d.must(err)
	_, err = tx.Exec(d.ctx,
		"INSERT INTO tasks (task_id, tenant_id, capabilities_required, payload, isolation_requirement, priority) "+
			"VALUES ($1, $2, CAST($3 AS jsonb), '{}'::jsonb, $4, $5)",
		mustUUID(d.t, id), mustUUID(d.t, tenantID), capsJSON, isolation, o.priority)
	d.must(err)
	return id
}

// fencedAt：工位侧写操作的三样东西（Python 的 task_id=…, worker_id=…, fencing_token=…）。
func fencedAt(task, wid string, token int64) lease.Fenced {
	return lease.Fenced{TaskID: task, WorkerID: wid, FencingToken: token}
}

// mustClaim：真函数 lease.Claim，不该报错（Python 的 got = await lease.claim(...)）；队列空返回 nil。
func mustClaim(d *vDB, tx pgx.Tx, tenantID, workerID string) *lease.ClaimedTask {
	d.t.Helper()
	got, err := lease.Claim(d.ctx, tx, tenantID, workerID)
	d.must(err)
	return got
}

// claimAndStart：Python 的 claim_and_start——认领并推进到 running，返回 (task_id, fencing_token)。
func claimAndStart(d *vDB, tx pgx.Tx, tenantID, workerID string) (string, int64) {
	d.t.Helper()
	got := mustClaim(d, tx, tenantID, workerID)
	if got == nil {
		d.t.Fatal("队列里必须有可领的任务")
	}
	d.must(lease.MarkRunning(d.ctx, tx, fencedAt(got.TaskID, workerID, got.FencingToken)))
	return got.TaskID, got.FencingToken
}

// ─────────────────────────────────────────────────────────────
// 上报值（值模型；写库时经 DumpsJSON 变成 JSON 文本）
// ─────────────────────────────────────────────────────────────

// pgAcceptance：Python 的 ACCEPTANCE 带覆盖段——{**ACCEPTANCE, **overrides}；键值对覆盖某一段。
func pgAcceptance(kv ...any) *py.OD {
	base := od(
		"type", "wish.adapt",
		"assertions", lst(od("path", "packages[0].name", "op", "eq", "value", "numpy")),
		"artifact", od("required", true, "sha256", artifactSHA),
		"tests", od("required", true),
		"budget", od("max_money", 1.0, "max_tokens", i(200000)),
	)
	for j := 0; j < len(kv); j += 2 {
		base.Set(kv[j].(string), kv[j+1])
	}
	return base
}

// payloadWith：Python 的 payload_with——带完整 acceptance 的 payload。
func payloadWith(kv ...any) *py.OD {
	return od("type", "wish.adapt", "acceptance", pgAcceptance(kv...))
}

// reportedPackages：GOOD / LIAR 的 result——packages 里一条包记录。
func reportedPackages(name, version string) *py.OD {
	return od("packages", lst(od("name", name, "version", version)))
}

// goodSummary：Python 的 GOOD——执行侧自报成功，结果与产物一致。
func goodSummary() *py.OD {
	return od("success", true, "tests", od("passed", true, "failed", i(0)), "result", reportedPackages("numpy", "1.26.4"))
}

// liarSummary：Python 的 LIAR——执行侧的谎言：自称 success=True、测试全过，结果字段里装的却是别的包。
func liarSummary() *py.OD {
	return od("success", true, "tests", od("passed", true, "failed", i(0)), "result", reportedPackages("scipy", "1.14.0"))
}

// cloneOD：{**d}——保序复制；返回的副本可以继续 Set 覆盖某个键。
func cloneOD(d *py.OD) *py.OD {
	out := py.NewOD()
	for _, k := range d.Keys {
		v, _ := d.Get(k)
		out.Set(k, v)
	}
	return out
}

// setJSON：Python 的 set_json——直接改 tasks 的 JSON 列，模拟 API 层落库后的样子。cols 是「列名, 值」交替。
func setJSON(d *vDB, tx pgx.Tx, taskID string, cols ...any) {
	d.t.Helper()
	sets := make([]string, 0, len(cols)/2)
	args := []any{}
	for j := 0; j < len(cols); j += 2 {
		text, err := DumpsJSON(cols[j+1])
		d.must(err)
		sets = append(sets, fmt.Sprintf("%s = CAST($%d AS jsonb)", cols[j].(string), len(args)+1))
		args = append(args, text)
	}
	args = append(args, mustUUID(d.t, taskID))
	d.must(execSQL(d, tx, "UPDATE tasks SET "+strings.Join(sets, ", ")+
		" WHERE task_id = $"+fmt.Sprint(len(args)), args...))
}

func execSQL(d *vDB, tx pgx.Tx, sql string, args ...any) error {
	_, err := tx.Exec(d.ctx, sql, args...)
	return err
}

// verifyingSpec：makeVerifying 的关键字参数。零值即 Python 的缺省：产物是 ARTIFACT、开销是 COST、
// 不改任务上的 payload。
type verifyingSpec struct {
	summary        *py.OD // 必给：result_summary
	payload        *py.OD // nil = 不改任务上的 payload
	cost           *py.OD // nil = COST
	artifact       []byte // nil = Python 的缺省 ARTIFACT
	noArtifact     bool   // true = Python 的 artifact=None（没有产物，引用为空）
	declaredSHA256 *string
	resultRef      *string // nil = 用落盘后的引用（没有产物时是空串）
}

// makeVerifying：造一个 verifying 态的任务——认领 → 上报产物 → 上报结果。
//
// noArtifact 且不给 resultRef → 引用为空；显式给 resultRef 则以它为准（产物照常落盘，便于构造
// 「引用指向别的文件」之类的场景）。返回 (task_id, fencing_token, 写进 result_ref 的值)。
func makeVerifying(d *vDB, tx pgx.Tx, tenantID, wid string, store *storage.ArtifactStore, spec verifyingSpec) (string, int64, string) {
	d.t.Helper()
	seedTask(d, tx, tenantID, taskOpts{}) // 先有一个排队中的任务，工位才领得到
	task, token := claimAndStart(d, tx, tenantID, wid)
	if spec.payload != nil {
		setJSON(d, tx, task, "payload", spec.payload)
	}
	blob := spec.artifact
	if blob == nil && !spec.noArtifact {
		blob = artifactBytes
	}
	storedRef := ""
	if blob != nil {
		stored, err := store.Put(task, blob, spec.declaredSHA256)
		d.must(err)
		storedRef = stored.Ref
	}
	ref := storedRef
	if spec.resultRef != nil {
		ref = *spec.resultRef
	}
	cost := spec.cost
	if cost == nil {
		cost = costValue()
	}
	setJSON(d, tx, task, "result_summary", spec.summary, "cost", cost)
	d.must(lease.MarkVerifying(d.ctx, tx, fencedAt(task, wid, token), ref))
	return task, token, ref
}

// ─────────────────────────────────────────────────────────────
// 取证（只调 lease / audit 的真函数或直接读表，不经过被测的服务）
// ─────────────────────────────────────────────────────────────

// rowOf：一整行 → 有序对象。取法是 to_jsonb(整行) 再解成对象：时间列在这里是
// 会话时区的文本，要比时间大小的另按列取。
func rowOf(d *vDB, tx pgx.Tx, sql string, id control.UUID) *py.OD {
	d.t.Helper()
	var raw string
	d.must(tx.QueryRow(d.ctx, sql, id).Scan(&raw))
	v, err := py.DecodeJSONOrdered([]byte(raw))
	if err != nil {
		d.t.Fatalf("整行的 JSON 解不开：%v", err)
	}
	row, ok := v.(*py.OD)
	if !ok {
		d.t.Fatalf("整行不是 JSON 对象：%T", v)
	}
	return row
}

// getTask / getWorker：tasks / workers 的一整行（Python 的 get_task / get_worker）。
func getTask(d *vDB, tx pgx.Tx, taskID string) *py.OD {
	d.t.Helper()
	return rowOf(d, tx, "SELECT to_jsonb(t) FROM tasks t WHERE task_id = $1", mustUUID(d.t, taskID))
}

func getWorker(d *vDB, tx pgx.Tx, workerID string) *py.OD {
	d.t.Helper()
	return rowOf(d, tx, "SELECT to_jsonb(w) FROM workers w WHERE worker_id = $1", mustUUID(d.t, workerID))
}

// verificationsOf：一个任务的全部验收证据（Python 的 verifications_of），按 started_at、verification_id 排序。
func verificationsOf(d *vDB, tx pgx.Tx, taskID string) []*py.OD {
	d.t.Helper()
	rows, err := tx.Query(d.ctx,
		"SELECT to_jsonb(v) FROM verifications v WHERE task_id = $1 ORDER BY started_at, verification_id",
		mustUUID(d.t, taskID))
	d.must(err)
	defer rows.Close()
	out := []*py.OD{}
	for rows.Next() {
		var raw string
		d.must(rows.Scan(&raw))
		v, err := py.DecodeJSONOrdered([]byte(raw))
		if err != nil {
			d.t.Fatalf("验收证据的 JSON 解不开：%v", err)
		}
		out = append(out, v.(*py.OD))
	}
	d.must(rows.Err())
	return out
}

// chainEvent：任务链上的一条事件（Python events_of 读出的四列）。
type chainEvent struct {
	Seq       int64
	EventType string
	Actor     string
	Payload   *py.OD
}

// eventsOf：任务链上的事件（Python 的 events_of），按 seq 升序。直接读表，不经 audit 包。
func eventsOf(d *vDB, tx pgx.Tx, taskID string) []chainEvent {
	d.t.Helper()
	rows, err := tx.Query(d.ctx,
		"SELECT seq, event_type, actor, payload FROM audit_events WHERE chain_id = $1 ORDER BY seq", taskID)
	d.must(err)
	defer rows.Close()
	out := []chainEvent{}
	for rows.Next() {
		var (
			e       chainEvent
			payload string
		)
		d.must(rows.Scan(&e.Seq, &e.EventType, &e.Actor, &payload))
		v, err := py.DecodeJSONOrdered([]byte(payload))
		if err != nil {
			d.t.Fatalf("事件载荷的 JSON 解不开：%v", err)
		}
		e.Payload, _ = v.(*py.OD)
		out = append(out, e)
	}
	d.must(rows.Err())
	return out
}

// eventTypes：Python 的 event_types。
func eventTypes(events []chainEvent) []string {
	out := []string{}
	for _, e := range events {
		out = append(out, e.EventType)
	}
	return out
}

// expireBackoff：把退避时间拨到过去。必须另开事务：PG 的 now() 是事务开始时间。
func expireBackoff(d *vDB, taskID string) {
	d.t.Helper()
	d.tx(func(tx pgx.Tx) {
		d.must(execSQL(d, tx,
			"UPDATE tasks SET next_retry_at = now() - interval '1 second' WHERE task_id = $1", mustUUID(d.t, taskID)))
	})
}

// checkByName：detail.checks 里名字是 name 的那一条（必须恰好一条）。
func checkByName(t *testing.T, detail *py.OD, name string) *py.OD {
	t.Helper()
	var got []*py.OD
	for _, c := range colList(t, detail, "checks") {
		if colText(t, c.(*py.OD), "name") == name {
			got = append(got, c.(*py.OD))
		}
	}
	if len(got) != 1 {
		t.Fatalf("detail 里名字是 %q 的检查有 %d 条，应为 1 条：%s", name, len(got), showVal(detail))
	}
	return got[0]
}

// failedRules：Python 的 failed_rules——没过的规则名，按原顺序。
func failedRules(t *testing.T, detail *py.OD) []string {
	t.Helper()
	out := []string{}
	for _, c := range colList(t, detail, "checks") {
		if !colBool(t, c.(*py.OD), "passed") {
			out = append(out, colText(t, c.(*py.OD), "name"))
		}
	}
	return out
}

// checkNamesOf：detail.checks 里各检查的名字，按原顺序。
func checkNamesOf(t *testing.T, detail *py.OD) []string {
	t.Helper()
	out := []string{}
	for _, c := range colList(t, detail, "checks") {
		out = append(out, colText(t, c.(*py.OD), "name"))
	}
	return out
}

// ─────────────────────────────────────────────────────────────
// 值的形状：JSON 值（pg.DecodeJSONOrdered 解出来的：数字是 json.Number、空值是 nil）
// ─────────────────────────────────────────────────────────────

// col：对象里必须有的一个键（Python 的 d[key]；缺键就是 KeyError）。
func col(t *testing.T, obj *py.OD, key string) any {
	t.Helper()
	if obj == nil {
		t.Fatalf("对象是 None，取不了键 %q", key)
	}
	v, ok := obj.Get(key)
	if !ok {
		t.Fatalf("对象里没有键 %q：%s", key, showVal(obj))
	}
	return v
}

// colText / colBool：值是字符串 / 布尔的键。类型不对直接点名。
func colText(t *testing.T, obj *py.OD, key string) string {
	t.Helper()
	s, ok := col(t, obj, key).(string)
	if !ok {
		t.Fatalf("对象的 %q 不是字符串：%s", key, showVal(col(t, obj, key)))
	}
	return s
}

func colBool(t *testing.T, obj *py.OD, key string) bool {
	t.Helper()
	b, ok := col(t, obj, key).(bool)
	if !ok {
		t.Fatalf("对象的 %q 不是布尔：%s", key, showVal(col(t, obj, key)))
	}
	return b
}

// colDict / colList：值是对象 / 数组的键（Python 的 d[key][…]）。
func colDict(t *testing.T, obj *py.OD, key string) *py.OD {
	t.Helper()
	d, ok := col(t, obj, key).(*py.OD)
	if !ok || d == nil {
		t.Fatalf("对象的 %q 不是对象：%s", key, showVal(col(t, obj, key)))
	}
	return d
}

func colList(t *testing.T, obj *py.OD, key string) []any {
	t.Helper()
	l, ok := col(t, obj, key).([]any)
	if !ok {
		t.Fatalf("对象的 %q 不是数组：%s", key, showVal(col(t, obj, key)))
	}
	return l
}

// asNumber：数字的精确值——json.Number / int / int64 / float64 不分，按数值比（Python 的 0 == 0.0）。
func asNumber(v any) (*big.Rat, bool) {
	switch x := v.(type) {
	case json.Number:
		r, ok := new(big.Rat).SetString(string(x))
		return r, ok
	case int64:
		return new(big.Rat).SetInt64(x), true
	case int:
		return new(big.Rat).SetInt64(int64(x)), true
	case float64:
		r := new(big.Rat).SetFloat64(x)
		return r, r != nil
	}
	return nil, false
}

// jsonEqual：Python 的 `==`（对着 JSON 值比）——None / bool / str 按值比；数字按数值比；对象按键集逐值比
// （不比键序）；数组逐项比。别的 Go 类型一律算不等——要比的值先过 DumpsJSON + DecodeJSONOrdered 变成 JSON 形状。
func jsonEqual(got, want any) bool {
	if gn, ok := asNumber(got); ok {
		wn, ok := asNumber(want)
		return ok && gn.Cmp(wn) == 0
	}
	if want == nil {
		return got == nil
	}
	switch w := want.(type) {
	case bool:
		g, ok := got.(bool)
		return ok && g == w
	case string:
		g, ok := got.(string)
		return ok && g == w
	case *py.OD:
		g, ok := got.(*py.OD)
		if !ok || g == nil || len(g.Keys) != len(w.Keys) {
			return false
		}
		for _, key := range w.Keys {
			have, exists := g.Get(key)
			if !exists || !jsonEqual(have, w.Vals[key]) {
				return false
			}
		}
		return true
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			return false
		}
		for j := range w {
			if !jsonEqual(g[j], w[j]) {
				return false
			}
		}
		return true
	}
	return false
}

// expectEq：Python 的 `assert <表达式> == <字面量>`。what 是断言在 Python 里的写法，失败时原样报出。
func expectEq(t *testing.T, what string, got, want any) {
	t.Helper()
	if jsonEqual(got, want) {
		return
	}
	t.Fatalf("%s 是 %s，应为 %s", what, showVal(got), showVal(want))
}

// expectStats：Python 的 assert stats == {"checked": …, "passed": …, "failed": …, "errors": …}。
func expectStats(t *testing.T, what string, got Stats, checked, passed, failed, errors int) {
	t.Helper()
	if got != (Stats{Checked: checked, Passed: passed, Failed: failed, Errors: errors}) {
		t.Fatalf("%s 是 %s，应为 %s", what, showVal(got), showVal(Stats{Checked: checked, Passed: passed, Failed: failed, Errors: errors}))
	}
}

// expectTypes：Python 的 assert event_types(events) == [...]。
func expectTypes(t *testing.T, events []chainEvent, want ...string) {
	t.Helper()
	got := eventTypes(events)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("事件是 %v，应为 %v", got, want)
	}
}

// expectNames：Python 的 assert <表达式> == ["a", "b"]——字符串列表逐项比（jsonEqual 只认 JSON 形状的值）。
func expectNames(t *testing.T, what string, got, want []string) {
	t.Helper()
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("%s 是 %v，应为 %v", what, got, want)
	}
}

// chainOK：Python 的 assert (await audit.verify_chain(s, task)).ok——链必须完好。
func chainOK(d *vDB, tx pgx.Tx, taskID string) {
	d.t.Helper()
	result, err := audit.VerifyChain(d.ctx, tx, taskID)
	d.must(err)
	if !result.OK {
		d.t.Fatalf("任务 %s 的审计链校验没通过", taskID)
	}
}

// showVal：值的一句话形态（失败信息里用）——JSON 写法；文本带引号，None 按 Python 的样子。
func showVal(v any) string {
	if v == nil {
		return "None"
	}
	if s, ok := v.(string); ok {
		return `"` + s + `"`
	}
	text, err := py.Dumps(v)
	if err != nil {
		return fmt.Sprintf("%T", v)
	}
	return text
}
