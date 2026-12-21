package scheduler

// 真 PG 的测试设施——*_pg_test.go 共用。场景：
// 提交校验、隔离兜底、列表 / 详情、取消、看板统计、回收重派、打锚。
//
// 夹具不能跨包复用（lease 包的那一份在它自己的 _test.go 里），这里照它们的语义重写一份。
//
// 连接池、库名闸门（*_test）这些通用设施在 internal/control/pgtest（控制面各包共用）；这里留本包测试用惯的
// 小写名字，和造数 / 取证 / 断言 / 形状四类辅助。
// 每个测试开头 TRUNCATE 那九张表、把租约 TTL 压到 1 秒——绝不要指向有数据的库。

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/approval"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 领域错误对应的错误码 / 状态码（Validation / NotFound / lease.FencingConflict）。这里钉字面量，
// 不引用被测包的常量——常量被改错了，测试必须跟着红。
const (
	pyErrValidation      = "validation_error" // Validation：422
	pyErrNotFound        = "not_found"        // NotFound：404
	pyErrFencingConflict = "fencing_conflict" // lease.FencingConflict：409
)

// shortTTL：把租约 TTL 压到 1 秒，让「过期」在测试里瞬间可造。
const shortTTL = time.Second

// schedulerTables：每个测试开头清空的表。
var schedulerTables = []string{
	"tenants", "workers", "tasks", "leases", "repositories",
	"audit_events", "audit_chains", "audit_anchor_leaves", "audit_anchors",
}

// 两个间隔的缺省值（reaper_interval_seconds / anchor_interval_seconds）：newLoops 用。
const (
	pyReapInterval   = 45 * time.Second
	pyAnchorInterval = 600 * time.Second
)

func TestMain(m *testing.M) {
	code := m.Run()
	pgtest.Close()
	os.Exit(code)
}

// testDB：一个测试的库，加上被测的 Service。
type testDB struct {
	t    *testing.T
	ctx  context.Context
	pool *pgxpool.Pool
	svc  *Service
}

// shared：把本包的 testDB 包成 pgtest.DB，调它的通用方法。
func (d *testDB) shared() *pgtest.DB {
	return &pgtest.DB{T: d.t, Ctx: d.ctx, Pool: d.pool}
}

// wire：被测的 Service——其余都是真函数（deps 零值）；取消时作废审批请求那一步接 approval 包的真函数
// CancelForTask。钩子收 string、真函数收 any，包一层。
func (d *testDB) wire() {
	approvals := &approval.Service{}
	d.svc = &Service{CancelApprovals: func(ctx context.Context, tx pgx.Tx, taskID string) ([]string, error) {
		return approvals.CancelForTask(ctx, tx, taskID)
	}}
}

// newDB：取共享连接池（控制面同款配置），清空全部表，把租约 TTL 压到 1 秒。没给连接串时整组跳过
// （pgtest.Open 自己 Skip）。
func newDB(t *testing.T) *testDB {
	t.Helper()
	d := pgtest.Open(t)
	db := &testDB{t: t, ctx: d.Ctx, pool: d.Pool}
	d.Reset(schedulerTables...)
	db.wire()
	useShortTTL(t)
	return db
}

// newSampleDB：同 newDB，库是装了内核的样例功能包的（pgtest.OpenSample）——给要看「功能包登记的任务状态」的测试用。
func newSampleDB(t *testing.T) *testDB {
	t.Helper()
	d := pgtest.OpenSample(t)
	db := &testDB{t: t, ctx: d.Ctx, pool: d.Pool}
	d.Reset(schedulerTables...)
	db.wire()
	useShortTTL(t)
	return db
}

// useShortTTL：lease.LeaseTTL = shortTTL；测试结束恢复，不污染其它测试。TTL 是进程内共享的
// 变量——所以这些测试都不 t.Parallel。
func useShortTTL(t *testing.T) {
	t.Helper()
	original := lease.LeaseTTL
	lease.LeaseTTL = shortTTL
	t.Cleanup(func() { lease.LeaseTTL = original })
}

// forCase：参数化用例各用各的干净库。参数化用例是同一个测试函数下的子测试，所以每个子测试自己清表。
// 顶层先 newDB：没给连接串时整个测试按预期
// SKIP，而不是「父测试 PASS、子测试全 SKIP」。
func (d *testDB) forCase(t *testing.T) *testDB {
	t.Helper()
	c := &testDB{t: t, ctx: d.ctx, pool: d.pool}
	c.wire()
	c.shared().Reset(schedulerTables...)
	useShortTTL(t)
	return c
}

func (d *testDB) must(err error) {
	d.t.Helper()
	pgtest.Check(d.t, err)
}

// newID：一个新的 uuid4 的字符串写法。
func (d *testDB) newID() string { return pgtest.NewID(d.t) }

func mustUUID(t *testing.T, s string) control.UUID { return pgtest.MustUUID(t, s) }

// tx：开一个事务跑 fn，正常结束提交——fn 里看到的未提交数据都在这一个事务里，
// 出了会话（下一个 tx）就是提交之后的数据。被测函数报的错在 fn 里接住并断言，不回滚。
func (d *testDB) tx(fn func(tx pgx.Tx)) {
	d.t.Helper()
	d.shared().Tx(fn)
}

// ─────────────────────────────────────────────────────────────
// 造数
// ─────────────────────────────────────────────────────────────

// workerOpts：seedWorker 的关键字参数，零值即缺省（capabilities=["shell", "python"]、
// max_concurrent=1、isolation="strong"）。
type workerOpts struct {
	caps          []string
	maxConcurrent int
	isolation     string
}

// seedTenant：造一个租户：名字取 id 的前 8 位。
func seedTenant(d *testDB, tx pgx.Tx) string {
	d.t.Helper()
	id := d.newID()
	_, err := tx.Exec(d.ctx, "INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)",
		mustUUID(d.t, id), "t-"+id[:8])
	d.must(err)
	return id
}

// seedWorker：造一行工位：os 是 linux、主机名 h、版本 test；task_types 走列默认的
// 空数组（不限任务类型）。capabilities 按 json.dumps 的规矩序列化后 CAST 成 jsonb——PG 不在意空白。
func seedWorker(d *testDB, tx pgx.Tx, tenantID string, o workerOpts) string {
	d.t.Helper()
	caps := o.caps
	if len(caps) == 0 {
		caps = []string{"shell", "python"}
	}
	maxConcurrent := o.maxConcurrent
	if maxConcurrent == 0 {
		maxConcurrent = 1
	}
	isolation := o.isolation
	if isolation == "" {
		isolation = "strong"
	}
	id := d.newID()
	capsJSON, err := control.JSONArg(caps)
	d.must(err)
	// 每个工位都必须在一个工位组里：放进租户的默认组
	group := pgtest.DefaultGroup(d.t, d.ctx, tx, tenantID)
	_, err = tx.Exec(d.ctx,
		"INSERT INTO workers (worker_id, tenant_id, hostname, os, capabilities, max_concurrent_tasks, version, "+
			"isolation_level, worker_group_id) VALUES ($1, $2, 'h', 'linux', CAST($3 AS jsonb), $4, 'test', $5, $6)",
		mustUUID(d.t, id), mustUUID(d.t, tenantID), capsJSON, maxConcurrent, isolation, mustUUID(d.t, group))
	d.must(err)
	return id
}

// wishPayload：一条 wish.adapt 任务的 payload；从不带覆盖项。键序照字面量，
// acceptance.assertions 是空数组。
func wishPayload() *py.OD {
	return py.NewOD(
		"type", "wish.adapt",
		"acceptance", py.NewOD("assertions", []any{}),
		"goal", "适配 numpy",
	)
}

// mustSubmit：真函数 Submit，不该报错，带回 task_id。
func mustSubmit(d *testDB, tx pgx.Tx, in SubmitInput) string {
	d.t.Helper()
	taskID, err := d.svc.Submit(d.ctx, tx, in)
	d.must(err)
	return taskID
}

// ─────────────────────────────────────────────────────────────
// 取证（不经被测的 scheduler，只调 lease / audit 的真函数）
// ─────────────────────────────────────────────────────────────

// fencedAt：工位侧写操作的三样东西（task_id、worker_id、fencing_token）。
func fencedAt(task, wid string, token int64) lease.Fenced {
	return lease.Fenced{TaskID: task, WorkerID: wid, FencingToken: token}
}

// mustClaim：真函数 lease.Claim，不该报错；队列空返回 nil。
func mustClaim(d *testDB, tx pgx.Tx, tenantID, workerID string) *lease.ClaimedTask {
	d.t.Helper()
	got, err := lease.Claim(d.ctx, tx, tenantID, workerID)
	d.must(err)
	return got
}

// claimAndStart：认领并推进到 running，返回 (task_id, fencing_token)。
func claimAndStart(d *testDB, tx pgx.Tx, tenantID, workerID string) (string, int64) {
	d.t.Helper()
	got := mustClaim(d, tx, tenantID, workerID)
	if got == nil {
		d.t.Fatal("队列里必须有可领的任务")
	}
	d.must(lease.MarkRunning(d.ctx, tx, fencedAt(got.TaskID, workerID, got.FencingToken)))
	return got.TaskID, got.FencingToken
}

// eventTypes：另开一个会话读任务链上的一页事件类型（audit.list_events，limit=100），
// 按序号升序。
func eventTypes(d *testDB, taskID string) []string {
	d.t.Helper()
	out := []string{}
	d.tx(func(tx pgx.Tx) {
		page, err := audit.ListEvents(d.ctx, tx, taskID, 100, 0)
		d.must(err)
		for _, e := range page.Items {
			out = append(out, e.EventType)
		}
	})
	return out
}

// newLoops：loops.tick 用的那套循环依赖。间隔取 settings 的缺省值；tick 是手动调的，间隔只在「不到期
// 不打锚」那条用例里起作用。deps 保持零值 = 真函数。
// Monotonic 钉成定值：AnchorDue 按「now - 上次打锚时刻 < 间隔」判到期，时钟不走，紧接着的非强制一轮才是确定的
// 「不到期」。
func newLoops(d *testDB) *Loops {
	return &Loops{
		Pool:           d.pool,
		ReapInterval:   pyReapInterval,
		AnchorInterval: pyAnchorInterval,
		Monotonic:      func() float64 { return 100 },
	}
}

// ─────────────────────────────────────────────────────────────
// 断言辅助
// ─────────────────────────────────────────────────────────────

// faultRepr：错误的一句话形态（连接串打码）。
func faultRepr(err error) string {
	if err == nil {
		return "nil（没有报错）"
	}
	if e, ok := domain.AsError(err); ok {
		return fmt.Sprintf("(%s, %d)——%s", e.Code, e.Status, e.Message)
	}
	return fmt.Sprintf("%T：%s", err, pgtest.Redact(err.Error()))
}

// asFault：被测函数报的错必须是领域错误，原样带回。
func asFault(t *testing.T, err error) *domain.Error {
	t.Helper()
	e, ok := domain.AsError(err)
	if !ok {
		t.Fatalf("应当是业务错误，得到 %s", faultRepr(err))
	}
	return e
}

// expectCode：领域错误、状态码、错误码相符。
func expectCode(t *testing.T, err error, code string, status int) *domain.Error {
	t.Helper()
	e := asFault(t, err)
	if e.Code != code || e.Status != status {
		t.Fatalf("应为 (%s, %d)，得到 (%s, %d)——%s", code, status, e.Code, e.Status, e.Message)
	}
	return e
}

// expectValidation：pytest.raises(Validation)——422 validation_error。
func expectValidation(t *testing.T, err error) *domain.Error {
	t.Helper()
	return expectCode(t, err, pyErrValidation, 422)
}

// expectValidationMatch：pytest.raises(Validation, match=…)——另要求文案含 match（这里的 match 都是不带
// 元字符的子串，re.search 等于子串查找）。
func expectValidationMatch(t *testing.T, err error, match string) *domain.Error {
	t.Helper()
	e := expectValidation(t, err)
	if !strings.Contains(e.Message, match) {
		t.Fatalf("文案 %q 应包含 %q", e.Message, match)
	}
	return e
}

// expectNotFound：pytest.raises(NotFound)——404 not_found。
func expectNotFound(t *testing.T, err error) *domain.Error {
	t.Helper()
	return expectCode(t, err, pyErrNotFound, 404)
}

// expectFencing：pytest.raises(lease.FencingConflict)——409 fencing_conflict。
func expectFencing(t *testing.T, err error) *domain.Error {
	t.Helper()
	return expectCode(t, err, pyErrFencingConflict, 409)
}

// expectEventTypes：任务链上的事件类型应当与 want 逐项相同。
func expectEventTypes(t *testing.T, taskID string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("任务 %s 的事件是 %v，应为 %v", taskID, got, want)
	}
}

// ─────────────────────────────────────────────────────────────
// 值的形状：取键与 ==（对着 JSON 值比）
// ─────────────────────────────────────────────────────────────

// jsonDict：Go 的返回值 → JSON 形状的值。get / cancel 的返回值与 stats 是带 json tag 的结构体；取键、比对一律
// 对着序列化后的 JSON——数字是 json.Number、时间是 ISO8601 文本、空值是 nil，与金样比返回值同一个口径。
func jsonDict(t *testing.T, v any, what string) *py.OD {
	t.Helper()
	text, err := py.Dumps(v)
	if err != nil {
		t.Fatalf("%s 写不成 JSON：%v", what, err)
	}
	out, err := py.DecodeJSONOrdered([]byte(text))
	if err != nil {
		t.Fatalf("%s 的 JSON 解不开：%v", what, err)
	}
	obj, ok := out.(*py.OD)
	if !ok {
		t.Fatalf("%s 不是 JSON 对象：%s", what, text)
	}
	return obj
}

// taskDict：一条任务的 dict。详情在末尾多一个 payload 键，列表项没有——由 Custom() 决定。
func taskDict(t *testing.T, task *Task) *py.OD {
	t.Helper()
	return jsonDict(t, task.Custom(), "任务详情")
}

// taskDicts：list_tasks 的一页（items）。
func taskDicts(t *testing.T, tasks []Task) []*py.OD {
	t.Helper()
	out := make([]*py.OD, len(tasks))
	for i := range tasks {
		out[i] = taskDict(t, &tasks[i])
	}
	return out
}

// field：对象里必须有的一个键（缺键就是测试失败）。
func field(t *testing.T, obj *py.OD, key string) any {
	t.Helper()
	if obj == nil {
		t.Fatalf("对象是 None，取不了键 %q", key)
	}
	v, ok := obj.Get(key)
	if !ok {
		t.Fatalf("对象里没有键 %q：%v", key, obj.Keys)
	}
	return v
}

// fieldText：值是字符串的键。不是字符串直接点名（测试失败）。
func fieldText(t *testing.T, obj *py.OD, key string) string {
	t.Helper()
	v := field(t, obj, key)
	s, ok := v.(string)
	if !ok {
		t.Fatalf("对象的 %q 不是字符串：%s", key, pyShow(v))
	}
	return s
}

// fieldDict：值是字典的键。
func fieldDict(t *testing.T, obj *py.OD, key string) *py.OD {
	t.Helper()
	v := field(t, obj, key)
	dict, ok := v.(*py.OD)
	if !ok || dict == nil {
		t.Fatalf("对象的 %q 不是字典：%s", key, pyShow(v))
	}
	return dict
}

// itemAt：列表里的第 i 项。列表不够长直接点名（测试失败）。
func itemAt(t *testing.T, items []*py.OD, i int) *py.OD {
	t.Helper()
	if i >= len(items) {
		t.Fatalf("列表只有 %d 项，取不了第 %d 项", len(items), i)
	}
	return items[i]
}

// hasKey：对象里有没有这个键。obj 不能是 nil。
func hasKey(obj *py.OD, key string) bool {
	_, ok := obj.Get(key)
	return ok
}

// isNil：值是不是空。JSON 解出来的空值是无类型的 nil；不经 JSON 的值可能带着类型（*py.OD(nil) 之类）。
func isNil(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}

// asNumber：数字的精确值——int / float / json.Number 不分，按数值比。
func asNumber(v any) (*big.Rat, bool) {
	switch x := v.(type) {
	case json.Number:
		return new(big.Rat).SetString(string(x))
	case int64:
		return new(big.Rat).SetInt64(x), true
	case int:
		return new(big.Rat).SetInt64(int64(x)), true
	case float64:
		// SetFloat64 对 NaN / Inf 回 nil——那是 JSON 写不出来的值，按「不是数字」算
		r := new(big.Rat).SetFloat64(x)
		return r, r != nil
	}
	return nil, false
}

// pyEqual：对着 JSON 值比相等——None / bool / str 按值比；数字按数值比；字典按键集逐值比（不比键序）；
// 数组逐项比。别的 Go 类型一律算不等——要比的值先过 jsonDict 变成 JSON 形状。
func pyEqual(got, want any) bool {
	if gn, ok := asNumber(got); ok {
		wn, ok := asNumber(want)
		return ok && gn.Cmp(wn) == 0
	}
	if isNil(want) {
		return isNil(got)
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
			if !exists || !pyEqual(have, w.Vals[key]) {
				return false
			}
		}
		return true
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			return false
		}
		for i := range w {
			if !pyEqual(g[i], w[i]) {
				return false
			}
		}
		return true
	}
	return false
}

// expectEqual：断言 got 与 want 相等。what 是这条断言的写法，失败时原样报出；
// 字典对不上时先点名是哪个键。
func expectEqual(t *testing.T, what string, got, want any) {
	t.Helper()
	if pyEqual(got, want) {
		return
	}
	if g, ok := got.(*py.OD); ok && g != nil {
		if w, isDict := want.(*py.OD); isDict {
			for _, key := range w.Keys {
				have, exists := g.Get(key)
				if !exists {
					t.Fatalf("%s 里没有键 %q：%s", what, key, pyShow(g))
				}
				if !pyEqual(have, w.Vals[key]) {
					t.Fatalf("%s[%q] 是 %s，应为 %s（整项是 %s）", what, key, pyShow(have), pyShow(w.Vals[key]), pyShow(g))
				}
			}
			for _, key := range g.Keys {
				if _, exists := w.Get(key); !exists {
					t.Fatalf("%s 里多出键 %q：%s", what, key, pyShow(g))
				}
			}
		}
	}
	t.Fatalf("%s 是 %s，应为 %s", what, pyShow(got), pyShow(want))
}

// pyShow：值的一句话形态（失败信息里用）——JSON 写法；文本带引号，None 按 Python 的样子。
func pyShow(v any) string {
	if isNil(v) {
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
