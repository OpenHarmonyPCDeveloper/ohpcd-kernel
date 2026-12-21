package lease

// 真 PG 的测试设施——*_pg_test.go 共用。四个不变量：
//
//	I1 同一任务任一时刻只有一个有效的 (lease_owner, fencing_token)
//	I2 任意工位 running_tasks ≤ max_concurrent_tasks
//	I3 旧 fencing_token 的任何写操作都被拒绝
//	I4 租约过期后 reaper 回收，fencing_token 递增
//
// 连接池、库名闸门（*_test）这些通用设施在 internal/control/pgtest（控制面各包共用）；这里留本包测试用惯的
// 小写名字，和造数 / 读表 / 断言 / 并发四类辅助。
// 每个测试开头 TRUNCATE leases / tasks / workers / repositories / tenants——绝不要指向有数据的库。

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// Python 断言异常类时对应的错误码 / 状态码（LeaseError 及其两个子类：API 层各映各的）。这里钉字面量，
// 不引用被测包的常量——常量被改错了，测试必须跟着红。
const (
	pyErrLeaseError       = "lease_error"
	pyErrFencingConflict  = "fencing_conflict"
	pyErrWorkerAtCapacity = "worker_at_capacity"
)

// shortTTL：Python 的 SHORT_TTL——把租约 TTL 压到 1 秒，让「过期」在测试里瞬间可造。
const shortTTL = time.Second

// leaseTables：每个测试开头清空的表——Python engine 夹具里的 TRUNCATE（leases、tasks、workers、repositories、tenants），
// 只有内核自己的表。
var leaseTables = []string{"leases", "tasks", "workers", "repositories", "tenants"}

// sampleTables：借内核的样例功能包（pgtest.SampleOwner）的测试开头清空的表——leaseTables 加上样例的两张表。
var sampleTables = append(append([]string(nil), leaseTables...), "xtest_task_ext", "xtest_task_trees")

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

// newDB：取共享连接池（控制面同款配置），清空全部表，把租约 TTL 压到 1 秒。没给连接串时整组跳过
// （pgtest.Open 自己 Skip）。
func newDB(t *testing.T) *testDB {
	t.Helper()
	d := pgtest.Open(t)
	db := &testDB{t: t, ctx: d.Ctx, pool: d.Pool}
	d.Reset(leaseTables...)
	useShortTTL(t)
	return db
}

// newSampleDB：同 newDB，库是装了样例功能包的（pgtest.OpenSample）——给要看「一个功能包登记的状态、认领的附加条件」
// 的测试用。
func newSampleDB(t *testing.T) *testDB {
	t.Helper()
	d := pgtest.OpenSample(t)
	db := &testDB{t: t, ctx: d.Ctx, pool: d.Pool}
	d.Reset(sampleTables...)
	useShortTTL(t)
	return db
}

// useShortTTL：Python 夹具的 lease.LEASE_TTL = SHORT_TTL；测试结束恢复，不污染其它测试。TTL 是进程内共享的
// 变量——所以这些测试都不 t.Parallel。
func useShortTTL(t *testing.T) {
	t.Helper()
	original := LeaseTTL
	LeaseTTL = shortTTL
	t.Cleanup(func() { LeaseTTL = original })
}

// forCase：参数化用例各用各的干净库。Python 里每条参数化用例是一个独立的测试函数、各自拿一个 TRUNCATE 过的
// engine；Go 里是同一个测试函数下的子测试，所以每个子测试自己清表。顶层先 newDB：没给连接串时整个测试按预期
// SKIP，而不是「父测试 PASS、子测试全 SKIP」。
func (d *testDB) forCase(t *testing.T) *testDB {
	t.Helper()
	c := &testDB{t: t, ctx: d.ctx, pool: d.pool}
	c.shared().Reset(leaseTables...)
	useShortTTL(t)
	return c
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

// newID：一个新的 uuid4 的字符串写法（Python 的 str(uuid.uuid4())）。
func (d *testDB) newID() string { return pgtest.NewID(d.t) }

func mustUUID(t *testing.T, s string) control.UUID { return pgtest.MustUUID(t, s) }

// tx：开一个事务跑 fn，正常结束提交：会话里看到的未提交数据都在这一个事务里，
// 出了会话（下一个 tx）就是提交之后的数据。被测函数报的错在 fn 里接住并断言，会话照常提交，不回滚。
func (d *testDB) tx(fn func(tx pgx.Tx)) {
	d.t.Helper()
	d.shared().Tx(fn)
}

// ─────────────────────────────────────────────────────────────
// 造数
// ─────────────────────────────────────────────────────────────

// workerOpts：seedWorker 的关键字参数，零值即 Python 的缺省（capabilities=["shell", "python"]、
// max_concurrent=1、isolation="strong"）。
type workerOpts struct {
	caps          []string
	maxConcurrent int
	isolation     string
}

// taskOpts：seedTask 的关键字参数，零值即 Python 的缺省（capabilities=["shell"]、priority=0、
// isolation="strong"、payload={}）。
type taskOpts struct {
	caps      []string
	priority  int
	isolation string
	// payload：任务载荷的 JSON 文本；空串 = 空对象
	payload string
}

// seedTenant：造一个租户（Python 的 seed_tenant）：名字取 id 的前 8 位。
func seedTenant(d *testDB, tx pgx.Tx) string {
	d.t.Helper()
	id := d.newID()
	_, err := tx.Exec(d.ctx, "INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)",
		mustUUID(d.t, id), "t-"+id[:8])
	d.must(err)
	return id
}

// seedWorker：造一行工位（Python 的 seed_worker）：os 是 linux、主机名 h、版本 test；task_types 走列默认的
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

// seedTask：造一条排队中的任务（Python 的 seed_task）：payload 缺省是空对象，没有截止时间与退避。
func seedTask(d *testDB, tx pgx.Tx, tenantID string, o taskOpts) string {
	d.t.Helper()
	caps := o.caps
	if len(caps) == 0 {
		caps = []string{"shell"}
	}
	isolation := o.isolation
	if isolation == "" {
		isolation = "strong"
	}
	payload := o.payload
	if payload == "" {
		payload = "{}"
	}
	id := d.newID()
	capsJSON, err := control.JSONArg(caps)
	d.must(err)
	_, err = tx.Exec(d.ctx,
		"INSERT INTO tasks (task_id, tenant_id, capabilities_required, payload, isolation_requirement, priority) "+
			"VALUES ($1, $2, CAST($3 AS jsonb), CAST($6 AS jsonb), $4, $5)",
		mustUUID(d.t, id), mustUUID(d.t, tenantID), capsJSON, isolation, o.priority, payload)
	d.must(err)
	return id
}

// ─────────────────────────────────────────────────────────────
// 读表（只用来取证，不经过被测包）
// ─────────────────────────────────────────────────────────────

// getTask / getWorker：tasks / workers 的一整行（SELECT * 的行映射）。
// 取法是 to_jsonb(整行) 再解成对象：时间列在这里是会话时区的文本，要比时间大小的另按列取（taskTime）。
func getTask(d *testDB, tx pgx.Tx, taskID string) *py.OD {
	d.t.Helper()
	return rowOf(d, tx, "SELECT to_jsonb(t) FROM tasks t WHERE task_id = $1", taskID)
}

func getWorker(d *testDB, tx pgx.Tx, workerID string) *py.OD {
	d.t.Helper()
	return rowOf(d, tx, "SELECT to_jsonb(w) FROM workers w WHERE worker_id = $1", workerID)
}

func rowOf(d *testDB, tx pgx.Tx, sql, id string) *py.OD {
	d.t.Helper()
	var raw string
	d.must(tx.QueryRow(d.ctx, sql, mustUUID(d.t, id)).Scan(&raw))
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

// rowText / rowInt / rowNull：行映射里的文本列 / 整数列 / 可空列（Python 的 row["col"]）。
func rowText(t *testing.T, row *py.OD, column string) string {
	t.Helper()
	v := rowValue(t, row, column)
	s, ok := v.(string)
	if !ok {
		t.Fatalf("列 %s 不是文本：%T", column, v)
	}
	return s
}

func rowInt(t *testing.T, row *py.OD, column string) int64 {
	t.Helper()
	n, ok := rowValue(t, row, column).(json.Number)
	if !ok {
		t.Fatalf("列 %s 不是数字：%T", column, rowValue(t, row, column))
	}
	i, err := n.Int64()
	if err != nil {
		t.Fatalf("列 %s 不是整数：%s", column, n.String())
	}
	return i
}

// rowNull：列值是不是 NULL（Python 的 row["col"] is None）。
func rowNull(t *testing.T, row *py.OD, column string) bool {
	t.Helper()
	return rowValue(t, row, column) == nil
}

func rowValue(t *testing.T, row *py.OD, column string) any {
	t.Helper()
	v, ok := row.Get(column)
	if !ok {
		t.Fatalf("行里没有列 %q", column)
	}
	return v
}

// taskTime：tasks 表的一个 timestamptz 列（Python 在行映射上直接拿时间值比大小）。
func taskTime(d *testDB, tx pgx.Tx, column, taskID string) pgtype.Timestamptz {
	d.t.Helper()
	var ts pgtype.Timestamptz
	d.must(tx.QueryRow(d.ctx, "SELECT "+column+" FROM tasks WHERE task_id = $1", mustUUID(d.t, taskID)).Scan(&ts))
	return ts
}

// taskStateRow：Python 的 task_state 读回的那几列。
type taskStateRow struct {
	status        string
	attempts      int
	infraFailures int
	fencingToken  int64
	leaseOwner    control.UUID       // 可空
	errText       pgtype.Text        // 可空
	progress      string             // jsonb 原文
	checkpointRef pgtype.Text        // 可空
	startedAt     pgtype.Timestamptz // 可空
	finishedAt    pgtype.Timestamptz // 可空
	nextRetryAt   pgtype.Timestamptz // 可空
}

// readTaskState：Python 的 task_state（taskState 这个名字让给了 repo.go 里的语句）。
func readTaskState(d *testDB, tx pgx.Tx, taskID string) taskStateRow {
	d.t.Helper()
	var r taskStateRow
	d.must(tx.QueryRow(d.ctx,
		"SELECT status, attempts, infra_failures, fencing_token, lease_owner, error, "+
			"progress, checkpoint_ref, started_at, finished_at, next_retry_at FROM tasks WHERE task_id = $1",
		mustUUID(d.t, taskID)).Scan(&r.status, &r.attempts, &r.infraFailures, &r.fencingToken, &r.leaseOwner,
		&r.errText, &r.progress, &r.checkpointRef, &r.startedAt, &r.finishedAt, &r.nextRetryAt))
	return r
}

// progressOf：progress 列解成的对象（Python 的 st["progress"]）。
func (r taskStateRow) progressOf(t *testing.T) *py.OD {
	t.Helper()
	v, err := py.DecodeJSONOrdered([]byte(r.progress))
	if err != nil {
		t.Fatalf("progress 不是合法 JSON：%v", err)
	}
	obj, ok := v.(*py.OD)
	if !ok {
		t.Fatalf("progress 不是对象：%s", r.progress)
	}
	return obj
}

// reapedTasks：被回收的任务号（Python 的 [t for t, _ in reaped] / [r[0] for r in reaped]）。
func reapedTasks(reaped []Reaped) []string {
	out := make([]string, len(reaped))
	for i, r := range reaped {
		out[i] = r.TaskID
	}
	return out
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

// expectCode：Python 的 pytest.raises(某个异常类)——领域错误、状态码、错误码相符。
func expectCode(t *testing.T, err error, code string, status int) *domain.Error {
	t.Helper()
	e := asFault(t, err)
	if e.Code != code || e.Status != status {
		t.Fatalf("应为 (%s, %d)，得到 (%s, %d)——%s", code, status, e.Code, e.Status, e.Message)
	}
	return e
}

// expectFencing：pytest.raises(lease.FencingConflict)——409 fencing_conflict。
func expectFencing(t *testing.T, err error) *domain.Error {
	t.Helper()
	return expectCode(t, err, pyErrFencingConflict, 409)
}

// expectLeaseError：pytest.raises(lease.LeaseError, match=…)——409 lease_error，文案含 match。
func expectLeaseError(t *testing.T, err error, match string) *domain.Error {
	t.Helper()
	e := expectCode(t, err, pyErrLeaseError, 409)
	if !strings.Contains(e.Message, match) {
		t.Fatalf("文案 %q 应包含 %q", e.Message, match)
	}
	return e
}

// isCapacity：是不是 WorkerAtCapacity（Python 的 except lease.WorkerAtCapacity）。并发用例在 goroutine 里按它分流。
func isCapacity(err error) bool {
	e, ok := domain.AsError(err)
	return ok && e.Status == 429 && e.Code == pyErrWorkerAtCapacity
}

// expectDecided：失败处置结果的断言（Python 的 assert status == "queued" / "dead_letter"）。期望值照 Python 钉
// 字面量，同时与领域规则 domain.DecideAfterFailure 对同一组入参的判定互核——规则与用例表哪一边单独改了，都会在
// 这里现形。过了 deadline 的兜底不走这条规则（规则会说重排），那种场合直接比字面量。
func expectDecided(t *testing.T, got, want string, rule domain.RetryDecision) {
	t.Helper()
	byRule := "dead_letter"
	if rule.Requeue {
		byRule = "queued"
	}
	if byRule != want {
		t.Fatalf("夹具自相矛盾：领域规则对这组入参的处置是 %q，用例表写的是 %q", byRule, want)
	}
	if got != want {
		t.Fatalf("处置结果是 %q，应为 %q", got, want)
	}
}

// mustClaim：真函数 Claim，不该报错（Python 的 got = await lease.claim(...)）；队列空返回 nil。
func mustClaim(d *testDB, tx pgx.Tx, tenantID, workerID string) *ClaimedTask {
	d.t.Helper()
	got, err := Claim(d.ctx, tx, tenantID, workerID)
	d.must(err)
	return got
}

// expectClaimed：Python 的 assert got is not None and got.task_id == task。
func expectClaimed(t *testing.T, got *ClaimedTask, task string) {
	t.Helper()
	if got == nil || got.TaskID != task {
		t.Fatalf("应领到任务 %s，得到 %s", task, claimedRepr(got))
	}
}

// expectNoTask：Python 的 assert got is None。
func expectNoTask(t *testing.T, got *ClaimedTask) {
	t.Helper()
	if got != nil {
		t.Fatalf("不应领到任务，得到 %s", claimedRepr(got))
	}
}

func claimedRepr(got *ClaimedTask) string {
	if got == nil {
		return "None"
	}
	return fmt.Sprintf("%s（token=%d）", got.TaskID, got.FencingToken)
}

// claimedToken：认领结果里的 fencing_token（Python 的 got.fencing_token）；没领到是夹具的问题，直接点名。
func claimedToken(t *testing.T, got *ClaimedTask) int64 {
	t.Helper()
	if got == nil {
		t.Fatal("应当领到任务，得到 None")
	}
	return got.FencingToken
}

// fencedAt：工位侧写操作的三样东西（Python 的 task_id=…, worker_id=…, fencing_token=…）。
func fencedAt(task, wid string, token int64) Fenced {
	return Fenced{TaskID: task, WorkerID: wid, FencingToken: token}
}

// claimAndStart：Python 的 claim_and_start——认领并推进到 running，返回 (task_id, fencing_token)。
func claimAndStart(d *testDB, tx pgx.Tx, tenantID, workerID string) (string, int64) {
	d.t.Helper()
	got := mustClaim(d, tx, tenantID, workerID)
	if got == nil {
		d.t.Fatal("队列里必须有可领的任务")
	}
	d.must(MarkRunning(d.ctx, tx, fencedAt(got.TaskID, workerID, got.FencingToken)))
	return got.TaskID, got.FencingToken
}

// ─────────────────────────────────────────────────────────────
// 并发（Python 的 asyncio.gather）
// ─────────────────────────────────────────────────────────────

// claimAlone：另开一个事务认领（Python 并发用例里 try_claim / rush / drain 那一个 session_of）：正常结束提交，
// 认领结果与错误原样带回——在 goroutine 里调，断言留给主 goroutine。
func (d *testDB) claimAlone(ctx context.Context, tenantID, workerID string) (*ClaimedTask, error) {
	var got *ClaimedTask
	err := control.InTx(ctx, d.pool, func(tx pgx.Tx) error {
		var inner error
		got, inner = Claim(ctx, tx, tenantID, workerID)
		return inner
	})
	return got, err
}

// gather：n 个并发各在 goroutine 里跑 fn(i)，全部返回后按下标给出每个的错误。fn 里不要断言（FailNow 只能在
// 测试 goroutine 调）：出错原样带回，断言留给调用方。
func gather(n int, fn func(i int) error) []error {
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = fn(i)
		}()
	}
	wg.Wait()
	return errs
}

// expectGatherOK：gather 的结果里没有报错的；有就点名是第几个。
func expectGatherOK(t *testing.T, what string, errs []error) {
	t.Helper()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("第 %d 个并发%s失败：%s", i, what, faultRepr(err))
		}
	}
}
