package registry

// 真 PG 的测试设施——*_pg_test.go 共用。不变量：
//
//	R1 票据错误 / 过期 / 吊销 / 用尽 → 401，且工位表、票据用量、审计链都不留痕
//	R2 字段不合法 → 422，同样不留痕（校验全部在第一条 SQL 之前）
//	R3 max_uses=N 的票据无论多少并发注册，成功次数恰为 N，used_count == N
//	R4 同一 (tenant_id, hostname) 无论并发注册多少次，workers 里只有一行
//	R5 ListWorkers 的 online <=> 心跳在阈值之内
//
// 连接池、库名闸门（*_test）这些通用设施在 internal/control/pgtest（控制面各包共用）；这里留本包测试
// 用惯的小写名字、应用时钟，以及造数 / 读表 / 断言三类辅助。注册走真函数 (*Service).RegisterWorker。
// 每个测试开头 TRUNCATE 全部表——绝不要指向有数据的库。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	// Python 测试的 JWT_SECRET / ENC_KEY：单元测试夹具，不是真实凭证
	pgJWTSecret = "integration-test-jwt-signing-secret-" + "jjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjj"
	pgEncKey    = "integration-test-credential-encryption-key-" + "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

	// worker_token_max_lineage_days 的缺省值：30 天
	defaultLineageDays = 30
)

// Python 测试断言错误码时写的都是字面量（assert_401(info, "ticket_invalid") 这种）。这里同样钉字面量，
// 不引用被测包的常量——常量被改错了，测试必须跟着红。
const (
	pyErrTicketInvalid   = "ticket_invalid"
	pyErrTicketRevoked   = "ticket_revoked"
	pyErrTicketExpired   = "ticket_expired"
	pyErrTicketExhausted = "ticket_exhausted"
)

// regTables：每个测试开头清空的表——Python 测试的 ALL_TABLES，顺序原样照抄。
var regTables = []string{
	"credential_grants", "worker_credentials", "join_tickets", "secrets", "audit_anchor_leaves",
	"audit_events", "audit_anchors", "audit_chains", "leases", "tasks", "workers", "repositories", "tenants",
}

// isoRe：Python 测试的 ISO_RE——ISO8601 UTC、Z 结尾（微秒为 0 不带小数位，否则带小数）。
var isoRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$`)

// workerKeys：Worker 形状的键（规格书 §7），按输出的顺序列（列表是比顺序的）；worker_group 排在最后。
var workerKeys = []string{
	"worker_id", "tenant_id", "hostname", "os", "capabilities", "task_types",
	"max_concurrent_tasks", "running_tasks", "available", "version", "isolation_level",
	"last_heartbeat_at", "online", "registered_at", "worker_group",
}

func TestMain(m *testing.M) {
	code := m.Run()
	pgtest.Close()
	os.Exit(code)
}

// ─────────────────────────────────────────────────────────────
// 应用时钟
// ─────────────────────────────────────────────────────────────

// testClock：测试的应用时钟（Service.Now / credential.Service.Now）。起点是测试开始的整秒时刻——与库的
// now() 是同一面钟；之后冻结不动，要拨就 advance。Python 靠 asyncio.sleep 让真实时间走过期，这里不等、只拨。
type testClock struct {
	now time.Time
}

func (c *testClock) at() time.Time { return c.now }

// advance：应用时钟往前拨（Python 的 await asyncio.sleep(…)）。
func (c *testClock) advance(d time.Duration) { c.now = c.now.Add(d) }

// ─────────────────────────────────────────────────────────────
// 连接与事务
// ─────────────────────────────────────────────────────────────

type testDB struct {
	t     *testing.T
	ctx   context.Context
	pool  *pgxpool.Pool
	clock *testClock
	cred  *credential.Service // 签票据 / 发工位令牌的服务：两把密钥齐全、时钟是 clock、续期链上限是缺省的 30 天
	svc   *Service            // 被测服务：Cred 是上面的 cred，应用时钟也是 clock
}

// wire：按部署配置造出被测服务（Python 测试的 autouse fixture 设进 Settings 的那两把密钥）。
func (d *testDB) wire() {
	d.cred = &credential.Service{
		JWTSecret: pgJWTSecret, MasterKey: pgEncKey, MaxLineageDays: defaultLineageDays, Now: d.clock.at,
	}
	d.svc = &Service{Cred: d.cred, Now: d.clock.at}
}

// newDB：取共享连接池（控制面同款配置），清空全部表。没给连接串时整组跳过（pgtest.Open 自己 Skip）。
func newDB(t *testing.T) *testDB {
	t.Helper()
	d := pgtest.Open(t)
	db := &testDB{t: t, ctx: d.Ctx, pool: d.Pool, clock: &testClock{now: time.Now().UTC().Truncate(time.Second)}}
	db.wire()
	d.Reset(regTables...)
	return db
}

// forCase：参数化用例各用各的干净库。Python 里每条参数化用例是一个独立的测试函数、各自拿一个 TRUNCATE
// 过的 engine；Go 里是同一个测试函数下的子测试，所以每个子测试自己清表、自己起一个应用时钟。
// 顶层先 newDB：没给连接串时整个测试按预期 SKIP，而不是「父测试 PASS、子测试全 SKIP」。
func (d *testDB) forCase(t *testing.T) *testDB {
	t.Helper()
	c := &testDB{t: t, ctx: d.ctx, pool: d.pool, clock: &testClock{now: time.Now().UTC().Truncate(time.Second)}}
	c.wire()
	c.shared().Reset(regTables...)
	return c
}

// withTimeout：派生一个带期限的副本——并发用例靠它在死锁时明确失败，而不是挂到测试超时。
func (d *testDB) withTimeout(timeout time.Duration) (*testDB, context.CancelFunc) {
	inner, cancel := d.shared().WithTimeout(timeout)
	timed := *d
	timed.ctx = inner.Ctx
	return &timed, cancel
}

// shared：把本包的 testDB 包成 pgtest.DB，调它的通用方法。
func (d *testDB) shared() *pgtest.DB {
	return &pgtest.DB{T: d.t, Ctx: d.ctx, Pool: d.pool}
}

func (d *testDB) must(err error) {
	d.t.Helper()
	pgtest.Check(d.t, err)
}

// execSQL：独立事务里执行一条带参语句（篡改 / 造数用）。
func (d *testDB) execSQL(sql string, args ...any) {
	d.t.Helper()
	d.shared().ExecSQL(sql, args...)
}

// tx：开一个事务跑 fn，正常结束提交：会话里看到的未提交数据都在这一个事务里，
// 出了会话（下一个 tx）就是提交之后的数据。被测函数报的错在 fn 里接住并断言，会话照常提交，不回滚。
func (d *testDB) tx(fn func(tx pgx.Tx)) {
	d.t.Helper()
	d.shared().Tx(fn)
}

// now：测试的「现在」——统一取应用时钟。
func (d *testDB) now() time.Time { return d.clock.at() }

func mustUUID(d *testDB, id string) control.UUID {
	d.t.Helper()
	return pgtest.MustUUID(d.t, id)
}

// newID：一个新的 uuid4 的字符串写法（Python 的 str(uuid.uuid4())）。
func (d *testDB) newID() string { return pgtest.NewID(d.t) }

// ─────────────────────────────────────────────────────────────
// 独立重算（Python 测试里自己算的那几处：不经过被测包）
// ─────────────────────────────────────────────────────────────

// refSHA256Hex：hashlib.sha256(s.encode()).hexdigest()。
func refSHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// claimsOf：独立验签取出载荷。调的是生产的 credential.VerifyAt：密钥是测试设进服务的那一把，验签的「现在」
// 是测试时钟。验不过是测试自身的错，直接点名。
func (d *testDB) claimsOf(token, typ string) *py.OD {
	d.t.Helper()
	claims, fault := credential.VerifyAt(token, pgJWTSecret, typ, float64(d.now().UnixNano())/1e9)
	if fault != nil {
		d.t.Fatalf("令牌（typ=%s）用测试密钥验不过：(%s, %d)——%s", typ, fault.Code, fault.Status, fault.Message)
	}
	return claims
}

// claimText / claimInt：载荷里的字符串 / 整数字段（Python 的 claims[key] / int(claims[key])）。
func claimText(t *testing.T, claims *py.OD, key string) string {
	t.Helper()
	v, ok := claims.Get(key)
	if !ok {
		t.Fatalf("载荷里没有键 %q", key)
	}
	s, ok := v.(string)
	if !ok {
		t.Fatalf("载荷的 %s 不是字符串：%T", key, v)
	}
	return s
}

func claimInt(t *testing.T, claims *py.OD, key string) int64 {
	t.Helper()
	v, ok := claims.Get(key)
	if !ok {
		t.Fatalf("载荷里没有键 %q", key)
	}
	n, ok := v.(json.Number)
	if !ok {
		t.Fatalf("载荷的 %s 不是数字：%T", key, v)
	}
	i, err := n.Int64()
	if err != nil {
		t.Fatalf("载荷的 %s 不是整数：%s", key, n.String())
	}
	return i
}

// sameIdentity：Python 的 ident == WorkerIdentity(...)——dataclass 逐字段 ==，其中 datetime 比的是时刻。
// Go 的 time.Time 不拿 == 比（签发结果是进程里算出来的，认证结果是库里读回来的，时区表示可能不同）：
// 逐字段比，时间用 Equal。
func sameIdentity(a, b credential.WorkerIdentity) bool {
	return a.WorkerID == b.WorkerID && a.TenantID == b.TenantID && a.JTI == b.JTI && a.ExpiresAt.Equal(b.ExpiresAt)
}

// sameSet：Python 的 set(a) == set(b)。
func sameSet(a, b []string) bool {
	return maps.Equal(setOf(a), setOf(b))
}

func setOf(items []string) map[string]bool {
	out := make(map[string]bool, len(items))
	for _, item := range items {
		out[item] = true
	}
	return out
}

// uniqued：Python 的 set(ids)——去重后排序，便于比较与打印。
func uniqued(items []string) []string {
	out := setOf(items)
	return slices.Sorted(maps.Keys(out))
}

// ─────────────────────────────────────────────────────────────
// 断言辅助
// ─────────────────────────────────────────────────────────────

// asFault：被测函数报的错必须是领域错误（Python 的 ControlError），原样带回。
func asFault(t *testing.T, err error) *domain.Error {
	t.Helper()
	e, ok := domain.AsError(err)
	if !ok {
		t.Fatalf("应当是业务错误，得到 %s", faultRepr(err))
	}
	return e
}

// expect401：Python 的 assert_401——领域错误、401、错误码相符。
func expect401(t *testing.T, err error, code string) *domain.Error {
	t.Helper()
	return expectCode(t, err, code, 401)
}

// expectCode：Python 的 (info.value.code, info.value.http_status) == (code, status)。
func expectCode(t *testing.T, err error, code string, status int) *domain.Error {
	t.Helper()
	e := asFault(t, err)
	if e.Code != code || e.Status != status {
		t.Fatalf("code / 状态是 (%s, %d)，应为 (%s, %d)——%s", e.Code, e.Status, code, status, e.Message)
	}
	return e
}

// expectValidation：pytest.raises(Validation)——错误码 / 状态取自类属性：422 validation_error
// （Python 测试里 isinstance(info.value, Validation) 与 http_status == 422 两条断言查的就是这两样）。
func expectValidation(t *testing.T, err error) *domain.Error {
	t.Helper()
	e := asFault(t, err)
	if e.Status != 422 || e.Code != domain.CodeValidation {
		t.Fatalf("应当是 Validation（422），得到 (%s, %d)——%s", e.Code, e.Status, e.Message)
	}
	return e
}

// expectNotFound：pytest.raises(NotFound)——404 not_found。
func expectNotFound(t *testing.T, err error) *domain.Error {
	t.Helper()
	return expectCode(t, err, domain.CodeNotFound, 404)
}

// expectNoFault：被测函数不该报错。
func expectNoFault(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("不该报错，得到 %s", faultRepr(err))
	}
}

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

// verifyChainOK：整链校验必须通过，且通过条数等于 n（Python 的 chain.ok and chain.checked == n）。
func verifyChainOK(d *testDB, tx pgx.Tx, chainID string, n int64) {
	d.t.Helper()
	res, err := audit.VerifyChain(d.ctx, tx, chainID)
	d.must(err)
	if !res.OK || res.Checked != n {
		d.t.Fatalf("链 %s 应当校验通过（%d 条），得到 ok=%v checked=%d（%s）",
			chainID, n, res.OK, res.Checked, res.BrokenReason)
	}
}

// ─────────────────────────────────────────────────────────────
// 读表辅助（只用来取证，不经过被测包）
// ─────────────────────────────────────────────────────────────

// eventRow：audit_events 的一行（Python events_of 返回的 dict）。
type eventRow struct {
	seq       int64
	eventType string
	actor     string
	payload   string // JSONB 原文
}

// key：载荷里的一个键（Python 的 event["payload"][key]）。
func (r eventRow) key(t *testing.T, name string) any {
	t.Helper()
	obj := jsonObject(t, r.payload)
	v, ok := obj.Get(name)
	if !ok {
		t.Fatalf("%s 事件的载荷里没有键 %q：%s", r.eventType, name, r.payload)
	}
	return v
}

// keyText：载荷里的一个字符串键（Python 的 event["payload"][key] 拿去和字符串比）。
func (r eventRow) keyText(t *testing.T, name string) string {
	t.Helper()
	s, ok := r.key(t, name).(string)
	if !ok {
		t.Fatalf("%s 事件的载荷里 %q 不是字符串：%s", r.eventType, name, r.payload)
	}
	return s
}

// keyBool：载荷里的一个布尔键（Python 的 event["payload"][key] is False / sum(... re_registered ...)）。
func (r eventRow) keyBool(t *testing.T, name string) bool {
	t.Helper()
	v, ok := r.key(t, name).(bool)
	if !ok {
		t.Fatalf("%s 事件的载荷里 %q 不是布尔：%s", r.eventType, name, r.payload)
	}
	return v
}

// eventsOf：Python 的 events_of——一条链上的全部事件，按 seq 升序。
func eventsOf(d *testDB, tx pgx.Tx, chainID string) []eventRow {
	d.t.Helper()
	rows, err := tx.Query(d.ctx,
		"SELECT seq, event_type, actor, payload FROM audit_events WHERE chain_id = $1 ORDER BY seq", chainID)
	d.must(err)
	defer rows.Close()
	var out []eventRow
	for rows.Next() {
		var r eventRow
		d.must(rows.Scan(&r.seq, &r.eventType, &r.actor, &r.payload))
		out = append(out, r)
	}
	d.must(rows.Err())
	return out
}

// eventTypes：[e["event_type"] for e in events]。
func eventTypes(events []eventRow) []string {
	out := make([]string, len(events))
	for i, e := range events {
		out[i] = e.eventType
	}
	return out
}

// allEvents：整张 audit_events 的 (chain_id, event_type)，按 chain_id、seq 排序。
func allEvents(d *testDB, tx pgx.Tx) [][2]string {
	d.t.Helper()
	rows, err := tx.Query(d.ctx, "SELECT chain_id, event_type FROM audit_events ORDER BY chain_id, seq")
	d.must(err)
	defer rows.Close()
	var out [][2]string
	for rows.Next() {
		var pair [2]string
		d.must(rows.Scan(&pair[0], &pair[1]))
		out = append(out, pair)
	}
	d.must(rows.Err())
	return out
}

// countOf：Python 的 count(s, table)。
func countOf(d *testDB, tx pgx.Tx, table string) int64 {
	d.t.Helper()
	var n int64
	d.must(tx.QueryRow(d.ctx, "SELECT COUNT(*) FROM "+table).Scan(&n))
	return n
}

// usedOf：票据已用次数（Python 的 used_of）。
func usedOf(d *testDB, tx pgx.Tx, ticketID string) int {
	d.t.Helper()
	var n int
	d.must(tx.QueryRow(d.ctx, "SELECT used_count FROM join_tickets WHERE ticket_id = $1", mustUUID(d, ticketID)).Scan(&n))
	return n
}

// rowsText：Python 的 rows_text——整张表每一行的 PG 文本形态，用来断言「令牌在库里任何一列都没出现」。
func rowsText(d *testDB, tx pgx.Tx, table string) []string {
	d.t.Helper()
	rows, err := tx.Query(d.ctx, "SELECT t::text FROM "+table+" t")
	d.must(err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		d.must(rows.Scan(&s))
		out = append(out, s)
	}
	d.must(rows.Err())
	return out
}

// columnTexts：单列文本查询的全部行（Python 的 [r[0] for r in rows.all()]）。
func columnTexts(d *testDB, tx pgx.Tx, sql string, args ...any) []string {
	d.t.Helper()
	rows, err := tx.Query(d.ctx, sql, args...)
	d.must(err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		d.must(rows.Scan(&s))
		out = append(out, s)
	}
	d.must(rows.Err())
	return out
}

// ─────────────────────────────────────────────────────────────
// 造数
// ─────────────────────────────────────────────────────────────

// seedTenant：造一个租户（Python 测试的 seed_tenant）：名字取 id 的前 8 位。
func seedTenant(d *testDB, tx pgx.Tx) string {
	d.t.Helper()
	id := d.newID()
	_, err := tx.Exec(d.ctx, "INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)",
		mustUUID(d, id), "t-"+id[:8])
	d.must(err)
	return id
}

// newTicket：Python 的 new_ticket——签一张可用 maxUses 次的注册票据（不记创建人，不限定主机名）；ttl 为 0 即缺省时长。
// 走真函数 credential.Service.CreateJoinTicket。
func newTicket(d *testDB, tx pgx.Tx, tenantID string, maxUses int, ttl time.Duration) *credential.JoinTicket {
	d.t.Helper()
	return newTicketFor(d, tx, tenantID, maxUses, ttl, nil)
}

// newTicketFor：同 newTicket，票据限定 hostname 这个主机名（nil = 不限定）。
func newTicketFor(d *testDB, tx pgx.Tx, tenantID string, maxUses int, ttl time.Duration, hostname *string) *credential.JoinTicket {
	d.t.Helper()
	if ttl == 0 {
		ttl = credential.DefaultTicketTTL
	}
	ticket, err := d.cred.CreateJoinTicket(d.ctx, tx, tenantID, maxUses, ttl, nil, nil, hostname)
	expectNoFault(d.t, err)
	return ticket
}

// register：Python 夹具的 register()——凭票据注册一个工位，调的是真函数 (*Service).RegisterWorker。
// secret 之外按「字段名, 值」成对给覆盖项（Python 的 **overrides）；没给的用 Python 的缺省：
// os=linux、capabilities=["shell", "python"]、max_concurrent_tasks=2、version=runner-protocol/1.0、
// isolation_level=strong。结果与错误原样带回——pytest.raises 的那一半由调用方断言。
// 不碰 *testing.T，可以在 goroutine 里调。
func register(d *testDB, tx pgx.Tx, secret, hostname string, overrides ...any) (*RegisteredWorker, error) {
	if len(overrides)%2 != 0 {
		return nil, fmt.Errorf("夹具：register 的覆盖项应当「字段名, 值」成对给，实际 %d 个", len(overrides))
	}
	in := RegisterInput{
		TicketSecret: secret, Hostname: hostname, OS: "linux",
		Capabilities: []any{"shell", "python"}, MaxConcurrentTasks: 2,
		Version: "runner-protocol/1.0", IsolationLevel: "strong",
	}
	for i := 0; i < len(overrides); i += 2 {
		key, ok := overrides[i].(string)
		if !ok {
			return nil, fmt.Errorf("夹具：register 的覆盖项名字不是字符串：%#v", overrides[i])
		}
		switch key {
		case "ticket_secret":
			in.TicketSecret = overrides[i+1]
		case "hostname":
			in.Hostname = overrides[i+1]
		case "os":
			in.OS = overrides[i+1]
		case "capabilities":
			in.Capabilities = overrides[i+1]
		case "max_concurrent_tasks":
			in.MaxConcurrentTasks = overrides[i+1]
		case "version":
			in.Version = overrides[i+1]
		case "isolation_level":
			in.IsolationLevel = overrides[i+1]
		case "task_types":
			in.TaskTypes = overrides[i+1]
		case "protocol_version":
			in.ProtocolVersion = overrides[i+1]
		default:
			return nil, fmt.Errorf("夹具：register 没有入参 %q", key)
		}
	}
	return d.svc.RegisterWorker(d.ctx, tx, in)
}

// mustRegister：register 的「必须成功」形态。
func mustRegister(d *testDB, tx pgx.Tx, secret, hostname string, overrides ...any) *RegisteredWorker {
	d.t.Helper()
	rw, err := register(d, tx, secret, hostname, overrides...)
	expectNoFault(d.t, err)
	return rw
}

// registerAlone：另开一个事务注册（Python 并发用例里的 one()）：正常结束提交，结果与错误原样带回——
// 在 goroutine 里调，断言留给主 goroutine。
func registerAlone(d *testDB, secret, hostname string, overrides ...any) (*RegisteredWorker, error) {
	var rw *RegisteredWorker
	err := control.InTx(d.ctx, d.pool, func(tx pgx.Tx) error {
		var inner error
		rw, inner = register(d, tx, secret, hostname, overrides...)
		return inner
	})
	return rw, err
}

// ensureTenantAlone：另开一个事务 ensure_tenant（Python 并发用例里的 one()）。
func ensureTenantAlone(d *testDB, name string) (string, error) {
	var id string
	err := control.InTx(d.ctx, d.pool, func(tx pgx.Tx) error {
		var inner error
		id, inner = d.svc.EnsureTenant(d.ctx, tx, name)
		return inner
	})
	return id, err
}

// assertNoRegistrationTrace：Python 的 assert_no_registration_trace——R1 / R2：被拒的注册一点痕迹都不留：
// 工位表空、票据没扣、审计链空。签发票据本身会留一条合法的 ticket.created（系统链）；被拒的注册不得再添任何痕迹。
func assertNoRegistrationTrace(d *testDB, ticketID string) {
	d.t.Helper()
	counts := map[string]int64{}
	var used int
	d.tx(func(tx pgx.Tx) {
		for _, table := range []string{"workers", "worker_credentials", "audit_events", "audit_chains"} {
			counts[table] = countOf(d, tx, table)
		}
		used = usedOf(d, tx, ticketID)
	})
	want := map[string]int64{"workers": 0, "worker_credentials": 0, "audit_events": 1, "audit_chains": 1}
	if !maps.Equal(counts, want) {
		d.t.Fatalf("被拒的注册不留痕：各表行数 %v，应为 %v", counts, want)
	}
	var only [][2]string
	d.tx(func(tx pgx.Tx) { only = allEvents(d, tx) })
	if want := [][2]string{{"system", "ticket.created"}}; !slices.Equal(only, want) {
		d.t.Fatalf("审计事件 %v，应当只有系统链的一条 ticket.created", only)
	}
	if used != 0 {
		d.t.Fatalf("被拒的注册不得扣票据用量：used_count = %d", used)
	}
}

// ─────────────────────────────────────────────────────────────
// 并发（Python 的 asyncio.gather）
// ─────────────────────────────────────────────────────────────

// gather：n 个并发各在 goroutine 里跑 fn(i)，全部返回后按下标给出每个的错误。fn 里不要断言（FailNow 只能在
// 测试 goroutine 调）：出错原样带回，断言留给调用方。死锁由调用方的 withTimeout 兜底——ctx 到期后数据库
// 调用报错返回，不会挂到测试超时。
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

// ─────────────────────────────────────────────────────────────
// JSON 形状（比较与取键都对着序列化后的 JSON）
// ─────────────────────────────────────────────────────────────

// workerJSON / repoJSON：规格书 §7 的形状（snake_case 键，键序即结构体字段声明序）。
func workerJSON(t *testing.T, w Worker) string {
	t.Helper()
	return jsonTextOf(t, w, "Worker")
}

func repoJSON(t *testing.T, r Repository) string {
	t.Helper()
	return jsonTextOf(t, r, "Repository")
}

func jsonTextOf(t *testing.T, v any, what string) string {
	t.Helper()
	out, err := py.Dumps(v)
	if err != nil {
		t.Fatalf("%s 写不成 JSON：%v", what, err)
	}
	return out
}

// jsonObject：JSON 文本 → 按键序的对象（Python 的 dict）。
func jsonObject(t *testing.T, text string) *py.OD {
	t.Helper()
	v, err := py.DecodeJSONOrdered([]byte(text))
	if err != nil {
		t.Fatalf("JSON 解不开：%v（%s）", err, text)
	}
	obj, ok := v.(*py.OD)
	if !ok {
		t.Fatalf("不是 JSON 对象：%s", text)
	}
	return obj
}

// field：对象里必须有的一个键（Python 的 w[key]；缺键就是 KeyError）。
func field(t *testing.T, obj *py.OD, key string) any {
	t.Helper()
	v, ok := obj.Get(key)
	if !ok {
		t.Fatalf("对象里没有键 %q：%v", key, obj.Keys)
	}
	return v
}

// fieldText：对象里必须有的一个字符串键（Python 的 ISO_RE.fullmatch(w[key])）。
func fieldText(t *testing.T, obj *py.OD, key string) string {
	t.Helper()
	s, ok := field(t, obj, key).(string)
	if !ok {
		t.Fatalf("对象的 %q 不是字符串：%T", key, field(t, obj, key))
	}
	return s
}

// pyKind：JSON 值对应的 Python 类型名（isinstance 那几条断言用）：bool / list / int / str / NoneType。
func pyKind(v any) string {
	switch x := v.(type) {
	case nil:
		return "NoneType"
	case bool:
		return "bool"
	case string:
		return "str"
	case []any:
		return "list"
	case json.Number:
		if _, err := x.Int64(); err == nil {
			return "int"
		}
		return "float"
	}
	return "other"
}

// stringList：读回的 JSON 数组 → 字符串切片（Python 的 w["capabilities"] == ["shell", "hdc"] 那一侧）。
func stringList(t *testing.T, v any) []string {
	t.Helper()
	items, ok := v.([]any)
	if !ok {
		t.Fatalf("应当是数组，得到 %T", v)
	}
	out := make([]string, len(items))
	for i, item := range items {
		s, ok := item.(string)
		if !ok {
			t.Fatalf("数组的第 %d 项不是字符串：%#v", i, item)
		}
		out[i] = s
	}
	return out
}

// isoText：Worker / Repository 里可空的时间字段（*string）的「有值」形态——没有值（nil）当作测试失败。
func isoText(t *testing.T, at *string, name string) string {
	t.Helper()
	if at == nil {
		t.Fatalf("%s 应当有时间，得到 null", name)
	}
	return *at
}
