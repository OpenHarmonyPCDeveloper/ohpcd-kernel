package credential

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 真 PG 的测试设施——*_pg_test.go 共用。各场景守住的不变量：
//
//	C1 secrets 表里只有密文；tasks / 审计事件里明文出现 0 次
//	C2 签发出去的令牌验得回来；篡改、过期、吊销、typ 不符一律 401
//	C3 scoped 令牌可用 <=> grant 仍 active、未过期、且任务仍在持有租约的状态
//	C4 scope 里本租户不存在的 label 不颁令牌、不报错，记 credential.missing
//	C5 所有票据 / 令牌的时间比较都用应用侧时钟
//	C6 续期只认仍有效的令牌；续期链有上限；成功后该工位其余仍有效的令牌立即作废
//
// 连接池、库名闸门（*_test）这些通用设施在 internal/control/pgtest（控制面各包共用）；这里留本包测试
// 用惯的小写名字、应用时钟，以及造数 / 读表 / 断言三类辅助。
// 每个测试开头 TRUNCATE 全部凭证表（连带审计 / 租户 / 任务 / 工位 / 租约）——绝不要指向有数据的库。

const (
	// 单元测试夹具，不是真实凭证
	pgPlaintext      = "ghp_plaintext-NEVER-IN-ANY-TABLE-0123456789abcdef"
	pgOtherPlaintext = "sk-other-NEVER-IN-ANY-TABLE-fedcba9876543210"
	pgLabel          = "npm_token"
	pgOtherLabel     = "gitee_token"

	// 配置项 worker_token_max_lineage_days 的缺省值
	defaultLineageDays = 30
)

// 错误码一律钉字面量，不引用被测包的常量——常量被改错了，测试必须跟着红。
const (
	pyErrInvalid        = "auth_invalid_token"
	pyErrExpired        = "auth_token_expired"
	pyErrRevoked        = "auth_token_revoked"
	pyErrLineageExpired = "auth_token_lineage_expired"
	pyErrTaskNotClaimed = "credential_task_not_claimed"
	pyErrNotConfigured  = "credential_not_configured"
)

// credTables：每个测试开头清空的表。
var credTables = []string{
	"credential_grants", "worker_credentials", "join_tickets", "secrets", "audit_anchor_leaves",
	"audit_events", "audit_anchors", "audit_chains", "leases", "tasks", "workers", "repositories", "tenants",
}

func TestMain(m *testing.M) {
	// 这里的测试会让任务交还工位（停下等待）：这个状态由功能包登记，内核才认。credential 的测试不引用功能包的包，
	// 借内核的样例功能包登记一遍（登记在进程里一直有效）；库也用装了样例功能包的（newDB）
	if err := domain.RegisterStatuses(pgtest.SampleOwner, pgtest.SampleStatuses()); err != nil {
		panic(err)
	}
	code := m.Run()
	pgtest.Close()
	os.Exit(code)
}

// ─────────────────────────────────────────────────────────────
// 应用时钟
// ─────────────────────────────────────────────────────────────

// testClock：测试的应用时钟（Service.Now）。起点是测试开始的整秒时刻——与库的 now() 是同一面钟；
// 之后冻结不动，要拨就 advance（过期的场景靠拨钟，不等真实时间）。
type testClock struct {
	now time.Time
}

func (c *testClock) at() time.Time { return c.now }

// advance：应用时钟往前拨。
func (c *testClock) advance(d time.Duration) { c.now = c.now.Add(d) }

// ─────────────────────────────────────────────────────────────
// 连接与事务
// ─────────────────────────────────────────────────────────────

type testDB struct {
	t     *testing.T
	ctx   context.Context
	pool  *pgxpool.Pool
	clock *testClock
	cred  *Service // 被测服务：两把密钥齐全、时钟是 clock、续期链上限是缺省的 30 天
}

// newDB：取共享连接池（控制面同款配置），清空全部表。库是装了样例功能包的（见 TestMain）。没给连接串时整组跳过
// （pgtest.OpenSample 自己 Skip）。
func newDB(t *testing.T) *testDB {
	t.Helper()
	d := pgtest.OpenSample(t)
	db := &testDB{t: t, ctx: d.Ctx, pool: d.Pool, clock: &testClock{now: time.Now().UTC().Truncate(time.Second)}}
	db.cred = db.newService(pgJWTSecret, pgEncKey, defaultLineageDays)
	d.Reset(credTables...)
	return db
}

// newService：按部署配置造一个被测服务。密钥给空串就是「没配」；
// 续期链上限就是配置项 worker_token_max_lineage_days，0 = 不封顶。
func (d *testDB) newService(jwtSecret, encKey string, maxLineageDays int) *Service {
	return &Service{JWTSecret: jwtSecret, MasterKey: encKey, MaxLineageDays: maxLineageDays, Now: d.clock.at}
}

// forCase：参数化用例各用各的干净库。参数化用例是同一个测试函数下的子测试，所以每个子测试自己清表、
// 自己起一个应用时钟。
// 顶层先 newDB：没给连接串时整个测试按预期 SKIP，而不是「父测试 PASS、子测试全 SKIP」。
func (d *testDB) forCase(t *testing.T) *testDB {
	t.Helper()
	c := &testDB{t: t, ctx: d.ctx, pool: d.pool, clock: &testClock{now: time.Now().UTC().Truncate(time.Second)}}
	c.cred = c.newService(pgJWTSecret, pgEncKey, defaultLineageDays)
	c.shared().Reset(credTables...)
	return c
}

// shared：把本包的 testDB 包成 pgtest.DB，调它的通用方法。
func (d *testDB) shared() *pgtest.DB {
	return &pgtest.DB{T: d.t, Ctx: d.ctx, Pool: d.pool}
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

// tx：开一个事务跑 fn，正常结束提交：fn 里看到的未提交数据都在这一个事务里，
// 出了它（下一个 tx）就是提交之后的数据。
func (d *testDB) tx(fn func(tx pgx.Tx)) {
	d.t.Helper()
	d.shared().Tx(fn)
}

// inTx：fn 的错误原样带回并回滚，用来接被测函数要报错的调用。
func (d *testDB) inTx(fn func(tx pgx.Tx) error) error {
	d.t.Helper()
	return control.InTx(d.ctx, d.pool, fn)
}

// now：测试的「现在」，统一取应用时钟。
func (d *testDB) now() time.Time { return d.clock.at() }

func mustUUID(d *testDB, id string) control.UUID {
	d.t.Helper()
	return pgtest.MustUUID(d.t, id)
}

// newID：一个新的 uuid4 的字符串写法。
func (d *testDB) newID() string { return pgtest.NewID(d.t) }

// textPtr：description / updated_by / created_by 这类可空文本的「有值」形态。
func textPtr(s string) *string { return &s }

// ─────────────────────────────────────────────────────────────
// 独立重算（不经过被测包）
// ─────────────────────────────────────────────────────────────

// refSHA256Hex：SHA-256 摘要的十六进制写法。
func refSHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// claimsOf：独立验签取出载荷。只用 tokens_test.go 里的独立参考原语
// （refMAC）和 py 的 JSON 解析——不经过被测的 Verify；密钥就是测试设进服务的那一把，
// 验签的「现在」是测试时钟。typ 不符、已过期、签名不对都是测试自身的错，直接点名。
func (d *testDB) claimsOf(token, typ string) *py.OD {
	d.t.Helper()
	payloadB64, sigB64, ok := strings.Cut(token, ".")
	if !ok {
		d.t.Fatalf("令牌不是「载荷.签名」两段")
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		d.t.Fatalf("签名段不是 base64url：%v", err)
	}
	if !hmac.Equal(refMAC(pgJWTSecret, typ+":"+payloadB64), sig) {
		d.t.Fatalf("令牌（typ=%s）用测试密钥验不过签名", typ)
	}
	payload, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		d.t.Fatalf("载荷段不是 base64url：%v", err)
	}
	v, err := py.DecodeJSONOrdered(payload)
	if err != nil {
		d.t.Fatalf("载荷不是合法 JSON：%v", err)
	}
	claims, ok := v.(*py.OD)
	if !ok {
		d.t.Fatalf("载荷不是对象：%T", v)
	}
	if got, _ := claims.Get("typ"); got != typ {
		d.t.Fatalf("载荷 typ = %v，应为 %q", got, typ)
	}
	if expOf(d.t, claims) <= float64(d.now().Unix()) {
		d.t.Fatalf("载荷在测试时钟上已经过期（exp=%v）", claimText(d.t, claims, "exp"))
	}
	return claims
}

// claimText / claimInt：载荷里的字符串 / 整数字段。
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

// sortedValue：把读回的对象转成 map / 切片，让 py.Dumps 走键名排序（比较对象时不看键序）。
func sortedValue(v any) any {
	switch p := v.(type) {
	case *py.OD:
		out := make(map[string]any, len(p.Keys))
		for _, k := range p.Keys {
			out[k] = sortedValue(p.Vals[k])
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(p))
		for k, item := range p {
			out[k] = sortedValue(item)
		}
		return out
	case []any:
		out := make([]any, len(p))
		for i, item := range p {
			out[i] = sortedValue(item)
		}
		return out
	}
	return v
}

// canon：任意值 → 键名排序后的规范 JSON（期望值一侧）。
func canon(t *testing.T, v any) string {
	t.Helper()
	out, err := py.Dumps(sortedValue(v))
	if err != nil {
		t.Fatalf("规范 JSON 写不出来：%v", err)
	}
	return out
}

// canonText：JSONB 文本 → 规范 JSON（库里读回的一侧），与期望值一侧按规范 JSON 比较。
func canonText(t *testing.T, text string) string {
	t.Helper()
	v, err := py.DecodeJSONOrdered([]byte(text))
	if err != nil {
		t.Fatalf("JSONB 文本解不开：%v", err)
	}
	return canon(t, v)
}

// ─────────────────────────────────────────────────────────────
// 断言辅助
// ─────────────────────────────────────────────────────────────

// asFault：被测函数报的错必须是领域错误，原样带回。
func asFault(t *testing.T, err error) *domain.Error {
	t.Helper()
	e, ok := domain.AsError(err)
	if !ok {
		t.Fatalf("应当是业务错误，得到 %T：%s", err, pgtest.Redact(err.Error()))
	}
	return e
}

// expect401：领域错误、401、错误码相符。
func expect401(t *testing.T, err error, code string) *domain.Error {
	t.Helper()
	return expectCode(t, err, code, 401)
}

// expectCode：领域错误的错误码与状态码相符。
func expectCode(t *testing.T, err error, code string, status int) *domain.Error {
	t.Helper()
	e := asFault(t, err)
	if e.Code != code || e.Status != status {
		t.Fatalf("code / 状态是 (%s, %d)，应为 (%s, %d)——%s", e.Code, e.Status, code, status, e.Message)
	}
	return e
}

// isValidation：错误是不是 Validation（错误码 / 状态取自类属性：422 validation_error）。
// 给同一个会话里顺序检查多条入参的循环用——失败信息里带上是哪一条。
func isValidation(err error) (*domain.Error, bool) {
	e, ok := domain.AsError(err)
	return e, ok && e.Status == 422 && e.Code == domain.CodeValidation
}

// expectValidation：被测函数报的必须是 Validation。
func expectValidation(t *testing.T, err error) *domain.Error {
	t.Helper()
	e, ok := isValidation(err)
	if !ok {
		t.Fatalf("应当是 Validation（422），得到 %s", faultRepr(err))
	}
	return e
}

// faultRepr：错误的一句话形态（连接串打码）。
func faultRepr(err error) string {
	if e, ok := domain.AsError(err); ok {
		return fmt.Sprintf("(%s, %d)——%s", e.Code, e.Status, e.Message)
	}
	return fmt.Sprintf("%T：%s", err, pgtest.Redact(err.Error()))
}

// expectNotFound：404 not_found。
func expectNotFound(t *testing.T, err error) *domain.Error {
	t.Helper()
	return expectCode(t, err, domain.CodeNotFound, 404)
}

// expectNoFault：被测函数不该报错。
func expectNoFault(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		e, ok := domain.AsError(err)
		if ok {
			t.Fatalf("不该报错，得到 (%s, %d)——%s", e.Code, e.Status, e.Message)
		}
		t.Fatalf("不该报错，得到 %T：%s", err, pgtest.Redact(err.Error()))
	}
}

// verifyChainOK：整链校验必须通过，且通过条数等于 n。
func verifyChainOK(d *testDB, tx pgx.Tx, chainID string, n int64) {
	d.t.Helper()
	res, err := audit.VerifyChain(d.ctx, tx, chainID)
	d.must(err)
	if !res.OK || res.Checked != n {
		d.t.Fatalf("链 %s 应当校验通过（%d 条），得到 ok=%v checked=%d（%s）",
			chainID, n, res.OK, res.Checked, res.BrokenReason)
	}
}

// chainOK：整链校验是否通过。
func chainOK(d *testDB, tx pgx.Tx, chainID string) bool {
	d.t.Helper()
	res, err := audit.VerifyChain(d.ctx, tx, chainID)
	d.must(err)
	return res.OK
}

// ─────────────────────────────────────────────────────────────
// 读表辅助（只用来取证，不经过被测包）
// ─────────────────────────────────────────────────────────────

// eventRow：audit_events 的一行。
type eventRow struct {
	seq       int64
	eventType string
	actor     string
	payload   string // JSONB 原文
}

// key：载荷里的一个键。
func (r eventRow) key(t *testing.T, name string) any {
	t.Helper()
	v, err := py.DecodeJSONOrdered([]byte(r.payload))
	if err != nil {
		t.Fatalf("载荷不是合法 JSON：%v", err)
	}
	obj, ok := v.(*py.OD)
	if !ok {
		t.Fatalf("载荷不是对象：%s", r.payload)
	}
	value, ok := obj.Get(name)
	if !ok {
		t.Fatalf("%s 事件的载荷里没有键 %q：%s", r.eventType, name, r.payload)
	}
	return value
}

// keyText：载荷里的一个字符串键。
func (r eventRow) keyText(t *testing.T, name string) string {
	t.Helper()
	s, ok := r.key(t, name).(string)
	if !ok {
		t.Fatalf("%s 事件的载荷里 %q 不是字符串：%s", r.eventType, name, r.payload)
	}
	return s
}

// text：整行渲染成文本，用来断言「明文 / 令牌没出现」。
func (r eventRow) text() string {
	return fmt.Sprintf("%d %s %s %s", r.seq, r.eventType, r.actor, r.payload)
}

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

// renderEvents：各条事件逐行渲染成文本，再拼接起来。
func renderEvents(events []eventRow) string {
	parts := make([]string, len(events))
	for i, e := range events {
		parts[i] = e.text()
	}
	return strings.Join(parts, "\n")
}

// eventTypes：各条事件的事件类型。
func eventTypes(events []eventRow) []string {
	out := make([]string, len(events))
	for i, e := range events {
		out[i] = e.eventType
	}
	return out
}

// countOf：一张表的行数。
func countOf(d *testDB, tx pgx.Tx, table string) int64 {
	d.t.Helper()
	var n int64
	d.must(tx.QueryRow(d.ctx, "SELECT COUNT(*) FROM "+table).Scan(&n))
	return n
}

// usedOf：票据已用次数。
func usedOf(d *testDB, tx pgx.Tx, ticketID string) int {
	d.t.Helper()
	var n int
	d.must(tx.QueryRow(d.ctx, "SELECT used_count FROM join_tickets WHERE ticket_id = $1", mustUUID(d, ticketID)).Scan(&n))
	return n
}

// rowsText：整张表每一行的 PG 文本形态，用来断言「明文在库里任何一列都没出现」。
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

// scalarText：取恰好一行的单列文本。
func scalarText(d *testDB, tx pgx.Tx, sql string, args ...any) string {
	d.t.Helper()
	var s string
	d.must(tx.QueryRow(d.ctx, sql, args...).Scan(&s))
	return s
}

// columnTexts：单列文本查询的全部行。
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

// credRow：worker_credentials 的一行。
type credRow struct {
	jti          string
	expiresAt    time.Time
	revokedAt    pgtype.Timestamptz
	issuedAt     time.Time
	lineageSince time.Time
}

// credRowOf：按 jti 取唯一的一行。
func credRowOf(d *testDB, tx pgx.Tx, jti string) credRow {
	d.t.Helper()
	var r credRow
	d.must(tx.QueryRow(d.ctx,
		"SELECT jti, expires_at, revoked_at, issued_at, lineage_since FROM worker_credentials WHERE jti = $1", jti).
		Scan(&r.jti, &r.expiresAt, &r.revokedAt, &r.issuedAt, &r.lineageSince))
	return r
}

// grantStatuses：SELECT status, revoke_reason FROM credential_grants 的全部行，每行写成规范 JSON
// 后排序。
func grantStatuses(d *testDB, tx pgx.Tx) []string {
	d.t.Helper()
	rows, err := tx.Query(d.ctx, "SELECT status, revoke_reason FROM credential_grants")
	d.must(err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var status string
		var reason pgtype.Text
		d.must(rows.Scan(&status, &reason))
		out = append(out, canon(d.t, []any{status, textValue(reason)}))
	}
	d.must(rows.Err())
	slices.Sort(out)
	return out
}

// textValue：可空文本列 → JSON 值（NULL → null）。
func textValue(v pgtype.Text) any {
	if !v.Valid {
		return nil
	}
	return v.String
}

// ─────────────────────────────────────────────────────────────
// 造数（用裸 SQL 造）
// ─────────────────────────────────────────────────────────────

// seedTenant：造一个租户：名字取 id 的前 8 位。
func seedTenant(d *testDB, tx pgx.Tx) string {
	d.t.Helper()
	id := d.newID()
	_, err := tx.Exec(d.ctx, "INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)",
		mustUUID(d, id), "t-"+id[:8])
	d.must(err)
	return id
}

// seedWorker：不凭票据、直接造一行工位（shell + python 能力、并发 1、strong 隔离）。
func seedWorker(d *testDB, tx pgx.Tx, tenantID string) string {
	d.t.Helper()
	id := d.newID()
	// 每个工位都必须在一个工位组里：放进租户的默认组
	group := pgtest.DefaultGroup(d.t, d.ctx, tx, tenantID)
	_, err := tx.Exec(d.ctx,
		"INSERT INTO workers (worker_id, tenant_id, hostname, os, capabilities, max_concurrent_tasks, version, "+
			"isolation_level, worker_group_id) VALUES ($1, $2, 'h', 'linux', '[\"shell\", \"python\"]'::jsonb, 1, 'test', 'strong', $3)",
		mustUUID(d, id), mustUUID(d, tenantID), mustUUID(d, group))
	d.must(err)
	return id
}

// newTicket：签一张可用 maxUses 次的注册票据（缺省时长、不记创建人）。
func newTicket(d *testDB, tx pgx.Tx, tenantID string, maxUses int) *JoinTicket {
	d.t.Helper()
	ticket, err := d.cred.CreateJoinTicket(d.ctx, tx, tenantID, maxUses, DefaultTicketTTL, nil, nil, nil)
	expectNoFault(d.t, err)
	return ticket
}

// regWorker：注册结果（registry.RegisterWorker 的返回值里，本包测试用得到的字段）。
type regWorker struct {
	workerID  string
	token     string
	expiresAt time.Time
}

// register：照 registry.RegisterWorker 的语句顺序，造一个「凭票据注册成功的工位」（os 是 linux）。这里只造数、
// 不调 RegisterWorker、不验它的拒绝分支（那是 registry 那一段测试的事）：按哈希锁票据 → 按 (租户, 主机名)
// 找已有工位行（重新注册复用）→ 插入 / 更新工位 → 票据用量 +1 → 真的调被测的 IssueWorkerToken
// （registry 内部就是这么拿工位令牌的）→ 记 worker.registered。注册参数：shell + python、并发 2、
// runner-protocol/1.0、strong。
func register(d *testDB, tx pgx.Tx, ticket *JoinTicket, hostname string) regWorker {
	d.t.Helper()
	return registerWithOS(d, tx, ticket, hostname, "linux")
}

// registerWithOS：register 的可以指定 os 的形态。
func registerWithOS(d *testDB, tx pgx.Tx, ticket *JoinTicket, hostname, osName string) regWorker {
	d.t.Helper()
	// 锁票据：库里只有票据密钥的哈希——自己算一遍 sha256 去找那一行
	var ticketID, tenantID control.UUID
	var expiresAt time.Time
	var revokedAt pgtype.Timestamptz
	var used, maxUses int
	d.must(tx.QueryRow(d.ctx,
		"SELECT ticket_id, tenant_id, expires_at, revoked_at, used_count, max_uses "+
			"FROM join_tickets WHERE secret_hash = $1 FOR UPDATE", refSHA256Hex(ticket.Secret)).
		Scan(&ticketID, &tenantID, &expiresAt, &revokedAt, &used, &maxUses))
	if tenantID.String() != ticket.TenantID || ticketID.String() != ticket.TicketID {
		d.t.Fatalf("夹具：票据行与签发结果对不上")
	}
	if revokedAt.Valid || !expiresAt.After(d.now()) || used >= maxUses {
		d.t.Fatalf("夹具：这张票据此刻注册不了（已吊销 / 已过期 / 已用尽）")
	}
	// 找已有的工位行：同主机名重新注册复用最早登记的那一行
	var workerID control.UUID
	err := tx.QueryRow(d.ctx,
		"SELECT worker_id FROM workers WHERE tenant_id = $1 AND hostname = $2 ORDER BY registered_at, worker_id LIMIT 1",
		tenantID, hostname).Scan(&workerID)
	reRegistered := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		d.must(err)
	}
	if !reRegistered {
		workerID = mustUUID(d, d.newID())
	}
	const caps, types = `["shell", "python"]`, `[]`
	if reRegistered {
		_, err = tx.Exec(d.ctx, "UPDATE workers SET os = $1, capabilities = $2::jsonb, task_types = $3::jsonb, "+
			"max_concurrent_tasks = $4, version = $5, isolation_level = $6, available = TRUE, running_tasks = 0, "+
			"last_heartbeat_at = now() WHERE worker_id = $7",
			osName, caps, types, 2, "runner-protocol/1.0", "strong", workerID)
	} else {
		group := pgtest.DefaultGroup(d.t, d.ctx, tx, tenantID.String())
		_, err = tx.Exec(d.ctx, "INSERT INTO workers (worker_id, tenant_id, hostname, os, capabilities, task_types, "+
			"max_concurrent_tasks, version, isolation_level, worker_group_id) "+
			"VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7, $8, $9, $10)",
			workerID, tenantID, hostname, osName, caps, types, 2, "runner-protocol/1.0", "strong", mustUUID(d, group))
	}
	d.must(err)
	// 票据用量 +1
	_, err = tx.Exec(d.ctx, "UPDATE join_tickets SET used_count = used_count + 1 WHERE ticket_id = $1", ticketID)
	d.must(err)
	issued, err := d.cred.IssueWorkerToken(d.ctx, tx, workerID.String(), tenantID.String(), WorkerTokenTTL, nil)
	expectNoFault(d.t, err)
	// 审计：worker.registered，actor 是 system，载荷与 registry 写的一致（不含票据密钥与令牌）
	_, err = audit.RecordWorker(d.ctx, tx, workerID.String(), audit.Entry{
		Type:  audit.WorkerRegistered,
		Actor: "system",
		Payload: map[string]any{
			"tenant_id": tenantID.String(), "hostname": hostname, "os": osName, "isolation_level": "strong",
			"capabilities": []any{"shell", "python"}, "task_types": []any{}, "max_concurrent_tasks": 2,
			"version": "runner-protocol/1.0", "ticket_id": ticketID.String(), "jti": issued.JTI,
			"re_registered": reRegistered,
		},
	})
	d.must(err)
	return regWorker{workerID: workerID.String(), token: issued.Token, expiresAt: issued.ExpiresAt}
}

// registeredOnly：租户 + 票据 + 凭票据注册的一个工位。
func registeredOnly(d *testDB, hostname string) (tenantID string, ticket *JoinTicket, rw regWorker) {
	d.t.Helper()
	d.tx(func(tx pgx.Tx) {
		tenantID = seedTenant(d, tx)
		ticket = newTicket(d, tx, tenantID, 1)
		rw = register(d, tx, ticket, hostname)
	})
	return tenantID, ticket, rw
}

// scopedTask：一个要求 shell 能力、带 credentials_scope 的任务（默认 strong 隔离）。
func scopedTask(d *testDB, tx pgx.Tx, tenantID string, scope []string) string {
	d.t.Helper()
	id := d.newID()
	scopeJSON, err := py.Dumps(scope)
	if err != nil {
		d.t.Fatalf("scope 写不成 JSON：%v", err)
	}
	_, err = tx.Exec(d.ctx, "INSERT INTO tasks (task_id, tenant_id, capabilities_required, payload, credentials_scope) "+
		"VALUES ($1, $2, '[\"shell\"]'::jsonb, '{}'::jsonb, $3::jsonb)", mustUUID(d, id), mustUUID(d, tenantID), scopeJSON)
	d.must(err)
	return id
}

// claimedTask：lease.Claim 的返回值里测试用到的字段。
type claimedTask struct {
	taskID       string
	fencingToken int64
}

// claimTask：真函数 lease.Claim。没有可领的任务返回 false——这样「队列交回来的
// 正是刚造的那个任务」仍然是测试断言得了的事。满载 / 没登记时 lease.Claim 报的错直接让测试失败。
func claimTask(d *testDB, tx pgx.Tx, tenantID, workerID string) (claimedTask, bool) {
	d.t.Helper()
	got, err := lease.Claim(d.ctx, tx, tenantID, workerID)
	d.must(err)
	if got == nil {
		return claimedTask{}, false
	}
	return claimedTask{taskID: got.TaskID, fencingToken: got.FencingToken}, true
}

// claimAndIssue：真实流程——lease.Claim 之后在同一事务里紧跟 IssueForClaim。
// ttl 为 0 即 lease.LeaseTTL；scope 原样传（空就是空列表，不是「用任务声明的 scope」）。
func claimAndIssue(d *testDB, tx pgx.Tx, tenantID, workerID string, scope []string, ttl time.Duration) (claimedTask, []ScopedGrant) {
	d.t.Helper()
	got, ok := claimTask(d, tx, tenantID, workerID)
	if !ok {
		d.t.Fatalf("队列里必须有可领的任务")
	}
	if ttl == 0 {
		ttl = lease.LeaseTTL
	}
	if scope == nil {
		scope = []string{}
	}
	grants, err := d.cred.IssueForClaim(d.ctx, tx, got.taskID, workerID, tenantID, scope, ttl)
	expectNoFault(d.t, err)
	return got, grants
}

// scopedFlow：scoped 令牌的一套场景：租户、工位、任务、代数与签出的 grant。
type scopedFlow struct {
	tenantID string
	worker   regWorker
	taskID   string
	fencing  int64
	grants   []ScopedGrant
}

// setupScoped：租户 + 凭证 + 已注册工位 + 带 scope 的任务，然后认领并签发 scoped 令牌。
// scope 缺省只有 LABEL；没给明文的 label 用 pw-<label>-NEVER-IN-ANY-TABLE。
func setupScoped(d *testDB) *scopedFlow {
	d.t.Helper()
	return setupScopedWith(d, []string{pgLabel}, nil)
}

func setupScopedWith(d *testDB, scope []string, plaintexts map[string]string) *scopedFlow {
	d.t.Helper()
	values := map[string]string{pgLabel: pgPlaintext}
	for k, v := range plaintexts {
		values[k] = v
	}
	var flow scopedFlow
	d.tx(func(tx pgx.Tx) {
		flow.tenantID = seedTenant(d, tx)
		for _, label := range scope {
			secret, ok := values[label]
			if !ok {
				secret = "pw-" + label + "-NEVER-IN-ANY-TABLE"
			}
			_, err := d.cred.PutSecret(d.ctx, tx, flow.tenantID, label, secret, nil, nil)
			expectNoFault(d.t, err)
		}
		ticket := newTicket(d, tx, flow.tenantID, 1)
		flow.worker = register(d, tx, ticket, "h1")
		flow.taskID = scopedTask(d, tx, flow.tenantID, scope)
	})
	var claimed string
	d.tx(func(tx pgx.Tx) {
		got, grants := claimAndIssue(d, tx, flow.tenantID, flow.worker.workerID, scope, 0)
		flow.fencing, flow.grants = got.fencingToken, grants
		claimed = got.taskID
	})
	if claimed != flow.taskID {
		d.t.Fatalf("队列交回来的任务 %s 不是刚造的那个 %s", claimed, flow.taskID)
	}
	return &flow
}

// markRunning：真函数 lease.MarkRunning（claimed → running）。
func markRunning(d *testDB, tx pgx.Tx, taskID, workerID string, fencing int64) {
	d.t.Helper()
	d.must(lease.MarkRunning(d.ctx, tx, lease.Fenced{TaskID: taskID, WorkerID: workerID, FencingToken: fencing}))
}

// markVerifying：真函数 lease.MarkVerifying（running → verifying）。
func markVerifying(d *testDB, tx pgx.Tx, taskID, workerID string, fencing int64, resultRef string) {
	d.t.Helper()
	d.must(lease.MarkVerifying(d.ctx, tx, lease.Fenced{TaskID: taskID, WorkerID: workerID, FencingToken: fencing}, resultRef))
}

// completeTask：真函数 lease.Complete（verifying → completed）——任务离开本工位，租约收尾、工位负载 -1。
func completeTask(d *testDB, tx pgx.Tx, taskID, workerID string, fencing int64) {
	d.t.Helper()
	d.must(lease.Complete(d.ctx, tx, lease.Fenced{TaskID: taskID, WorkerID: workerID, FencingToken: fencing}))
}

// renewWith：另开一个事务：先认证，再续期；
// 认证或续期报错就回滚，错误原样带回。
func renewWith(d *testDB, token string) (*IssuedToken, error) {
	d.t.Helper()
	var issued *IssuedToken
	err := d.inTx(func(tx pgx.Tx) error {
		ident, err := d.cred.AuthenticateWorker(d.ctx, tx, token)
		if err != nil {
			return err
		}
		issued, err = d.cred.RenewWorkerToken(d.ctx, tx, *ident)
		return err
	})
	return issued, err
}
