// Package pgtest 是控制面各包真 PG 测试的公共设施，只被 *_test.go 引用。
//
// 跑法：OHPCD_CONTROL_TEST_DB_URL 指向一个**可丢弃**的 PG 库（迁移没登记全也没关系，Open 会补上没登记的）；未设置时整组跳过。
// 每个测试开头 TRUNCATE 相关的表（连带租户 / 任务 / 工位 / 仓库 / 租约）——
// 所以库名不以 _test 结尾的一律拒绝、一条都不跑：把 env 指到运行库上时，宁可测试报错，也不能把数据清掉。
package pgtest

import (
	"context"
	"errors"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
)

const envKey = "OHPCD_CONTROL_TEST_DB_URL"

type DB struct {
	T    *testing.T
	Ctx  context.Context
	Pool *pgxpool.Pool
}

var (
	sharedPool *pgxpool.Pool
	sharedErr  error
	sharedOnce sync.Once
	// schemaMu 保护下面两项：测试库的迁移整个进程补一次；后来又有测试交进来别的功能包的迁移时再补一次
	schemaMu    sync.Mutex
	schemaDone  bool
	featureSets []control.MigrationSet // 各个测试交进来的功能包的迁移，按归属去重
)

// Open：测试用的数据库（进程里共用一个连接池），先给库补上没登记的迁移（每个测试进程一次；后来又有测试交进来别的
// 功能包的迁移时再补一次）。不清表——各包的表清单不同，见 Reset。未设置连接串时整组跳过。
//
// features 是这个包的测试要用的功能包的迁移（CI、AI 的测试把自己那一份交进来，见各自的 migrations 包）；不带就是只装
// 内核的库。内核的测试要借「一个功能包」时用 OpenSample。
//
// 补迁移放在这里，不放在某一个包的夹具里：被测代码读的列可能来自测试库还没登记的迁移（如给 tasks 加
// min_protocol_minor 的那一个，认领语句就读它），交叉测试按包清单的次序一个包一个进程地跑，不能指望哪个包先把它补上。
func Open(t *testing.T, features ...control.MigrationSet) *DB {
	t.Helper()
	dbURL := os.Getenv(envKey)
	if dbURL == "" {
		t.Skip(envKey + " 未设置——跳过需要真 PG 的测试")
	}
	Guard(t, dbURL)
	sharedOnce.Do(func() {
		pool, err := control.OpenPool(context.Background(), dbURL)
		if err != nil {
			sharedErr = err
			return
		}
		sharedPool = pool
	})
	if sharedErr != nil {
		t.Fatalf("打开测试用的数据库失败：%s", Redact(sharedErr.Error()))
	}
	schemaMu.Lock()
	defer schemaMu.Unlock()
	added := addFeatureSets(features)
	if !schemaDone || added {
		_, schemaErr := Migrate(context.Background(), sharedPool, featureSets...)
		schemaDone = schemaErr == nil
		if schemaErr != nil {
			t.Fatalf("给测试用的数据库补迁移失败：%s", Redact(schemaErr.Error()))
		}
	}
	return &DB{T: t, Ctx: context.Background(), Pool: sharedPool}
}

// addFeatureSets：记下测试交进来的功能包的迁移（同一个归属只留第一份）。有新的归属时返回真。
func addFeatureSets(features []control.MigrationSet) bool {
	added := false
	for _, set := range features {
		known := false
		for _, have := range featureSets {
			if have.Owner == set.Owner {
				known = true
				break
			}
		}
		if !known {
			featureSets = append(featureSets, set)
			added = true
		}
	}
	return added
}

// Close：关掉共享连接池（测试进程的 TestMain 里调）。连接池整个进程只开一次，不关也会随进程退出。
func Close() {
	if sharedPool != nil {
		sharedPool.Close()
	}
}

// Guard：库名不以 _test 结尾（含取不出库名）一律拒绝——这组测试会清空目标库里的全部表。
func Guard(t *testing.T, dbURL string) {
	t.Helper()
	if name := DBNameOf(dbURL); !strings.HasSuffix(name, "_test") {
		t.Fatalf("拒绝在库名不是 *_test 的库上跑这组测试（库名 %q）——它们会清空全部表", name)
	}
}

// DBNameOf：连接串里的库名。URL 形式取路径或 ?dbname= / ?database=；key=value 形式取 dbname= / database=。
// 取不出来返回空串（按拒绝处理）。
func DBNameOf(dbURL string) string {
	if u, err := url.Parse(control.NormalizeDSN(dbURL)); err == nil {
		if name := u.Query().Get("dbname"); name != "" {
			return name
		}
		if name := u.Query().Get("database"); name != "" {
			return name
		}
		if u.Scheme == "postgres" || u.Scheme == "postgresql" {
			return strings.TrimPrefix(u.Path, "/")
		}
	}
	// key=value 形式（host=h 这种开头带冒号，url.Parse 读不了，直接扫键）
	for _, kv := range strings.Fields(dbURL) {
		k, v, ok := strings.Cut(kv, "=")
		if ok && (k == "dbname" || k == "database") && v != "" {
			return strings.Trim(v, `"'`)
		}
	}
	return ""
}

// Reset：清空给定的表。SET LOCAL 只对本事务有效，所以和 TRUNCATE 同事务；上一个测试若漏了没结束的事务，
// TRUNCATE 会在锁上一直等——给它 10 秒，变成一条明确的超时报错。
func (d *DB) Reset(tables ...string) {
	d.T.Helper()
	d.Exec("SET LOCAL lock_timeout = '10s'", "TRUNCATE "+strings.Join(tables, ", ")+" RESTART IDENTITY CASCADE")
}

// WithTimeout：派生一个带期限的副本——并发用例靠它在死锁时明确失败，而不是挂到测试超时。
func (d *DB) WithTimeout(timeout time.Duration) (*DB, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(d.Ctx, timeout)
	return &DB{T: d.T, Ctx: ctx, Pool: d.Pool}, cancel
}

// Must：意外的错误即测试失败（连接串打码后报出）。
func (d *DB) Must(err error) {
	d.T.Helper()
	Check(d.T, err)
}

// Check：同 Must，给自带 *testing.T 的调用方。
func Check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("意外的错误：%s", Redact(err.Error()))
	}
}

// Exec：一个事务里依次执行几条无参语句。
func (d *DB) Exec(sqls ...string) {
	d.T.Helper()
	d.Must(control.InTx(d.Ctx, d.Pool, func(tx pgx.Tx) error {
		for _, sql := range sqls {
			if _, err := tx.Exec(d.Ctx, sql); err != nil {
				return err
			}
		}
		return nil
	}))
}

// ExecSQL：独立事务里执行一条带参语句（篡改 / 造数用）。
func (d *DB) ExecSQL(sql string, args ...any) {
	d.T.Helper()
	d.Must(control.InTx(d.Ctx, d.Pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(d.Ctx, sql, args...)
		return err
	}))
}

// ExecExpectErr：执行一条数据库应当拒绝的语句，返回数据库给的错误。
func (d *DB) ExecExpectErr(sql string, args ...any) error {
	d.T.Helper()
	err := control.InTx(d.Ctx, d.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(d.Ctx, sql, args...); err != nil {
			return err
		}
		return errors.New("数据库竟然接受了")
	})
	if err == nil {
		d.T.Fatalf("语句本该被拒绝：%s", sql)
	}
	return err
}

// Tx：开一个事务跑 fn，正常结束提交。fn 里断言失败（Fatal）时 fn 不会返回，InTx 等不到它——
// 这里自己回滚，别把带着行锁的事务漏给下一个测试。
func (d *DB) Tx(fn func(tx pgx.Tx)) {
	d.T.Helper()
	d.Must(control.InTx(d.Ctx, d.Pool, func(tx pgx.Tx) error {
		done := false
		defer func() {
			if !done {
				_ = tx.Rollback(d.Ctx)
			}
		}()
		fn(tx)
		done = true
		return nil
	}))
}

// Run：开一个事务跑 fn，提交，把 fn 的返回值与错误原样带回——被测函数返回错误就是用例的一部分时用。
func Run[A any](d *DB, fn func(tx pgx.Tx) (A, error)) (A, error) {
	d.T.Helper()
	var out A
	err := control.InTx(d.Ctx, d.Pool, func(tx pgx.Tx) error {
		var inner error
		out, inner = fn(tx)
		return inner
	})
	return out, err
}

// ManualTx：由测试自己提交 / 回滚的事务。
// 没提交就结束了测试，Cleanup 里回滚——不会留下一个打开的事务把后面所有测试的 TRUNCATE 堵死。
type ManualTx struct {
	DB   *DB
	Tx   pgx.Tx
	done bool
}

func (d *DB) Begin() *ManualTx {
	d.T.Helper()
	tx, err := d.Pool.Begin(d.Ctx)
	d.Must(err)
	m := &ManualTx{DB: d, Tx: tx}
	d.T.Cleanup(func() {
		if !m.done {
			_ = tx.Rollback(context.Background())
		}
	})
	return m
}

func (m *ManualTx) Rollback() {
	m.DB.T.Helper()
	m.DB.Must(m.Tx.Rollback(m.DB.Ctx))
	m.done = true
}

func (m *ManualTx) Commit() {
	m.DB.T.Helper()
	m.DB.Must(m.Tx.Commit(m.DB.Ctx))
	m.done = true
}

// ListenWake：起一个数据库事件监听（control.ListenWake——接口进程与验收器用的是同一个函数），等它开始听之后
// 交出收到的通知种类；第二个返回值把监听停掉。给「这一处事务真的发了通知」这类用例用。
// 只看「到没到」：各段快了多少由时延量具脚本在运行环境里量。
func ListenWake(t *testing.T, dbURL string) (<-chan string, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	got := make(chan string, 16)
	go control.ListenWake(ctx, dbURL, func(kind string) { got <- kind }, func() { close(ready) })
	select {
	case <-ready:
	case <-time.After(15 * time.Second):
		cancel()
		t.Fatal("监听 15 秒内没有连上")
	}
	return got, cancel
}

// ExpectWake：至多 5 秒内应收到种类为 want 的通知。
func ExpectWake(t *testing.T, got <-chan string, want string) {
	t.Helper()
	select {
	case kind := <-got:
		if kind != want {
			t.Fatalf("收到的通知是 %q，应为 %q", kind, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("提交之后 5 秒内没有收到 %q 的通知", want)
	}
}

// ExpectNoWake：这段时间里（0.7 秒）不该有任何通知。
func ExpectNoWake(t *testing.T, got <-chan string) {
	t.Helper()
	select {
	case kind := <-got:
		t.Fatalf("不该有通知，却收到了 %q", kind)
	case <-time.After(700 * time.Millisecond):
	}
}

// MustUUID：解析一个必须合法的 uuid（造数时用）。
func MustUUID(t *testing.T, s string) control.UUID {
	t.Helper()
	u, err := control.ParseUUID(s)
	if err != nil || !u.Valid {
		t.Fatalf("不是合法的 uuid：%q（%v）", s, err)
	}
	return u
}

// DefaultGroup：这个租户的默认工位组——没有就建一个（名叫 Default、对全部仓库
// 开放），返回组编号。workers.worker_group_id 不许为空：夹具里不凭票据、直接往 workers 插行的用例
// 先取它（对全部仓库开放的组，认领条件对这类用例的任务恒成立）。在给定的事务里做，与随后的插入同一个事务。
func DefaultGroup(t *testing.T, ctx context.Context, tx pgx.Tx, tenantID string) string {
	t.Helper()
	tid := MustUUID(t, tenantID)
	_, err := tx.Exec(ctx, "INSERT INTO worker_groups (group_id, tenant_id, name, description, visibility, is_default, "+
		"created_by, updated_by) SELECT gen_random_uuid(), t.tenant_id, 'Default', '', 'all', TRUE, 'system', 'system' "+
		"FROM tenants t WHERE t.tenant_id = $1 "+
		"AND NOT EXISTS (SELECT 1 FROM worker_groups g WHERE g.tenant_id = t.tenant_id AND g.is_default)", tid)
	if err != nil {
		t.Fatalf("建默认工位组：%v", err)
	}
	var id string
	err = tx.QueryRow(ctx, "SELECT group_id::text FROM worker_groups WHERE tenant_id = $1 AND is_default", tid).Scan(&id)
	if err != nil {
		t.Fatalf("取默认工位组：%v", err)
	}
	return id
}

// NewID：一个新的 uuid4 的字符串写法。
func NewID(t *testing.T) string {
	t.Helper()
	u, err := control.NewUUID4()
	if err != nil {
		t.Fatalf("取不到 uuid4：%v", err)
	}
	return u.String()
}

// NewIDOrPanic：同 NewID，给没有 *testing.T 的辅助函数用；只有 crypto/rand 出错才会 panic。
func NewIDOrPanic() string {
	u, err := control.NewUUID4()
	if err != nil {
		panic(err)
	}
	return u.String()
}

var (
	dsnKVRe  = regexp.MustCompile(`(?i)\b(host|user|password|dbname|database|port)=\S+`)
	dsnURLRe = regexp.MustCompile(`://[^@\s/]+@`)
)

// Redact：连接类错误里常带着 host= / user= / database= 或 user:pass@host——报出来之前打码。
func Redact(s string) string {
	return dsnKVRe.ReplaceAllString(dsnURLRe.ReplaceAllString(s, "://***@"), "$1=…")
}
