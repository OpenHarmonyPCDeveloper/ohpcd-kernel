package worker_groups

// 工位组不连库的部分：输入校验、按名字找组、移组与删组都先锁组。runs-on.group 的写法在 runs 包
// （workflow_group_test.go），接口层的权限与接线在 api 包（handlers_worker_groups_test.go），认领 / 登记 SQL 里的
// 组条件在 lease、registry、credential 三个包；真 PG 上的增删改查与认领在 worker_groups_pgtest_test.go。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	wgGroup  = "11111111-1111-4111-8111-111111111111"
	wgTenant = "22222222-2222-4222-8222-222222222222"
	wgRepo   = "33333333-3333-4333-8333-333333333333"
	wgWorker = "44444444-4444-4444-8444-444444444444"
)

func isValidation(t *testing.T, what string, err error) {
	t.Helper()
	de, ok := domain.AsError(err)
	if !ok || de.Status != 422 || de.Code != domain.CodeValidation {
		t.Errorf("%s：想要 422 validation_error，得到 %v", what, err)
	}
}

// ─────────────────────────────────────────────────────────────
// 输入校验（纯函数）
// ─────────────────────────────────────────────────────────────

// Python：test_bad_group_names_are_rejected
func TestBadGroupNamesAreRejected(t *testing.T) {
	for _, value := range []any{"", " big", "big ", " a", 7, json.Number("7"), nil, strings.Repeat("g", 65), "a\nb"} {
		if _, err := nameArg(value); err == nil {
			t.Errorf("组名 %v 应当被拒", value)
		} else {
			isValidation(t, py.Repr(value), err)
		}
	}
}

// Python：test_good_group_names_are_kept_as_written
func TestGoodGroupNamesAreKeptAsWritten(t *testing.T) {
	if got, err := nameArg("HarmonyOS-专机"); err != nil || got != "HarmonyOS-专机" {
		t.Errorf("nameArg(HarmonyOS-专机) = %q, %v", got, err)
	}
}

// Python：test_visibility_must_be_all_or_selected
func TestVisibilityMustBeAllOrSelected(t *testing.T) {
	for _, value := range []any{"everyone", "ALL", "all ", nil, 1} {
		if _, err := visibilityArg(value); err == nil {
			t.Errorf("visibility %v 应当被拒", value)
		} else {
			isValidation(t, py.Repr(value), err)
		}
	}
}

// Python：test_description_may_be_empty_but_not_control_characters
func TestDescriptionMayBeEmptyButNotControlCharacters(t *testing.T) {
	if got, err := descriptionArg(nil); err != nil || got != "" {
		t.Errorf("descriptionArg(nil) = %q, %v", got, err)
	}
	if got, err := descriptionArg("  给鸿蒙真机用\n两台 "); err != nil || got != "给鸿蒙真机用\n两台" {
		t.Errorf("说明去掉首尾空白、保留换行：得到 %q, %v", got, err)
	}
	if _, err := descriptionArg("a\x00b"); err == nil {
		t.Error("带空字符的说明应当被拒")
	} else {
		isValidation(t, "带空字符的说明", err)
	}
	if _, err := descriptionArg(strings.Repeat("x", 501)); err == nil {
		t.Error("501 个字符的说明应当被拒")
	} else {
		isValidation(t, "501 个字符的说明", err)
	}
}

// Python：test_flags_must_real_booleans
func TestFlagsMustRealBooleans(t *testing.T) {
	if got, err := flagArg(false, "is_default"); err != nil || got {
		t.Errorf("flagArg(false) = %v, %v", got, err)
	}
	for _, value := range []any{0, 1, json.Number("1"), "true", nil} {
		if _, err := flagArg(value, "is_default"); err == nil {
			t.Errorf("is_default = %v 应当被拒", value)
		} else {
			isValidation(t, "is_default = "+py.Repr(value), err)
		}
	}
}

// Python：test_repo_ids_are_uuids_and_deduplicated_in_order
func TestRepoIDsAreUUIDsAndDeduplicatedInOrder(t *testing.T) {
	got, err := RepoIDs([]any{wgRepo, wgGroup, wgRepo})
	if err != nil || strings.Join(got, ",") != wgRepo+","+wgGroup {
		t.Errorf("去重（保序）：得到 %v, %v", got, err)
	}
	many := make([]any, 501)
	for i := range many {
		many[i] = wgRepo
	}
	for _, value := range []any{[]any{}, "abc", []any{wgRepo, "not-a-uuid"}, many, nil} {
		if _, err := RepoIDs(value); err == nil {
			t.Errorf("repo_ids %v 应当被拒", py.Repr(value))
		} else {
			isValidation(t, "repo_ids "+py.Repr(value), err)
		}
	}
}

// ─────────────────────────────────────────────────────────────
// 按名字找组
// ─────────────────────────────────────────────────────────────

// wgTx：按顺序应答的假事务——QueryRow 依次回 rows 里的一行（nil = 没有这一行），并记下每条语句的先后
// （calls：Q 开头是 QueryRow，E 开头是 Exec）。execErr 非空时，只有正文与 failOn 相同的那条 Exec 报这个错
// （用来在某一步停下来；保存点的三条语句照常放行）。
type wgTx struct {
	pgx.Tx
	rows    [][]any
	calls   []string
	execErr error
	failOn  string
	pos     int
	args    [][]any // 与 calls 里 Q 开头的条目一一对应
}

func (tx *wgTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	tx.calls = append(tx.calls, "Q "+sql)
	tx.args = append(tx.args, args)
	var vals []any
	if tx.pos < len(tx.rows) {
		vals = tx.rows[tx.pos]
	}
	tx.pos++
	if vals == nil {
		return wgErrRow{pgx.ErrNoRows}
	}
	return wgValsRow{vals: vals}
}

func (tx *wgTx) Exec(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	tx.calls = append(tx.calls, "E "+sql)
	if tx.execErr != nil && sql == tx.failOn {
		return pgconn.CommandTag{}, tx.execErr
	}
	return pgconn.CommandTag{}, nil
}

// at：某条语句在 calls 里的下标（找不到是 -1）。
func (tx *wgTx) at(prefix, sql string) int {
	for i, call := range tx.calls {
		if call == prefix+" "+sql {
			return i
		}
	}
	return -1
}

type wgErrRow struct{ err error }

func (r wgErrRow) Scan(_ ...any) error { return r.err }

type wgValsRow struct{ vals []any }

func (r wgValsRow) Scan(dest ...any) error {
	if len(dest) != len(r.vals) {
		return errors.New("假行的列数不对")
	}
	for i, d := range dest {
		if err := wgAssign(d, r.vals[i]); err != nil {
			return err
		}
	}
	return nil
}

// wgAssign：假行的一列赋给扫描目标（只认这个包的语句扫用到的几种目标）。
func wgAssign(dst, src any) error {
	bad := func() error { return fmt.Errorf("假行的值是 %T，语句要扫进 %T", src, dst) }
	switch d := dst.(type) {
	case *control.UUID:
		v, ok := src.(control.UUID)
		if !ok {
			return bad()
		}
		*d = v
	case *string:
		v, ok := src.(string)
		if !ok {
			return bad()
		}
		*d = v
	case *bool:
		v, ok := src.(bool)
		if !ok {
			return bad()
		}
		*d = v
	case *int64:
		v, ok := src.(int64)
		if !ok {
			return bad()
		}
		*d = v
	case *int:
		v, ok := src.(int)
		if !ok {
			return bad()
		}
		*d = v
	case *pgtype.Timestamptz:
		v, ok := src.(pgtype.Timestamptz)
		if !ok {
			return bad()
		}
		*d = v
	default:
		return fmt.Errorf("假行不认识目标类型 %T", dst)
	}
	return nil
}

// wgGroupRow：一条非默认组的行（按 groupCols 的列序）。now 是 Python 测试里那个时刻。最后一列是 source_direct
// （Go 版独有，缺省关）。
func wgGroupRow(now time.Time, name string, isDefault bool) []any {
	gid, _ := control.ParseUUID(wgGroup)
	tid, _ := control.ParseUUID(wgTenant)
	return []any{gid, tid, name, "", "selected", isDefault, "admin", pgtype.Timestamptz{Time: now, Valid: true},
		"admin", pgtype.Timestamptz{Time: now, Valid: true}, int64(2), int64(1), false}
}

// Python：test_group_named_folds_the_name_and_reports_a_missing_group
func TestGroupNamedFoldsTheNameAndReportsAMissingGroup(t *testing.T) {
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	tx := &wgTx{rows: [][]any{wgGroupRow(now, "Team A", false)}}
	found, err := GroupNamed(context.Background(), tx, wgTenant, "TEAM a")
	if err != nil {
		t.Fatalf("group_named：%v", err)
	}
	if got, _ := found.Get("group_id"); got != wgGroup {
		t.Errorf("group_id = %v", got)
	}
	if got, _ := found.Get("name"); got != "Team A" {
		t.Errorf("name = %v（库里存的是原样）", got)
	}
	if got, _ := found.Get("worker_count"); got != int64(2) {
		t.Errorf("worker_count = %v", got)
	}
	if got, _ := found.Get("repository_count"); got != int64(1) {
		t.Errorf("repository_count = %v", got)
	}
	// 按名字找组只发一条语句；查的时候把名字折成小写（比对不分大小写）
	if len(tx.calls) != 1 || tx.calls[0] != "Q "+byName.SQL {
		t.Fatalf("应当只发一条 _BY_NAME，实际 %d 条", len(tx.calls))
	}
	fold := wgTenant
	if len(tx.args) == 1 && len(tx.args[0]) == 2 {
		if s, ok := tx.args[0][1].(string); ok {
			fold = s
		}
	}
	if fold != "team a" {
		t.Errorf("折过之后拿来比对的名字 = %q，应为 team a", fold)
	}
	if _, err := GroupNamed(context.Background(), &wgTx{}, wgTenant, "Team A"); err == nil {
		t.Error("找不到时应当报 NotFound")
	} else if de, ok := domain.AsError(err); !ok || de.Status != 404 {
		t.Errorf("找不到时应当是 404，得到 %v", err)
	}
	for _, c := range []struct{ tenant, name string }{{wgTenant, " padded "}, {"not-a-uuid", "Team A"}} {
		if _, err := GroupNamed(context.Background(), &wgTx{}, c.tenant, c.name); err == nil {
			t.Errorf("tenant %q / name %q 应当被拒", c.tenant, c.name)
		} else {
			isValidation(t, "tenant "+c.tenant+" / name "+c.name, err)
		}
	}
}

// Python：test_moving_and_deleting_lock_the_group_before_counting_workers——移组与删组都先锁组：
// 数到「组里没有工位」之后不会再有工位移进来。
func TestMovingAndDeletingLockTheGroupBeforeTouchingWorkers(t *testing.T) {
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)

	// 移组：第一条语句是带锁的 get_group，第二条才是锁工位行（这里让工位不存在，停在半路上）
	tx := &wgTx{rows: [][]any{wgGroupRow(now, "big", false), nil}}
	if _, err := MoveWorker(context.Background(), tx, wgWorker, wgGroup, "admin"); err == nil {
		t.Fatal("工位不存在时应当报 NotFound")
	}
	if lock, worker := tx.at("Q", getGroupLock.SQL), tx.at("Q", workerGroupLock.SQL); lock != 0 || worker != 1 {
		t.Errorf("移组的语句先后：带锁的 get_group 在第 %d 条、锁工位行在第 %d 条，应为 0 与 1（共 %d 条）",
			lock, worker, len(tx.calls))
	}

	// 删组：带锁的 get_group → 数组里的工位 → 删除；数出还有工位时不删
	tx = &wgTx{rows: [][]any{wgGroupRow(now, "big", false), []any{int64(0)}}}
	tx.execErr = errors.New("停在删除这一步")
	tx.failOn = deleteGroup.SQL
	if err := DeleteGroup(context.Background(), tx, wgGroup, "admin"); err == nil || err.Error() != "停在删除这一步" {
		t.Fatalf("删组应当在删除这一步停下，得到 %v", err)
	}
	lock, count, del := tx.at("Q", getGroupLock.SQL), tx.at("Q", workersInGroup.SQL), tx.at("E", deleteGroup.SQL)
	if lock != 0 || count != 1 || del < count {
		t.Errorf("删组的语句先后：带锁的 get_group 在第 %d 条、数组里的工位在第 %d 条、删除在第 %d 条", lock, count, del)
	}

	// 组里还有工位 → 409 group_not_empty，不发删除
	tx = &wgTx{rows: [][]any{wgGroupRow(now, "big", false), []any{int64(2)}}}
	err := DeleteGroup(context.Background(), tx, wgGroup, "admin")
	de, ok := domain.AsError(err)
	if !ok || de.Status != 409 || de.Code != "group_not_empty" {
		t.Fatalf("组里还有工位时应当是 409 group_not_empty，得到 %v", err)
	}
	if tx.at("E", deleteGroup.SQL) >= 0 {
		t.Error("组里还有工位时不该发删除")
	}

	// 默认组删不掉：409 default_group，连数组里的工位都不数
	tx = &wgTx{rows: [][]any{wgGroupRow(now, "Default", true)}}
	if err := DeleteGroup(context.Background(), tx, wgGroup, "admin"); err == nil {
		t.Fatal("默认组应当删不掉")
	} else {
		isCode(t, err, 409, "default_group")
	}
	if tx.at("Q", workersInGroup.SQL) >= 0 {
		t.Error("默认组删不掉：不该再去数组里的工位")
	}
}

// 设为默认：每条语句拿到的参数名都要对得上。
//
// Stmt.Args 要求键集与语句正好相等，多一个键就是一个 500。假事务不看参数名，
// 所以这一条同时钉住语句的先后与「没有多出来的参数」。
func TestMakingAGroupDefaultGivesEveryStatementItsOwnArguments(t *testing.T) {
	ctx := context.Background()
	// 租户原来没有默认组：没有被顶替的组
	tx := &wgTx{}
	replaced, err := makeDefault(ctx, tx, wgTenant, wgGroup, "admin")
	if err != nil || replaced != nil {
		t.Fatalf("租户原来没有默认组：应当不报错、没有被顶替的组，得到 %v, %v", replaced, err)
	}
	previous, clear, set := tx.at("Q", previousDefault.SQL), tx.at("E", clearDefault.SQL), tx.at("E", setDefault.SQL)
	if previous != 0 || clear < previous || set < clear {
		t.Errorf("设为默认的语句先后：查原来的默认组在第 %d 条、清掉别的默认在第 %d 条、设为默认在第 %d 条",
			previous, clear, set)
	}
	// 租户已有默认组：被顶替的是它
	old, _ := control.ParseUUID("55555555-5555-4555-8555-555555555555")
	tx = &wgTx{rows: [][]any{{old}}}
	replaced, err = makeDefault(ctx, tx, wgTenant, wgGroup, "admin")
	if err != nil || replaced == nil || *replaced != "55555555-5555-4555-8555-555555555555" {
		t.Fatalf("租户已有默认组：应当不报错、被顶替的是它，得到 %v, %v", replaced, err)
	}
}

// isCode：断言 err 是指定状态码与 code 的业务错误。
func isCode(t *testing.T, err error, status int, code string) {
	t.Helper()
	de, ok := domain.AsError(err)
	if !ok || de.Status != status || de.Code != code {
		t.Errorf("想要 %d %s，得到 %v", status, code, err)
	}
}
