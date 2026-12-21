package lease

// 认领时按工位组过滤。登记与票据的 SQL 里记下组的那几条在 registry、credential 两个包的测试里。

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
)

func TestClaimOnlyOffersTasksTheWorkersGroupCanUse(t *testing.T) {
	sql := pickTask.Src
	for _, frag := range []string{
		":group_visibility = 'all'",
		"OR t.repo_id IS NULL",
		"gr.group_id = CAST(:worker_group_id AS uuid) AND gr.repo_id = t.repo_id",
		"t.worker_group_id IS NULL",
		"t.worker_group_id = CAST(:worker_group_id AS uuid)",
	} {
		if !strings.Contains(sql, frag) {
			t.Errorf("选任务的 SQL 里没有 %q", frag)
		}
	}
}

// claimTx：认领用的假事务——第一条 QueryRow（锁工位行）回 row，第二条（读登记人、清理状态与版本号）
// 回 stateRow，之后的一律没有行（没有可领的任务）；每条语句的实参记在 queries 里。
type claimTx struct {
	pgx.Tx
	row      []any
	stateRow []any
	queries  [][]any
	args     [][]any
}

func (tx *claimTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	tx.queries = append(tx.queries, []any{sql})
	tx.args = append(tx.args, args)
	switch len(tx.queries) {
	case 1:
		return claimRow{row: tx.row}
	case 2:
		return claimRow{row: tx.stateRow}
	}
	return claimRow{err: pgx.ErrNoRows}
}

// claimStateRow：锁住工位行之后读到的登记人、清理状态与版本号（没有登记人、不在清理中）。
var claimStateRow = []any{(*string)(nil), false, "runner-protocol/1.0"}

type claimRow struct {
	row []any
	err error
}

func (r claimRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) != len(r.row) {
		return fmt.Errorf("假行有 %d 列，语句要扫 %d 列", len(r.row), len(dest))
	}
	for i, d := range dest {
		if reflect.TypeOf(d).Elem() != reflect.TypeOf(r.row[i]) {
			return fmt.Errorf("第 %d 列：假行是 %T，语句要扫进 %T", i+1, r.row[i], d)
		}
		reflect.ValueOf(d).Elem().Set(reflect.ValueOf(r.row[i]))
	}
	return nil
}

// 组与可见范围与工位行在同一把锁下读出：
// 认领的过程中工位不会被挪到别的组。这里看传给选任务语句的真的实参。
func TestClaimReadsTheGroupFromTheLockedWorkerRow(t *testing.T) {
	for _, frag := range []string{"w.worker_group_id, g.visibility AS group_visibility", "FOR UPDATE OF w"} {
		if !strings.Contains(lockWorker.Src, frag) {
			t.Errorf("锁工位行的 SQL 里没有 %q", frag)
		}
	}
	group, _ := control.ParseUUID("44444444-4444-4444-8444-444444444444")
	tx := &claimTx{row: []any{0, 3, `["shell"]`, `[]`, "strong", true, group, "selected"}, stateRow: claimStateRow}
	task, err := Claim(context.Background(), tx, "22222222-2222-4222-8222-222222222222",
		"99999999-9999-4999-8999-999999999999")
	if err != nil || task != nil {
		t.Fatalf("没有可领的任务时应当是 (nil, nil)，得到 %v, %v", task, err)
	}
	// 锁工位行之后先读登记人、清理状态与版本号（第二条），再用认领语句选任务（第三条，没有行；之前有测试登记了
	// 可认领的状态时，还会有第四条——在可认领的状态里选的那条）：认领语句由 pickTask 派生（tree.go），组的两个
	// 实参要是锁工位行读出来的值
	pick := claimStmt.Load()
	want := []string{lockWorker.SQL, workerDelegationStmt.SQL, pick.queued.SQL}
	if pick.claimable != nil {
		want = append(want, pick.claimable.SQL)
	}
	if len(tx.queries) != len(want) {
		t.Fatalf("认领应当先锁工位行、再读登记人与清理状态、再选任务，实际 %d 条语句", len(tx.queries))
	}
	for i, q := range tx.queries {
		if q[0] != want[i] {
			t.Fatalf("认领的第 %d 条语句不对：%v", i+1, q[0])
		}
	}
	names := pick.queued.ArgsOf()
	at := func(name string) int { return slices.Index(names, name) }
	if tx.args[2][at("worker_group_id")] != group || tx.args[2][at("group_visibility")] != "selected" {
		t.Errorf("选任务的语句用的组与可见范围应当是锁工位行读出来的那两个值，实际 %v", tx.args[2])
	}
	// 放权的闸门：登记人与「是不是平台运营的公共机器」两个实参也来自锁住的工位行
	if tx.args[2][at("registered_by")] != nil || tx.args[2][at("public_machine")] != false {
		t.Errorf("选任务的语句的登记人与公共机器应当是（空, false），实际 %v", tx.args[2])
	}
}

// 清理未完成的工位不派任务（协议 1.4）：读完工位状态就结束，选任务的语句不发；调用方拿到工位状态，
// 认领应答里带上清理状态与版本号。
func TestClaimGivesNoTaskToACleaningWorker(t *testing.T) {
	group, _ := control.ParseUUID("44444444-4444-4444-8444-444444444444")
	tx := &claimTx{
		row:      []any{0, 3, `["shell"]`, `[]`, "strong", true, group, "all"},
		stateRow: []any{(*string)(nil), true, "runner-protocol/1.4"},
	}
	task, runtime, err := ClaimWithState(context.Background(), tx, "22222222-2222-4222-8222-222222222222",
		"99999999-9999-4999-8999-999999999999", ClaimOptions{})
	if err != nil || task != nil {
		t.Fatalf("清理未完成的工位不应当领到任务，得到 %v, %v", task, err)
	}
	if runtime == nil || !runtime.Cleaning || runtime.Version != "runner-protocol/1.4" || runtime.RegisteredBy != nil {
		t.Fatalf("应当带回工位的状态（清理未完成、版本 1.4、没有登记人），得到 %+v", runtime)
	}
	if len(tx.queries) != 2 {
		t.Fatalf("清理未完成时读到工位状态就该结束，实际发了 %d 条语句", len(tx.queries))
	}
}

// 平台运营的公共机器：登记人在平台管理员名单里（不分大小写）、所在的组又对全部仓库开放时，传给选任务语句的
// public_machine 为真；名单里没有、组只给部分仓库用、没有登记人时都是假。认领应答带得到的工位状态里有登记人与版本号。
func TestClaimMarksPublicMachines(t *testing.T) {
	group, _ := control.ParseUUID("44444444-4444-4444-8444-444444444444")
	registrant := "Ops-Person"
	admins := map[string]bool{"ops-person": true}
	for _, c := range []struct {
		name       string
		visibility string
		registrant *string
		admins     map[string]bool
		wantPublic bool
	}{
		{"管理员登记、组对全部仓库开放", "all", &registrant, admins, true},
		{"管理员登记、组只给部分仓库用", "selected", &registrant, admins, false},
		{"不是管理员登记", "all", &registrant, nil, false},
		{"没有登记人", "all", nil, admins, false},
	} {
		tx := &claimTx{
			row:      []any{0, 3, `["shell"]`, `[]`, "strong", true, group, c.visibility},
			stateRow: []any{c.registrant, false, "0.0.3"},
		}
		_, runtime, err := ClaimWithState(context.Background(), tx, "22222222-2222-4222-8222-222222222222",
			"99999999-9999-4999-8999-999999999999", ClaimOptions{PlatformAdmins: c.admins})
		if err != nil {
			t.Fatalf("%s：没有可领的任务时不应出错，得到 %v", c.name, err)
		}
		if runtime == nil || runtime.Cleaning || runtime.Version != "0.0.3" ||
			(runtime.RegisteredBy == nil) != (c.registrant == nil) {
			t.Fatalf("%s：应带回工位的状态（不在清理中、版本 0.0.3），得到 %+v", c.name, runtime)
		}
		at := slices.Index(claimStmt.Load().queued.ArgsOf(), "public_machine")
		if got := tx.args[2][at]; got != c.wantPublic {
			t.Errorf("%s：选任务的语句的 public_machine 应为 %v，实际 %v", c.name, c.wantPublic, got)
		}
	}
}
