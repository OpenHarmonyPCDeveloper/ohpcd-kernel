package control_test

// 迁移程序在真库上的做法（设计文档 docs/server-split.md 第 5.4 节与第 8 章第 1 步的验证清单）。这里是不涉及任何一个功能包
// 的那几件：
//   - 停在 032 之前某一版的旧库，迁移程序不接手，启动检查也不放行，库原样不动；升到 032 之后两样都放行，登记表留着
//     拆分前的记录、再加上内核的文件；
//   - 登记表里有目录里已经没有的版本号（拆分前的文件不再随程序发布）时，启动照常、迁移照常；
//   - 功能包登记的任务状态在它的文件之前加进枚举（用测试用的功能包核对）；
//   - 同一个进程里几处同时迁移，每个文件只应用一次；
//   - 启动时的核对：登记的迁移都应用了才通过。
// 涉及功能包的（升级的库与从零建立的库结构相同、搬迁文件、登记 AI 时状态的次序）在 AI 的仓库里，那里带着真实的
// 功能包。每个用例在测试库上各建几张一次性的空模式，不动公用的那套表。

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
)

// newMigrationNames：内核的全部迁移文件，按应用的次序。
func newMigrationNames(t *testing.T) []string {
	t.Helper()
	migs, err := control.KernelMigrations().List()
	pgtest.Check(t, err)
	var names []string
	for _, m := range migs {
		names = append(names, m.Filename)
	}
	return names
}

// legacyDB：一张一次性的模式，用拆分前的迁移文件建到 032。
func legacyDB(t *testing.T, base *pgtest.DB, prefix string) *pgtest.Schema {
	t.Helper()
	s := pgtest.NewSchema(t, base, prefix)
	if _, err := pgtest.ApplyLegacy(context.Background(), s.Pool, pgtest.LastLegacyVersion); err != nil {
		t.Fatalf("把一次性的模式用拆分前的文件建到 032 失败：%v", err)
	}
	return s
}

// xtestMigrations：测试用的功能包带来的一份迁移（两个文件，什么都不建）。
func xtestMigrations(t *testing.T, statuses ...string) control.MigrationSet {
	t.Helper()
	files := map[string]string{"3001_a.sql": "SELECT 1;\n", "3002_b.sql": "SELECT 2;\n"}
	m := setFrom(t, "xtest", 3001, 3999, files, "")
	m.Statuses = statuses
	return m
}

// TestMigrateRefusesDatabaseThatIsNotAt032：停在 032 之前某一版的库，迁移程序不接手（一个文件也不应用），启动检查
// 也不放行，库原样不动；用拆分前的版本升到 032 之后，两样都放行，登记表留着拆分前的记录、再加上内核的文件。
func TestMigrateRefusesDatabaseThatIsNotAt032(t *testing.T) {
	base := pgtest.Open(t)
	ctx := context.Background()
	old := pgtest.NewSchema(t, base, "split_old_")
	appliedLegacy, err := pgtest.ApplyLegacy(ctx, old.Pool, 31)
	if err != nil {
		t.Fatalf("把一次性的模式建到 031 失败：%v", err)
	}
	applied, err := control.Migrate(ctx, old.Pool)
	if !errors.Is(err, control.ErrSchemaNotUpgraded) || len(applied) != 0 {
		t.Fatalf("停在 031 的库上迁移程序应当拒绝、且一个文件也不应用：applied=%v err=%v", applied, err)
	}
	if err := control.CheckUpgraded(ctx, old.Pool); !errors.Is(err, control.ErrSchemaNotUpgraded) {
		t.Fatalf("停在 031 的库上启动检查应当不放行，实际 %v", err)
	}
	if got := old.One("SELECT count(*)::text FROM schema_migrations"); got != strconv.Itoa(len(appliedLegacy)) {
		t.Fatalf("被拒绝之后登记表应当还是 %d 行，实际 %s 行", len(appliedLegacy), got)
	}
	if got := old.One("SELECT (to_regclass('idx_tasks_claimable') IS NOT NULL)::text"); got != "false" {
		t.Fatal("被拒绝之后库里不该多出内核基线建的东西")
	}

	// 升到 032：启动检查放行，迁移接手
	last, err := pgtest.ApplyLegacy(ctx, old.Pool, pgtest.LastLegacyVersion)
	if err != nil {
		t.Fatalf("把一次性的模式升到 032 失败：%v", err)
	}
	appliedLegacy = append(appliedLegacy, last...)
	if err := control.CheckUpgraded(ctx, old.Pool); err != nil {
		t.Fatalf("升到 032 之后启动检查应当放行，实际 %v", err)
	}
	want := newMigrationNames(t)
	if applied, err = control.Migrate(ctx, old.Pool); err != nil || !reflect.DeepEqual(applied, want) {
		t.Fatalf("升到 032 之后应当应用内核的全部迁移：applied=%v err=%v", applied, err)
	}
	// 登记表：拆分前的记录都留着，再加上内核的
	if got, wantCount := old.One("SELECT count(*)::text FROM schema_migrations"),
		strconv.Itoa(len(appliedLegacy)+len(want)); got != wantCount {
		t.Fatalf("升级的库上登记表应当有 %s 行（拆分前的 %d 个 + 内核的 %d 个），实际 %s 行", wantCount, len(appliedLegacy), len(want), got)
	}
	if got := old.One("SELECT (to_regclass('idx_tasks_claimable') IS NOT NULL)::text"); got != "true" {
		t.Fatal("升级之后内核基线建的东西应当在")
	}
}

// TestStartPassesWhenLedgerListsVersionsNoLongerShipped：拆分前的文件不再随程序发布，登记表里却留着它们的版本号——
// 启动检查照常放行，迁移程序照常工作（只找还没登记的文件，不要求登记过的文件还在）。
func TestStartPassesWhenLedgerListsVersionsNoLongerShipped(t *testing.T) {
	base := pgtest.Open(t)
	ctx := context.Background()
	s := pgtest.NewSchema(t, base, "split_lost_")
	if _, err := pgtest.Migrate(ctx, s.Pool); err != nil {
		t.Fatalf("在空库上应用迁移失败：%v", err)
	}
	// 只登记了拆分后的文件、没有 032 的库也要能启动：全新的库就是这样
	if err := control.CheckUpgraded(ctx, s.Pool); err != nil {
		t.Fatalf("只登记了拆分后文件的库应当能启动，实际 %v", err)
	}
	legacy, err := pgtest.LegacyMigrations()
	pgtest.Check(t, err)
	for _, m := range legacy {
		s.ExecArgs("INSERT INTO schema_migrations (version, filename) VALUES ($1, $2)", m.Version, m.Filename)
	}
	if err := control.CheckUpgraded(ctx, s.Pool); err != nil {
		t.Fatalf("登记表里有目录里已经没有的版本号时应当能启动，实际 %v", err)
	}
	if applied, err := pgtest.Migrate(ctx, s.Pool); err != nil || len(applied) != 0 {
		t.Fatalf("登记表里有目录里已经没有的版本号时迁移应当照常、且没有待应用的：applied=%v err=%v", applied, err)
	}
}

// TestFeatureStatusesJoinTheEnumBeforeTheFeaturesFiles：只有内核的库里 task_status 没有功能包登记的状态；登记一个
// 带状态的功能包时，迁移程序先把还没有的取值按登记的次序加进枚举、再执行它的文件（它的文件里用得上这些取值）；已经有的
// 取值不再加。
func TestFeatureStatusesJoinTheEnumBeforeTheFeaturesFiles(t *testing.T) {
	base := pgtest.Open(t)
	ctx := context.Background()
	const count = `SELECT count(*)::text FROM pg_enum WHERE enumtypid = 'task_status'::regtype AND enumlabel = ANY($1::text[])`
	const order = `SELECT string_agg(e.enumlabel, ' ' ORDER BY e.enumsortorder)
	    FROM pg_enum e WHERE e.enumtypid = 'task_status'::regtype`
	statuses := []string{"xtest_first", "xtest_second"}

	s := pgtest.NewSchema(t, base, "split_enum_")
	if _, err := control.Migrate(ctx, s.Pool); err != nil {
		t.Fatalf("只装内核的迁移失败：%v", err)
	}
	if got := s.One(count, statuses); got != "0" {
		t.Fatalf("只有内核的库里不该有功能包登记的状态，实际 %s 个", got)
	}
	before := s.One(order)
	// 文件里用到登记的状态：取值不先加进去，这个文件就执行不了
	files := map[string]string{
		"3001_a.sql": "SELECT 'xtest_second'::task_status, 'xtest_first'::task_status;\n",
		"3002_b.sql": "SELECT 2;\n",
	}
	set := setFrom(t, "xtest", 3001, 3999, files, "")
	set.Statuses = statuses
	if applied, err := control.Migrate(ctx, s.Pool, set); err != nil || len(applied) != 2 {
		t.Fatalf("装带状态的测试功能包的迁移失败：applied=%v err=%v", applied, err)
	}
	if got := s.One(count, statuses); got != "2" {
		t.Fatalf("装上之后它登记的两个状态应当都在，实际 %s 个", got)
	}
	if got, want := s.One(order), before+" xtest_first xtest_second"; got != want {
		t.Fatalf("task_status 的取值次序不对：得到 %q，应为 %q", got, want)
	}
	// 再迁移一次：已有的取值不再加
	if applied, err := control.Migrate(ctx, s.Pool, set); err != nil || len(applied) != 0 {
		t.Fatalf("再迁移一次应当什么都不做：applied=%v err=%v", applied, err)
	}
	if got := s.One(count, statuses); got != "2" {
		t.Fatalf("再迁移一次不该重复加取值，实际 %s 个", got)
	}
}

// TestConcurrentMigrationsApplyEachFileOnce：同一个进程里几处同时迁移同一个库，每个文件只应用一次、登记表里每个版本
// 只有一行，谁也不报错。
func TestConcurrentMigrationsApplyEachFileOnce(t *testing.T) {
	base := pgtest.Open(t)
	ctx := context.Background()
	s := pgtest.NewSchema(t, base, "split_lock_")
	want := newMigrationNames(t)
	const workers = 4
	var (
		mu      sync.Mutex
		applied []string
		errs    []error
	)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			names, err := control.Migrate(ctx, s.Pool)
			mu.Lock()
			defer mu.Unlock()
			applied = append(applied, names...)
			if err != nil {
				errs = append(errs, err)
			}
		}()
	}
	wg.Wait()
	if len(errs) > 0 {
		t.Fatalf("同时迁移不该报错：%v", errs)
	}
	slices.Sort(applied)
	if !reflect.DeepEqual(applied, append([]string(nil), want...)) {
		t.Fatalf("同时迁移时每个文件应当只应用一次：一共应用了 %v，应为 %v", applied, want)
	}
	var rows int
	if err := s.Pool.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != len(want) {
		t.Fatalf("登记表里应当有 %d 行，实际 %d 行", len(want), rows)
	}
}

// 启动时的核对（CheckMigrationsApplied）：登记的迁移都应用了才通过。只装了内核的库缺测试功能包的文件，错误里写明是
// 哪个归属的哪几个文件，补上之后通过；登记表还没有建出来的库、停在拆分前某一版的库也报错；登记本身不合规（版本号
// 范围重叠）在读登记表之前就报错；缺的文件多于五个时只列五个、报出总数。
func TestCheckMigrationsAppliedReportsWhatIsMissing(t *testing.T) {
	base := pgtest.Open(t)
	ctx := context.Background()
	xtest := xtestMigrations(t)

	empty := pgtest.NewSchema(t, base, "split_ck_empty_")
	if err := control.CheckMigrationsApplied(ctx, empty.Pool, xtest); err == nil ||
		!strings.Contains(err.Error(), "还没有应用任何迁移") {
		t.Fatalf("一个迁移都没应用的库应报错，实际 %v", err)
	}

	partial := pgtest.NewSchema(t, base, "split_ck_partial_")
	if _, err := control.Migrate(ctx, partial.Pool); err != nil {
		t.Fatalf("只装内核的迁移失败：%v", err)
	}
	err := control.CheckMigrationsApplied(ctx, partial.Pool, xtest)
	if err == nil || !strings.Contains(err.Error(), "还没有应用这些迁移") ||
		!strings.Contains(err.Error(), "先运行 ohpcd-scheduler control --migrate") {
		t.Fatalf("缺测试功能包的迁移时应报错并说明先运行什么，实际 %v", err)
	}
	for _, want := range []string{"xtest：3001_a.sql", "xtest：3002_b.sql"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("错误 %q 里没有 %q", err, want)
		}
	}
	if strings.Contains(err.Error(), control.KernelOwner+"：") {
		t.Errorf("已经应用的迁移不该列在缺的里面：%q", err)
	}
	if _, err := control.Migrate(ctx, partial.Pool, xtest); err != nil {
		t.Fatalf("补上测试功能包的迁移失败：%v", err)
	}
	if err := control.CheckMigrationsApplied(ctx, partial.Pool, xtest); err != nil {
		t.Fatalf("登记的迁移都应用之后应通过，实际 %v", err)
	}

	// 登记不合规：读登记表之前就报错（与已经登记的测试功能包的版本号范围重叠）
	overlap := control.MigrationSet{Owner: "xtest_overlap", Min: 3001, Max: 3100}
	if err := control.CheckMigrationsApplied(ctx, partial.Pool, xtest, overlap); err == nil ||
		!strings.Contains(err.Error(), "重叠") {
		t.Fatalf("版本号范围重叠的登记应报错，实际 %v", err)
	}
	// 缺的文件多于五个：只列五个，报出总数
	files := map[string]string{}
	for i := 4001; i <= 4006; i++ {
		files[strconv.Itoa(i)+"_a.sql"] = "SELECT 1;\n"
	}
	more := setFrom(t, "xtest_more", 4001, 4999, files, "")
	err = control.CheckMigrationsApplied(ctx, partial.Pool, more)
	if err == nil || strings.Contains(err.Error(), "4006_a.sql") || !strings.Contains(err.Error(), "xtest_more：4005_a.sql") ||
		!strings.Contains(err.Error(), "共 6 个") {
		t.Fatalf("缺六个文件时应只列五个并报出总数，实际 %v", err)
	}

	// 停在拆分前某一版的库：与启动检查原来的说法相同
	old := pgtest.NewSchema(t, base, "split_ck_old_")
	if _, err := pgtest.ApplyLegacy(ctx, old.Pool, 31); err != nil {
		t.Fatalf("把一次性的模式建到 031 失败：%v", err)
	}
	if err := control.CheckMigrationsApplied(ctx, old.Pool, xtest); !errors.Is(err, control.ErrSchemaNotUpgraded) {
		t.Fatalf("停在 031 的库应按「没有升到位」报错，实际 %v", err)
	}
}
