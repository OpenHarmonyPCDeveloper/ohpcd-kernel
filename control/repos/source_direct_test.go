package repos

// 仓库源码直连信息的记录与刷新——不连库的部分（取到期仓库、记答案两步换成记调用的桩）。真库上的记录、
// 24 小时到期、问不到时保留上一次的答案，在 api 包的连库测试里（source_direct_pgtest_test.go）。

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
)

// sdT0：单元测试里的「现在」。
var sdT0 = time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)

// sdAsk：问接入层的那一步的桩——记下问过哪些仓库，按 answer 回答（nil = 一律回「公开仓库，归档取法」）。
type sdAsk struct {
	mu     sync.Mutex
	asked  []string
	answer func(repo string) (*SourceDirectAnswer, error)
}

func (a *sdAsk) RepoSourceDirect(ctx context.Context, repo, provider string) (*SourceDirectAnswer, error) {
	a.mu.Lock()
	a.asked = append(a.asked, repo)
	a.mu.Unlock()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if a.answer != nil {
		return a.answer(repo)
	}
	return &SourceDirectAnswer{Provider: provider, Visibility: "public", Supported: true, Method: "archive"}, nil
}

func (a *sdAsk) calls() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.asked...)
}

func (a *sdAsk) reset() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asked = nil
}

// sdLog：记下每一轮取到期仓库时要的上限、记过答案的仓库与记答案的时刻。
type sdLog struct {
	mu    sync.Mutex
	due   []int
	saved []string
	at    []time.Time
}

func (l *sdLog) limits() []int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]int(nil), l.due...)
}

func (l *sdLog) saves() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.saved...)
}

func (l *sdLog) times() []time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]time.Time(nil), l.at...)
}

func (l *sdLog) save(_ context.Context, repoID string, _ *SourceDirectAnswer, at time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.saved = append(l.saved, repoID)
	l.at = append(l.at, at)
	return nil
}

// sdRefresh：接好桩的刷新循环（每轮至多问 2 个）。due 每一轮现取一遍（测试中途可以换掉那批仓库）。
func sdRefresh(ask SourceDirectAsker, log *sdLog, due func() []sourceCandidate, now func() time.Time) *SourceRefresh {
	return &SourceRefresh{
		Ask:   ask,
		Now:   now,
		Batch: 2,
		testDue: func(_ context.Context, _ time.Time, limit int) ([]sourceCandidate, error) {
			log.mu.Lock()
			log.due = append(log.due, limit)
			log.mu.Unlock()
			return due(), nil
		},
		testSave: log.save,
	}
}

// sdDue：几个到期的仓库（仓库号是 id-<名字>，全名是 o/<名字>）。
func sdDue(names ...string) []sourceCandidate {
	out := make([]sourceCandidate, 0, len(names))
	for _, name := range names {
		out = append(out, sourceCandidate{repoID: "id-" + name, provider: "github", fullName: "o/" + name})
	}
	return out
}

// 一轮至多问 Batch 个（接入层每个仓库都要向托管平台发一次请求，不能一口气全问）；多出来的留给下一轮。
func TestSourceRefreshAsksAtMostBatchPerRound(t *testing.T) {
	ctx := context.Background()
	ask, log := &sdAsk{}, &sdLog{}
	r := sdRefresh(ask, log, func() []sourceCandidate { return sdDue("one", "two", "three", "four", "five") },
		func() time.Time { return sdT0 })
	asked, refreshed, failed, err := r.Once(ctx)
	if err != nil || asked != 2 || refreshed != 2 || failed != 0 {
		t.Fatalf("第一轮：问 %d、记下 %d、失败 %d、err %v；应为 2、2、0、nil", asked, refreshed, failed, err)
	}
	if got := fmt.Sprint(ask.calls()); got != "[o/one o/two]" {
		t.Errorf("第一轮问了 %s，应为最前面的两个", got)
	}
	// 记答案的时刻就是这一轮开始的时刻（24 小时从这时算）
	if at := log.times(); len(at) != 2 || !at[0].Equal(sdT0) || !at[1].Equal(sdT0) {
		t.Errorf("记答案的时刻是 %v，应都是 %v", at, sdT0)
	}
	if got := fmt.Sprint(log.saves()); got != "[id-one id-two]" {
		t.Errorf("记了答案的仓库是 %s", got)
	}
	if asked, refreshed, _, _ = r.Once(ctx); asked != 2 || refreshed != 2 {
		t.Errorf("第二轮：问 %d、记下 %d；应为 2、2", asked, refreshed)
	}
	// 到期的一个都没有：这一轮只有一条查询，不问接入层
	empty := sdRefresh(ask, log, func() []sourceCandidate { return nil }, func() time.Time { return sdT0 })
	if asked, refreshed, failed, err := empty.Once(ctx); err != nil || asked != 0 || refreshed != 0 || failed != 0 {
		t.Errorf("没有到期的仓库：问 %d、记下 %d、失败 %d、err %v；应为 0、0、0、nil", asked, refreshed, failed, err)
	}
}

// 上一次没问到的仓库在等待期里不再问、也不占这一轮的名额，它原来那一行一个字都不动；等待期过了再问，
// 再失败等得加倍地久。
func TestSourceRefreshSkipsThoseWaitingAndNeverWritesOverTheirAnswer(t *testing.T) {
	ctx := context.Background()
	now := sdT0
	ask := &sdAsk{answer: func(repo string) (*SourceDirectAnswer, error) {
		if repo == "o/stubborn" {
			return nil, errors.New("接入层没有按时应答")
		}
		return nil, nil
	}}
	var candidates []sourceCandidate
	log := &sdLog{}
	r := sdRefresh(ask, log, func() []sourceCandidate { return candidates }, func() time.Time { return now })

	// 第一轮：它没问到（占了一个名额），b 问到了，c 排到下一轮
	candidates = sdDue("stubborn", "b", "c")
	asked, refreshed, failed, err := r.Once(ctx)
	if err != nil || asked != 2 || refreshed != 1 || failed != 1 {
		t.Fatalf("第一轮：问 %d、记下 %d、失败 %d、err %v；应为 2、1、1、nil", asked, refreshed, failed, err)
	}
	if got := fmt.Sprint(log.saves()); got != "[id-b]" {
		t.Errorf("问不到的仓库不该被改写，记了答案的仓库是 %s", got)
	}

	// 一分钟后：它还在等待期里（要等 5 分钟），不问它、不占名额；取的时候多取了一行，这一轮的两个名额给了别的仓库
	now = sdT0.Add(time.Minute)
	ask.reset()
	candidates = sdDue("stubborn", "d", "e", "f")
	if asked, refreshed, failed, err = r.Once(ctx); err != nil || asked != 2 || refreshed != 2 || failed != 0 {
		t.Errorf("第二轮：问 %d、记下 %d、失败 %d、err %v；应为 2、2、0、nil", asked, refreshed, failed, err)
	}
	if got := fmt.Sprint(ask.calls()); got != "[o/d o/e]" {
		t.Errorf("第二轮问了 %s，不应带上还在等待期里的那个", got)
	}
	if got := fmt.Sprint(log.limits()); got != "[2 3]" {
		t.Errorf("每轮取到期仓库时的上限是 %s；第二轮应多取一行（等待期里的那一个），即 [2 3]", got)
	}

	// 五分钟到了：再问一次，还是没问到——这次要等 10 分钟
	now = sdT0.Add(5 * time.Minute)
	ask.reset()
	candidates = sdDue("stubborn", "g")
	if asked, refreshed, failed, err = r.Once(ctx); err != nil || asked != 2 || refreshed != 1 || failed != 1 {
		t.Errorf("第三轮：问 %d、记下 %d、失败 %d、err %v；应为 2、1、1、nil", asked, refreshed, failed, err)
	}
	if got := fmt.Sprint(ask.calls()); got != "[o/stubborn o/g]" {
		t.Errorf("第三轮问了 %s", got)
	}

	// 还差一分钟才满 10 分钟：不问它
	now = sdT0.Add(14 * time.Minute)
	ask.reset()
	candidates = sdDue("stubborn", "h")
	if asked, refreshed, failed, err = r.Once(ctx); err != nil || asked != 1 || refreshed != 1 || failed != 0 {
		t.Errorf("第四轮：问 %d、记下 %d、失败 %d、err %v；应为 1、1、0、nil", asked, refreshed, failed, err)
	}
	if got := fmt.Sprint(ask.calls()); got != "[o/h]" {
		t.Errorf("第四轮问了 %s，不应带上还在等待期里的那个", got)
	}

	// 满 10 分钟：再问
	now = sdT0.Add(15 * time.Minute)
	ask.reset()
	candidates = sdDue("stubborn")
	if asked, _, failed, err = r.Once(ctx); err != nil || asked != 1 || failed != 1 {
		t.Errorf("第五轮：问 %d、失败 %d、err %v；应为 1、1、nil", asked, failed, err)
	}
	if got := fmt.Sprint(ask.calls()); got != "[o/stubborn]" {
		t.Errorf("第五轮问了 %s", got)
	}

	// 整个过程里没有一次往它那一行写答案：上一次问到的（如果有）原样留着
	for _, saved := range log.saves() {
		if saved == "id-stubborn" {
			t.Fatal("没问到的仓库不该被写入")
		}
	}
}

// 接入层连不上时不必把这一轮的名额都耗在超时上：连着 3 个没问到就停，下一轮先问排在后面的。
func TestSourceRefreshStopsEarlyWhenNothingAnswers(t *testing.T) {
	ctx := context.Background()
	ask := &sdAsk{answer: func(string) (*SourceDirectAnswer, error) { return nil, errors.New("接入层不可达") }}
	log := &sdLog{}
	candidates := sdDue("one", "two", "three", "four", "five")
	r := sdRefresh(ask, log, func() []sourceCandidate { return candidates }, func() time.Time { return sdT0 })
	r.Batch = 5
	asked, refreshed, failed, err := r.Once(ctx)
	if err != nil || asked != 3 || refreshed != 0 || failed != 3 {
		t.Fatalf("第一轮：问 %d、记下 %d、失败 %d、err %v；应为 3、0、3、nil", asked, refreshed, failed, err)
	}
	if got := fmt.Sprint(ask.calls()); got != "[o/one o/two o/three]" {
		t.Errorf("第一轮问了 %s，连着三个没问到就不该再问", got)
	}
	if len(log.saves()) != 0 {
		t.Errorf("都没问到时不该记任何答案，记了 %v", log.saves())
	}
	// 下一轮：前三个还在等待期里，这一轮问后面两个
	asked, _, failed, err = r.Once(ctx)
	if err != nil || asked != 2 || failed != 2 {
		t.Errorf("第二轮：问 %d、失败 %d、err %v；应为 2、2、nil", asked, failed, err)
	}
	if got := fmt.Sprint(ask.calls()); got != "[o/one o/two o/three o/four o/five]" {
		t.Errorf("两轮一共问了 %s", got)
	}
	if got := fmt.Sprint(log.limits()); got != "[5 8]" {
		t.Errorf("每轮取到期仓库时的上限是 %s；第二轮应为 [5 8]（多取等待期里的三个）", got)
	}
}

// 取到期仓库时数据库出错：这一轮算失败，一个都不问接入层。
func TestSourceRefreshRoundFailsWhenTheDatabaseDoes(t *testing.T) {
	ask := &sdAsk{}
	boom := errors.New("数据库连不上")
	r := &SourceRefresh{
		Ask: ask,
		testDue: func(context.Context, time.Time, int) ([]sourceCandidate, error) {
			return nil, boom
		},
	}
	asked, refreshed, failed, err := r.Once(context.Background())
	if !errors.Is(err, boom) || asked != 0 || refreshed != 0 || failed != 0 || len(ask.calls()) != 0 {
		t.Errorf("取到期仓库出错：问 %d、记下 %d、失败 %d、err %v；应为 0、0、0、数据库那个错", asked, refreshed, failed, err)
	}
}

// 调用方取消了：立刻停下，把取消的原因交回，不再记答案。
func TestSourceRefreshStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ask, log := &sdAsk{}, &sdLog{}
	r := sdRefresh(ask, log, func() []sourceCandidate { return sdDue("one", "two") }, func() time.Time { return sdT0 })
	_, refreshed, _, err := r.Once(ctx)
	if !errors.Is(err, context.Canceled) || refreshed != 0 || len(log.saves()) != 0 {
		t.Errorf("取消之后：记下 %d、err %v；应为 0、context.Canceled", refreshed, err)
	}
}

// 连续失败后的等待时间：5 分钟起、一次比一次长一倍、最长不超过 MaxAge；问到一次就不再等。
func TestSourceRefreshBackoffDoublesUpToTheMaximumAge(t *testing.T) {
	// waitingCount 按运行时的时钟数还在等待期里的仓库：时钟也定在最后一次失败之后（否则这个用例到了真实时间
	// sdT0 + 65 分钟之后，等待期按真实时钟已经过了，就会数出 0 个）
	r := &SourceRefresh{Ask: &sdAsk{}, MaxAge: 30 * time.Minute,
		Now: func() time.Time { return sdT0.Add(35 * time.Minute) }}
	waiting := func(after time.Duration) bool { return r.waiting("a", sdT0.Add(after)) }
	checked := func(still, noMore time.Duration) {
		t.Helper()
		if !waiting(still) || waiting(noMore) {
			t.Errorf("失败之后 %v 时还在等 = %v，%v 时还在等 = %v；应为真、假", still, waiting(still), noMore, waiting(noMore))
		}
	}

	r.failed("a", sdT0) // 第 1 次：等 5 分钟
	checked(5*time.Minute-time.Second, 5*time.Minute)
	r.failed("a", sdT0.Add(5*time.Minute)) // 第 2 次：等 10 分钟
	checked(15*time.Minute-time.Second, 15*time.Minute)
	r.failed("a", sdT0.Add(15*time.Minute)) // 第 3 次：等 20 分钟
	checked(35*time.Minute-time.Second, 35*time.Minute)
	r.failed("a", sdT0.Add(35*time.Minute)) // 第 4 次：本该 40 分钟，压到 MaxAge（30 分钟）
	checked(65*time.Minute-time.Second, 65*time.Minute)
	if r.waitingCount() != 1 {
		t.Errorf("等待期里的仓库数 = %d，应为 1", r.waitingCount())
	}
	r.succeeded("a")
	if waiting(36*time.Minute) || r.waitingCount() != 0 {
		t.Error("问到了就不该再等")
	}
}

// 常驻循环：启动先看一轮，有人叫醒就再看一轮（不等间隔），取消后退出。
func TestSourceRefreshRunWakesUpAndStops(t *testing.T) {
	ask, log := &sdAsk{}, &sdLog{}
	wake := make(chan struct{}, 2)
	cutoffs := make(chan time.Time, 8)
	rounds := make(chan int, 8)
	r := &SourceRefresh{
		Ask:      ask,
		Interval: time.Hour, // 没有人叫醒的话一个钟头才看一眼
		Wake:     wake,
		Now:      func() time.Time { return sdT0 },
		OnRound:  func(asked, _, _ int, _ error) { rounds <- asked },
		testDue: func(_ context.Context, cutoff time.Time, _ int) ([]sourceCandidate, error) {
			cutoffs <- cutoff
			return sdDue("one"), nil
		},
		testSave: log.save,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	// 启动先看一轮：24 小时之前问过的才算到期
	if got := sdNext(t, cutoffs); !got.Equal(sdT0.Add(-SourceRefreshMaxAge)) {
		t.Errorf("到期的分界线是 %v，应为 %v", got, sdT0.Add(-SourceRefreshMaxAge))
	}
	if asked := sdNext(t, rounds); asked != 1 {
		t.Errorf("第一轮问了 %d 个，应为 1", asked)
	}
	if got := fmt.Sprint(log.saves()); got != "[id-one]" {
		t.Errorf("第一轮记了答案的仓库是 %s", got)
	}

	// 叫醒一次：不等那一个钟头，马上再看一轮
	wake <- struct{}{}
	sdNext(t, cutoffs)
	if asked := sdNext(t, rounds); asked != 1 {
		t.Errorf("叫醒之后那一轮问了 %d 个，应为 1", asked)
	}

	// 取消之后循环退出
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("取消之后 Run 返回 %v，应为 nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("取消之后刷新循环没有退出")
	}
}

// sdNext：等刷新循环送来的下一轮（超过 5 秒算等不到）。
func sdNext[T any](t *testing.T, from <-chan T) T {
	t.Helper()
	select {
	case got := <-from:
		return got
	case <-time.After(5 * time.Second):
		t.Fatal("等不到刷新循环的下一轮")
		var zero T
		return zero
	}
}

// 接线检查：既没有连接池也没有测试口子、或者没接「问接入层」的那一步，都算接错——Run 立即返回，不空转。
func TestSourceRefreshValidate(t *testing.T) {
	ask := &sdAsk{}
	if err := (&SourceRefresh{Ask: ask}).Validate(); err == nil {
		t.Error("没有连接池应当算接线错误")
	}
	if err := (&SourceRefresh{Ask: ask}).Run(context.Background()); err == nil {
		t.Error("接线不对时 Run 应当立即返回错误")
	}
	r := &SourceRefresh{Ask: ask, testDue: func(context.Context, time.Time, int) ([]sourceCandidate, error) {
		return nil, nil
	}}
	if err := r.Validate(); err != nil {
		t.Errorf("接线正确时不该报错，得到 %v", err)
	}
	r.Ask = nil
	if err := r.Validate(); err == nil {
		t.Error("没有接「问接入层」的那一步应当算接线错误")
	}
}

// 到期的那一句只挑「从没问过，或上次问的时间超过分界线」的仓库；记答案的那一句只动记直达来源答案的那几列。
func TestSourceRefreshStatements(t *testing.T) {
	due := strings.Join(strings.Fields(sourceRefreshDue.Src), " ")
	for _, want := range []string{
		"FROM repositories WHERE visibility_checked_at IS NULL OR visibility_checked_at < :before",
		"ORDER BY visibility_checked_at ASC NULLS FIRST, full_name, repo_id LIMIT :limit",
	} {
		if !strings.Contains(due, want) {
			t.Errorf("取到期仓库的语句里应当有 %q：%s", want, due)
		}
	}
	if _, err := sourceRefreshDue.Args(map[string]any{"before": sdT0, "limit": 50}); err != nil {
		t.Errorf("取到期仓库的参数应当是 before 与 limit：%v", err)
	}
	if _, err := sourceRefreshDue.Args(map[string]any{"before": sdT0, "limit": 50, "tenant_id": "x"}); err == nil {
		t.Error("取到期仓库不该带别的参数（所有的租户一起刷新）")
	}

	save := strings.Join(strings.Fields(sourceRefreshSave.Src), " ")
	set := save[strings.Index(save, "SET ")+len("SET ") : strings.Index(save, " WHERE ")]
	want := "visibility = :visibility, visibility_checked_at = :checked_at, source_supported = :supported, " +
		"source_method = :method, source_archive_prefix = :archive_prefix, source_git_url = :git_url"
	if set != want {
		t.Errorf("记答案时改动的列是：%s；应只动这几列：\n%s", set, want)
	}
	if !strings.HasSuffix(save, "WHERE repo_id = CAST(:repo_id AS uuid)") {
		t.Errorf("记答案应当只按仓库号定位：%s", save)
	}
	keys := map[string]any{"repo_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "visibility": nil, "checked_at": sdT0, "supported": true,
		"method": "archive", "archive_prefix": "p", "git_url": ""}
	if _, err := sourceRefreshSave.Args(keys); err != nil {
		t.Errorf("记答案的七个参数应当正好对得上：%v", err)
	}
	delete(keys, "git_url")
	if _, err := sourceRefreshSave.Args(keys); err == nil {
		t.Error("记答案少一个参数就应当报错（Stmt.Args 要求键集正好相等）")
	}
}

// sdTx：记下参数、按顺序应答的假事务（只实现 QueryRow）。
type sdTx struct {
	pgx.Tx
	rows [][]any
	args [][]any
}

func (tx *sdTx) QueryRow(_ context.Context, _ string, args ...any) pgx.Row {
	tx.args = append(tx.args, args)
	if len(tx.rows) == 0 {
		return sdNoRow{}
	}
	row := sdRow{vals: tx.rows[0]}
	tx.rows = tx.rows[1:]
	return row
}

type sdNoRow struct{}

func (sdNoRow) Scan(...any) error { return pgx.ErrNoRows }

type sdRow struct{ vals []any }

func (r sdRow) Scan(dest ...any) error {
	if len(dest) != len(r.vals) {
		return fmt.Errorf("假行的列数不对：%d 列给了 %d 个目标", len(r.vals), len(dest))
	}
	for i, d := range dest {
		switch d := d.(type) {
		case *control.UUID:
			v, ok := r.vals[i].(control.UUID)
			if !ok {
				return fmt.Errorf("第 %d 列不是 UUID", i)
			}
			*d = v
		case *string:
			v, ok := r.vals[i].(string)
			if !ok {
				return fmt.Errorf("第 %d 列不是字符串", i)
			}
			*d = v
		case *bool:
			v, ok := r.vals[i].(bool)
			if !ok {
				return fmt.Errorf("第 %d 列不是布尔值", i)
			}
			*d = v
		default:
			return fmt.Errorf("假行不认识目标类型 %T", d)
		}
	}
	return nil
}

// 认领与换限时下载地址时读的那一句：写了平台的按平台与仓库名找，没写平台的只按名字找；没登记过是 (nil, nil)。
func TestSourceDirectFor(t *testing.T) {
	ctx := context.Background()
	id, _ := control.ParseUUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	tenant := "22222222-2222-4222-8222-222222222222"

	// 写了平台：按平台与仓库名找
	tx := &sdTx{rows: [][]any{{id, "github", "o/hello", "private", true, "archive",
		"https://codeload.example.invalid/o/hello/tar.gz/", ""}}}
	facts, err := SourceDirectFor(ctx, tx, tenant, "github", "o/hello")
	if err != nil || facts == nil {
		t.Fatalf("SourceDirectFor：%v, %v", facts, err)
	}
	if facts.RepoID != "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" || facts.Provider != "github" || facts.FullName != "o/hello" ||
		facts.Visibility != "private" || !facts.Supported || facts.Method != "archive" ||
		facts.ArchiveURLPrefix != "https://codeload.example.invalid/o/hello/tar.gz/" || facts.GitURL != "" {
		t.Errorf("读出来的信息不对：%+v", *facts)
	}
	if got := fmt.Sprint(tx.args); !strings.Contains(got, "github") || !strings.Contains(got, tenant) {
		t.Errorf("按平台找时应当带上平台与租户：%s", got)
	}

	// 任务描述里没写平台（加这个字段之前入库的）：只按名字找
	tx = &sdTx{rows: [][]any{{id, "atomgit", "o/hello", "", false, "", "", "https://atomgit.example.invalid/o/hello.git"}}}
	if facts, err = SourceDirectFor(ctx, tx, tenant, "", "o/hello"); err != nil || facts == nil {
		t.Fatalf("只按名字找：%v, %v", facts, err)
	}
	if facts.Visibility != "" || facts.Supported || facts.Method != "" || facts.ArchiveURLPrefix != "" ||
		facts.GitURL != "https://atomgit.example.invalid/o/hello.git" {
		t.Errorf("读出来的信息不对：%+v", *facts)
	}
	if got := fmt.Sprint(tx.args); strings.Contains(got, "github") {
		t.Errorf("只按名字找时不该带平台：%s", got)
	}

	// 没有登记过这个仓库
	if facts, err = SourceDirectFor(ctx, &sdTx{}, tenant, "github", "o/none"); err != nil || facts != nil {
		t.Errorf("没有登记过的仓库应当是 (nil, nil)，得到 %v, %v", facts, err)
	}
}
