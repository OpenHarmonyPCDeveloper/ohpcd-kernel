package scheduler

// 常驻循环自身的接线检查与节拍——金样盖不到的部分。
// 每一轮里做了什么、按什么顺序、带什么实参，由 golden_flows_test.go 对着金样逐条比。

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/storage"
)

var scLoopFailure = errors.New("这一步故意失败")

// scLoopStubs：全桩的循环——代续租 / 回收 / 审计都不碰库，只计数；failAt 指定哪一步报错。
type scLoopStubs struct {
	failAt    string // "in_tx" / "renew" / "reap" / "anchor"
	inTxCalls atomic.Int64
	reaps     atomic.Int64
	anchors   atomic.Int64
}

func (s *scLoopStubs) loops() *Loops {
	return &Loops{
		ReapInterval:   time.Second,
		AnchorInterval: time.Hour,
		Monotonic:      func() float64 { return 100 },
		// 请求取消的宽限期（缺省值）；这一轮没有超时的取消请求
		CancelGraceSeconds: 600,
		deps: loopsDeps{
			inTx: func(_ context.Context, fn func(pgx.Tx) error) error {
				s.inTxCalls.Add(1)
				if s.failAt == "in_tx" {
					return scLoopFailure
				}
				return fn(nil)
			},
			systemRenew: func(context.Context, pgx.Tx) (int, error) {
				if s.failAt == "renew" {
					return 0, scLoopFailure
				}
				return 3, nil
			},
			reapExpired: func(context.Context, pgx.Tx) ([]lease.Reaped, error) {
				s.reaps.Add(1)
				if s.failAt == "reap" {
					return nil, scLoopFailure
				}
				return nil, nil
			},
			requeueAfterExpiry: func(_ context.Context, _ pgx.Tx, taskID string) (string, error) {
				return domain.StatusQueued, nil
			},
			cancelReason:  func(context.Context, pgx.Tx, string) (*string, error) { return nil, nil },
			cancelOverdue: func(context.Context, pgx.Tx, time.Time) ([]lease.OverdueCancel, error) { return nil, nil },
			revokeForTask: func(context.Context, pgx.Tx, string, string) (int, error) { return 0, nil },
			recordTask:    func(context.Context, pgx.Tx, string, audit.Entry) (*audit.Event, error) { return nil, nil },
			createAnchor: func(context.Context, pgx.Tx, time.Time) (*audit.AnchorResult, error) {
				s.anchors.Add(1)
				if s.failAt == "anchor" {
					return nil, scLoopFailure
				}
				return nil, nil
			},
		},
	}
}

// scWaitTicks：等到循环至少跑过一轮（或超时）。
func scWaitTicks(stubs *scLoopStubs) bool {
	deadline := time.Now().Add(5 * time.Second)
	for stubs.inTxCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	return stubs.inTxCalls.Load() > 0
}

// Validate：没给连接池（也没给事务入口）、两个间隔有一个不足 1 秒、请求取消的宽限期不足 30 秒，都要拦下来。
func TestLoopsValidate(t *testing.T) {
	inTx := func(context.Context, func(pgx.Tx) error) error { return nil }
	// Loops 里有互斥锁，用例表放指针，免得 range 的时候拷贝锁
	cases := []struct {
		name string
		loop *Loops
		ok   bool
	}{
		{"什么都没给", &Loops{}, false},
		{"只给了间隔", &Loops{ReapInterval: time.Second, AnchorInterval: time.Minute, CancelGraceSeconds: 600}, false},
		{"回收间隔不足 1 秒", &Loops{ReapInterval: 999 * time.Millisecond, AnchorInterval: time.Minute, CancelGraceSeconds: 600,
			deps: loopsDeps{inTx: inTx}}, false},
		{"打锚间隔为 0", &Loops{ReapInterval: time.Second, CancelGraceSeconds: 600, deps: loopsDeps{inTx: inTx}}, false},
		{"请求取消的宽限期不足 30 秒", &Loops{ReapInterval: time.Second, AnchorInterval: time.Minute, CancelGraceSeconds: 29,
			deps: loopsDeps{inTx: inTx}}, false},
		{"给了事务入口", &Loops{ReapInterval: time.Second, AnchorInterval: time.Minute, CancelGraceSeconds: 600,
			deps: loopsDeps{inTx: inTx}}, true},
		{"给了连接池", &Loops{Pool: &pgxpool.Pool{}, ReapInterval: time.Second, AnchorInterval: time.Hour,
			CancelGraceSeconds: 600}, true},
		{"随巡检做的周期工作没有名字", &Loops{Pool: &pgxpool.Pool{}, ReapInterval: time.Second, AnchorInterval: time.Hour,
			CancelGraceSeconds: 600,
			TickHooks:          []TickHook{{Run: func(context.Context, pgx.Tx) (any, error) { return nil, nil }}}}, false},
		{"周期工作的名字不是小写的标识符", &Loops{Pool: &pgxpool.Pool{}, ReapInterval: time.Second, AnchorInterval: time.Hour,
			CancelGraceSeconds: 600,
			AfterTickHooks:     []AfterTickHook{{Name: "Tree Sweep", Run: func(context.Context, pgx.Tx) error { return nil }}}}, false},
		{"两种周期工作重名", &Loops{Pool: &pgxpool.Pool{}, ReapInterval: time.Second, AnchorInterval: time.Hour,
			CancelGraceSeconds: 600,
			TickHooks:          []TickHook{{Name: "runs", Run: func(context.Context, pgx.Tx) (any, error) { return nil, nil }}},
			FeatureLoops:       []FeatureLoop{{Name: "runs", Run: func(context.Context) error { return nil }}},
		}, false},
		{"周期工作没有给要做的函数", &Loops{Pool: &pgxpool.Pool{}, ReapInterval: time.Second, AnchorInterval: time.Hour,
			CancelGraceSeconds: 600, FeatureLoops: []FeatureLoop{{Name: "runs_admit"}}}, false},
		{"三种周期工作登记齐全", &Loops{Pool: &pgxpool.Pool{}, ReapInterval: time.Second, AnchorInterval: time.Hour,
			CancelGraceSeconds: 600,
			TickHooks:          []TickHook{{Name: "runs", Run: func(context.Context, pgx.Tx) (any, error) { return nil, nil }}},
			AfterTickHooks:     []AfterTickHook{{Name: "tree_sweep", Run: func(context.Context, pgx.Tx) error { return nil }}},
			FeatureLoops:       []FeatureLoop{{Name: "runs_admit", Run: func(context.Context) error { return nil }}},
		}, true},
	}
	for _, c := range cases {
		if err := c.loop.Validate(); c.ok != (err == nil) {
			t.Errorf("%s：Validate 回 %v，期望%s", c.name, err, map[bool]string{true: "通过", false: "报错"}[c.ok])
		}
	}
}

// 常驻循环节拍：每轮跑完等 ReapInterval 再跑下一轮；不足 1 秒的按 1 秒算，带零头的向零截断。
func TestLoopsReapInterval(t *testing.T) {
	cases := []struct {
		have time.Duration
		want time.Duration
	}{
		{0, time.Second},
		{500 * time.Millisecond, time.Second},
		{time.Second, time.Second},
		{2999 * time.Millisecond, 2 * time.Second},
		{90 * time.Second, 90 * time.Second},
		{90*time.Second + 900*time.Millisecond, 90 * time.Second},
	}
	for _, c := range cases {
		l := &Loops{ReapInterval: c.have}
		if got := l.reapInterval(); got != c.want {
			t.Errorf("回收间隔 %s：节拍是 %s，期望 %s", c.have, got, c.want)
		}
	}
}

// Tick：整轮一个事务，中途出错即停——后面的步骤不再做，返回零值与错误。
// 打锚的计时在「到了时间」那一刻就记下了（_anchor_due 里），之后 create_anchor 失败也不回退。
func TestLoopsTickStopsAtFirstError(t *testing.T) {
	cases := []struct {
		failAt       string
		wantReaps    int64
		wantAnchors  int64
		wantRenewed  int64
		wantAnchored bool
		wantTimerSet bool
	}{
		{failAt: "in_tx"},
		{failAt: "renew"},
		{failAt: "reap", wantReaps: 1},
		{failAt: "anchor", wantReaps: 1, wantAnchors: 1, wantTimerSet: true},
		{failAt: "", wantReaps: 1, wantAnchors: 1, wantRenewed: 3, wantAnchored: true, wantTimerSet: true},
	}
	for _, c := range cases {
		stubs := &scLoopStubs{failAt: c.failAt}
		l := stubs.loops()
		stats, err := l.Tick(context.Background(), false)
		if c.failAt == "" {
			if err != nil || stats.Renewed != c.wantRenewed || stats.Anchored != c.wantAnchored {
				t.Errorf("一切正常的一轮：回 (%+v, %v)，期望代续租 %d 个、打上了锚", stats, err, c.wantRenewed)
			}
		} else if !errors.Is(err, scLoopFailure) || !stats.isZero() {
			t.Errorf("%s 这一步失败：回 (%+v, %v)，期望零值与那个错", c.failAt, stats, err)
		}
		if got := []int64{stubs.inTxCalls.Load(), stubs.reaps.Load(), stubs.anchors.Load()}; !slices.Equal(got, []int64{1, c.wantReaps, c.wantAnchors}) {
			t.Errorf("failAt=%q：事务入口 %d 次、回收 %d 次、打锚 %d 次，期望 1 / %d / %d",
				c.failAt, got[0], got[1], got[2], c.wantReaps, c.wantAnchors)
		}
		if (l.lastAnchor != nil) != c.wantTimerSet {
			t.Errorf("failAt=%q：打锚的计时%s，期望%s", c.failAt,
				map[bool]string{true: "已记下", false: "没动"}[l.lastAnchor != nil],
				map[bool]string{true: "已记下", false: "没动"}[c.wantTimerSet])
		}
	}
}

// Run：一轮失败只上报、不影响下一轮；ctx 取消后返回 nil。没通过接线检查就直接返回，一轮也不跑。
func TestLoopsRunUntilCancelled(t *testing.T) {
	// 每一轮都失败：回调收到那个错，循环不停
	stubs := &scLoopStubs{failAt: "renew"}
	l := stubs.loops()
	var reported []error
	l.OnTickError = func(err error) { reported = append(reported, err) }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.Run(ctx) }()
	if !scWaitTicks(stubs) {
		t.Fatal("Run 起来 5 秒还没跑一轮")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ctx 取消后 Run 应回 nil，实际 %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ctx 取消后 Run 没有退出")
	}
	if !slices.Contains(reported, scLoopFailure) {
		t.Errorf("失败的一轮没有上报：回调收到 %v", reported)
	}

	// 没给回调的那一路走日志，不能 panic
	stubs = &scLoopStubs{failAt: "renew"}
	l = stubs.loops()
	ctx, cancel = context.WithCancel(context.Background())
	go func() { done <- l.Run(ctx) }()
	if !scWaitTicks(stubs) {
		t.Fatal("没给回调时 Run 起来 5 秒还没跑一轮")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("没给回调时 ctx 取消后 Run 没有退出")
	}

	// 接线检查不过：直接返回，一轮也不跑
	stubs = &scLoopStubs{}
	l = stubs.loops()
	l.AnchorInterval = 0
	if err := l.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "打锚间隔") {
		t.Errorf("打锚间隔为 0：Run 回 %v，期望接线检查的错", err)
	}
	if ran := stubs.inTxCalls.Load(); ran != 0 {
		t.Errorf("接线检查不过却跑了 %d 轮", ran)
	}
}

// parseUUID：uuid.UUID(value)——合法的解出来，不合法的是输入错误（不是业务错误），文案里带上是哪个参数。
func TestParseUUID(t *testing.T) {
	id, err := parseUUID("12345678-1234-4234-8234-123456789ABC", "task_id")
	if err != nil {
		t.Fatalf("合法的 UUID 解不出来：%v", err)
	}
	if got := id.String(); got != "12345678-1234-4234-8234-123456789abc" {
		t.Errorf("解出来的 UUID 是 %s，期望规范的小写写法", got)
	}
	for _, bad := range []string{"", "not-a-uuid", "12345678-1234-4234-8234-123456789ab", "12345678_1234_4234_8234_123456789abc"} {
		_, err := parseUUID(bad, "ids")
		if err == nil {
			t.Errorf("%q 不该解得出来", bad)
			continue
		}
		if _, isDomain := domain.AsError(err); isDomain || !strings.Contains(err.Error(), "ids") {
			t.Errorf("%q：回 %v，期望带参数名 ids 的非业务错误", bad, err)
		}
	}
}

// 保留期清理在真目录上走一遍（不连库）：只删过了期的 job.log，同一任务的结果文件与新日志不动；
// 清理本身出问题只记进统计（failed=1），不往外抛。
func TestLoopsPruneJobLogsOnTheRealFilesystem(t *testing.T) {
	root := t.TempDir()
	old, fresh := "11111111-2222-4333-8444-555555555555", "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	putLog := func(taskID string, mtime *time.Time) {
		t.Helper()
		path := filepath.Join(root, taskID[:2], taskID, storage.JobLogName)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("log"), 0o666); err != nil {
			t.Fatal(err)
		}
		if mtime != nil {
			if err := os.Chtimes(path, *mtime, *mtime); err != nil {
				t.Fatal(err)
			}
		}
	}
	past := time.Unix(1_000_000_000, 0)
	putLog(old, &past)
	putLog(fresh, nil)
	store, err := storage.NewArtifactStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Put(old, []byte("result file of the old task"), nil); err != nil {
		t.Fatal(err)
	}
	files := func() []string {
		out := []string{}
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			out = append(out, filepath.ToSlash(rel))
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	l := &Loops{ArtifactDir: root, JobLogRetentionDays: 30} // deps 零值：真的去删
	if got, want := l.pruneJobLogsForTick(), (storage.PruneJobLogStats{Deleted: 1}); got != want {
		t.Fatalf("清理的统计是 %#v，应为 %#v", got, want)
	}
	if got, want := files(), []string{"11/" + old + "/artifact.bin", "aa/" + fresh + "/job.log"}; !slices.Equal(got, want) {
		t.Fatalf("清理后目录里的文件是 %v，应为 %v", got, want)
	}

	// 清理出问题：只记进统计与日志，不往外抛；截止时刻 = 现在减去保留期
	l.lastJobLogPrune = nil
	var gotDir string
	var gotBefore float64
	l.deps.pruneJobLogs = func(dir string, before float64) (int, int, error) {
		gotDir, gotBefore = dir, before
		return 0, 0, errors.New("disk on fire")
	}
	began := float64(time.Now().Unix())
	if got, want := l.pruneJobLogsForTick(), (storage.PruneJobLogStats{Failed: 1}); got != want {
		t.Fatalf("清理出问题时统计是 %#v，应为 %#v", got, want)
	}
	if gotDir != root {
		t.Errorf("清理应在产物目录里做：得到 %q，应为 %q", gotDir, root)
	}
	if days := (began - gotBefore) / 86400; days < 29.99 || days > 30.01 {
		t.Errorf("截止时刻应是现在减去 30 天，实际相差 %.6f 天", days)
	}
}
