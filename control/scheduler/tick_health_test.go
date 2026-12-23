package scheduler

// 随巡检做的周期工作的健康状态（tick_health.go）的测试，不连库：归「其它」的两种出错各三种情形（连续 3 轮时显示、不到
// 3 轮时不显示、中间成功了一轮就清零）、预算巡检在模型网关连不上时说明金额没有刷新到（按「部分没做到」记，出错的轮数
// 不变）、出错的与部分没做到的合起来达到门槛、事务没有提交的一轮对每一项都算出错、门槛取配置、写出来的对象、进程要停了
// 的那一轮不记、出错的归类。连库的那一条在 tick_health_pg_test.go。

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 测试里用的几种出错：功能包调用的外部服务连不上（网络出错，拨号被拒）、外部服务应答不成功、数据库拒绝语句。模型网关
// 连不上时预算巡检不出错，而是在返回值里说明金额没有刷新到——那一种见
// TestTickHealth_ABudgetPatrolThatCouldNotRefreshAmountsCountsAsPartial。
var (
	serviceUnreachable  = &url.Error{Op: "Post", URL: "http://feature-service.invalid/v1/things", Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}}
	serviceUnsuccessful = errors.New("外部服务的应答不是 200：503")
	databaseRejected    = &pgconn.PgError{Code: "40001", Message: "deadlock detected"}
)

// databaseUnreachable：驱动连不上数据库时报的错。驱动的这一种出错没有对外开字段的构造办法，让它在一个不出网的地方失败
// （解析主机名）取一个真的。
func databaseUnreachable(t *testing.T) error {
	t.Helper()
	config, err := pgconn.ParseConfig("postgres://user@db.invalid/name?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	config.LookupFunc = func(context.Context, string) ([]string, error) { return nil, errors.New("解析不出主机名") }
	_, err = pgconn.ConnectConfig(context.Background(), config)
	var connErr *pgconn.ConnectError
	if err == nil || !errors.As(err, &connErr) {
		t.Fatalf("连不上数据库时驱动报的是 %v（%T），里面没有 *pgconn.ConnectError", err, err)
	}
	return err
}

// databaseConfigRejected：连接串写错了驱动报的错（*pgconn.ParseConfigError）。
func databaseConfigRejected(t *testing.T) error {
	t.Helper()
	_, err := pgconn.ParseConfig("postgres://%zz")
	var parseErr *pgconn.ParseConfigError
	if err == nil || !errors.As(err, &parseErr) {
		t.Fatalf("连接串写错了驱动报的是 %v（%T），里面没有 *pgconn.ParseConfigError", err, err)
	}
	return err
}

// failingHook / doneHook / partialHook：每一轮出错、每一轮完全成功、每一轮做成了但说明一部分没有做到的周期工作。
func failingHook(name string, err error) TickHook {
	return TickHook{Name: name, Run: func(context.Context, pgx.Tx) (any, error) { return nil, err }}
}

func doneHook(name string, value any) TickHook {
	return TickHook{Name: name, Run: func(context.Context, pgx.Tx) (any, error) { return value, nil }}
}

func partialHook(name string, value any, part string) TickHook {
	return TickHook{Name: name, Run: func(context.Context, pgx.Tx) (any, error) {
		return HookResult{Value: value, MissingPart: part}, nil
	}}
}

// healthLoops：全桩的周期循环（cancelLoopProbe），随巡检做的周期工作换成给定的几项，保存点也用桩；时钟钉在 cancelTestNow。
func healthLoops(hooks ...TickHook) (*Loops, *cancelLoopProbe) {
	p := &cancelLoopProbe{}
	l := p.loops(600)
	l.deps.savepoint = func(_ context.Context, _ pgx.Tx, fn func(pgx.Tx) error) error { return fn(nil) }
	l.TickHooks = hooks
	return l, p
}

// runRound：跑一轮；这一轮必须提交。
func runRound(t *testing.T, l *Loops) {
	t.Helper()
	if _, err := l.Tick(context.Background(), false); err != nil {
		t.Fatalf("这一轮没有提交：%v", err)
	}
}

// rowOf：一项随巡检做的周期工作现在的健康状态。
func rowOf(l *Loops, name string) HookHealth {
	for _, r := range l.TickHealth().Hooks {
		if r.Name == name {
			return r
		}
	}
	return HookHealth{Name: name}
}

// wantRow：一项的健康状态应有的样子。success 为 nil 表示进程启动以来还没有完全成功过。
type wantRow struct {
	notSuccessful, errors, partial int
	class, missing                 string
	reached                        bool
	success                        *time.Time
}

func checkRow(t *testing.T, l *Loops, name string, want wantRow) {
	t.Helper()
	got := rowOf(l, name)
	if got.NotSuccessful != want.notSuccessful || got.Errors != want.errors || got.Partial != want.partial ||
		got.ErrorClass != want.class || got.MissingPart != want.missing || got.Reached != want.reached ||
		(got.LastSuccess == nil) != (want.success == nil) ||
		(got.LastSuccess != nil && !got.LastSuccess.Equal(*want.success)) {
		t.Fatalf("%s 现在是 %+v；应为 连续 %d 轮（出错 %d、部分没做到 %d）、类别 %q、没做到的部分 %q、达到门槛 %t、上一次成功 %v",
			name, got, want.notSuccessful, want.errors, want.partial, want.class, want.missing, want.reached, want.success)
	}
}

// 归「其它」的两种出错——外部服务连不上、外部服务应答不成功——各三种情形：连续 3 轮时显示；不到 3 轮时不显示；中间
// 成功了一轮就清零。
func TestTickHealth_ErrorsOutsideTheDatabase(t *testing.T) {
	for _, c := range []struct {
		what string
		err  error
	}{{"外部服务连不上", serviceUnreachable}, {"外部服务应答不成功", serviceUnsuccessful}} {
		t.Run(c.what, func(t *testing.T) {
			l, _ := healthLoops(failingHook("budget_patrol", c.err))
			runRound(t, l)
			runRound(t, l)
			// 连续 2 轮：不到门槛，不显示
			checkRow(t, l, "budget_patrol", wantRow{notSuccessful: 2, errors: 2, class: ErrorClassOther})
			runRound(t, l)
			// 连续 3 轮：达到门槛
			checkRow(t, l, "budget_patrol", wantRow{notSuccessful: 3, errors: 3, class: ErrorClassOther, reached: true})
			// 成功一轮：清零，记下这一轮的时刻，出错的类别也清掉
			l.TickHooks[0] = doneHook("budget_patrol", 3)
			runRound(t, l)
			at := cancelTestNow
			checkRow(t, l, "budget_patrol", wantRow{success: &at})
			// 清零以后再出错，从 1 数起
			l.TickHooks[0] = failingHook("budget_patrol", c.err)
			runRound(t, l)
			checkRow(t, l, "budget_patrol", wantRow{notSuccessful: 1, errors: 1, class: ErrorClassOther, success: &at})
		})
	}
}

// 数据库这一侧的出错归到「数据库」：数据库拒绝语句、连不上数据库、连接串写错了、事务已经关闭。
func TestTickHealth_DatabaseErrorsAreClassifiedAsDatabase(t *testing.T) {
	for _, c := range []struct {
		what string
		err  error
	}{
		{"数据库拒绝语句", databaseRejected},
		{"连不上数据库", databaseUnreachable(t)},
		{"连接串写错了", databaseConfigRejected(t)},
		{"事务已经关闭", pgx.ErrTxClosed},
	} {
		t.Run(c.what, func(t *testing.T) {
			l, _ := healthLoops(failingHook("budget_patrol", c.err))
			for range 3 {
				runRound(t, l)
			}
			checkRow(t, l, "budget_patrol", wantRow{notSuccessful: 3, errors: 3, class: ErrorClassDatabase, reached: true})
		})
	}
}

// 一轮做成了、但说明了一部分没有做到：按「部分没做到」记，记下是哪一部分；记进这一轮统计的值是 HookResult 里的值。
func TestTickHealth_AHookThatSkippedPartOfItsWorkCountsAsPartial(t *testing.T) {
	l, _ := healthLoops(partialHook("budget_patrol", 4, "金额刷新"))
	out, err := l.Tick(context.Background(), false)
	if err != nil {
		t.Fatalf("这一轮没有提交：%v", err)
	}
	if value, ok := out.Hook("budget_patrol"); !ok || value != 4 {
		t.Fatalf("budget_patrol 的统计是 (%v, %v)，应为 (4, true)", value, ok)
	}
	for range 2 {
		runRound(t, l)
	}
	checkRow(t, l, "budget_patrol", wantRow{notSuccessful: 3, partial: 3, missing: "金额刷新", reached: true})
	// 说明的部分是空串：等于没有说明，按完全成功算
	l.TickHooks[0] = partialHook("budget_patrol", 5, "")
	runRound(t, l)
	at := cancelTestNow
	checkRow(t, l, "budget_patrol", wantRow{success: &at})
}

// 预算巡检在模型网关连不上时的返回值（AI 功能包的做法）：巡检做了，被熔断的任务数照常给出，金额没有刷新到的任务在
// 返回值里说明。内核按「部分没做到」记——出错的轮数不变、没有类别；同样三种情形：连续 3 轮时显示；不到 3 轮时不显示；
// 模型网关恢复、这一项完全成功的一轮以后清零。
func TestTickHealth_ABudgetPatrolThatCouldNotRefreshAmountsCountsAsPartial(t *testing.T) {
	const notRefreshed = "1 个任务的金额没有从模型网关刷新到，按库里已有的金额判定"
	l, _ := healthLoops(partialHook("budget_patrol", 0, notRefreshed))
	runRound(t, l)
	runRound(t, l)
	// 连续 2 轮：不到门槛，不显示；出错的轮数是 0
	checkRow(t, l, "budget_patrol", wantRow{notSuccessful: 2, partial: 2, missing: notRefreshed})
	runRound(t, l)
	// 连续 3 轮：达到门槛
	checkRow(t, l, "budget_patrol", wantRow{notSuccessful: 3, partial: 3, missing: notRefreshed, reached: true})
	// 模型网关恢复，这一项完全成功：清零
	l.TickHooks[0] = doneHook("budget_patrol", 0)
	runRound(t, l)
	at := cancelTestNow
	checkRow(t, l, "budget_patrol", wantRow{success: &at})
}

// 出错的轮数与部分没做到的轮数合起来达到门槛：出错 2 轮、部分没做到 1 轮，连续 3 轮——显示。类别是最近一次出错的，
// 没做到的部分是最近一次说明的。
func TestTickHealth_ErrorsAndPartialRoundsTogetherReachTheThreshold(t *testing.T) {
	l, _ := healthLoops(failingHook("budget_patrol", serviceUnsuccessful))
	runRound(t, l)
	l.TickHooks[0] = partialHook("budget_patrol", 1, "金额刷新")
	runRound(t, l)
	checkRow(t, l, "budget_patrol", wantRow{notSuccessful: 2, errors: 1, partial: 1, class: ErrorClassOther, missing: "金额刷新"})
	l.TickHooks[0] = failingHook("budget_patrol", databaseRejected)
	runRound(t, l)
	checkRow(t, l, "budget_patrol", wantRow{notSuccessful: 3, errors: 2, partial: 1, class: ErrorClassDatabase, missing: "金额刷新", reached: true})
}

// 这一轮的事务没有提交：每一项都按出错的轮记——周期工作自己没出错也一样（它做过的工作回滚了）；类别取这一轮出错的类别。
func TestTickHealth_ARoundThatDidNotCommitCountsAsAnErrorForEveryHook(t *testing.T) {
	l, p := healthLoops(doneHook("budget_patrol", 1), failingHook("runs", serviceUnsuccessful))
	runRound(t, l)
	at := cancelTestNow
	checkRow(t, l, "budget_patrol", wantRow{success: &at})
	checkRow(t, l, "runs", wantRow{notSuccessful: 1, errors: 1, class: ErrorClassOther})
	// 两项周期工作都做成了，内核的打锚这一步出错：这一轮没有提交
	p.anchorFails = true
	l.TickHooks[1] = doneHook("runs", 2)
	if _, err := l.Tick(context.Background(), true); err == nil {
		t.Fatal("打锚故意失败，这一轮却提交了")
	}
	checkRow(t, l, "budget_patrol", wantRow{notSuccessful: 1, errors: 1, class: ErrorClassOther, success: &at})
	checkRow(t, l, "runs", wantRow{notSuccessful: 2, errors: 2, class: ErrorClassOther})
	// 内核自己的某一步出的是数据库的错：类别是「数据库」
	p.anchorFails = false
	l.deps.systemRenew = func(context.Context, pgx.Tx) (int, error) { return 0, databaseRejected }
	if _, err := l.Tick(context.Background(), false); err == nil {
		t.Fatal("内核自己的步骤出错了，这一轮却提交了")
	}
	checkRow(t, l, "budget_patrol", wantRow{notSuccessful: 2, errors: 2, class: ErrorClassDatabase, success: &at})
}

// 门槛取配置：配成 5 时连续 3 轮不显示、5 轮才显示；没有配置（0 或负数）时用缺省的 3；配成 1 时出错一轮就显示。
func TestTickHealth_ThresholdFollowsTheSetting(t *testing.T) {
	l, _ := healthLoops(failingHook("budget_patrol", serviceUnsuccessful))
	l.TickHealthRounds = 5
	for range 3 {
		runRound(t, l)
	}
	checkRow(t, l, "budget_patrol", wantRow{notSuccessful: 3, errors: 3, class: ErrorClassOther})
	for range 2 {
		runRound(t, l)
	}
	checkRow(t, l, "budget_patrol", wantRow{notSuccessful: 5, errors: 5, class: ErrorClassOther, reached: true})
	for _, unset := range []int{0, -1} {
		l.TickHealthRounds = unset
		if got := l.TickHealth().Threshold; got != DefaultTickHealthRounds {
			t.Errorf("tick_health_rounds 配成 %d 时门槛是 %d，应为缺省的 %d", unset, got, DefaultTickHealthRounds)
		}
		if !rowOf(l, "budget_patrol").Reached {
			t.Errorf("tick_health_rounds 配成 %d：连续 5 轮出错却没有显示", unset)
		}
	}
	l.TickHealthRounds = 1
	if !rowOf(l, "budget_patrol").Reached {
		t.Error("tick_health_rounds 配成 1：连续 5 轮出错却没有显示")
	}
}

// 写出来的对象：门槛、进程的启动时刻、每一项一行（按登记的先后）；没有的类别、部分、时刻是 null；周期循环没有开
// （装配时得到的是 nil）或者没有登记随巡检做的周期工作时，行是空数组。
func TestTickHealth_Dict(t *testing.T) {
	l, _ := healthLoops(partialHook("budget_patrol", 4, "金额刷新"), doneHook("runs", 7))
	runRound(t, l)
	started := isoformat(processStart.UTC())
	text, err := py.Dumps(l.TickHealth().Dict())
	if err != nil {
		t.Fatal(err)
	}
	want := `{"threshold":3,"started_at":"` + started + `","hooks":[{"name":"budget_patrol","not_successful":1,"errors":0,"partial":1,` +
		`"error_class":null,"missing_part":"金额刷新","last_success":null,"reached":false},` +
		`{"name":"runs","not_successful":0,"errors":0,"partial":0,"error_class":null,"missing_part":null,` +
		`"last_success":"2026-12-07T12:00:00Z","reached":false}]}`
	if text != want {
		t.Errorf("写出来的对象是\n%s\n应为\n%s", text, want)
	}
	empty := `{"threshold":3,"started_at":"` + started + `","hooks":[]}`
	var off *Loops
	none, _ := healthLoops()
	for what, l := range map[string]*Loops{"周期循环没有开": off, "没有登记随巡检做的周期工作": none} {
		text, err := py.Dumps(l.TickHealth().Dict())
		if err != nil {
			t.Fatal(err)
		}
		if text != empty {
			t.Errorf("%s时写出来的对象是\n%s\n应为\n%s", what, text, empty)
		}
	}
}

// 进程要停了的那一轮（ctx 已取消）不记。
func TestTickHealth_ARoundCancelledByShutdownIsNotCounted(t *testing.T) {
	l, _ := healthLoops(doneHook("budget_patrol", 1))
	runRound(t, l)
	at := cancelTestNow
	ctx, cancel := context.WithCancel(context.Background())
	l.TickHooks[0] = TickHook{Name: "budget_patrol", Run: func(context.Context, pgx.Tx) (any, error) {
		cancel()
		return nil, ctx.Err()
	}}
	if _, err := l.Tick(ctx, false); err == nil {
		t.Fatal("进程要停了，这一轮却提交了")
	}
	checkRow(t, l, "budget_patrol", wantRow{success: &at})
}

// 出错的归类：数据库驱动自己的出错归「数据库」（包了一层的也算）；其余——包括网络出错——归「其它」。
func TestErrorClassOf(t *testing.T) {
	for _, c := range []struct {
		what string
		err  error
		want string
	}{
		{"没有出错", nil, ""},
		{"数据库拒绝语句", databaseRejected, ErrorClassDatabase},
		{"连不上数据库", databaseUnreachable(t), ErrorClassDatabase},
		{"连接串写错了", databaseConfigRejected(t), ErrorClassDatabase},
		{"连接已经关了", pgconn.ErrConnClosed, ErrorClassDatabase},
		{"提交时回滚", pgx.ErrTxCommitRollback, ErrorClassDatabase},
		{"事务已经关闭（包了一层）", fmt.Errorf("推进构建运行：%w", pgx.ErrTxClosed), ErrorClassDatabase},
		{"数据库拒绝语句（包了一层）", fmt.Errorf("保存：%w", databaseRejected), ErrorClassDatabase},
		{"外部服务连不上（网络出错）", serviceUnreachable, ErrorClassOther},
		{"外部服务应答不成功", serviceUnsuccessful, ErrorClassOther},
	} {
		if got := ErrorClassOf(c.err); got != c.want {
			t.Errorf("%s：归到 %q，应为 %q", c.what, got, c.want)
		}
	}
}

// 钩子的返回值：HookResult（值或指针）拆成记进统计的值与说明的部分；空指针按没有返回值算。
func TestHookValue(t *testing.T) {
	for _, c := range []struct {
		in      any
		value   any
		missing string
	}{
		{HookResult{Value: 1, MissingPart: "金额刷新"}, 1, "金额刷新"},
		{&HookResult{Value: "a", MissingPart: "b"}, "a", "b"},
		{(*HookResult)(nil), nil, ""},
		{nil, nil, ""},
		{5, 5, ""},
	} {
		value, missing := hookValue(c.in)
		if value != c.value || missing != c.missing {
			t.Errorf("hookValue(%v) 得到 (%v, %q)，应为 (%v, %q)", c.in, value, missing, c.value, c.missing)
		}
	}
}

// 配置里没有设 tick_health_rounds 时门槛的缺省值（control 包里写的是字面值——它不能引用本包）与本包的常量一致；
// 周期循环拿到的就是配置里的那一个数。
func TestDefaultTickHealthRoundsMatchesTheConfigDefault(t *testing.T) {
	values := map[string]string{"OHPCD_CONTROL_DB_URL": "postgresql://unused.invalid/none"}
	settings, err := control.SettingsFromEnv(func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	})
	if err != nil {
		t.Fatalf("缺省的配置读不出来：%v", err)
	}
	if settings.TickHealthRounds != DefaultTickHealthRounds {
		t.Errorf("配置里的缺省门槛是 %d，本包的 DefaultTickHealthRounds 是 %d", settings.TickHealthRounds, DefaultTickHealthRounds)
	}
	l, _ := healthLoops(failingHook("budget_patrol", serviceUnsuccessful))
	l.TickHealthRounds = settings.TickHealthRounds
	for range DefaultTickHealthRounds {
		runRound(t, l)
	}
	if !rowOf(l, "budget_patrol").Reached {
		t.Errorf("按配置的缺省门槛，连续 %d 轮出错却没有显示", DefaultTickHealthRounds)
	}
}
