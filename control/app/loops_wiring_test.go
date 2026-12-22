package app

// 周期循环的装配（不连库）：任务级凭据记录的保留期取自配置；周期循环的开关关闭时根本没有周期循环对象——回收、
// 打锚、各类保留期清理（作业日志、产物、任务级凭据记录）与功能包登记的周期工作都不会发生。任务级凭据自己的总开关
// 只管凭据记录的清理。功能包登记的周期工作按登记的先后接在周期循环上（这里用测试用的功能包；CI、AI 登记的周期工作在
// 各自的仓库与带 AI 的构建里核对）。连库的用例在 app_pgtest_test.go。

import (
	"context"
	"slices"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/api"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/repos"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
)

// bareServices：装配周期循环时只读服务的几个字段，给空的零值服务即可（这里不起循环，也不碰库）；凭证服务、仓库服务是
// 功能包登记任务范围的判定与构建情况的读取入口的地方，登记时要有。
func bareServices() *api.Services {
	return &api.Services{Scheduler: &scheduler.Service{}, Credentials: &credential.Service{}, Repos: &repos.Service{}}
}

// sampleWorkFeatures：测试用的两个功能包，各自登记了周期工作——样例一随巡检做一件、自己有一条循环；样例二随巡检做一件、
// 巡检之后做一件。
func sampleWorkFeatures() []FeatureFunc {
	nothing := func(context.Context, pgx.Tx) (any, error) { return nil, nil }
	return []FeatureFunc{
		func(*api.Services) (Feature, error) {
			return Feature{Name: "sample_a",
				TickHooks: []scheduler.TickHook{{Name: "sample_a_tick", Run: nothing}},
				Loops:     []scheduler.FeatureLoop{{Name: "sample_a_loop", Run: func(context.Context) error { return nil }}},
			}, nil
		},
		func(*api.Services) (Feature, error) {
			return Feature{Name: "sample_b",
				TickHooks:      []scheduler.TickHook{{Name: "sample_b_tick", Run: nothing}},
				AfterTickHooks: []scheduler.AfterTickHook{{Name: "sample_b_sweep", Run: func(context.Context, pgx.Tx) error { return nil }}},
			}, nil
		},
	}
}

// wiredFeatures：在 bareServices 上登记样例功能包，返回它们的登记（给要接周期工作的用例）。
func wiredFeatures(t *testing.T) []Feature {
	t.Helper()
	features, err := registerFeatures(bareServices(), sampleWorkFeatures())
	if err != nil {
		t.Fatalf("登记样例功能包失败：%v", err)
	}
	return features
}

func tickHookNames(l *scheduler.Loops) []string {
	var names []string
	for _, h := range l.TickHooks {
		names = append(names, h.Name)
	}
	return names
}

func afterTickHookNames(l *scheduler.Loops) []string {
	var names []string
	for _, h := range l.AfterTickHooks {
		names = append(names, h.Name)
	}
	return names
}

func featureLoopNames(l *scheduler.Loops) []string {
	var names []string
	for _, loop := range l.FeatureLoops {
		names = append(names, loop.Name)
	}
	return names
}

func TestPeriodicLoops_LoopsSwitchOffMeansNoLoopsAtAll(t *testing.T) {
	settings := testAppSettings(t, "postgresql://unused.invalid/none", map[string]string{
		"LOOPS_ENABLED":                  "false",
		"TASK_CREDENTIAL_RETENTION_DAYS": "30",
		"ARTIFACT_RETENTION_DAYS":        "30",
	})
	if l := periodicLoops(nil, settings, bareServices(), nil); l != nil {
		t.Fatal("周期循环的开关关闭时不应建周期循环（关闭时各类清理都不发生）")
	}
	if settings.LoopsEnabled {
		t.Error("配置里的周期循环开关应为关闭")
	}
}

func TestPeriodicLoops_LoopsSwitchOnBuildsTheLoops(t *testing.T) {
	settings := testAppSettings(t, "postgresql://unused.invalid/none", map[string]string{"LOOPS_ENABLED": "true"})
	l := periodicLoops(nil, settings, bareServices(), nil)
	if l == nil {
		t.Fatal("总开关打开时应有周期循环")
	}
}

// 这一轮里内核自己改了状态的任务，提交以后交给功能包登记的提交后的通知：周期循环上接的是服务的那一条路。
func TestPeriodicLoops_HandsChangedTasksToTheFeaturesNotify(t *testing.T) {
	settings := testAppSettings(t, "postgresql://unused.invalid/none", map[string]string{"LOOPS_ENABLED": "true"})
	svc := bareServices()
	var told []api.TaskChange
	err := svc.RegisterFeature(api.Feature{Name: "notified", Notify: []api.NotifyFunc{
		func(_ context.Context, change api.TaskChange) error { told = append(told, change); return nil },
	}})
	if err != nil {
		t.Fatalf("登记带通知的样例功能包失败：%v", err)
	}
	l := periodicLoops(nil, settings, svc, nil)
	if l == nil || l.OnTaskChange == nil {
		t.Fatal("总开关打开时应有周期循环，并接上提交后的通知")
	}
	l.OnTaskChange(context.Background(), api.TaskChange{TaskID: "task-1", Kind: api.ChangeLeaseExpired})
	if len(told) != 1 || told[0].TaskID != "task-1" || told[0].Kind != api.ChangeLeaseExpired {
		t.Errorf("功能包收到 %+v，期望一条 task-1 的租约过期", told)
	}
}

// 功能包登记的周期工作按登记的先后接到周期循环上：随巡检做的、巡检之后做的、功能包自己的循环各归各的列表，先后与登记的
// 先后相同。
func TestPeriodicLoops_TakeTheWorkFeaturesRegistered(t *testing.T) {
	settings := testAppSettings(t, "postgresql://unused.invalid/none", map[string]string{"LOOPS_ENABLED": "true"})
	l := periodicLoops(nil, settings, bareServices(), wiredFeatures(t))
	if l == nil {
		t.Fatal("总开关打开时应有周期循环")
	}
	if got := tickHookNames(l); !slices.Equal(got, []string{"sample_a_tick", "sample_b_tick"}) {
		t.Errorf("随巡检做的周期工作是 %v，应为 [sample_a_tick sample_b_tick]", got)
	}
	if got := afterTickHookNames(l); !slices.Equal(got, []string{"sample_b_sweep"}) {
		t.Errorf("巡检之后做的周期工作是 %v，应为 [sample_b_sweep]", got)
	}
	if got := featureLoopNames(l); !slices.Equal(got, []string{"sample_a_loop"}) {
		t.Errorf("功能包自己的循环是 %v，应为 [sample_a_loop]", got)
	}
	// 接在一起的周期工作名字互不重名、函数都在（这里不连库，周期循环的其余接线检查要连库的用例来做）
	if problem := scheduler.CheckWorkNames(l.TickHooks, l.AfterTickHooks, l.FeatureLoops); problem != "" {
		t.Errorf("接上登记的周期工作之后名字核对不通过：%s", problem)
	}
}

// 每个功能包登记的周期工作都接在它的登记先后所指的位置上：排在后面的功能包，周期工作也接在后面。
func TestPeriodicLoops_TakeTheWorkOfEveryFeatureInRegistrationOrder(t *testing.T) {
	settings := testAppSettings(t, "postgresql://unused.invalid/none", map[string]string{"LOOPS_ENABLED": "true"})
	nothing := func(context.Context, pgx.Tx) (any, error) { return nil, nil }
	demo := func(*api.Services) (Feature, error) {
		return Feature{Name: "demo", TickHooks: []scheduler.TickHook{{Name: "demo_tick", Run: nothing}}}, nil
	}
	features, err := registerFeatures(bareServices(), append(sampleWorkFeatures(), demo))
	if err != nil {
		t.Fatalf("登记样例功能包与排在后面的那个失败：%v", err)
	}
	l := periodicLoops(nil, settings, bareServices(), features)
	if got := tickHookNames(l); !slices.Equal(got, []string{"sample_a_tick", "sample_b_tick", "demo_tick"}) {
		t.Errorf("随巡检做的周期工作是 %v，应为 [sample_a_tick sample_b_tick demo_tick]", got)
	}
}

// 任务级凭据记录的保留期来自配置（缺省 30），不是写死的值；配成 0 原样传下去（不清理）。
func TestPeriodicLoops_CredentialRetentionFollowsSettings(t *testing.T) {
	for _, days := range []int{-1, 0, 30, 45} {
		extra := map[string]string{"LOOPS_ENABLED": "true"}
		if days >= 0 {
			extra["TASK_CREDENTIAL_RETENTION_DAYS"] = strconv.Itoa(days)
		}
		settings := testAppSettings(t, "postgresql://unused.invalid/none", extra)
		l := periodicLoops(nil, settings, bareServices(), nil)
		if l == nil {
			t.Fatalf("保留期 %d：没有建出周期循环", days)
		}
		want := 30
		if days >= 0 {
			want = days
		}
		if l.CredentialRetentionDays != want {
			t.Errorf("保留期配置为 %d 时周期循环拿到的应是 %d，得到 %d", days, want, l.CredentialRetentionDays)
		}
	}
}

// 任务级凭据的总开关原样接到周期循环（两个条件怎么合在一起是 scheduler 包的事）：装配时不替调用方改写它。
func TestPeriodicLoops_CredentialCleanupFollowsTheTaskCredentialSwitch(t *testing.T) {
	for _, c := range []struct {
		enforce string
		want    bool
	}{{"true", true}, {"false", false}} {
		settings := testAppSettings(t, "postgresql://unused.invalid/none", map[string]string{
			"LOOPS_ENABLED": "true", "TASK_CREDENTIAL_ENFORCE": c.enforce, "TASK_CREDENTIAL_RETENTION_DAYS": "30",
		})
		l := periodicLoops(nil, settings, bareServices(), nil)
		if l == nil {
			t.Fatalf("总开关为 %s：没有建出周期循环", c.enforce)
		}
		if l.TaskCredentialEnforce != c.want {
			t.Errorf("总开关为 %s：周期循环拿到的总开关应是 %v，得到 %v", c.enforce, c.want, l.TaskCredentialEnforce)
		}
		if l.CredentialRetentionDays != 30 {
			t.Errorf("总开关为 %s：保留期应照样是 30，得到 %d", c.enforce, l.CredentialRetentionDays)
		}
	}
}

// 周期工作的健康状态的门槛（配置项 tick_health_rounds）原样接到周期循环：没有设时是缺省的 3，配成几就是几。
func TestPeriodicLoops_TickHealthThresholdFollowsSettings(t *testing.T) {
	for _, c := range []struct {
		rounds string
		want   int
	}{{"", scheduler.DefaultTickHealthRounds}, {"5", 5}} {
		extra := map[string]string{"LOOPS_ENABLED": "true"}
		if c.rounds != "" {
			extra["TICK_HEALTH_ROUNDS"] = c.rounds
		}
		settings := testAppSettings(t, "postgresql://unused.invalid/none", extra)
		l := periodicLoops(nil, settings, bareServices(), nil)
		if l == nil {
			t.Fatalf("tick_health_rounds 配成 %q：没有建出周期循环", c.rounds)
		}
		if l.TickHealthRounds != c.want {
			t.Errorf("tick_health_rounds 配成 %q：周期循环拿到的门槛应是 %d，得到 %d", c.rounds, c.want, l.TickHealthRounds)
		}
	}
}
