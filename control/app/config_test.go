package app

// 装配的第一步读配置（config.go 的 LoadSettings），不连库：只有内核的配置、功能包的配置错误、内核与功能包的错误合在一起的
// 先后、没有校验的功能包跳过、登记函数出错原样返回、不是配置错误的错误算一条。
//
// 夹具同 control 包的 TestLoadSettingsEnvWinsOverDotenv：内核的配置读进程环境变量（其次当前目录的 .env），这里用 t.Setenv
// 设环境变量、t.Chdir 换到一个空的临时目录（读不到仓库目录的 .env）。t.Setenv 与 t.Parallel 不能同用，这些测试不并行；
// 每个测试自己把环境变量设齐（OHPCD_CONTROL_ENV、OHPCD_CONTROL_DB_URL），不依赖别的测试留下来的。
// 这里登记的功能包只被调用登记函数与 CheckConfig（不做任何登记），名字与别的测试登记的不冲突。

import (
	"errors"
	"slices"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/api"
)

// 夹具的连接串：明显不是任何真实的库（主机是保留的 .invalid 顶级域，解析不出来），不带账号与口令。读配置不连库，内核只
// 核对它以 postgresql:// 开头且不是空串，用不着账号与口令。
const configTestDBURL = "postgresql://db.invalid/xtest_fixture"

// 内核的配置出错时报的那一行。OHPCD_CONTROL_DB_URL 经 t.Setenv 设成空串：control.SettingsFromEnv 对「设置了但是空串」
// 报的是这一句；「db_url: Field required」是没有设置这个变量时才报的，而注销环境变量只能用不经 t.Setenv 的 os.Unsetenv
// （测试结束不会恢复），所以这里不用那一种。
const configTestDBURLProblem = "db_url: String should have at least 1 character"

// setKernelConfig：把内核要的环境变量设齐——环境取 test；dbURL 给空串就是让内核的配置出错。当前目录换成一个空的临时目录。
func setKernelConfig(t *testing.T, dbURL string) {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("OHPCD_CONTROL_ENV", "test")
	t.Setenv("OHPCD_CONTROL_DB_URL", dbURL)
}

// expectConfigProblems：err 应是一个 *control.ConfigError，里面的各行（ConfigError.Errors）与 want 逐行相同、先后也相同。
func expectConfigProblems(t *testing.T, err error, want ...string) {
	t.Helper()
	var cfgErr *control.ConfigError
	if !errors.As(err, &cfgErr) {
		t.Fatalf("应报配置错误（*control.ConfigError），得到：%v", err)
	}
	if !slices.Equal(cfgErr.Errors, want) {
		t.Fatalf("配置的问题逐行是 %q，应为 %q", cfgErr.Errors, want)
	}
}

// expectNoSettings：出错时交回的配置应是空的。
func expectNoSettings(t *testing.T, settings *control.Settings) {
	t.Helper()
	if settings != nil {
		t.Fatal("报了错，却交回了配置")
	}
}

// 内核的配置有效、没有功能包：交回内核的配置，不报错。
func TestLoadSettings_NoFeaturesAndAValidKernelConfig(t *testing.T) {
	setKernelConfig(t, configTestDBURL)
	settings, err := LoadSettings()
	if err != nil {
		t.Fatalf("内核的配置有效、没有功能包，却报错：%v", err)
	}
	if settings == nil {
		t.Fatal("没有出错，却交回了空的配置")
	}
	if settings.Env != "test" {
		t.Fatalf("配置里环境的取值是 %q，应为 test", settings.Env)
	}
}

// 功能包的 CheckConfig 报配置错误：不交回配置，错误是一个 *control.ConfigError，各行就是功能包报的那几行；登记函数在
// 服务对象为空时被调用，只调用一次。
func TestLoadSettings_FeatureConfigErrorsAreReported(t *testing.T) {
	setKernelConfig(t, configTestDBURL)
	calls := 0
	var gotSvc *api.Services
	settings, err := LoadSettings(func(svc *api.Services) (Feature, error) {
		calls++
		gotSvc = svc
		return Feature{Name: "ai", CheckConfig: func() error {
			return &control.ConfigError{Errors: []string{"ai.x: 必须给"}}
		}}, nil
	})
	expectNoSettings(t, settings)
	expectConfigProblems(t, err, "ai.x: 必须给")
	if calls != 1 {
		t.Fatalf("登记函数被调用了 %d 次，应为 1 次", calls)
	}
	if gotSvc != nil {
		t.Fatal("读配置时登记函数收到的服务对象应是空的，却不是")
	}
}

// 内核的配置无效、两个功能包各报一行：合在一起报，内核的那一行在前，功能包的按给出的先后。
func TestLoadSettings_KernelAndFeatureErrorsAreMergedInOrder(t *testing.T) {
	setKernelConfig(t, "")
	settings, err := LoadSettings(
		func(*api.Services) (Feature, error) {
			return Feature{Name: "ci", CheckConfig: func() error {
				return &control.ConfigError{Errors: []string{"ci.a: 没有给仓库"}}
			}}, nil
		},
		func(*api.Services) (Feature, error) {
			return Feature{Name: "ai", CheckConfig: func() error {
				return &control.ConfigError{Errors: []string{"ai.b: 没有给模型"}}
			}}, nil
		},
	)
	expectNoSettings(t, settings)
	expectConfigProblems(t, err, configTestDBURLProblem, "ci.a: 没有给仓库", "ai.b: 没有给模型")
}

// 没有 CheckConfig 的功能包跳过：两个没有 CheckConfig 的功能包夹在一个有 CheckConfig 且通过的之前与之后，不报错，
// 三个登记函数各调用一次。
func TestLoadSettings_FeaturesWithoutCheckConfigAreSkipped(t *testing.T) {
	setKernelConfig(t, configTestDBURL)
	calls := make([]int, 3)
	settings, err := LoadSettings(
		func(*api.Services) (Feature, error) { calls[0]++; return Feature{Name: "before"}, nil },
		func(*api.Services) (Feature, error) {
			calls[1]++
			return Feature{Name: "ci", CheckConfig: func() error { return nil }}, nil
		},
		func(*api.Services) (Feature, error) { calls[2]++; return Feature{Name: "after"}, nil },
	)
	if err != nil {
		t.Fatalf("没有功能包报配置问题，却报错：%v", err)
	}
	if settings == nil {
		t.Fatal("没有出错，却交回了空的配置")
	}
	if !slices.Equal(calls, []int{1, 1, 1}) {
		t.Fatalf("三个登记函数被调用的次数是 %d，应为各 1 次", calls)
	}
}

// 登记函数自己出错：原样返回那个错误（不合成配置错误，也不带内核的配置错误），后面的功能包不再看。内核的配置同时无效
// 也一样。
func TestLoadSettings_RegistrationFuncErrorIsReturnedAsIs(t *testing.T) {
	setKernelConfig(t, "")
	sentinel := errors.New("xtest: 登记失败")
	secondBuilds, secondChecks := 0, 0
	settings, err := LoadSettings(
		func(*api.Services) (Feature, error) { return Feature{}, sentinel },
		func(*api.Services) (Feature, error) {
			secondBuilds++
			return Feature{Name: "ai", CheckConfig: func() error { secondChecks++; return nil }}, nil
		},
	)
	expectNoSettings(t, settings)
	if !errors.Is(err, sentinel) {
		t.Fatalf("登记函数出错时应原样返回它，得到：%v", err)
	}
	var cfgErr *control.ConfigError
	if errors.As(err, &cfgErr) {
		t.Fatalf("登记函数的错不应合成配置错误，得到：%v", cfgErr)
	}
	if secondBuilds != 0 || secondChecks != 0 {
		t.Fatalf("登记函数出错后不该再看后面的功能包，第二个的登记函数被调用 %d 次、CheckConfig 被调用 %d 次",
			secondBuilds, secondChecks)
	}
}

// CheckConfig 返回的不是 *control.ConfigError（这里是普通错误）：整个错误算一行，与配置错误同样的方式交回。
func TestLoadSettings_NonConfigErrorFromCheckConfigBecomesOneLine(t *testing.T) {
	setKernelConfig(t, configTestDBURL)
	settings, err := LoadSettings(func(*api.Services) (Feature, error) {
		return Feature{Name: "ci", CheckConfig: func() error { return errors.New("xtest: 配置读不了") }}, nil
	})
	expectNoSettings(t, settings)
	expectConfigProblems(t, err, "xtest: 配置读不了")
}
