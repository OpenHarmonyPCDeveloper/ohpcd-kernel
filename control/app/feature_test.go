package app

// 登记的拆分与校验（feature.go）里不连库的那一部分：登记的各项到了各自的登记处；登记不合规时报错写明功能包与哪一项；
// 迁移的清单按登记来。这里只用测试用的功能包——内核不认识 CI、AI，它们自己的登记在各自的仓库里核对，带功能包的全表核对
// 在发行入口与带 AI 的构建里。连库的用例在 feature_pgtest_test.go。

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/api"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/repos"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/verifier"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 测试用的功能包登记的两条任务状态、两个审计事件名与一条验收规则。这几样登记在进程里、没有撤销的办法，所以各处用同一个
// 功能包名（xtest）、同样的内容（重复登记同样的内容不算错）。
const (
	xtestName = "xtest"

	xtestEventSaved     = "xtest.saved"
	xtestEventDismissed = "xtest.dismissed"
	xtestRuleKey        = "xtest_budget"
)

var (
	xtestStatuses = []domain.StatusDecl{
		{Value: "xtest_waiting", Class: domain.ClassParked},
		{Value: "xtest_ready", Class: domain.ClassClaimable},
	}
	xtestEvents = []domain.EventTypeDecl{{Name: xtestEventSaved}, {Name: xtestEventDismissed}}
)

// xtestRule：测试用的一条验收规则（永远通过）。
func xtestRule(key, name string) domain.VerdictRule {
	return domain.VerdictRule{Key: key, Name: name, Judge: func(domain.RuleInput) (bool, *py.OD, error) { return true, nil, nil }}
}

// xtestRoute：测试用的功能包登记的一条路由。处理器的形状与功能包登记时相同：拿到请求、给出数据。
func xtestRoute(path string) api.Route {
	return api.Route{
		Name: "xtest_ping", Path: path, Methods: []string{"GET"}, Deps: []string{"require_service"},
		Handler: func(context.Context, *api.Request) (any, error) { return "pong", nil },
	}
}

// xtestRunFacts：测试用的构建情况的读取入口。
type xtestRunFacts struct{}

func (xtestRunFacts) OfRepos(context.Context, pgx.Tx, []control.UUID) (map[control.UUID]repos.RepoRunFacts, error) {
	return nil, nil
}

func (xtestRunFacts) RepoOfRun(context.Context, pgx.Tx, control.UUID) (control.UUID, error) {
	return control.UUID{}, nil
}

// 登记的各项到了各自的登记处：任务状态在 domain，路由在接口层。同一个功能包在另一套服务上再登记一次（装配与测试都会
// 重复做）不算错。
func TestRegister_TakesEachPartToItsRegistry(t *testing.T) {
	f := Feature{
		Name:            xtestName,
		TaskStates:      xtestStatuses,
		ClaimConditions: []string{"t.priority >= 0"},
		RoutePrefixes:   []string{"/v1/xtest/"},
		Routes:          []api.Route{xtestRoute("/v1/xtest/ping")},
		Sync:            []api.SyncFunc{func(context.Context, pgx.Tx, api.TaskChange) error { return nil }},
	}
	svc := &api.Services{}
	if err := Register(svc, f); err != nil {
		t.Fatalf("登记失败：%v", err)
	}
	if !domain.IsParked("xtest_waiting") || !domain.IsClaimable("xtest_ready") {
		t.Error("登记的任务状态没有按类别记下")
	}
	if owner := domain.StatusOwner("xtest_ready"); owner != xtestName {
		t.Errorf("任务状态 xtest_ready 登记给了 %q，应为 %q", owner, xtestName)
	}
	if got := domain.StatusesOf(xtestName); len(got) != 2 || got[0] != "xtest_waiting" || got[1] != "xtest_ready" {
		t.Errorf("功能包 %s 登记的任务状态是 %v", xtestName, got)
	}
	routes := svc.FeatureRoutes()
	if len(routes) != 1 || routes[0].Name != "xtest_ping" {
		t.Errorf("接口层登记的路由是 %d 条，要只有 xtest_ping 一条", len(routes))
	}
	if err := Register(&api.Services{}, f); err != nil {
		t.Errorf("同样的内容再登记一次不应报错：%v", err)
	}
	// 同一套服务上登记两次是装配错误
	if err := Register(svc, f); err == nil {
		t.Error("同一个功能包在同一套服务上登记了两次，应报错")
	}
}

// 登记不合规时报错，错误里写明是哪个功能包的哪一项。
func TestRegister_ReportsTheFeatureAndItsItem(t *testing.T) {
	cases := []struct {
		name string
		f    Feature
		want []string
	}{
		{"没有给名字", Feature{TaskStates: xtestStatuses}, []string{"没有给名字"}},
		{"任务状态不是小写标识符", Feature{Name: "xtest", TaskStates: []domain.StatusDecl{{Value: "Not-Lower", Class: domain.ClassParked}}},
			[]string{"xtest", "任务状态"}},
		{"任务状态与内核的重名", Feature{Name: "xtest", TaskStates: []domain.StatusDecl{{Value: domain.StatusQueued, Class: domain.ClassClaimable}}},
			[]string{"xtest", "任务状态", "queued"}},
		{"认领条件是空的", Feature{Name: "xtest", ClaimConditions: []string{"  "}}, []string{"xtest", "认领条件"}},
		{"周期工作没有给要做的函数", Feature{Name: "xtest", TickHooks: []scheduler.TickHook{{Name: "xtest_tick"}}},
			[]string{"xtest", "周期工作", "xtest_tick"}},
		{"同一个功能包的周期工作重名", Feature{Name: "xtest",
			TickHooks: []scheduler.TickHook{{Name: "xtest_work", Run: func(context.Context, pgx.Tx) (any, error) { return nil, nil }}},
			Loops:     []scheduler.FeatureLoop{{Name: "xtest_work", Run: func(context.Context) error { return nil }}}},
			[]string{"xtest", "周期工作", "xtest_work", "两次"}},
		{"路由不在自己的前缀之下", Feature{Name: "xtest", RoutePrefixes: []string{"/v1/xtest/"}, Routes: []api.Route{xtestRoute("/v1/elsewhere/ping")}},
			[]string{"xtest", "接口层"}},
		{"路由前缀与别的功能包的有包含关系", Feature{Name: "xtest", RoutePrefixes: []string{"/v1/sample/"}},
			[]string{"xtest", "接口层"}},
		{"验收规则没有给判定函数", Feature{Name: "xtest", VerdictRules: []domain.VerdictRule{{Key: "xtest_k", Name: "xtest_k"}}},
			[]string{"xtest", "验收规则", "判定函数"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			svc := &api.Services{}
			if c.name == "路由前缀与别的功能包的有包含关系" {
				// 先登记一个前缀是 /v1/sample/ 的功能包，xtest 的前缀落在它的里面
				if err := Register(svc, Feature{Name: "sample_routes", RoutePrefixes: []string{"/v1/sample/"}}); err != nil {
					t.Fatalf("先登记样例功能包失败：%v", err)
				}
			}
			err := Register(svc, c.f)
			if err == nil {
				t.Fatalf("登记应报错")
			}
			for _, want := range c.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("错误 %q 里没有 %q", err, want)
				}
			}
		})
	}
}

// 任务范围的判定交给凭证服务：登记它的功能包就是它的归属，别的功能包不能再登记一份；带判定的登记遇到没接线的凭证服务时
// 报错。错误里都写明是哪个功能包的哪一项。
func TestRegister_ScopedSecretJudgeGoesToTheCredentialService(t *testing.T) {
	svc := &api.Services{Credentials: &credential.Service{}}
	judge := Feature{Name: "sample_judge", ScopedSecretJudge: func(context.Context, pgx.Tx, credential.ScopedSecretTask, string, string, string) (string, error) {
		return "", nil
	}}
	if err := Register(svc, judge); err != nil {
		t.Fatalf("登记样例功能包失败：%v", err)
	}
	if owner := svc.Credentials.ScopedSecretJudgeOwner(); owner != "sample_judge" {
		t.Errorf("登记了任务范围的判定的功能包是 %q，应为 sample_judge", owner)
	}
	second := Feature{Name: xtestName, ScopedSecretJudge: func(context.Context, pgx.Tx, credential.ScopedSecretTask, string, string, string) (string, error) {
		return "", nil
	}}
	if err := Register(svc, second); err == nil || !strings.Contains(err.Error(), xtestName) || !strings.Contains(err.Error(), "任务范围的判定") {
		t.Errorf("别的功能包再登记任务范围的判定应报错，得到 %v", err)
	}
	if err := Register(&api.Services{}, second); err == nil || !strings.Contains(err.Error(), "凭证服务") {
		t.Errorf("凭证服务没有接线时应报错，得到 %v", err)
	}
}

// 构建情况的读取入口交给仓库服务：登记它的功能包就是它的归属，别的功能包不能再登记一份；带入口的登记遇到没有接线的仓库
// 服务时报错。错误里都写明是哪个功能包的哪一项。
func TestRegister_RunFactsGoToTheRepositoryService(t *testing.T) {
	svc := &api.Services{Repos: &repos.Service{}}
	if err := Register(svc, Feature{Name: "sample_facts", RunFacts: xtestRunFacts{}}); err != nil {
		t.Fatalf("登记样例功能包失败：%v", err)
	}
	if owner := svc.Repos.RunFactsOwner(); owner != "sample_facts" {
		t.Errorf("登记了构建情况的读取入口的功能包是 %q，应为 sample_facts", owner)
	}
	second := Feature{Name: xtestName, RunFacts: xtestRunFacts{}}
	if err := Register(svc, second); err == nil || !strings.Contains(err.Error(), xtestName) || !strings.Contains(err.Error(), "构建情况") {
		t.Errorf("别的功能包再登记构建情况的读取入口应报错，得到 %v", err)
	}
	if err := Register(&api.Services{}, second); err == nil || !strings.Contains(err.Error(), "仓库服务") {
		t.Errorf("仓库服务没有接线时应报错，得到 %v", err)
	}
}

// 审计事件名交给审计包：功能包的事件名登记在它的功能包名下，内核自己的名字不受影响；一个功能包登记内核的或别的功能包的
// 事件名、名字的写法不合规，都是登记错误，错误里写明是哪个功能包的哪一项；「只供程序使用」随登记记下。
func TestRegister_AuditEventsGoToTheAuditPackage(t *testing.T) {
	svc := &api.Services{}
	if err := Register(svc, Feature{Name: xtestName, AuditEvents: xtestEvents}); err != nil {
		t.Fatalf("登记测试用的审计事件名失败：%v", err)
	}
	for name, owner := range map[string]string{
		xtestEventSaved: xtestName, xtestEventDismissed: xtestName,
		audit.TaskCreated: audit.KernelOwner, audit.AnchorCreated: audit.KernelOwner,
	} {
		if !audit.KnownEventType(name) {
			t.Errorf("%s 登记之后应当被认", name)
		}
		if got := audit.EventOwner(name); got != owner {
			t.Errorf("事件名 %s 的归属是 %q，应为 %q", name, got, owner)
		}
	}
	featured := 0
	for _, d := range audit.EventDeclarations() {
		if d.Owner == xtestName {
			featured++
		}
	}
	if featured != len(xtestEvents) {
		t.Errorf("功能包 %s 登记的事件名共 %d 个，应为 %d 个", xtestName, featured, len(xtestEvents))
	}
	for _, bad := range []struct {
		decl domain.EventTypeDecl
		want []string
	}{
		{domain.EventTypeDecl{Name: audit.TaskCreated}, []string{xtestName, "审计事件名", "内核"}},
		{domain.EventTypeDecl{Name: "Bad Name"}, []string{xtestName, "审计事件名", "写法"}},
	} {
		err := Register(svc, Feature{Name: xtestName, AuditEvents: []domain.EventTypeDecl{bad.decl}})
		if err == nil {
			t.Errorf("登记 %q 应报错", bad.decl.Name)
			continue
		}
		for _, want := range bad.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("登记 %q 的错误 %q 里没有 %q", bad.decl.Name, err, want)
			}
		}
	}
	// 别的功能包登记 xtest 的事件名
	err := Register(svc, Feature{Name: "sample_events", AuditEvents: []domain.EventTypeDecl{{Name: xtestEventSaved}}})
	if err == nil || !strings.Contains(err.Error(), "sample_events") || !strings.Contains(err.Error(), "审计事件名") || !strings.Contains(err.Error(), xtestName) {
		t.Errorf("别的功能包登记 xtest 的事件名应报错，得到 %v", err)
	}
	if err := Register(&api.Services{}, Feature{Name: xtestName, AuditEvents: []domain.EventTypeDecl{{Name: "xtest.program_only", ProgramOnly: true}}}); err != nil {
		t.Fatalf("登记只供程序使用的事件名失败：%v", err)
	}
	if audit.EventOwner("xtest.program_only") != xtestName {
		t.Error("只供程序使用的事件名也按功能包登记")
	}
}

// 验收规则交给验收器：功能包的规则登记在它的功能包名下，排在内核的四条规则之后。一个功能包登记内核的规则名、别的功能包
// 的规则键，是登记错误，错误里写明是哪个功能包的哪一项。单独运行的验收程序按同一份来源登记（RegisterVerdictRules）。
func TestRegister_VerdictRulesGoToTheVerifier(t *testing.T) {
	svc := &api.Services{}
	if err := Register(svc, Feature{Name: xtestName, VerdictRules: []domain.VerdictRule{xtestRule(xtestRuleKey, xtestRuleKey)}}); err != nil {
		t.Fatalf("登记测试用的验收规则失败：%v", err)
	}
	if got, want := strings.Join(verifier.RuleNames(), ","), "artifact_exists,format,test,assertion,"+xtestRuleKey; got != want {
		t.Errorf("判定的规则次序 Go %s、应为 %s", got, want)
	}
	if got := verifier.RuleOwner(xtestRuleKey); got != xtestName {
		t.Errorf("%s 的归属是 %q，应为 %q", xtestRuleKey, got, xtestName)
	}
	for _, bad := range []struct {
		owner string
		rule  domain.VerdictRule
		want  []string
	}{
		{xtestName, domain.VerdictRule{Key: "xtest_k", Name: verifier.CheckTest, Judge: xtestRule("x", "x").Judge},
			[]string{xtestName, "验收规则", "内核"}},
		{"sample_rules", domain.VerdictRule{Key: xtestRuleKey, Name: "sample_k", Judge: xtestRule("x", "x").Judge},
			[]string{"sample_rules", "验收规则", xtestName}},
	} {
		err := Register(svc, Feature{Name: bad.owner, VerdictRules: []domain.VerdictRule{bad.rule}})
		if err == nil {
			t.Errorf("登记 %v 应报错", bad.rule)
			continue
		}
		for _, want := range bad.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("登记 %v 的错误 %q 里没有 %q", bad.rule, err, want)
			}
		}
	}
	sample := func(*api.Services) (Feature, error) {
		return Feature{Name: "sample_rules", VerdictRules: []domain.VerdictRule{xtestRule("sample_budget", "sample_budget")}}, nil
	}
	if err := RegisterVerdictRules(sample); err != nil {
		t.Fatalf("验收程序登记验收规则失败：%v", err)
	}
	if got, want := verifier.RuleOwner("sample_budget"), "sample_rules"; got != want {
		t.Errorf("验收程序登记的规则 sample_budget 的归属是 %q，应为 %q", got, want)
	}
	if got, want := strings.Join(verifier.RuleNames(), ","), "artifact_exists,format,test,assertion,"+xtestRuleKey+",sample_budget"; got != want {
		t.Errorf("验收程序登记之后判定的规则次序 Go %s、应为 %s", got, want)
	}
}

// 链的归属查询交给审计包：功能包登记自己的链，内核自己的工位链在初始化时登记；登记的每一个事件名都是登记过的审计事件名。
// 一个功能包登记别的功能包的类别、登记里带着没有登记的事件名，都是登记错误，错误里写明是哪个功能包的哪一项。
func TestRegister_ChainOwnersGoToTheAuditPackage(t *testing.T) {
	svc := &api.Services{}
	if err := Register(svc, Feature{Name: xtestName, AuditEvents: xtestEvents, ChainOwners: []domain.ChainOwnerDecl{
		{Kind: "xtest_chain", Rules: []domain.ChainOwnerRule{{Events: []string{xtestEventSaved}}}},
	}}); err != nil {
		t.Fatalf("登记测试用的链的归属查询失败：%v", err)
	}
	ownerOf := map[string]string{}
	for _, c := range audit.ChainOwners() {
		ownerOf[c.Decl.Kind] = c.Owner
		for _, r := range c.Decl.Rules {
			for _, name := range r.Events {
				if !audit.KnownEventType(name) {
					t.Errorf("%s 这一类里登记的 %s 不是登记过的审计事件名", c.Decl.Kind, name)
				}
			}
		}
	}
	if want := map[string]string{"worker": audit.KernelOwner, "xtest_chain": xtestName}; !maps.Equal(ownerOf, want) {
		t.Errorf("各类链的登记者是 %v，应为 %v", ownerOf, want)
	}
	for _, bad := range []struct {
		owner string
		decls []domain.ChainOwnerDecl
		want  []string
	}{
		{"sample_chain", []domain.ChainOwnerDecl{{Kind: "xtest_chain", Rules: []domain.ChainOwnerRule{{Events: []string{xtestEventSaved}}}}},
			[]string{"sample_chain", "链的归属查询", xtestName}},
		{xtestName, []domain.ChainOwnerDecl{{Kind: "xtest_chain2", Rules: []domain.ChainOwnerRule{{Events: []string{"xtest.never_registered"}}}}},
			[]string{xtestName, "链的归属查询", "没有登记为审计事件名"}},
	} {
		err := Register(svc, Feature{Name: bad.owner, ChainOwners: bad.decls})
		if err == nil {
			t.Errorf("登记 %v 应报错", bad.decls)
			continue
		}
		for _, want := range bad.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("登记 %v 的错误 %q 里没有 %q", bad.decls, err, want)
			}
		}
	}
}

// 配置项与迁移的登记也要核对：配置项的名字要带 OHPCD_ 前缀、不能是别的功能包登记过的；迁移的归属名要与功能包登记的名字
// 相同，版本号范围不与内核的、别的功能包的重叠。错误里写明是哪个功能包的哪一项。
func TestRegister_ConfigAndMigrationsAreChecked(t *testing.T) {
	shared := domain.ConfigDecl{Env: "OHPCD_XTEST_CFG_SHARED"}
	if err := Register(&api.Services{}, Feature{Name: xtestName, Config: []domain.ConfigDecl{shared}}); err != nil {
		t.Fatalf("先登记一个配置项失败：%v", err)
	}
	for _, c := range []struct {
		name string
		f    Feature
		want []string
	}{
		{"配置项的名字没有 OHPCD_ 前缀", Feature{Name: xtestName, Config: []domain.ConfigDecl{{Env: "XTEST_NO_PREFIX"}}},
			[]string{xtestName, "配置项", "XTEST_NO_PREFIX", "OHPCD_"}},
		{"配置项是别的功能包登记过的", Feature{Name: "xtest_other", Config: []domain.ConfigDecl{shared}},
			[]string{"xtest_other", "配置项", shared.Env, "已经登记给 " + xtestName}},
		{"迁移的归属名与功能包登记的名字不同", Feature{Name: xtestName, Migrations: []control.MigrationSet{{Owner: "someone", Min: 3001, Max: 3999}}},
			[]string{xtestName, "迁移", "归属名", "someone"}},
		{"迁移的版本号范围与内核的重叠", Feature{Name: xtestName, Migrations: []control.MigrationSet{{Owner: xtestName, Min: 900, Max: 1000}}},
			[]string{xtestName, "迁移", "重叠"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := Register(&api.Services{}, c.f)
			if err == nil {
				t.Fatalf("登记应报错")
			}
			for _, want := range c.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("错误 %q 里没有 %q", err, want)
				}
			}
		})
	}
}

// 迁移程序用的清单按登记来：每个功能包各一份，每一份就是这个功能包登记的那一份，先后与登记函数的先后相同。内核的迁移不在
// 这份清单里（迁移程序把交来的都当作功能包的，内核的那一份由它自己加上）；没有功能包时清单是空的；两个功能包登记的版本号
// 范围重叠时报错。
func TestMigrationSets_FollowTheRegistration(t *testing.T) {
	if sets, err := MigrationSets(); err != nil || len(sets) != 0 {
		t.Fatalf("没有功能包时登记的迁移应是空的：得到 %+v（错误 %v）", sets, err)
	}
	one := func(min, max int) FeatureFunc {
		return func(*api.Services) (Feature, error) {
			return Feature{Name: xtestName, Migrations: []control.MigrationSet{{Owner: xtestName, Min: min, Max: max}}}, nil
		}
	}
	sets, err := MigrationSets(one(3001, 3999))
	if err != nil {
		t.Fatalf("取登记的迁移失败：%v", err)
	}
	if want := []control.MigrationSet{{Owner: xtestName, Min: 3001, Max: 3999}}; !reflect.DeepEqual(sets, want) {
		t.Fatalf("登记的迁移应是 %s 的那一份：得到 %+v", xtestName, sets)
	}
	overlapping := func(*api.Services) (Feature, error) {
		return Feature{Name: "sample_migs", Migrations: []control.MigrationSet{{Owner: "sample_migs", Min: 3500, Max: 3600}}}, nil
	}
	if _, err = MigrationSets(one(3001, 3999), overlapping); err == nil || !strings.Contains(err.Error(), "重叠") {
		t.Fatalf("版本号范围与别的功能包的重叠应报错，得到 %v", err)
	}
}

// 内核的配置只读内核自己的配置项（control.SettingsFromEnv 一共读 32 个不同的环境变量）；功能包登记的配置项由功能包自己读，
// 不在其中。个数变了要同步改这里。
func TestKernelConfig_NamesMatchWhatTheSettingsRead(t *testing.T) {
	kernel := []string{
		"ADMIN_USERNAMES", "ANCHOR_INTERVAL_SECONDS", "APPROVER_USERNAMES", "ARTIFACT_DIR", "ARTIFACT_RETENTION_DAYS",
		"CANCEL_GRACE_SECONDS", "CLAIM_WAIT_MAX_MS", "CREDENTIAL_ENCRYPTION_KEY", "DB_URL", "DEFAULT_TENANT_ID", "ENV",
		"HEARTBEAT_INTERVAL_SECONDS", "INTERNAL_TOKEN", "JOB_LOG_MAX_BYTES", "JOB_LOG_RETENTION_DAYS", "JWT_SECRET",
		"LEASE_TTL_SECONDS", "LOG_LEVEL", "LOOPS_ENABLED", "PORT", "PORTAL_JWT_SECRET", "REAPER_INTERVAL_SECONDS",
		"SERVICE_TOKENS", "TASK_CREDENTIAL_ENFORCE", "TASK_CREDENTIAL_RETENTION_DAYS", "TASK_CREDENTIAL_TTL_SECONDS",
		"TICK_HEALTH_ROUNDS", "VERIFIER_INTERVAL_SECONDS", "VERIFY_MAX_ERRORS", "VERIFY_TIMEOUT_SECONDS", "WEBHOOK_BASE_URL",
		"WORKER_TOKEN_MAX_LINEAGE_DAYS",
	}
	var read []string
	_, _ = control.SettingsFromEnv(func(key string) (string, bool) {
		read = append(read, strings.TrimPrefix(key, control.EnvPrefix))
		return "", false
	})
	slices.Sort(read)
	read = slices.Compact(read)
	want := slices.Clone(kernel)
	slices.Sort(want)
	if !slices.Equal(read, want) {
		t.Errorf("内核的配置读的环境变量（去重后）是 %v，应为内核自己的 %d 项", read, len(kernel))
	}
}
