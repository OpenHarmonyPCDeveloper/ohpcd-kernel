package app

// 功能包的登记（设计文档 docs/server-split.md 第 6.1 节）。
//
// 功能包（在各自的仓库里）把要登记的内容写成一个 Feature，经登记函数（FeatureFunc）交给内核。内核在装配时逐项校验，任何一项不通过，
// 进程不启动，错误里写明是哪个功能包的哪一项。登记的内容按它归属的内核部分拆开，交给各自的登记处：任务状态交给
// domain（RegisterStatuses），认领的附加条件交给 lease（RegisterClaimRule），任务范围的判定交给凭证服务
// （credential.Service.SetScopedSecretJudge），构建情况的读取入口交给仓库服务（repos.Service.SetRunFacts），审计事件名与
// 链的归属查询交给审计包（audit.RegisterEventTypes、audit.RegisterChainOwners），验收规则交给验收器
// （verifier.RegisterRules），路由、接口文档与回调交给接口层（api.Services.RegisterFeature），配置项的归属交给 domain
// （RegisterConfig），周期工作在建立周期循环时按登记的先后接上（app.go 的 loops）。

import (
	"errors"
	"fmt"
	"strings"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/api"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/repos"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/verifier"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydvalid"
)

// Feature：一个功能包向内核登记的内容。没有的项留空。
type Feature struct {
	// Name：功能包的名字（ci、ai）。各项登记都以它为归属，不能与别的功能包重复。
	Name string

	// RoutePrefixes：这个功能包的路由前缀，可以不止一个。登记的路由的路径必须落在其中一个之下，工位侧的任务级接口除外
	// （它们的路径由工位协议定死，逐条标在 api.Route.TaskLevel）。不同功能包的前缀互不包含。
	RoutePrefixes []string

	// Routes：这个功能包的路由，按登记的先后；每条排在它自己的锚点（api.Route.After）之后，装配时并进路由表。
	Routes []api.Route

	// ClaimConditions：认领的附加条件。每一段是针对任务行（别名 t）的 SQL 条件，可以引用本功能包自己的表和认领的参数；
	// 它对每一次认领都要能求值，所以「不属于本功能包的任务」也要写成成立。没有功能包登记条件时，认领语句不带附加条件。
	ClaimConditions []string

	// Claimed：认领之后的补充。与认领同一件事务；返回错误时整次认领作废，任务回到认领之前的状态。
	Claimed api.ClaimSupplementFunc

	// Started：工位报告任务开始（内核把任务标成运行中）之后的回调，按登记的先后。与标成运行中同一件事务；返回错误时
	// 这一次开始作废。
	Started []api.StartedFunc

	// Cancel：取消的接管。内核取消一个任务之前先问各个功能包；回答「已处理」时内核只做与具体任务无关的收尾。
	Cancel api.CancelTakeoverFunc

	// Result：上报结果的接管。内核处理一次结果上报之前先问各个功能包；回答「已处理」时以它给出的应答为准。
	Result api.ResultTakeoverFunc

	// Sync：同步处理，按登记的先后。与这一次改动同一件事务，每个处理包在各自的保存点里；出错只回滚到保存点、记日志，
	// 这一次改动照常提交。
	Sync []api.SyncFunc

	// Notify：提交后的通知，按登记的先后。改动已经提交，功能包自己开事务；出错只记日志。
	Notify []api.NotifyFunc

	// TickHooks：随巡检、在同一件事务里做的周期工作，按登记的先后。每轮巡检的事务内、内核自己的步骤之后执行，
	// 每个包在各自的保存点里；出错只回滚到保存点、记日志，这一轮其余的照常提交。名字是这一轮统计里的键名。
	TickHooks []scheduler.TickHook

	// AfterTickHooks：每轮巡检的事务提交之后、自己开事务做的周期工作，按登记的先后；出错只记日志。
	AfterTickHooks []scheduler.AfterTickHook

	// Loops：功能包自己的循环。内核启动时一并拉起、停止时一并收回。
	Loops []scheduler.FeatureLoop

	// TaskStates：登记的任务状态，取值与类别（domain.StatusDecl）。取值必须是小写标识符，不与已有的重名。类别决定一个
	// 状态能怎么流转，功能包不用另写流转表；登记为可认领的状态进认领语句。
	TaskStates []domain.StatusDecl

	// ScopedSecretJudge：任务范围的判定——仓库密钥、环境密钥该不该发给一个任务（设计文档第 6.5 节）。内核只核对标签的
	// 写法，发不发由登记的判定决定；没有功能包登记时这两类密钥一律不签发。这两类密钥的判定只能有一份。
	ScopedSecretJudge credential.ScopedSecretJudge

	// RunFacts：构建情况的读取入口——内核的公开仓库目录、匿名只读的构建页面的可见范围、仓库的接入进度要读构建的记录，
	// 那些表由功能包带来，内核不读它们，经这里登记的入口来问（设计文档第 6.8 节）。没有功能包登记时构建的个数是零、
	// 任何一次构建都当作不存在。构建的记录只有一处，所以这个入口只能有一份。
	RunFacts repos.RunFacts

	// Runs：构建记录的读取入口（api.RunReader）——内核的匿名只读构建页面（/v1/public/ 下的四条：仓库目录、构建列表、
	// 构建详情、作业日志）经它读构建的记录（设计文档第 6.8 节）。构建的记录只有一处，所以只能有一个功能包登记；
	// 没有功能包登记时这几条接口按「没有构建记录」回答。
	Runs api.RunReader

	// AuditEvents：这个功能包发出的审计事件名（domain.EventTypeDecl）。记审计事件时内核只认登记过的名字，所以功能包
	// 自己的每一个事件名都要在这里登记；名字与内核的或别的功能包的重名是登记错误。审计链的校验、锚定、列表不区分
	// 事件名是谁登记的。
	AuditEvents []domain.EventTypeDecl

	// ChainOwners：这个功能包发出的审计链，看板取事件时按它判断一条事件属于哪个租户（domain.ChainOwnerDecl）：这一类链
	// 的事件名与归属条件。事件名都要已经在 AuditEvents 里（或内核的事件名）；类别（task、worker、run、system）不与内核的
	// 或别的功能包的重名。没有登记的类别不在看板的事件流里。
	ChainOwners []domain.ChainOwnerDecl

	// VerdictRules：这个功能包的验收规则（domain.VerdictRule）。内核的验收器先跑自己的四条通用规则，再按登记的先后跑
	// 这些规则；单独运行的验收程序按同一份登记装配（RegisterVerdictRules）。规则键、规则名与内核的或别的功能包的重名是
	// 登记错误。
	VerdictRules []domain.VerdictRule

	// OpenAPI：这个功能包的接口在 /openapi.json 里那一部分（补充的写法，规矩见 api 包的 openapi_overlay.go），只写这个
	// 功能包自己的接口与数据结构。装配时与录下来的原文、内核的补充文件并成给出的文档；里面登记的每一个操作都得是
	// Routes 里登记了的路由。
	OpenAPI []byte

	// Config：这个功能包读的配置项（进程环境变量，domain.ConfigDecl）。名字必须带 OHPCD_ 前缀，不与别的功能包登记的重名。
	// 这里登记的是归属与校验规则；读配置项的代码在功能包自己那里（取值用 control.Lookup，与内核同一个规矩）。
	Config []domain.ConfigDecl

	// CheckConfig：功能包读自己的配置并校验的那一步（各归各读，见 Config 的说明），配置不对时返回 *control.ConfigError。
	// 装配的第一步（LoadSettings）调用它，错误与内核的配置错误合在一起报，不等到连库之后。服务对象为空时的登记里给出；
	// 不读配置的功能包留空。
	CheckConfig func() error

	// Migrations：这个功能包带来的数据库迁移（control.MigrationSet）。迁移的归属名要与这里登记的名字相同，版本号范围不与
	// 内核的、别的功能包的重叠。迁移程序按登记应用它们（MigrationSets）；正常启动不迁移，但核对它们都已经应用，
	// 没有应用的进程不启动。
	Migrations []control.MigrationSet

	// BodyModels：这个功能包的接口用到的请求体模型（pydvalid.Model），路由的请求体按类名引用它们。登记时交给接口层
	// （api.RegisterBodyModels）：类名不能与内核的或别的功能包的重名。
	BodyModels []*pydvalid.Model

	// CheckSummary：配置自检（control --check）那一行里属于这个功能包的几项，按给出的先后接在内核的几项后面（名字=值）。
	// 值取自密钥配置项的项写上 SummaryItem 的 Env，内核拼摘要时把值换成星号；其余的项只放开没开、数值这类不敏感的内容。
	// 启动时内核核对摘要与启动告警里没有出现任何密钥配置项的值，出现了进程不启动。
	CheckSummary []SummaryItem
	// ListenSummary：服务启动时「监听」那一行里属于这个功能包的几项，接法与打码的规矩同 CheckSummary。
	ListenSummary []SummaryItem
	// StartupNotices：启动时的配置告警，按给出的先后；只告警，不拒绝启动（里面不能有密钥配置项的值，见 CheckSummary）。
	StartupNotices []string

	// Close：关停时收回功能包自己建的资源（出站客户端的空闲连接等）。内核在关闭连接池之前、按登记的倒序调用；
	// 出错只记日志。
	Close func() error
}

// FeatureFunc：功能包的登记函数。内核建好自己的服务之后调用它，它给出这个功能包的登记。路由的处理器、回调要用到
// 内核的服务对象，装配时才有，所以登记写成一个函数：功能包在这里按 svc 建好自己的服务与处理器。
//
// 服务对象为空（svc 是 nil）时也要能调用：这时只给出不依赖服务对象的声明（Name、TaskStates、ClaimConditions、AuditEvents、
// ChainOwners、VerdictRules、Config、CheckConfig、OpenAPI、Migrations），不建处理器、不登记回调与周期工作。迁移程序在建立服务
// 之前就要知道功能包带来了哪些迁移（MigrationSets），装配的第一步要在连库之前校验各功能包的配置（LoadSettings），靠的都是这条约定。
type FeatureFunc func(svc *api.Services) (Feature, error)

// Register：登记一个功能包（见本文件开头的说明）：不依赖服务对象的声明（RegisterDeclarations）与交给服务对象的那一部分
// （RegisterServices）。装配时对每个功能包调用一次。出错时不撤销已经登记的各项：进程不启动，它们不会被用到。
func Register(svc *api.Services, f Feature) error {
	if err := RegisterDeclarations(f); err != nil {
		return err
	}
	return RegisterServices(svc, f)
}

// RegisterDeclarations：登记一个功能包里不依赖服务对象的声明——进程范围内只有一份的东西：任务状态、认领的附加条件、
// 审计事件名、链的归属查询、验收规则、配置项的归属，并核对迁移的归属名与版本号范围。先登记任务状态，再登记认领的附加
// 条件——登记为可认领的状态要在生成认领语句之前登记好。
//
// 这些登记处一个进程里各只登记一次：装配时每个功能包调用一次（Register）；测试里一个进程会装配很多个控制面，测试小件
// （apptest）按功能包的名字只登记一次，之后只做 RegisterServices。
func RegisterDeclarations(f Feature) error {
	if f.Name == "" {
		return errors.New("功能包登记时没有给名字")
	}
	if len(f.TaskStates) > 0 {
		if err := domain.RegisterStatuses(f.Name, f.TaskStates); err != nil {
			return fmt.Errorf("登记 %s 的任务状态：%w", f.Name, err)
		}
	}
	if len(f.ClaimConditions) > 0 {
		for _, c := range f.ClaimConditions {
			if strings.TrimSpace(c) == "" {
				return fmt.Errorf("登记 %s 的认领条件：有一段是空的", f.Name)
			}
		}
		if err := lease.RegisterClaimRule(lease.ClaimRule{Owner: f.Name, Condition: joinConditions(f.ClaimConditions)}); err != nil {
			return fmt.Errorf("登记 %s 的认领条件：%w", f.Name, err)
		}
	}
	if len(f.AuditEvents) > 0 {
		if err := audit.RegisterEventTypes(f.Name, f.AuditEvents); err != nil {
			return fmt.Errorf("登记 %s 的审计事件名：%w", f.Name, err)
		}
	}
	if len(f.ChainOwners) > 0 {
		if err := audit.RegisterChainOwners(f.Name, f.ChainOwners); err != nil {
			return fmt.Errorf("登记 %s 的链的归属查询：%w", f.Name, err)
		}
	}
	if len(f.VerdictRules) > 0 {
		if err := verifier.RegisterRules(f.Name, f.VerdictRules); err != nil {
			return fmt.Errorf("登记 %s 的验收规则：%w", f.Name, err)
		}
	}
	if len(f.Config) > 0 {
		if err := domain.RegisterConfig(f.Name, f.Config); err != nil {
			return fmt.Errorf("登记 %s 的配置项：%w", f.Name, err)
		}
	}
	for _, set := range f.Migrations {
		if set.Owner != f.Name {
			return fmt.Errorf("登记 %s 的迁移：迁移的归属名是 %s，应与功能包登记的名字相同", f.Name, set.Owner)
		}
	}
	if _, err := control.ValidateMigrationSets(f.Migrations...); err != nil {
		return fmt.Errorf("登记 %s 的迁移：%w", f.Name, err)
	}
	return nil
}

// RegisterServices：登记一个功能包里交给服务对象的那一部分：任务范围的判定、构建情况的读取入口、接口层的路由与回调，
// 并核对周期工作的名字。周期工作本身由装配层在建立周期循环时按登记的先后接上（loops，见 app.go）。
func RegisterServices(svc *api.Services, f Feature) error {
	if f.ScopedSecretJudge != nil {
		if svc.Credentials == nil {
			return fmt.Errorf("登记 %s 的任务范围的判定：凭证服务没有接线", f.Name)
		}
		if err := svc.Credentials.SetScopedSecretJudge(f.Name, f.ScopedSecretJudge); err != nil {
			return fmt.Errorf("登记 %s 的任务范围的判定：%w", f.Name, err)
		}
	}
	if f.RunFacts != nil {
		if svc.Repos == nil {
			return fmt.Errorf("登记 %s 的构建情况：仓库服务没有接线", f.Name)
		}
		if err := svc.Repos.SetRunFacts(f.Name, f.RunFacts); err != nil {
			return fmt.Errorf("登记 %s 的构建情况：%w", f.Name, err)
		}
	}
	if err := svc.RegisterFeature(apiPart(f)); err != nil {
		return fmt.Errorf("登记 %s 在接口层的路由与回调：%w", f.Name, err)
	}
	if problem := scheduler.CheckWorkNames(f.TickHooks, f.AfterTickHooks, f.Loops); problem != "" {
		return fmt.Errorf("登记 %s 的周期工作：%s", f.Name, problem)
	}
	return nil
}

// APIPart：一个功能包交给接口层的那一部分（api.Feature）：路由、接口文档、回调与请求体模型。装配时经 RegisterServices
// 交给服务对象；单独要这一部分时（不建整套服务的测试）在这里取。
func APIPart(f Feature) api.Feature { return apiPart(f) }

// joinConditions：一个功能包在认领语句里是一条规则（lease.ClaimRule 只有一段条件），所以各段分别包在括号里、用 AND 连起来。
func joinConditions(conditions []string) string {
	parts := make([]string, len(conditions))
	for i, c := range conditions {
		parts[i] = "(" + c + ")"
	}
	return strings.Join(parts, " AND ")
}

// apiPart：登记里归接口层的部分。
func apiPart(f Feature) api.Feature {
	return api.Feature{
		Name: f.Name, RoutePrefixes: f.RoutePrefixes, Routes: f.Routes, OpenAPI: f.OpenAPI,
		Claimed: f.Claimed, Started: f.Started, Cancel: f.Cancel, Result: f.Result, Sync: f.Sync, Notify: f.Notify,
		Runs: f.Runs, BodyModels: f.BodyModels,
	}
}

// MigrationSets：这个构建里各功能包登记的迁移，按给出的登记函数的先后。不含内核的那一份：迁移程序（control.Migrate、
// control.CheckMigrationsApplied）把交来的都当作功能包的，自己加上内核的迁移，再核对归属与版本号范围。这里也先核对一遍，
// 登记不合规时在读登记表之前就报错。
// 给迁移程序用（cmd 的 --migrate）：那时服务还没有建，登记函数按「服务对象为空时只给声明」的约定调用（见 FeatureFunc）。
func MigrationSets(features ...FeatureFunc) ([]control.MigrationSet, error) {
	var sets []control.MigrationSet
	for _, build := range features {
		f, err := build(nil)
		if err != nil {
			return nil, err
		}
		sets = append(sets, f.Migrations...)
	}
	if _, err := control.ValidateMigrationSets(sets...); err != nil {
		return nil, err
	}
	return sets, nil
}

// RegisterVerdictRules：给单独运行的验收程序用（cmd 的 verifier 子命令不建整套服务）。按与装配时相同的来源登记验收
// 规则：这个构建里的各个功能包。验收规则是不依赖服务对象的声明，登记函数按「服务对象为空时只给声明」的约定调用
// （见 FeatureFunc）。
func RegisterVerdictRules(features ...FeatureFunc) error {
	for _, build := range features {
		f, err := build(nil)
		if err != nil {
			return err
		}
		if len(f.VerdictRules) > 0 {
			if err := verifier.RegisterRules(f.Name, f.VerdictRules); err != nil {
				return fmt.Errorf("登记 %s 的验收规则：%w", f.Name, err)
			}
		}
	}
	return nil
}
