// Package app：控制面进程的装配。
//
// 这里只做装配：路由、请求解析与各条路由的处理器在 control/api，周期循环在 control/scheduler，业务在各服务包。启动顺序：
//
//	连库并探活（连不上就起不来）→ 内核的服务接线 → 逐个登记功能包 →（起服务之后）周期循环
//
// 功能包（CI、AI 等）在各自的仓库里。它们向内核登记自己的东西，写成一个 app.Feature，在这里逐项登记（feature.go 的
// register）：路由与回调、周期工作、迁移、配置项的归属，以及功能包自己建的资源——启动摘要里的几项、启动告警、关停时要
// 收回的出站客户端。内核不认识任何一个功能包。
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/api"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/approval"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/registry"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/repos"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
)

// stopLoopWait：关停时等周期循环收尾的时间。
const stopLoopWait = 5 * time.Second

// App：装配好的控制面——连接池、各服务、HTTP 服务、登记的功能包与周期循环。
type App struct {
	Settings *control.Settings
	Pool     *pgxpool.Pool
	Services *api.Services
	Server   *api.Server

	// features：登记了的功能包，按登记的先后（启动摘要、启动告警、关停时收回资源都按它）。
	features []Feature
	// loops：周期循环；loops_enabled = false 时为 nil。cancel / done 是 Start 之后才有的。
	loops  *scheduler.Loops
	cancel context.CancelFunc
	done   chan struct{}
	// sourceRefresh：仓库「能不能直连取源码」的刷新循环（协议 1.2）。要向接入层发 HTTP 请求，所以
	// 不在巡检循环的事务里做，是另一条循环；周期循环没开、或没有功能包提供「问接入层」的入口时为 nil
	// （那时仓库登记表上的这几列不会刷新，认领应答里也就不会带 source）。
	sourceRefresh *repos.SourceRefresh
}

// Handler：HTTP 服务（http.Handler）。
func (a *App) Handler() http.Handler { return a.Server }

// LoopsEnabled：周期循环开没开（启动日志与 --check 的摘要用）。
func (a *App) LoopsEnabled() bool { return a.loops != nil }

// SummaryItem：启动摘要里的一项，输出成「名字=值」。
type SummaryItem struct {
	Name  string
	Value string
	// Env：这一项的值取自哪个配置项（环境变量的全名）。写了它、而那个配置项登记为密钥（domain.ConfigDecl.Sensitive）时，
	// 内核在拼摘要时把值换成星号。写的是「开没开」这类状态文字的项不要写 Env。不写 Env 时内核不改动值，但启动时同样核对
	// 摘要与启动告警里没有出现任何密钥配置项的值（checkSummariesMasked）。
	Env string
}

// SummaryLine：启动摘要的两种输出——配置自检（--check）的那一行，与服务启动时「监听」的那一行。功能包各登记几项
// （Feature.CheckSummary、Feature.ListenSummary），内核按登记的先后把它们接在自己的几项后面。
type SummaryLine int

const (
	SummaryCheck SummaryLine = iota
	SummaryListen
)

// FeatureSummary：启动摘要里属于功能包的几项，按登记的先后拼成「 名字=值 …」（每项前面带一个空格）；没有就是空串。
// 写了 Env、取值来自密钥配置项的项，值换成星号（control.MaskConfig）。
func (a *App) FeatureSummary(line SummaryLine) string {
	var b strings.Builder
	for _, f := range a.features {
		items := f.CheckSummary
		if line == SummaryListen {
			items = f.ListenSummary
		}
		for _, item := range items {
			b.WriteString(" " + item.Name + "=" + control.MaskConfig(item.Env, item.Value))
		}
	}
	return b.String()
}

// StartupNotices：启动时的配置告警（功能包登记的，按登记的先后）。只告警，不拒绝启动。
func (a *App) StartupNotices() []string {
	var out []string
	for _, f := range a.features {
		out = append(out, f.StartupNotices...)
	}
	return out
}

// New：按已校验的配置装配控制面。features 是这个构建里功能包的登记函数（FeatureFunc），按给出的先后登记——
// 先登记的排在前面：并进路由表时功能包之间的先后、周期工作的先后、关停时收回资源的先后（倒过来）都按它。
// 启动即验库——连不上库就返回错误（错误正文不带连接串，见 unreachable）。
func New(ctx context.Context, settings *control.Settings, features ...FeatureFunc) (*App, error) {
	if settings == nil {
		return nil, errors.New("控制面装配：没有配置")
	}
	pool, err := control.OpenPool(ctx, settings.DBURL)
	if err != nil {
		return nil, control.DBUnreachable(err)
	}
	// 正常启动从不迁移，但库必须已经升到拆分后的结构（登记了 033 或更新的内核基线）：还停在拆分前某一版的库，
	// 缺这里要读的表和列，起服务只会到处报错——所以不启动，错误里写明先怎么做
	if err := control.CheckUpgraded(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	svc, err := NewServices(pool, settings)
	if err != nil {
		pool.Close()
		return nil, err
	}
	// 功能包登记（任务状态、认领条件、接口层的路由与回调；feature.go），再把按登记生成的认领语句对数据库核对一遍；
	// 登记出来的周期工作留给周期循环。登记到一半出错时，已经登记的功能包自己建的资源在这里收回
	registered, err := registerFeatures(svc, features)
	if err != nil {
		closeFeatures(registered)
		pool.Close()
		return nil, err
	}
	// 启动摘要与启动告警里不能出现任何密钥配置项的值（配置自检、监听两行里属于功能包的部分在这里拼）：出现了就不启动
	if err := checkSummariesMasked(settings, registered, control.Lookup()); err != nil {
		closeFeatures(registered)
		pool.Close()
		return nil, err
	}
	// 登记的迁移都要已经应用：缺了的进程不启动（错误里写明缺哪些、先运行什么）。放在核对认领语句之前——
	// 功能包登记的条件引用的是它自己的表，表要等它的迁移应用了才有
	var migrationSets []control.MigrationSet
	for _, f := range registered {
		migrationSets = append(migrationSets, f.Migrations...)
	}
	if err := control.CheckMigrationsApplied(ctx, pool, migrationSets...); err != nil {
		closeFeatures(registered)
		pool.Close()
		return nil, err
	}
	if err := validateClaim(ctx, pool); err != nil {
		closeFeatures(registered)
		pool.Close()
		return nil, err
	}
	// 配了默认租户（OHPCD_CONTROL_DEFAULT_TENANT_ID）就确认表里有它那一行，没有就建上：安装脚本只生成编号，
	// 仓库、工位、任务都挂在默认租户下面，缺了这一行新装的控制面什么都登记不了。建不出来就不启动，错误里说清楚是哪一步
	if id := text(settings.DefaultTenantID); id != "" {
		if err := ensureDefaultTenant(ctx, pool, id, svc.Registry); err != nil {
			closeFeatures(registered)
			pool.Close()
			return nil, fmt.Errorf("默认租户：%w", err)
		}
	}
	a := &App{
		Settings: settings,
		Pool:     pool,
		Services: svc,
		features: registered,
		Server:   NewServer(svc),
	}
	a.loops = periodicLoops(pool, settings, svc, registered)
	// 周期工作的健康状态：接口层经服务对象读周期循环记的数。周期循环没有开时 a.loops 是 nil，接上的函数照样应答
	// （那时没有随巡检做的周期工作在跑，清单是空的）
	svc.TickHealth = a.loops.TickHealth
	if a.loops != nil {
		if err := a.loops.Validate(); err != nil {
			closeFeatures(registered)
			pool.Close()
			return nil, err
		}
		// 有功能包提供了「问接入层」的入口、接入层也配齐了（入口自己说明，见 repos.AskReady）才刷新仓库的源码直连信息
		// （要向接入层发请求；源码直连的总开关关着也照常刷新，打开开关后立刻可用）
		if svc.SourceAsker != nil && repos.AskReady(svc.SourceAsker) {
			a.sourceRefresh = sourceRefresh(pool, svc)
			if err := a.sourceRefresh.Validate(); err != nil {
				closeFeatures(registered)
				pool.Close()
				return nil, err
			}
		}
	}
	return a, nil
}

// ensureDefaultTenant：配置里的默认租户在表里没有对应的一行时建上（见 registry.EnsureConfiguredTenant）。
// 已有这一行时只读一遍，不写库。
func ensureDefaultTenant(ctx context.Context, pool *pgxpool.Pool, tenantID string, reg *registry.Service) error {
	return control.InTx(ctx, pool, func(tx pgx.Tx) error {
		_, err := reg.EnsureConfiguredTenant(ctx, tx, tenantID)
		return err
	})
}

// checkSummariesMasked：启动时的核对（control.CheckMasked）——内核配置的回显、配置自检与监听两行摘要里属于功能包的部分、
// 功能包登记的启动告警里，不能出现任何一个密钥配置项的值。问题按 *control.ConfigError 报，写明是哪一段、哪个配置项，
// 不写值。lookup 读配置项现在的值（装配时用 control.Lookup；测试给一份）。
func checkSummariesMasked(settings *control.Settings, features []Feature, lookup func(string) (string, bool)) error {
	if settings == nil {
		return nil
	}
	a := &App{Settings: settings, features: features}
	for _, part := range []struct {
		where string
		line  SummaryLine
	}{
		{"配置自检的摘要", SummaryCheck},
		{"监听的摘要", SummaryListen},
	} {
		if err := control.CheckMasked(part.where, a.FeatureSummary(part.line), lookup); err != nil {
			return err
		}
	}
	if err := control.CheckMasked("启动告警", strings.Join(a.StartupNotices(), "\n"), lookup); err != nil {
		return err
	}
	return control.CheckMasked("内核配置的回显", settings.String(), lookup)
}

// registerFeatures：逐个登记功能包——按给出的先后（先登记的排在前面）。登记的内容与校验见 feature.go；一个登记不上
// 就停，错误里写明是哪个功能包的哪一项，已经登记的那些由调用方收回资源（closeFeatures）。返回各个功能包的登记，
// 其中的周期工作由 periodicLoops 接到周期循环上。
func registerFeatures(svc *api.Services, builders []FeatureFunc) ([]Feature, error) {
	features := make([]Feature, 0, len(builders))
	for _, build := range builders {
		f, err := build(svc)
		if err != nil {
			return features, err
		}
		if err := Register(svc, f); err != nil {
			return features, err
		}
		features = append(features, f)
	}
	return features, nil
}

// validateClaim：按登记生成的认领语句对数据库核对一遍（lease.ValidateClaim）。功能包登记的条件里引用了不存在的表
// 或列时，控制面在这里就起不来，不是等到第一次认领时才报错。核对只做执行计划，在随后回滚的事务里做。
func validateClaim(ctx context.Context, pool *pgxpool.Pool) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }() // 只读的核对，回滚出错也只会在连接already断开时
	if err := lease.ValidateClaim(ctx, tx); err != nil {
		return fmt.Errorf("认领语句核对不过：%w", err)
	}
	return nil
}

// periodicLoops：周期循环的开关 loops_enabled 打开才建周期循环；关着时返回 nil——回收、打锚与各类保留期清理
// （作业日志、产物、任务级凭据记录）都不会发生，功能包登记的周期工作也都不起。
func periodicLoops(pool *pgxpool.Pool, settings *control.Settings, svc *api.Services, features []Feature) *scheduler.Loops {
	if !settings.LoopsEnabled {
		return nil
	}
	return loops(pool, settings, svc, features)
}

// Start：起了服务之后调用。不管周期循环开没开，都起一条数据库事件监听——别的进程
// 入库了任务时叫醒本进程里等着认领的工位。开了周期循环（loops_enabled）
// 的话巡检循环立即跑第一轮，之后按回收间隔一轮一轮跑下去；功能包登记的循环（现在是并发组的放行）
// 每一个另起一条协程，一起起。ctx 结束或 Close 时都停。重复调用不做事。
func (a *App) Start(ctx context.Context) {
	if a.cancel != nil {
		return
	}
	loopCtx, cancel := context.WithCancel(ctx)
	a.cancel = cancel
	a.done = make(chan struct{})
	var wg sync.WaitGroup
	// 听数据库的事件通知。连不上只告警、自己重连，认领接口的兜底轮询照旧
	wg.Add(1)
	go func() {
		defer wg.Done()
		control.ListenWake(loopCtx, a.Settings.DBURL, func(kind string) {
			if kind == control.WakeTaskEnqueued {
				control.NotifyTaskEnqueued()
			}
		}, nil)
	}()
	if a.loops != nil {
		wg.Add(2)
		go func() {
			defer wg.Done()
			// Run 只在接线不对时返回错误，而 New 里已经校验过接线
			_ = a.loops.Run(loopCtx)
		}()
		go func() {
			defer wg.Done()
			// RunFeatureLoops 同理：它只在 ctx 取消后返回
			_ = a.loops.RunFeatureLoops(loopCtx)
		}()
	}
	// 仓库「能不能直连取源码」的刷新循环（登记仓库后被叫醒、之后每 24 小时刷新一次）
	if a.sourceRefresh != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// 只在接线不对时返回错误，而 New 里已经校验过接线
			_ = a.sourceRefresh.Run(loopCtx)
		}()
	}
	go func() {
		wg.Wait()
		close(a.done)
	}()
}

// Close：关停——先停周期循环（最多等 stopLoopWait），再按登记的倒序收回功能包自己建的资源（出站客户端的空闲连接等），
// 最后关连接池。没起过循环、关两次都没事。
func (a *App) Close() {
	if a.cancel != nil {
		a.cancel()
		select {
		case <-a.done:
		case <-time.After(stopLoopWait):
		}
		a.cancel = nil
	}
	closeFeatures(a.features)
	if a.Pool != nil {
		a.Pool.Close()
	}
}

// closeFeatures：按登记的倒序收回功能包自己建的资源（Feature.Close）；出错只记日志——关停时没有别的地方报。
func closeFeatures(features []Feature) {
	for i := len(features) - 1; i >= 0; i-- {
		if features[i].Close == nil {
			continue
		}
		if err := features[i].Close(); err != nil {
			slog.Warn("功能包关停时收回资源出错", "feature", features[i].Name, "err", err)
		}
	}
}

// CredentialService：凭证库服务，配置取自 settings。签发注册票据的运维命令（control issue-ticket）
// 不装配整个控制面，单独用这一个。
func CredentialService(settings *control.Settings) *credential.Service {
	return &credential.Service{
		JWTSecret:      text(settings.JWTSecret),
		MasterKey:      text(settings.CredentialEncryptionKey),
		MaxLineageDays: settings.WorkerTokenMaxLineageDays,
		// 任务级凭据的有效期上限（task_credential_ttl_seconds，缺省 24 小时）
		TaskCredentialTTL: time.Duration(settings.TaskCredentialTTLSeconds) * time.Second,
	}
}

// NewServices：内核的各服务与它们之间的引用（装配的第 3 步，见设计文档第 7.2 节）。功能包自己的服务由功能包在登记时建
// （见 FeatureFunc）。测试小件（apptest）与不建整套进程的调用方经这里接线，与装配时的那一套相同。
func NewServices(pool *pgxpool.Pool, settings *control.Settings) (*api.Services, error) {
	return services(pool, settings)
}

// NewServer：接口层的 HTTP 服务（装配的第 6 步之前）：验身份、探活、内核的处理器，以及服务对象里已经登记的功能包路由与
// 接口文档（RegisterServices 之后调用才带得上它们）。接口文档三页只在进程环境变量 OHPCD_DOCS_ENABLED=1 时登记（缺省关闭）。
func NewServer(svc *api.Services) *api.Server {
	return &api.Server{
		Auth: &api.Auth{Settings: svc.Settings},
		Ping: func(ctx context.Context) bool { return control.Ping(ctx, svc.Pool) },
		// require_worker 里那一段：先开数据库会话，再验工位令牌、查工位身份
		AuthenticateWorker: svc.AuthenticateWorker,
		// 任务级接口里 require_worker 的那一段（Runner 协议 1.3）：同一个请求头里可能是任务级凭据，
		// 也可能是工位令牌——按令牌自称的类型分开验（见 api/task_credential_auth.go）
		AuthenticateTask: svc.AuthenticateTask,
		// /v1/credentials/resolve 读请求体之前的那一步：验临时令牌（scoped token）
		AuthenticateScoped: svc.AuthenticateScoped,
		Handlers:           api.NewHandlers(svc),
		// 功能包登记的路由并进路由表（api.route_register.go），登记的接口文档并进 /openapi.json
		Routes:      svc.FeatureRoutes(),
		FeatureDocs: svc.FeatureDocs(),
		DocsEnabled: control.DocsEnabled(os.LookupEnv),
	}
}

// services：内核的各服务与它们之间的引用（NewServices 的实现）。
func services(pool *pgxpool.Pool, settings *control.Settings) (*api.Services, error) {
	cred := CredentialService(settings)
	approvals := &approval.Service{}
	reg := &registry.Service{Cred: cred}
	// 仓库接入（多仓接入）：批准后的仓库落在配置的默认租户；webhook 地址用配置的接入地址前缀拼
	repoAccess := &repos.Service{
		Registry:        reg,
		Credential:      cred,
		DefaultTenantID: text(settings.DefaultTenantID),
		WebhookBaseURL:  settings.WebhookBaseURL,
		// 改最低隔离级别之前查「有没有能接降级任务的工位」，平台运营的公共机器按平台管理员名单来认
		PlatformAdmins: settings.AdminSet(),
	}
	sched := &scheduler.Service{
		// 调度器这边任务号已是字符串；审批服务那边原样收（any）
		CancelApprovals: func(ctx context.Context, tx pgx.Tx, taskID string) ([]string, error) {
			return approvals.CancelForTask(ctx, tx, taskID)
		},
		Credentials: cred,
		// 可见范围：任务详情 / 列表 / 轨迹 / 链校验按仓库申请人判可见
		Repos: repoAccess,
	}
	svc := &api.Services{
		Pool:        pool,
		Settings:    settings,
		Scheduler:   sched,
		Registry:    reg,
		Approval:    approvals,
		Credentials: cred,
		ArtifactDir: settings.ArtifactDir,
		// 仓库接入：/v1/repo-access… 与接入层取验签密钥的那一条
		Repos: repoAccess,
		// 批准接入与手动重新识别（接口层）、仓库目录的刷新循环问接入层「仓库是不是公开的、能不能直连」都经这一个入口：
		// 接口由内核定，实现是 CI 的接入层出站客户端，由 CI 登记时交进来（FeatureFunc）。
		// 不连库的测试不经装配，要问接入层的用例用测试小件照装配的样子交一份
	}
	if err := svc.Validate(); err != nil {
		return nil, fmt.Errorf("控制面服务没有接全：%w", err)
	}
	return svc, nil
}

// loops：周期循环的依赖。内核自己的依赖来自服务与配置；这一轮里内核自己改了状态的任务，提交以后逐个交给功能包
// 登记的提交后的通知。功能包登记的三种周期工作按登记的先后接上——
// 随巡检做的（AI 的预算巡检、CI 的构建运行推进）、巡检之后做的（AI 的任务树收口）、自己的循环（CI 的并发组放行）。
func loops(pool *pgxpool.Pool, settings *control.Settings, svc *api.Services, features []Feature) *scheduler.Loops {
	l := &scheduler.Loops{
		Pool:           pool,
		ReapInterval:   time.Duration(settings.ReaperIntervalSeconds) * time.Second,
		AnchorInterval: time.Duration(settings.AnchorIntervalSeconds) * time.Second,
		Credentials:    svc.Credentials,
		OnTaskChange:   svc.NotifyTaskChange,
		// 作业日志的保留期清理（保留期 0 = 不清理）
		ArtifactDir:         settings.ArtifactDir,
		JobLogRetentionDays: settings.JobLogRetentionDays,
		// 请求取消的宽限期：过了宽限期仍在工位上的任务由周期循环直接收回（任务按取消终结，审批请求一并作废）
		CancelGraceSeconds: settings.CancelGraceSeconds,
		CancelApprovals:    svc.Scheduler.CancelApprovals,
		// 验收阶段的时限：超过时限、或验收器连续出错达到上限的任务显式终结为失败；0 = 不设限
		VerifyTimeoutSeconds: settings.VerifyTimeoutSeconds,
		VerifyMaxErrors:      settings.VerifyMaxErrors,
		// 产物的保留期：0 = 不清理
		ArtifactRetentionDays: settings.ArtifactRetentionDays,
		// 按任务的短期凭据里已经用不上的记录的保留期：已吊销的、或到期超过这么多天的删除；0 = 不清理。
		// 任务级凭据的总开关关着时也不清理（这张表原样留着）
		CredentialRetentionDays: settings.TaskCredentialRetentionDays,
		TaskCredentialEnforce:   settings.TaskCredentialEnforce,
		// 周期工作的健康状态的门槛：一项随巡检做的周期工作连续没有完全成功的轮数到了这个数就算达到显示的门槛
		TickHealthRounds: settings.TickHealthRounds,
	}
	for _, f := range features {
		l.TickHooks = append(l.TickHooks, f.TickHooks...)
		l.AfterTickHooks = append(l.AfterTickHooks, f.AfterTickHooks...)
		l.FeatureLoops = append(l.FeatureLoops, f.Loops...)
	}
	return l
}

// sourceRefresh：仓库「能不能直连取源码」的刷新循环（repos.SourceRefresh）。问接入层的那一步用服务里登记的入口
// （api.Services.SourceAsker，功能包登记时交给它）：与批准接入、手动重新识别问的是同一个出站客户端。
func sourceRefresh(pool *pgxpool.Pool, svc *api.Services) *repos.SourceRefresh {
	return &repos.SourceRefresh{
		Pool: pool,
		Ask:  svc.SourceAsker,
	}
}

func text(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
