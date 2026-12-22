package api

// 各条路由的业务处理：tasks / repositories / dashboard / audit / approvals / credentials / internal 在这个文件，
// 工位侧协议（runners）在 handlers_runners.go，仓库接入（多仓接入）在 handlers_repo_access.go，门户接口（ADR-008）在
// handlers_ci_portal.go，工位组在 handlers_worker_groups.go，周期工作的健康状态在 handlers_tick_health.go。CI、AI 两个
// 功能包的处理器在各自的仓库里，经 Feature 登记（feature.go）。
//
// 每个端点都是「一个会话 + 若干次服务调用」：会话即 control.InTx，正常 commit、抛错 rollback。请求体里的值原样
// 传给服务函数（校验在服务里做）。返回的字典由 handle() 装进成功信封。
//
// 任务有一次改动（取消 / 失败进死信 / 审批被拒 / 验收出结论 / 交还工位）之后，各功能包登记的同步处理与提交后的通知
// 由内核在同一批位置调用（cancel / fail / decide / verification / result 五处，见 feature.go）。

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/approval"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/registry"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/repos"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydjson"
)

// ReplayHeader：幂等重放时响应头的名字。FastAPI 把端点里 Response 上的头并进最终应答，Starlette 赋值时把名字
// 转成小写，线上就是小写——这里直接按小写写。
const ReplayHeader = "x-ohpcd-idempotent-replay"

// Services：处理器要用的各服务与配置。
type Services struct {
	Pool     *pgxpool.Pool
	Settings *control.Settings // 与 Auth.Settings 是同一个对象

	Scheduler   *scheduler.Service // CancelApprovals 必须已接线
	Registry    *registry.Service
	Approval    *approval.Service
	Credentials *credential.Service
	// ArtifactDir：产物目录（settings.artifact_dir）。上传时每次现建 ArtifactStore——同 Python。
	ArtifactDir string

	// Repos：仓库接入（多仓接入）——/v1/repo-access… 与 /v1/webhook-keys/{key_id} 共 15 条路由，以及手动触发入口的
	// 两条（列出工作流 / 手动触发）。
	Repos *repos.Service

	// SourceAsker：问接入层「这个仓库能不能直连取源码、在平台上是不是公开的」的入口（批准接入与手动重新识别时用）。
	// 接口由内核定（repos.SourceDirectAsker），实现是 CI 功能包的接入层客户端，装配时交进来；没有接线时为 nil，
	// 这两处就不做识别。
	SourceAsker repos.SourceDirectAsker

	// TickHealth：随巡检做的周期工作的健康状态（scheduler.Loops.TickHealth），只给管理员读的状态接口（tick_health）用。
	// 装配时接到周期循环上；周期循环没有开时接的函数照常应答（清单是空的）。不连库的测试不经装配，要用这条路由就自己交一份。
	TickHealth func() scheduler.TickHealth

	// features：功能包在接口层的登记，按登记的先后（见 feature.go）。
	features []Feature
}

// Wired：内核的服务是不是装配时建全的（Validate 通过）。功能包的登记函数据此分两种情形：建全了就按配置建自己的服务、
// 读自己的配置；没建全（导出路由登记清单时内核给的是空的服务对象，见 app.RoutesDocument）就只建处理器——处理器这时
// 不会被调用，不读配置、不建要用库的东西。
func (s *Services) Wired() bool { return s != nil && s.Validate() == nil }

// Validate：装配时调用——缺了哪一项在这里就报出来，不留到第一个请求。
func (s *Services) Validate() error {
	for _, item := range []struct {
		what string
		bad  bool
	}{
		{"Pool", s.Pool == nil},
		{"Settings", s.Settings == nil},
		{"Scheduler", s.Scheduler == nil},
		{"Scheduler.CancelApprovals", s.Scheduler != nil && s.Scheduler.CancelApprovals == nil},
		{"Registry", s.Registry == nil},
		{"Approval", s.Approval == nil},
		{"Credentials", s.Credentials == nil},
		{"Repos", s.Repos == nil},
	} {
		if item.bad {
			return ErrWiring(item.what)
		}
	}
	return nil
}

// ErrWiring：接线错误——Python 那边对应的是模块 import，不存在没接上的情形；这里一律 500。
func ErrWiring(what string) error {
	return &py.InternalError{Kind: "RuntimeError", Msg: "控制面处理器没有接线：" + what}
}

// AuthenticateWorker：require_worker 里那一段——先开数据库会话（连不上就在这一步出错），再验工位令牌、查工位身份。
// 交给 Server.AuthenticateWorker。
func (s *Services) AuthenticateWorker(ctx context.Context, authorization *string) (*credential.WorkerIdentity, error) {
	var identity *credential.WorkerIdentity
	err := control.InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		token, err := BearerToken(authorization, "工位令牌")
		if err != nil {
			return err
		}
		identity, err = s.Credentials.AuthenticateWorker(ctx, tx, token)
		return err
	})
	return identity, err
}

// AuthenticateScoped：/v1/credentials/resolve 的临时令牌校验——先开数据库会话，再验令牌、查它还能不能用。
// 交给 Server.AuthenticateScoped，在读请求体之前跑（路由表的 preBody）。
func (s *Services) AuthenticateScoped(ctx context.Context, authorization *string) (*credential.ScopedIdentity, error) {
	var identity *credential.ScopedIdentity
	err := control.InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		token, err := BearerToken(authorization, "scoped token")
		if err != nil {
			return err
		}
		identity, err = s.Credentials.AuthenticateScoped(ctx, tx, token)
		return err
	})
	return identity, err
}

// NewHandlerBase：处理器公共的部分——内核的 NewHandlers 用它建，功能包的处理器结构也嵌入它。
func NewHandlerBase(svc *Services) *Handlers {
	return &Handlers{Svc: svc}
}

// NewHandlers：内核各条路由的业务处理（键见 routes.go 的路由表），加上登记了的功能包的路由的处理器
// （Services.FeatureRoutes）。两种处理器都包上同一层出口（withAuthzAudit）。
func NewHandlers(svc *Services) map[string]Handler {
	h := NewHandlerBase(svc)
	table := map[string]Handler{
		// tasks
		"submit_task": h.submitTask,
		"list_tasks":  h.listTasks,
		"get_task":    h.getTask,
		"cancel_task": h.cancelTask,
		// repositories
		"upsert_repository": h.upsertRepository,
		"list_repositories": h.listRepositories,
		"get_repository":    h.getRepository,
		// repo_access
		"create_access_request":   h.createAccessRequest,
		"list_access_requests":    h.listAccessRequests,
		"get_access_request":      h.getAccessRequest,
		"cancel_access_request":   h.cancelAccessRequest,
		"decide_access_request":   h.decideAccessRequest,
		"list_repo_access":        h.listRepoAccess,
		"get_repo_access":         h.getRepoAccess,
		"update_repo_access":      h.updateRepoAccess,
		"renew_repo_access":       h.renewRepoAccess,
		"suspend_repo_access":     h.suspendRepoAccess,
		"resume_repo_access":      h.resumeRepoAccess,
		"create_webhook_key":      h.createWebhookKey,
		"list_webhook_keys":       h.listWebhookKeys,
		"revoke_webhook_key":      h.revokeWebhookKey,
		"list_repo_secrets":       h.listRepoSecrets,
		"put_repo_secret":         h.putRepoSecret,
		"delete_repo_secret":      h.deleteRepoSecret,
		"list_repo_variables":     h.listRepoVariables,
		"put_repo_variable":       h.putRepoVariable,
		"delete_repo_variable":    h.deleteRepoVariable,
		"webhook_key_for_ingress": h.webhookKeyForIngress,
		// 接入层按仓库取这个仓库自己的平台访问令牌（见 routes.go 的 serviceOnlyRoutes）
		"forge_token_for_ingress": h.forgeTokenForIngress,
		// dashboard
		"stats":         h.stats,
		"workers":       h.workers,
		"revoke_worker": h.revokeWorker,
		// 周期工作的健康状态（handlers_tick_health.go）
		"tick_health": h.tickHealth,
		// audit
		"verify_task_chain": h.verifyTaskChain,
		"task_events":       h.taskEvents,
		"list_anchors":      h.listAnchors,
		"create_anchor":     h.createAnchor,
		// runners
		"register_runner":    h.registerRunner,
		"renew_runner_token": h.renewRunnerToken,
		"claim":              h.claim,
		"heartbeat":          h.heartbeat,
		"start_task":         h.startTask,
		"report":             h.report,
		"upload_artifact":    h.uploadArtifact,
		"upload_job_log":     h.uploadJobLog,
		// 上报结果、上报失败、申请审批（处理器在 handlers_source_direct.go）
		"report_result":  h.reportResult,
		"report_failure": h.reportFailure,
		"ask_approval":   h.askApproval,
		// approvals
		"resolve":        h.resolve,
		"list_approvals": h.listApprovals,
		"get_approval":   h.getApproval,
		"decide":         h.decide,
		// internal
		"verification": h.verification,
		// 工位组（11 条，处理器在 handlers_worker_groups.go）
		"list_worker_groups":      h.listWorkerGroups,
		"create_worker_group":     h.createWorkerGroup,
		"get_worker_group":        h.getWorkerGroup,
		"update_worker_group":     h.updateWorkerGroup,
		"delete_worker_group":     h.deleteWorkerGroup,
		"list_group_repositories": h.listGroupRepositories,
		"set_group_repositories":  h.setGroupRepositories,
		"add_group_repository":    h.addGroupRepository,
		"remove_group_repository": h.removeGroupRepository,
		"move_worker":             h.moveWorker,
		"create_join_ticket":      h.createJoinTicket,
		// 门户（ADR-008）：我的身份与仓库、仓库成员、对外展示、仓库接入概览（handlers_ci_portal.go）
		"get_me":                  h.getMe,
		"list_repo_members":       h.listRepoMembers,
		"add_repo_member":         h.addRepoMember,
		"set_repo_member_role":    h.setRepoMemberRole,
		"remove_repo_member":      h.removeRepoMember,
		"get_repo_visibility":     h.getRepoVisibility,
		"set_repo_visibility":     h.setRepoVisibility,
		"refresh_repo_visibility": h.refreshRepoVisibility,
		"create_repo_join_ticket": h.createRepoJoinTicket,
		"list_repo_workers":       h.listRepoWorkers,
		"get_repo_setup":          h.getRepoSetup,
		// 仓库的最低隔离级别：负责人改自己仓库的级别
		"set_repo_min_isolation_level": h.setRepoMinIsolationLevel,
		// 仓库自己的平台访问令牌（ADR-009；处理器在 handlers_forge_token.go）
		"get_repo_forge_token":    h.getRepoForgeToken,
		"set_repo_forge_token":    h.setRepoForgeToken,
		"delete_repo_forge_token": h.deleteRepoForgeToken,
		"get_request_forge_token": h.getRequestForgeToken,
		"set_request_forge_token": h.setRequestForgeToken,
		"list_public_repos":       h.listPublicRepos,
		"list_public_repo_runs":   h.listPublicRepoRuns,
		"get_public_run":          h.getPublicRun,
		"get_public_job_log":      h.getPublicJobLog,
	}
	// 登录用户被成员权限挡下（404 隐藏 / 403 角色不足）要落一条 authz_denied 审计；包一层统一的出口，
	// 处理器自己不必在每条分支上重复记。功能包登记的处理器由内核在这里包，功能包给的是不带这一层的处理器。
	for name, handler := range table {
		table[name] = h.withAuthzAudit(routePath(name), handler)
	}
	for _, rt := range svc.featureRoutes() {
		table[rt.Name] = h.withAuthzAudit(rt.Path, rt.Handler)
	}
	return table
}

// Handlers：内核各条路由的处理器公共的部分，NewHandlers 建一份；功能包的处理器结构嵌入它，自己的服务与测试口子
// 放在自己的结构里。除 Svc 之外的字段都是测试口子（nil = 真函数），不连库的单测换成记调用的桩——生产与库测试
// 都用零值。
type Handlers struct {
	Svc *Services

	// 作业日志接口的测试口子：开会话、带 fencing 的进度上报、取日志所属的任务。
	JobLogTx     func(ctx context.Context, fn func(pgx.Tx) error) error
	JobLogReport func(ctx context.Context, tx pgx.Tx, f lease.Fenced, progress map[string]any, checkpointRef *string) error
	JobLogLookup func(ctx context.Context, tx pgx.Tx, runID, jobID string, viewer *string) (string, error)

	// 上传产物的测试口子：会话与读请求体之前的那一道只读核对，见 handlers_runners.go 的 uploadArtifact。
	artifactTx   func(ctx context.Context, fn func(pgx.Tx) error) error
	artifactHeld func(ctx context.Context, tx pgx.Tx, f lease.Fenced) error

	// 工位侧心跳 / 失败上报两条接口的测试口子，见 runner_stubs.go。
	runner *runnerStubs

	// 工位组那 11 条接口的测试口子：会话、查库的几步、签发注册票据，见 handlers_worker_groups.go。
	groupTx    func(ctx context.Context, fn func(pgx.Tx) error) error
	groupStore *groupStore

	// 工位列表与看板统计两条接口的测试口子，见 handlers_worker_groups.go 的 dashboardStubs。
	dashboard *dashboardStubs

	// 认领接口的测试口子：认领一次——领到了返回成功应答，没有可领的返回 (nil, nil)。
	// 长轮询的等待、唤醒与应答形状都在它外面那一层，不连库就能测，见 handlers_runners.go 的 claim。
	claimOnce func(ctx context.Context, identity credential.WorkerIdentity) (*py.OD, error)

	// 审批与手动刷新时识别平台仓库是否公开（出站问接入层）的测试口子，见 handlers_ci_portal.go 的 repoAsker。
	repoAsk repos.SourceDirectAsker
}

// tx：一个请求里的一次会话——正常 commit，出错 rollback。
func (h *Handlers) Tx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	return control.InTx(ctx, h.Svc.Pool, fn)
}

// session：作业日志接口用的会话（同 tx；测试可以换）。
func (h *Handlers) Session(ctx context.Context, fn func(pgx.Tx) error) error {
	if h.JobLogTx != nil {
		return h.JobLogTx(ctx, fn)
	}
	return h.Tx(ctx, fn)
}

// reportProgress：lease.report_progress——带 fencing 的进度上报（测试可以换）。
func (h *Handlers) ReportProgress(ctx context.Context, tx pgx.Tx, f lease.Fenced, progress map[string]any, checkpointRef *string) error {
	if h.JobLogReport != nil {
		return h.JobLogReport(ctx, tx, f, progress, checkpointRef)
	}
	return lease.ReportProgress(ctx, tx, f, progress, checkpointRef)
}

// jobLogTask：取日志所属的任务，连同可见范围判定（测试可以换）。构建记录归 CI 功能包：没有功能包登记读取入口时
// 没有构建记录，按「找不到构建记录」回答。
func (h *Handlers) JobLogTask(ctx context.Context, tx pgx.Tx, runID, jobID string, viewer *string) (string, error) {
	if h.JobLogLookup != nil {
		return h.JobLogLookup(ctx, tx, runID, jobID, viewer)
	}
	reader := h.runReader()
	if reader == nil {
		return "", domain.NotFound("run not found: " + runID)
	}
	return reader.JobTask(ctx, tx, runID, jobID, viewer)
}

// changeOf：任务的一次改动交给功能包的形状（见 feature.go 的 TaskChange）。
func changeOf(taskID, tenantID string, kind ChangeKind, actor string, conclusion *string) TaskChange {
	return TaskChange{TaskID: taskID, TenantID: tenantID, Kind: kind, Actor: actor, At: time.Now().UTC(), Conclusion: conclusion}
}

// changeFor：调用方手里只有任务编号时用——任务所属的租户到任务表上读一次。
func changeFor(ctx context.Context, tx pgx.Tx, taskID string, kind ChangeKind, actor string) (TaskChange, error) {
	tenant, err := scheduler.TaskTenant(ctx, tx, taskID)
	if err != nil {
		return TaskChange{}, err
	}
	return changeOf(taskID, tenant, kind, actor, nil), nil
}

// user：require_user / require_admin / require_approver 解出来的门户用户（路由表保证了类型）。
func userOf(req *Request) *User {
	user, ok := req.Auth.Principal.(*User)
	if !ok {
		panic(ErrWiring("身份依赖（门户用户）"))
	}
	return user
}

// worker：require_worker 解出来的工位身份（路由表保证了非空）。
func WorkerOf(req *Request) *credential.WorkerIdentity {
	if req.Auth.Worker == nil {
		panic(ErrWiring("身份依赖（工位令牌）"))
	}
	return req.Auth.Worker
}

// ─────────────────────────────────────────────────────────────
// 入参取值
// ─────────────────────────────────────────────────────────────

// BodyGet：请求体里一个字段的值。模型校验后键一定在（缺省值已补上）；值是 nil 就是 Python 的 None。
func BodyGet(body *py.OD, key string) any {
	v, _ := body.Get(key)
	return v
}

// TextPtr：可空的字符串字段的值 → *string（None → nil）。
func TextPtr(v any) *string {
	s, ok := v.(string)
	if !ok {
		return nil
	}
	return &s
}

// QStr：查询参数里的字符串——`str = ""` 的给了的就是它；`str | None = None` 的没给是空串。
// 两种在服务里都按假值处理（不过滤），所以这里不区分。
func QStr(req *Request, name string) string {
	s, _ := req.Query[name].(string)
	return s
}

// QAny：查询参数里的值原样取出（None 与空串在服务里有区别的参数用它）。
func QAny(req *Request, name string) any { return req.Query[name] }

// QInt：查询参数里的整数（校验后一定在约束范围内）。
func QInt(req *Request, name string) int {
	n, err := py.Int(req.Query[name])
	if err != nil {
		panic(&py.InternalError{Kind: "RuntimeError", Msg: "查询参数 " + name + " 不是整数"})
	}
	return int(n)
}

// intArg：`int(x)`——请求体里校验过的整数。
func intArg(v any) (int64, error) {
	return py.Int(v)
}

// asMap：请求体里的字典字段（校验后是保序的 *py.OD）→ map。
func asMap(v any) map[string]any {
	switch x := v.(type) {
	case *py.OD:
		return x.Vals
	case map[string]any:
		return x
	}
	return map[string]any{}
}

// StrList：JSON 数组（jsonb 列读回的 / 请求体校验后的）→ 字符串切片；None / 别的是 nil。
func StrList(v any) []string {
	items, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = py.Str(item)
	}
	return out
}

// tenantOf：`body.tenant_id or settings.default_tenant_id`；都没有是 422。
func (h *Handlers) tenantOf(body *py.OD) (string, error) {
	tenant := BodyGet(body, "tenant_id")
	if !py.Truthy(tenant) {
		tenant = nil
		if d := h.Svc.Settings.DefaultTenantID; d != nil {
			tenant = *d
		}
	}
	if !py.Truthy(tenant) {
		return "", domain.Validation("tenant_id 必填（或配置 OHPCD_CONTROL_DEFAULT_TENANT_ID）")
	}
	return tenant.(string), nil
}

// deadlineOf：body.deadline_at（校验后的值：None / 带时区 / 不带时区）。
//
// 不带时区的值按这台机器的本地时区取墙上时间。
func deadlineOf(v any) (at *time.Time) {
	switch x := v.(type) {
	case time.Time:
		return &x
	case pydjson.NaiveTime:
		local := time.Date(x.Year(), x.Month(), x.Day(), x.Hour(), x.Minute(), x.Second(), x.Nanosecond(), time.Local)
		return &local
	}
	return nil
}

// parseDT：_parse_dt——任务详情里的时间（iso() 出来的）解析回来；None → nil。
func parseDT(value *string) (*time.Time, error) {
	if value == nil || !py.Truthy(*value) {
		return nil, nil
	}
	text := strings.ReplaceAll(*value, "Z", "+00:00")
	dt, ok := py.FromISO(text)
	if !ok {
		return nil, &py.ValueError{Msg: "Invalid isoformat string: " + py.ReprStr(text)}
	}
	at := dt.Instant()
	return &at, nil
}

// StorageUnavailable：产物落盘时的 OSError → 结构化的 503（磁盘满 / 目录只读 / 权限）。
func StorageUnavailable(err error, taskID string) error {
	return StorageError("产物存储不可用：", err, taskID)
}

// StorageError：OSError → 结构化的 503 storage_error，details 带 task_id。文案是前缀加系统调用的那一句（strerror）。
//
// 不是系统调用错误的那些（文本里可能带着服务器上的路径等内部细节）不回给调用方——
// 应答里只有固定的错误码与一句固定说明，原文只写进服务端日志。系统调用错误只回那一句（如 permission denied）。
func StorageError(prefix string, err error, taskID string) error {
	text := "存储操作失败"
	var errno syscall.Errno
	if errors.As(err, &errno) {
		text = errno.Error()
	} else {
		slog.Warn("存储操作出错（原文只记在这里，不回给调用方）", "task_id", taskID, "err", err)
	}
	return domain.NewError(503, "storage_error", prefix+text).WithDetailsOD("task_id", taskID)
}

// closeRequestBody：端点自己读请求体、中途出错提前应答时关掉请求体（剩下的字节不再读）。
func closeRequestBody(req *Request) { _ = req.HTTP.Body.Close() }

// ─────────────────────────────────────────────────────────────
// tasks
// ─────────────────────────────────────────────────────────────

// submit_task：提交任务；重投同一个 idempotency_key 返回已建的那条，并带 X-Ohpcd-Idempotent-Replay: 1。
func (h *Handlers) submitTask(ctx context.Context, req *Request) (any, error) {
	tenantID, err := h.tenantOf(req.Body)
	if err != nil {
		return nil, err
	}
	deadline := deadlineOf(BodyGet(req.Body, "deadline_at"))
	actor := req.Auth.Principal.ActorName()
	var task *scheduler.Task
	err = h.Tx(ctx, func(tx pgx.Tx) error {
		taskID, replayed, err := h.Svc.Scheduler.SubmitEx(ctx, tx, scheduler.SubmitInput{
			TenantID:             tenantID,
			Payload:              BodyGet(req.Body, "payload"),
			Priority:             BodyGet(req.Body, "priority"),
			CapabilitiesRequired: BodyGet(req.Body, "capabilities_required"),
			IsolationRequirement: BodyGet(req.Body, "isolation_requirement"),
			CredentialsScope:     BodyGet(req.Body, "credentials_scope"),
			MaxAttempts:          BodyGet(req.Body, "max_attempts"),
			DeadlineAt:           deadline,
			RepoID:               TextPtr(BodyGet(req.Body, "repo_id")),
			CreatedBy:            &actor,
			TrustedSource:        py.Truthy(BodyGet(req.Body, "trusted_source")),
			IdempotencyKey:       TextPtr(BodyGet(req.Body, "idempotency_key")),
		})
		if err != nil {
			return err
		}
		if replayed {
			req.SetResponseHeader(ReplayHeader, "1")
		}
		task, err = h.Svc.Scheduler.Get(ctx, tx, taskID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return task.Custom(), nil
}

// list_tasks：任务列表（不含 payload），最近创建的在前。管理员与服务令牌看全部，普通用户只看自己申请接入的
// 仓库上的任务——不带仓库的、别人的都不在列表里，total 也是过滤后的数。
func (h *Handlers) listTasks(ctx context.Context, req *Request) (any, error) {
	limit, offset := QInt(req, "limit"), QInt(req, "offset")
	viewer := h.Viewer(req.Auth.Principal)
	var (
		items []scheduler.Task
		total int64
	)
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		items, total, err = h.Svc.Scheduler.ListTasks(ctx, tx, scheduler.ListTasksInput{
			Status:   QStr(req, "status"),
			WorkerID: QStr(req, "worker_id"),
			TenantID: QStr(req, "tenant_id"),
			Q:        QStr(req, "q"),
			Viewer:   viewer,
			Limit:    &limit,
			Offset:   &offset,
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	list := make([]any, len(items))
	for i := range items {
		list[i] = items[i].Custom()
	}
	return py.NewOD("items", list, "total", total, "limit", int64(limit), "offset", int64(offset)), nil
}

// get_task：任务详情（含完整 payload）。管理员与服务令牌看全部，普通用户只看自己是成员的仓库上的
// 任务——别人的、不带仓库的（repo_id 为空）一律 404。
//
// 协议 1.4：最后一次进度上报里带了 cleaned（工位上有没有留下这个任务的目录）时，详情末尾多一个同名的键，
// 值原样取自进度上报（true / false）。它只是如实记录，不改变任务的结论。Runner 没报过这一项的任务（协议 1.4 之前的
// Runner）没有这个键；要看原因读 progress.clean_error。
func (h *Handlers) getTask(ctx context.Context, req *Request) (any, error) {
	viewer := h.Viewer(req.Auth.Principal)
	var task *scheduler.Task
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		task, err = h.Svc.Scheduler.GetVisible(ctx, tx, req.Path["task_id"], viewer)
		return err
	})
	if err != nil {
		return nil, err
	}
	out := task.Custom()
	if progress, ok := task.Progress.(*py.OD); ok {
		// 只在它是布尔值的时候带出去：进度上报的正文不逐键定型，别的写法（字符串、对象）不原样转给门户
		if cleaned, ok := progress.Get("cleaned"); ok {
			if flag, isBool := cleaned.(bool); isBool {
				out.Set("cleaned", flag)
			}
		}
	}
	return out, nil
}

// cancel_task：取消任务，再交给各功能包做同步处理与通知。任务还在工位上时只是请求取消：租约不动，工位执行完
// 收尾步骤、上报之后任务才终结；还没人认领的立即终结（凭证撤销、审计入链）。返回任务详情
// （cancel_request 非空 = 已请求取消、还在等工位收尾）。
//
// 取消的接管：有的任务归功能包管（协议 1.1 的任务树：取消要传给下级），内核先问各个功能包（见 feature.go）。
// 功能包接下时内核只做与具体任务无关的收尾。
func (h *Handlers) cancelTask(ctx context.Context, req *Request) (any, error) {
	taskID := req.Path["task_id"]
	reason := "cancelled_by_user"
	if req.Body != nil {
		reason = py.Str(BodyGet(req.Body, "reason"))
	}
	principal := req.Auth.Principal
	actor := principal.ActorName()
	var (
		task  *scheduler.Task
		past  TaskChange
		found bool
	)
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		// 取消任务是写操作：门户用户得是这个任务所属仓库里有 operate 权限的成员（ADR-008 D2；管理员与服务令牌不查）。
		// 这一项放在问功能包之前：任务归功能包管的时候，接管也不能越过它
		if viewer := h.Viewer(principal); viewer != nil {
			if err := h.Svc.Scheduler.CheckOperate(ctx, tx, taskID, viewer); err != nil {
				return err
			}
		}
		handled, err := h.cancelTakenOver(ctx, tx, CancelRequest{TaskID: taskID, Actor: actor, Reason: reason})
		if err != nil {
			return err
		}
		if handled {
			// 接下取消的功能包已经把任务终结：内核只读回任务，下面的收尾照常
			if task, err = h.Svc.Scheduler.Get(ctx, tx, taskID); err != nil {
				return err
			}
		} else {
			if task, err = h.Svc.Scheduler.Cancel(ctx, tx, taskID, actor, reason); err != nil {
				return err
			}
		}
		past = changeOf(taskID, task.TenantID, ChangeCancelled, actor, py.Strp("cancelled"))
		found = true
		h.syncFeatures(ctx, tx, past)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if found {
		h.notifyFeatures(ctx, past)
	}
	return task.Custom(), nil
}

// ─────────────────────────────────────────────────────────────
// repositories
// ─────────────────────────────────────────────────────────────

// upsert_repository：登记仓库；已登记则返回已有行（不重复写审计）。
func (h *Handlers) upsertRepository(ctx context.Context, req *Request) (any, error) {
	tenantID, err := h.tenantOf(req.Body)
	if err != nil {
		return nil, err
	}
	actor := req.Auth.Principal.ActorName()
	var repo *registry.Repository
	err = h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		repo, err = h.Svc.Registry.UpsertRepository(ctx, tx, tenantID,
			BodyGet(req.Body, "provider"), BodyGet(req.Body, "full_name"), actor)
		return err
	})
	if err != nil {
		return nil, err
	}
	return repo, nil
}

// list_repositories：仓库列表（provider, full_name 升序）。普通用户只看自己是成员的仓库
// （total 也是过滤后的数）。
func (h *Handlers) listRepositories(ctx context.Context, req *Request) (any, error) {
	limit, offset := QInt(req, "limit"), QInt(req, "offset")
	viewer := h.Viewer(req.Auth.Principal)
	var (
		items []registry.Repository
		total int
	)
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		items, total, err = h.Svc.Registry.ListRepositories(ctx, tx, registry.ListRepositoriesInput{
			TenantID: QAny(req, "tenant_id"),
			Provider: QAny(req, "provider"),
			Q:        QStr(req, "q"),
			Viewer:   viewer,
			Limit:    &limit,
			Offset:   &offset,
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return py.NewOD("items", NonNil(items), "total", int64(total), "limit", int64(limit), "offset", int64(offset)), nil
}

// get_repository：仓库详情。不可见 → 404，文案与仓库真的不存在时相同。
func (h *Handlers) getRepository(ctx context.Context, req *Request) (any, error) {
	viewer := h.Viewer(req.Auth.Principal)
	var repo *registry.Repository
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		if repo, err = h.Svc.Registry.GetRepository(ctx, tx, req.Path["repo_id"]); err != nil {
			return err
		}
		if repo == nil {
			return nil
		}
		repoID := repo.RepoID
		return h.Svc.Repos.RequireVisible(ctx, tx, &repoID, viewer, "repository not found: "+repo.RepoID)
	})
	if err != nil {
		return nil, err
	}
	return repo, nil
}

// NonNil：空切片也要写成 []（nil 切片在 JSON 里是 null，Python 那边的空列表是 []）。
func NonNil[T any](items []T) []T {
	if items == nil {
		return []T{}
	}
	return items
}

// ─────────────────────────────────────────────────────────────
// dashboard
// ─────────────────────────────────────────────────────────────

// stats：看板数字。
func (h *Handlers) stats(ctx context.Context, req *Request) (any, error) {
	var out *scheduler.Stats
	err := h.dashboardSession(ctx, func(tx pgx.Tx) error {
		var err error
		out, err = h.dashboardStats(ctx, tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// workers：工位列表，最近心跳的在前；先取全部再按页切。
//
// 每台工位带 protocol_version——它讲的 Runner 协议版本（"1.0" / "1.1" / "1.3"；protocol_version 是协议 1.3 的字段）：门户据此确认
// 哪些工位已经升级（升级到 1.3 的工位认领时得到任务级凭据，任务级接口不再接受工位令牌）。
// 查不到协议版本的工位没有这个键。
//
// 另有两个有了才带的键（没有的工位不带）：
//   - registered_by：登记这台工位的人（用户名）。查不到签发人的工位没有这个键；
//   - cleaning：清理未完成（这样的工位不派任务），只为 true 时带。
func (h *Handlers) workers(ctx context.Context, req *Request) (any, error) {
	limit, offset := QInt(req, "limit"), QInt(req, "offset")
	var (
		items  []registry.Worker
		names  map[string]string               // 工位编号 → 协议版本
		states map[string]registry.WorkerState // 工位编号 → 登记人与清理状态
	)
	err := h.dashboardSession(ctx, func(tx pgx.Tx) error {
		var err error
		if items, err = h.dashboardListWorkers(ctx, tx, QAny(req, "tenant_id"), lease.WorkerDeadAfter); err != nil {
			return err
		}
		if names, err = h.dashboardProtocolNames(ctx, tx, items); err != nil {
			return err
		}
		states, err = h.dashboardWorkerStates(ctx, tx, items)
		return err
	})
	if err != nil {
		return nil, err
	}
	// items[offset : offset + limit]——Python 的切片两头都夹在范围内
	start, end := offset, offset+limit
	if start > len(items) {
		start = len(items)
	}
	if end > len(items) {
		end = len(items)
	}
	page := append(make([]registry.Worker, 0, end-start), items[start:end]...)
	list, err := workersWithState(page, names, states)
	if err != nil {
		return nil, err
	}
	return py.NewOD("items", list, "total", int64(len(items)), "limit", int64(limit), "offset", int64(offset)), nil
}

// workerDict：一台工位写成应答里的字典——registry.Worker 的那些键、那个顺序。Worker 的形状与 Python 版逐键对应、
// 由金样盯着，Go 版独有的键不放进结构体，由调用方在这个字典上另加。
func workerDict(w registry.Worker) (*py.OD, error) {
	text, err := py.Dumps(w)
	if err != nil {
		return nil, err
	}
	decoded, err := py.DecodeJSONTextOrdered(text)
	if err != nil {
		return nil, err
	}
	return decoded.(*py.OD), nil
}

// workersWithProtocol：工位列表的一页写成应答里的样子——每台工位还是 registry.Worker 那些键、那个顺序，最后多一个
// protocol_version（查不到的工位不加这个键）。Worker 的形状与 Python 版逐键对应、由金样盯着，所以这个 Go 版独有的键
// 不放进结构体，在这里另加。
func workersWithProtocol(page []registry.Worker, names map[string]string) ([]*py.OD, error) {
	return workersWithState(page, names, nil)
}

// workersWithState：workersWithProtocol 再加两个 Go 版独有的键（见 workers 的说明）：registered_by（没有登记人的工位
// 不加）、cleaning（只有清理未完成时才加）。states 为 nil 时只加 protocol_version。
func workersWithState(page []registry.Worker, names map[string]string, states map[string]registry.WorkerState) ([]*py.OD, error) {
	list := make([]*py.OD, 0, len(page))
	for _, w := range page {
		item, err := workerDict(w)
		if err != nil {
			return nil, err
		}
		if version, ok := names[w.WorkerID]; ok && version != "" {
			item.Set("protocol_version", version)
		}
		if state, ok := states[w.WorkerID]; ok {
			if state.RegisteredBy != nil {
				item.Set("registered_by", *state.RegisteredBy)
			}
			if state.Cleaning {
				item.Set("cleaning", true)
			}
		}
		list = append(list, item)
	}
	return list, nil
}

// revokeWorkerSQL：revoke_worker 里那条不在 registry 模块的 UPDATE。
var revokeWorkerSQL = control.MustCompile(
	"UPDATE workers SET available = FALSE WHERE worker_id = CAST(:wid AS uuid)")

// revoke_worker：吊销工位——凭证全部作废、不再可派活、审计入链；幂等（重复吊销再记一条 worker.revoked）。
func (h *Handlers) revokeWorker(ctx context.Context, req *Request) (any, error) {
	user := userOf(req)
	reason := "revoked_by_admin"
	if req.Body != nil {
		reason = py.Str(BodyGet(req.Body, "reason"))
	}
	var out *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		worker, err := h.Svc.Registry.GetWorker(ctx, tx, req.Path["worker_id"]) // 不存在 / 不是 UUID → 404 / 422
		if err != nil {
			return err
		}
		wid := worker.WorkerID
		revoked, err := h.Svc.Credentials.RevokeWorker(ctx, tx, wid, reason)
		if err != nil {
			return err
		}
		values, err := revokeWorkerSQL.Args(map[string]any{"wid": wid})
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, revokeWorkerSQL.SQL, values...); err != nil {
			return err
		}
		if _, err = audit.RecordWorker(ctx, tx, wid, audit.Entry{
			Type:    audit.WorkerRevoked,
			Actor:   user.Username,
			Payload: py.NewOD("reason", reason, "credentials_revoked", int64(revoked)),
		}); err != nil {
			return err
		}
		out = py.NewOD("worker_id", wid, "available", false, "credentials_revoked", int64(revoked))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ─────────────────────────────────────────────────────────────
// audit
// ─────────────────────────────────────────────────────────────

// paged：`{"items", "total", "limit", "offset"}`。
func paged(items any, total int64, limit, offset int) *py.OD {
	return py.NewOD("items", items, "total", total, "limit", int64(limit), "offset", int64(offset))
}

// verify_task_chain：按任务校验审计链——重算每条 entry_hash，返回首个断点。
//
// 只认门户 JWT。可见范围与任务轨迹相同：普通用户只能校验自己是成员的仓库上的任务，其余 404；
// 管理员不变（链不存在仍是 404）。
func (h *Handlers) verifyTaskChain(ctx context.Context, req *Request) (any, error) {
	viewer := h.Viewer(req.Auth.Principal)
	var result *audit.ChainVerifyResult
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		if err := h.Svc.Scheduler.CheckVisible(ctx, tx, req.Path["task_id"], viewer); err != nil {
			return err
		}
		var err error
		result, err = audit.VerifyChain(ctx, tx, req.Path["task_id"])
		return err
	})
	if err != nil {
		return nil, err
	}
	// asdict(ChainVerifyResult)：字段序即字典序。
	// broken_reason 在 Python 那边是 Optional，链完好时输出 null（不是空串）。
	var reason *string
	if result.BrokenReason != "" {
		reason = py.Strp(result.BrokenReason)
	}
	return py.NewOD(
		"chain_id", result.ChainID,
		"ok", result.OK,
		"checked", result.Checked,
		"broken_at_seq", result.BrokenAtSeq,
		"broken_reason", reason,
	), nil
}

// task_events：任务轨迹——按 seq 升序的事件列表（状态时间线）。
//
// 只认门户 JWT（服务令牌调不了）。管理员看全部任务的；普通用户只能看自己是成员的仓库上的任务，
// 别人的、不带仓库的 → 404。
func (h *Handlers) taskEvents(ctx context.Context, req *Request) (any, error) {
	limit, offset := QInt(req, "limit"), QInt(req, "offset")
	viewer := h.Viewer(req.Auth.Principal)
	var page *audit.EventPage
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		if err := h.Svc.Scheduler.CheckVisible(ctx, tx, req.Path["task_id"], viewer); err != nil {
			return err
		}
		var err error
		page, err = audit.ListEvents(ctx, tx, req.Path["task_id"], int64(limit), int64(offset))
		return err
	})
	if err != nil {
		return nil, err
	}
	items := make([]any, len(page.Items))
	for i, e := range page.Items {
		// asdict(AuditEvent)：字段序即字典序
		items[i] = py.NewOD(
			"chain_id", e.ChainID,
			"seq", e.Seq,
			"event_type", e.EventType,
			"actor", e.Actor,
			"payload", e.Payload,
			"payload_digest", e.PayloadDigest,
			"prev_hash", e.PrevHash,
			"entry_hash", e.EntryHash,
			"created_at", e.CreatedAt,
		)
	}
	return paged(items, page.Total, limit, offset), nil
}

// list_anchors：锚点列表，最新在前。
func (h *Handlers) listAnchors(ctx context.Context, req *Request) (any, error) {
	limit, offset := QInt(req, "limit"), QInt(req, "offset")
	var page *audit.AnchorPage
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		page, err = audit.ListAnchors(ctx, tx, int64(limit), int64(offset))
		return err
	})
	if err != nil {
		return nil, err
	}
	items := make([]any, len(page.Items))
	for i, a := range page.Items {
		items[i] = anchorDict(&a)
	}
	return paged(items, page.Total, limit, offset), nil
}

// create_anchor：立即打一个 Merkle 锚（周期循环也会自动打）。
func (h *Handlers) createAnchor(ctx context.Context, req *Request) (any, error) {
	var result *audit.AnchorResult
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		result, err = audit.CreateAnchor(ctx, tx, time.Time{}) // at 为零值取当前时间
		return err
	})
	if err != nil {
		return nil, err
	}
	return anchorDict(result), nil
}

// anchorDict：asdict(AnchorResult)：字段序即字典序。
func anchorDict(a *audit.AnchorResult) *py.OD {
	return py.NewOD(
		"anchor_id", a.AnchorID,
		"window_start", a.WindowStart,
		"window_end", a.WindowEnd,
		"chain_count", a.ChainCount,
		"merkle_root", a.MerkleRoot,
		"prev_anchor_hash", a.PrevAnchorHash,
		"anchor_hash", a.AnchorHash,
		"created_at", a.CreatedAt,
	)
}

// ─────────────────────────────────────────────────────────────
// approvals
// ─────────────────────────────────────────────────────────────

// resolve：harness 拿 scoped token 换取某个标签的明文密钥（明文密钥唯一离开控制面的路口）。
//
// 令牌的校验（Bearer 的规格 + AuthenticateScoped）由身份依赖 _scoped_token 在读请求体之前做（req.Auth.Scoped）。
// 这里拿着解出来的身份换明文；ResolveSecret 自己会再核对一遍 grant 仍可用，所以两步不在同一个事务里也拦得住
// 中间发生的吊销。
func (h *Handlers) resolve(ctx context.Context, req *Request) (any, error) {
	if req.Auth.Scoped == nil {
		panic(ErrWiring("身份依赖（scoped token）"))
	}
	identity := req.Auth.Scoped
	var out *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		value, err := h.Svc.Credentials.ResolveSecret(ctx, tx, *identity)
		if err != nil {
			return err
		}
		out = py.NewOD("label", identity.Label, "value", value)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// list_approvals：审批队列。status 是 "pending" 走待审队列，其余按 status 过滤全部请求。
func (h *Handlers) listApprovals(ctx context.Context, req *Request) (any, error) {
	limit, offset := QInt(req, "limit"), QInt(req, "offset")
	var (
		items []*approval.ApprovalRequest
		total int64
	)
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		if QStr(req, "status") == "pending" {
			items, total, err = h.Svc.Approval.ListPending(ctx, tx, approval.PageInput{Limit: int64(limit), Offset: int64(offset)})
		} else {
			items, total, err = h.Svc.Approval.ListAll(ctx, tx, approval.PageInput{
				Status: QStr(req, "status"), Limit: int64(limit), Offset: int64(offset)})
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	list := make([]any, len(items))
	for i, item := range items {
		list[i] = item.Dict()
	}
	return paged(list, total, limit, offset), nil
}

// get_approval：单条审批请求。
func (h *Handlers) getApproval(ctx context.Context, req *Request) (any, error) {
	var item *approval.ApprovalRequest
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		item, err = h.Svc.Approval.Get(ctx, tx, req.Path["request_id"])
		return err
	})
	if err != nil {
		return nil, err
	}
	return item.Dict(), nil
}

// decide：批准 → 任务回到 running；拒绝 → 任务进死信、凭证撤销，再交给各功能包做同步处理与通知。
func (h *Handlers) decide(ctx context.Context, req *Request) (any, error) {
	user := userOf(req)
	approve := py.Truthy(BodyGet(req.Body, "approve"))
	var data *py.OD
	var past TaskChange
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		item, err := h.Svc.Approval.Decide(ctx, tx, approval.DecideInput{
			RequestID: req.Path["request_id"],
			Approver:  user.Username,
			Approve:   BodyGet(req.Body, "approve"),
			Note:      BodyGet(req.Body, "note"),
		})
		if err != nil {
			return err
		}
		data = item.Dict()
		if approve {
			return nil
		}
		if _, err = h.Svc.Credentials.RevokeForTask(ctx, tx, item.TaskID, "approval_rejected"); err != nil {
			return err
		}
		if past, err = changeFor(ctx, tx, item.TaskID, ChangeRejected, user.Username); err != nil {
			return err
		}
		h.syncFeatures(ctx, tx, past)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !approve {
		h.notifyFeatures(ctx, past)
	}
	return data, nil
}

// ─────────────────────────────────────────────────────────────
// internal
// ─────────────────────────────────────────────────────────────

// verification：验收器进程提交结论——状态推进、凭证撤销、审计都在 scheduler.apply_verification 里。
func (h *Handlers) verification(ctx context.Context, req *Request) (any, error) {
	body := req.Body
	fencing, err := intArg(BodyGet(body, "fencing_token"))
	if err != nil {
		return nil, err
	}
	attempts, err := intArg(BodyGet(body, "attempts"))
	if err != nil {
		return nil, err
	}
	taskID := py.Str(BodyGet(body, "task_id"))
	var (
		final string
		past  TaskChange
	)
	err = h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		// str(task_id) / int(fencing_token) / int(attempts)；detail 不是 dict 由服务按 {} 处理；ruleset_version 不用
		final, err = h.Svc.Scheduler.ApplyVerification(ctx, tx, scheduler.VerificationSubmission{
			TaskID:       taskID,
			Passed:       py.Truthy(BodyGet(body, "passed")),
			WorkerID:     py.Str(BodyGet(body, "worker_id")),
			FencingToken: fencing,
			Detail:       BodyGet(body, "detail"),
			Attempts:     attempts,
		})
		if err != nil {
			return err
		}
		if past, err = changeFor(ctx, tx, taskID, ChangeVerified, "verifier"); err != nil {
			return err
		}
		h.syncFeatures(ctx, tx, past)
		return nil
	})
	if err != nil {
		return nil, err
	}
	// 任务有了结论：通知各个功能包（任务树在这里收口，见 feature.go）
	h.notifyFeatures(ctx, past)
	return py.NewOD("accepted", true, "status", final), nil
}
