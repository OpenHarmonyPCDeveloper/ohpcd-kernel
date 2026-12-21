package api

// 门户「持续集成」入口背后的接口（ADR-008 的 D4–D8；处理器）。Go 版独有：Python 版没有这些路由，golden_routes_test.go
// 用 isCIPortalRoute（routes.go 的 ciPortalRoutes 名单）把它们从「与 Python 版一致」的比对里排除；接口文档写在补充
// 文件 static/openapi-go.json 里（openapi_overlay.go）。
//
// 三组：
//   - 登录用户（require_user）：我是谁（GET /v1/me）、仓库成员名单、对外展示设置、负责人签发的登记票据、本仓库可用的
//     工位与接入进度；
//   - 匿名只读（身份依赖为空，四条 /v1/public/…）：对外展示的仓库目录、构建列表、构建详情（作业清单在详情的 jobs 里
//     一起返回，不单独开作业列表的接口；每一项不带作业的输出 outputs）、作业日志。应答的形状与登录后的对应接口相同
//     （调用的是同一批服务函数，只是范围只限对外展示的仓库）；
//   - 另有两处不在新路由上、却属于同一件事：批准接入时识别仓库在托管平台上是不是公开的（decideAccessRequest，在
//     handlers_repo_access.go），以及已登录的用户被可见范围或角色拒绝时记 authz_denied 审计（withAuthzAudit）。
//
// 权限判定都在服务层（repos.repoFor）：不是成员 → 404，文案与仓库真的不存在时一字不差；角色不够 → 403。这里只搬运参数。
// 每个接口一个事务；出站调用（问接入层）一律放在事务之外。

import (
	"context"
	"log/slog"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/repos"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 匿名只读接口取作业日志的上限，比登录后的小（登录后见 handlers_runs.go 的 JobLogPageMaxLines 等）：生产出站带宽
// 只有 1 Mbps，匿名访客的请求数没有上限，一次能取走的量要有边。
const (
	// PublicLogMaxLines：查询参数 limit 与 tail 的上限（超过回 422）。
	PublicLogMaxLines = 200
	// PublicLogDefaultLines：不带分段参数时返回最后这么多行。
	PublicLogDefaultLines = 200
	// PublicLogDefaultBytes：不带分段参数时一次至多返回这么多字节（与行数上限先到为准，只按完整的行截）。
	PublicLogDefaultBytes = 256 << 10
)

// ─────────────────────────────────────────────────────────────
// 我是谁
// ─────────────────────────────────────────────────────────────

// get_me：登录用户是谁、能做什么 → {username, is_platform_admin, is_approver, repos}。repos 是自己在每个仓库里的
// 角色与权限清单（成员表里有的，以及自己是申请人的），门户据此决定显示哪些入口与按钮；控制面不依赖门户隐藏了什么。
// is_platform_admin 为真时这个人在所有仓库上什么都能做，repos 里只有他是成员或申请人的那些仓库。
func (h *Handlers) getMe(ctx context.Context, req *Request) (any, error) {
	user := userOf(req)
	auth := Auth{Settings: h.Svc.Settings}
	var mine []*repos.MyRepo
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		mine, err = repos.ReposOf(ctx, tx, user.Username)
		return err
	})
	if err != nil {
		return nil, err
	}
	items := make([]any, len(mine))
	for i, r := range mine {
		items[i] = repos.MyRepoDict(r)
	}
	return py.NewOD(
		"username", user.Username,
		"is_platform_admin", auth.IsAdmin(user),
		"is_approver", auth.IsApprover(user),
		"repos", items,
	), nil
}

// ─────────────────────────────────────────────────────────────
// 成员名单
// ─────────────────────────────────────────────────────────────

// list_repo_members：成员名单 → {items, total, can_manage}。仓库要可见（read）。
func (h *Handlers) listRepoMembers(ctx context.Context, req *Request) (any, error) {
	return reposOD(ctx, h, func(tx pgx.Tx) (*py.OD, error) {
		return h.Svc.Repos.ListMembers(ctx, tx, req.Path["repo_id"], h.Viewer(req.Auth.Principal))
	})
}

// add_repo_member：加一个成员（请求体 {username, role}）。能改名单的只有负责人与平台管理员（members）。
func (h *Handlers) addRepoMember(ctx context.Context, req *Request) (any, error) {
	return reposOD(ctx, h, func(tx pgx.Tx) (*py.OD, error) {
		return h.Svc.Repos.AddMember(ctx, tx, repos.AddMemberInput{
			RepoID:   req.Path["repo_id"],
			Username: BodyGet(req.Body, "username"),
			Role:     BodyGet(req.Body, "role"),
			Viewer:   h.Viewer(req.Auth.Principal),
			Actor:    req.Auth.Principal.ActorName(),
		})
	})
}

// set_repo_member_role：改一个成员的角色（请求体 {role}）。路径上的用户名不分大小写。
func (h *Handlers) setRepoMemberRole(ctx context.Context, req *Request) (any, error) {
	return reposOD(ctx, h, func(tx pgx.Tx) (*py.OD, error) {
		return h.Svc.Repos.SetMemberRole(ctx, tx, repos.MemberRoleInput{
			RepoID:   req.Path["repo_id"],
			Username: req.Path["username"],
			Role:     BodyGet(req.Body, "role"),
			Viewer:   h.Viewer(req.Auth.Principal),
			Actor:    req.Auth.Principal.ActorName(),
		})
	})
}

// remove_repo_member：移除一个成员 → {repo_id, username}。
func (h *Handlers) removeRepoMember(ctx context.Context, req *Request) (any, error) {
	return reposOD(ctx, h, func(tx pgx.Tx) (*py.OD, error) {
		return h.Svc.Repos.RemoveMember(ctx, tx, repos.MemberRoleInput{
			RepoID:   req.Path["repo_id"],
			Username: req.Path["username"],
			Viewer:   h.Viewer(req.Auth.Principal),
			Actor:    req.Auth.Principal.ActorName(),
		})
	})
}

// ─────────────────────────────────────────────────────────────
// 对外展示
// ─────────────────────────────────────────────────────────────

// get_repo_visibility：这个仓库在托管平台上是不是公开的、要不要对外展示 →
// {repo_id, platform_public, public_listing, visibility_checked_at}。仓库要可见（read）。
func (h *Handlers) getRepoVisibility(ctx context.Context, req *Request) (any, error) {
	return reposOD(ctx, h, func(tx pgx.Tx) (*py.OD, error) {
		return h.Svc.Repos.Visibility(ctx, tx, req.Path["repo_id"], h.Viewer(req.Auth.Principal))
	})
}

// set_repo_visibility：设要不要对外展示（请求体 {public_listing}）→ 同 get_repo_visibility。负责人或平台管理员
// （admin）；设成展示的前提是平台上是公开的（409 repository_not_public）。
func (h *Handlers) setRepoVisibility(ctx context.Context, req *Request) (any, error) {
	public, _ := BodyGet(req.Body, "public_listing").(bool)
	return reposOD(ctx, h, func(tx pgx.Tx) (*py.OD, error) {
		return h.Svc.Repos.SetPublicListing(ctx, tx, repos.SetPublicListingInput{
			RepoID: req.Path["repo_id"],
			Public: public,
			Viewer: h.Viewer(req.Auth.Principal),
			Actor:  req.Auth.Principal.ActorName(),
		})
	})
}

// set_repo_min_isolation_level：改这个仓库的最低隔离级别（请求体 {min_isolation_level}）
// → 同管理后台的 PATCH /v1/repo-access/{repo_id} 的应答。仓库负责人（有管理权限的成员）或平台管理员可以改；
// 往下降到 strong 以下时，仓库要先有一台能接降级任务的工位（负责人自己登记的，或平台的公共机器），否则
// 409 no_delegated_worker。审计照旧记在系统链上（repository.settings_updated）。
func (h *Handlers) setRepoMinIsolationLevel(ctx context.Context, req *Request) (any, error) {
	return reposOD(ctx, h, func(tx pgx.Tx) (*py.OD, error) {
		return h.Svc.Repos.UpdateSettings(ctx, tx, req.Path["repo_id"], repos.UpdateSettingsInput{
			MinIsolationLevel: BodyGet(req.Body, "min_isolation_level"),
			Viewer:            h.Viewer(req.Auth.Principal),
			Actor:             req.Auth.Principal.ActorName(),
		})
	})
}

// refresh_repo_visibility：重新向接入层问一次这个仓库在托管平台上是公开还是私有，把答案记下来 → 同
// get_repo_visibility。负责人或平台管理员（admin）。问接入层是出站调用，放在事务之外：先在一个短事务里验权限、
// 取仓库名与平台，问完再开一个事务记答案。平台上是私有的，对外展示随之关闭。接入层连不上时照常回它的错
// （502 ingress_unreachable / 503 ingress_not_configured），仓库行不动。
func (h *Handlers) refreshRepoVisibility(ctx context.Context, req *Request) (any, error) {
	viewer := h.Viewer(req.Auth.Principal)
	repoID := req.Path["repo_id"]
	var provider, fullName string
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		provider, fullName, err = h.Svc.Repos.VisibilityTarget(ctx, tx, repoID, viewer)
		return err
	})
	if err != nil {
		return nil, err
	}
	asker := h.repoAsker()
	if asker == nil {
		return nil, ErrWiring("问接入层（重新识别仓库的公开 / 私有）")
	}
	asked, err := asker.RepoSourceDirect(ctx, fullName, provider)
	if err != nil {
		return nil, err
	}
	actor := req.Auth.Principal.ActorName()
	return reposOD(ctx, h, func(tx pgx.Tx) (*py.OD, error) {
		return h.Svc.Repos.RefreshVisibility(ctx, tx, repos.RefreshVisibilityInput{
			RepoID: repoID, Viewer: viewer, Actor: actor, Answer: asked,
		})
	})
}

// ─────────────────────────────────────────────────────────────
// 登记票据、工位、接入进度
// ─────────────────────────────────────────────────────────────

// create_repo_join_ticket：负责人为自己的仓库签发一张一次性登记票据（请求体 {worker_group_id?, hostname?}）。
// 应答的形状同管理员的那一条（POST /v1/runners/join-tickets）；票据只能用一次、十分钟内有效，登记出来的工位进本仓库
// 可用的某个工位组。负责人或平台管理员（admin）。
func (h *Handlers) createRepoJoinTicket(ctx context.Context, req *Request) (any, error) {
	var hostname *string
	if raw := BodyGet(req.Body, "hostname"); raw != nil {
		var err error
		if hostname, err = credential.TicketHostnameArg(raw); err != nil {
			return nil, err
		}
	}
	actor := req.Auth.Principal.ActorName()
	ticket, err := reposOD(ctx, h, func(tx pgx.Tx) (*py.OD, error) {
		out, err := h.Svc.Repos.CreateJoinTicket(ctx, tx, repos.RepoJoinTicketInput{
			RepoID:        req.Path["repo_id"],
			WorkerGroupID: BodyGet(req.Body, "worker_group_id"),
			Hostname:      hostname,
			Viewer:        h.Viewer(req.Auth.Principal),
			Actor:         actor,
		})
		if err != nil {
			return nil, err
		}
		return joinTicketDict(out.Ticket), nil
	})
	if err != nil {
		return nil, err
	}
	return ticket, nil
}

// list_repo_workers：本仓库可用的工位组里的工位 → {items, total}。不带主机名、租户、隔离级别。仓库要可见（read）。
func (h *Handlers) listRepoWorkers(ctx context.Context, req *Request) (any, error) {
	var workers []*py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		workers, err = h.Svc.Repos.ListWorkers(ctx, tx, req.Path["repo_id"], h.Viewer(req.Auth.Principal))
		return err
	})
	if err != nil {
		return nil, err
	}
	items := make([]any, len(workers))
	for i := range workers {
		items[i] = workers[i]
	}
	return py.NewOD("items", items, "total", len(items)), nil
}

// get_repo_setup：接入进度要用的几项事实 → {repo_id, webhook_base_url, has_webhook_key, workflow_count, has_online_worker,
// run_count, worker_groups, isolation: {required, online_workers, capable_workers}}。仓库要可见（read）。
// isolation 是仓库的最低隔离级别与在线工位对不对得上的汇总（只有个数，不带任何一台工位的隔离级别）：
// 在线工位有、够得上这个级别的没有时，构建会一直排队，门户据此说明原因与改法。
func (h *Handlers) getRepoSetup(ctx context.Context, req *Request) (any, error) {
	return reposOD(ctx, h, func(tx pgx.Tx) (*py.OD, error) {
		return h.Svc.Repos.Setup(ctx, tx, req.Path["repo_id"], h.Viewer(req.Auth.Principal))
	})
}

// joinTicketDict：登记票据的应答（与管理员那条 POST /v1/runners/join-tickets 同一个形状；明文只在这里出现一次）。
func joinTicketDict(ticket *credential.JoinTicket) *py.OD {
	var groupID any
	if ticket.WorkerGroupID != nil {
		groupID = *ticket.WorkerGroupID
	}
	return py.NewOD(
		"ticket_id", ticket.TicketID,
		"tenant_id", ticket.TenantID,
		"secret", ticket.Secret,
		"max_uses", ticket.MaxUses,
		"expires_at", *scheduler.ISO(&ticket.ExpiresAt),
		"worker_group_id", groupID,
	)
}

// ─────────────────────────────────────────────────────────────
// 匿名只读
// ─────────────────────────────────────────────────────────────

// list_public_repos：对外展示的仓库目录 → {items: [{repo_id, provider, full_name, last_run_status, last_run_conclusion,
// last_run_created_at, run_count}], total}。按仓库名升序；limit 缺省 50、至多 200。
func (h *Handlers) listPublicRepos(ctx context.Context, req *Request) (any, error) {
	limit, offset := QInt(req, "limit"), QInt(req, "offset")
	var (
		list  []*repos.PublicRepo
		total int64
	)
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		list, total, err = h.Svc.Repos.ListPublicRepos(ctx, tx, limit, offset)
		return err
	})
	if err != nil {
		return nil, err
	}
	items := make([]any, len(list))
	for i := range list {
		items[i] = list[i].Dict()
	}
	return py.NewOD("items", items, "total", total), nil
}

// list_public_repo_runs：某个对外展示的仓库的构建列表 → {items, total, limit, offset}，形状同 GET /v1/runs。
// 筛选参数同它（repo_id 由路径定，不能按 actor 筛）。仓库不对外展示（或不存在）→ 404，文案与登录用户看不到时相同。
// 构建记录经功能包登记的读取入口来读（RunReader）；没有功能包提供时列表是空的。
func (h *Handlers) listPublicRepoRuns(ctx context.Context, req *Request) (any, error) {
	repoID := req.Path["repo_id"]
	status, conclusion := QStr(req, "status"), QStr(req, "conclusion")
	workflowPath, branch := QStr(req, "workflow_path"), QStr(req, "branch")
	limit, offset := QInt(req, "limit"), QInt(req, "offset")
	var (
		list  []*py.OD
		total int64
	)
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		if err := requirePublicRepo(ctx, tx, repoID); err != nil {
			return err
		}
		reader := h.runReader()
		if reader == nil {
			return nil
		}
		// 不按人过滤：可见范围已经由上面那一步限定在这个仓库里
		var err error
		list, total, err = reader.RepoRuns(ctx, tx, RunListInput{
			RepoID: repoID, Status: status, Conclusion: conclusion, WorkflowPath: workflowPath, Branch: branch,
			Limit: limit, Offset: offset,
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	items := make([]any, len(list))
	for i := range list {
		items[i] = list[i]
	}
	return py.NewOD("items", items, "total", total, "limit", int64(limit), "offset", int64(offset)), nil
}

// get_public_run：一次构建的详情 → 形状同 GET /v1/runs/{run_id}（attempt 查询参数也相同），作业清单在详情的 jobs 里
// 一起返回——匿名不单独开作业列表的接口（门户按这个形状取数）；与登录后的那份只差一处：作业清单里每一项不带
// 作业的输出（publicRunDetail）。构建不在对外展示的仓库里（或不存在）→ 404，文案与登录用户看不到时相同。
// 构建记录经功能包登记的读取入口来读（RunReader）；没有功能包提供时同样是 404。
func (h *Handlers) getPublicRun(ctx context.Context, req *Request) (any, error) {
	var run *py.OD
	err := h.publicRunTx(ctx, req, func(tx pgx.Tx) error {
		reader := h.runReader()
		if reader == nil {
			return domain.NotFound("run not found: " + req.Path["run_id"])
		}
		var err error
		run, err = reader.Run(ctx, tx, req.Path["run_id"], qAttemptOf(req))
		return err
	})
	if err != nil {
		return nil, err
	}
	return publicRunDetail(run), nil
}

// publicRunDetail：匿名的构建详情——登录后那份原样带回，只把 jobs 里每一项的 outputs 去掉。作业输出是工作流自己算出来
// 的值（可能由密钥推出来，遮盖只做在日志上），GitHub 对未登录的访客也不给这一项；访客看构建过程看日志就够了。
// 其余的键与顺序不变；jobs 里的项不是字典时原样留着（现在的实现里每一项都是字典，这里只是不替它假设）。
func publicRunDetail(run *py.OD) *py.OD {
	jobs, _ := run.Get("jobs")
	list, ok := jobs.([]any)
	if !ok {
		return run
	}
	out := make([]any, len(list))
	for i, job := range list {
		if d, isDict := job.(*py.OD); isDict {
			out[i] = withoutKeys(d, "outputs")
			continue
		}
		out[i] = job
	}
	return run.Set("jobs", out)
}

// withoutKeys：复制一个有序字典，去掉 drop 里的几项（其余的键、值的顺序不变）。
func withoutKeys(d *py.OD, drop ...string) *py.OD {
	out := py.NewOD()
	for _, key := range d.Keys {
		if !slices.Contains(drop, key) {
			out.Set(key, d.Vals[key])
		}
	}
	return out
}

// get_public_job_log：某个作业的日志，分段取的规矩同登录后的那条（GET /v1/runs/{run_id}/jobs/{job_id}/log），只是上限
// 更小：limit / tail 至多 PublicLogMaxLines 行，不带分段参数时返回最后 PublicLogDefaultLines 行、至多 PublicLogDefaultBytes
// 字节。成功不是信封（application/x-ndjson，分段信息在响应头里）。
func (h *Handlers) getPublicJobLog(ctx context.Context, req *Request) (any, error) {
	var taskID string
	err := h.Session(ctx, func(tx pgx.Tx) error {
		if err := h.Svc.Repos.RequirePublicRun(ctx, tx, req.Path["run_id"]); err != nil {
			return err
		}
		// 查日志所属的任务时不按人过滤（nil）：可见范围已经由上面那一步限定
		var err error
		taskID, err = h.JobLogTask(ctx, tx, req.Path["run_id"], req.Path["job_id"], nil)
		return err
	})
	if err != nil {
		return nil, err
	}
	return h.JobLogResponse(ctx, req, taskID, PublicLogDefaultLines, PublicLogDefaultBytes)
}

// requirePublicRepo：这个仓库此刻是不是对外展示；不是（或不存在）→ 404，文案与登录用户看不到这个仓库时一字不差。
func requirePublicRepo(ctx context.Context, tx pgx.Tx, repoID string) error {
	rid, err := control.ParseUUID(repoID)
	if err != nil {
		return domain.NotFound("repository not found: " + repoID)
	}
	ok, err := repos.PubliclyVisible(ctx, tx, rid)
	if err != nil {
		return err
	}
	if !ok {
		return domain.NotFound("repository not found: " + repoID)
	}
	return nil
}

// publicRunTx：匿名读一次构建的详情与作业两条接口共用：同一个事务里先确认这次构建在对外展示的仓库里，再调服务函数。
// 构建不在（或不存在）→ 404，文案与登录用户看不到时相同。
func (h *Handlers) publicRunTx(ctx context.Context, req *Request, fn func(tx pgx.Tx) error) error {
	return h.Tx(ctx, func(tx pgx.Tx) error {
		if err := h.Svc.Repos.RequirePublicRun(ctx, tx, req.Path["run_id"]); err != nil {
			return err
		}
		return fn(tx)
	})
}

// ─────────────────────────────────────────────────────────────
// 共用的几步
// ─────────────────────────────────────────────────────────────

// reposOD：开一个事务，在里面调一个带回一份应答字典的函数（成员、对外展示、接入进度的各条接口共用）。
func reposOD(ctx context.Context, h *Handlers, fn func(tx pgx.Tx) (*py.OD, error)) (*py.OD, error) {
	var out *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		out, err = fn(tx)
		return err
	})
	return out, err
}

// repoAsker：问接入层「这个仓库在托管平台上是不是公开的」的那一步——handlers 上的测试口子优先，没有就是服务上接好的
// 那一个（Services.SourceAsker，由装配层交给 CI 的实现）。没接线（不连库的单测、没配出站客户端）时是 nil，调用方据此跳过识别。
func (h *Handlers) repoAsker() repos.SourceDirectAsker {
	if h.repoAsk != nil {
		return h.repoAsk
	}
	if h.Svc == nil {
		return nil
	}
	return h.Svc.SourceAsker
}

// ─────────────────────────────────────────────────────────────
// 鉴权被拒的审计（ADR-008 D8）
// ─────────────────────────────────────────────────────────────

// withAuthzAudit：给一条路由的处理器包一层。服务层因为「不是成员」（404）或「角色不够」（403）拒绝请求时，在返回的
// 错误上留了标记（domain.Error.AuthzDenied）；这里在处理器返回之后另开一个事务记一条 authz_denied 审计——被拒的请求
// 自己那个事务已经回滚，记在里面的审计行留不下来。
//
// 只记已登录的用户（门户用户）被拒：匿名只读接口、工位、服务令牌，以及在身份依赖那一层就被挡回的请求（401 / 403
// forbidden，没有进到处理器）都不记。记审计本身失败只写日志，不改变应答。
//
// route 是这条路由的路径模板（审计里记「哪条路由」用）。内核自己的路由按端点名从路由表取（routePath）；功能包登记的
// 路由由装配把它们登记的路径交进来（NewHandlers）。
func (h *Handlers) withAuthzAudit(route string, inner Handler) Handler {
	return func(ctx context.Context, req *Request) (any, error) {
		data, err := inner(ctx, req)
		if err == nil {
			return data, nil
		}
		de, ok := domain.AsError(err)
		if !ok || de.AuthzDenied == nil {
			return data, err
		}
		user, ok := req.Auth.Principal.(*User)
		if !ok {
			return data, err
		}
		h.recordAuthzDenied(ctx, req, route, user, de.AuthzDenied, de.Status)
		return data, err
	}
}

// recordAuthzDenied：记一条 authz_denied：谁（actor）、哪条路由（路径模板 route 与方法）、为什么（不是成员 / 角色不够，
// 涉及的仓库与需要的那项权限）。尽力而为：没有连库（不连库的单测）时什么都不做；写失败只写日志。
func (h *Handlers) recordAuthzDenied(ctx context.Context, req *Request, route string, user *User, why *domain.AuthzDenial, status int) {
	if h.Svc == nil || h.Svc.Pool == nil {
		return
	}
	method := req.HTTP.Method
	payload := py.NewOD("route", route, "method", method, "reason", why.Reason, "status", status)
	if why.RepoID != "" {
		payload.Set("repo_id", why.RepoID)
	}
	if why.RequiredPermission != "" {
		payload.Set("required_permission", why.RequiredPermission)
	}
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		_, err := audit.RecordSystem(ctx, tx, audit.Entry{Type: audit.AuthzDenied, Actor: user.Username, Payload: payload})
		return err
	})
	if err != nil && ctx.Err() == nil {
		slog.Warn("记不下鉴权被拒的审计", "route", route, "reason", why.Reason, "err", err)
	}
}

// qAttemptOf：查询参数 attempt（看第几次尝试）→ 服务层的指针参数；不给是 nil（最新一次尝试）。
func qAttemptOf(req *Request) *int64 {
	v := req.Query["attempt"]
	if v == nil {
		return nil
	}
	n, err := py.Int(v)
	if err != nil {
		panic(&py.InternalError{Kind: "RuntimeError", Msg: "查询参数 attempt 不是整数"})
	}
	return &n
}
