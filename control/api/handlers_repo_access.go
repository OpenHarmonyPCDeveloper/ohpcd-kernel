package api

// 仓库接入 API：申请 / 审批 / 仓库状态与设置 / 每仓 webhook 密钥，共 15 条路由。
//
// 三类调用方：登录用户（门户 JWT）申请接入、看自己的申请与仓库、给自己仓库生成 / 吊销密钥、续期；管理员审批、
// 看全部、改每仓最低隔离级别、停用 / 恢复；服务令牌只有接入层的「按密钥编号取验签密钥」一条（不进 OpenAPI）。
//
// 生成密钥的响应里有密钥明文，且只在这一次响应里出现——控制面不保存明文。接入地址前缀
// （OHPCD_CONTROL_WEBHOOK_BASE_URL）没配置时 url 为 null，界面据此显示「未配置」。
//
// 每个端点是一个会话 + 一次服务调用：请求体里的值原样传给服务函数（校验在服务里做），
// 返回的字典由 handle() 装进成功信封。

import (
	"context"
	"log/slog"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/repos"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/worker_groups"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// viewer：可见范围——换算只在 auth.ViewerOf 定义一份，run、任务、仓库的读接口
// 与这里共用同一条约定。
func (h *Handlers) Viewer(principal Principal) *string {
	auth := Auth{Settings: h.Svc.Settings}
	return auth.ViewerOf(principal)
}

// ─────────────────────────────────────────────────────────────
// 接入申请
// ─────────────────────────────────────────────────────────────

// create_access_request：申请接入一个仓库。同一仓库已有待审申请时返回那一条（created=false）。
func (h *Handlers) createAccessRequest(ctx context.Context, req *Request) (any, error) {
	user := userOf(req)
	var item *py.OD
	var created bool
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		item, created, err = h.Svc.Repos.CreateRequest(ctx, tx, repos.CreateRequestInput{
			Provider:    BodyGet(req.Body, "provider"),
			FullName:    BodyGet(req.Body, "full_name"),
			Purpose:     BodyGet(req.Body, "purpose"),
			TermDays:    BodyGet(req.Body, "term_days"),
			RequestedBy: user.Username,
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	// {**item, "created": created}：另起一个字典，键序是 item 的键在前、created 在后
	out := py.NewOD()
	for _, key := range item.Keys {
		out.Set(key, item.Vals[key])
	}
	out.Set("created", created)
	return out, nil
}

// list_access_requests：我的申请（管理员看全部），新的在前。
func (h *Handlers) listAccessRequests(ctx context.Context, req *Request) (any, error) {
	limit, offset := QInt(req, "limit"), QInt(req, "offset")
	viewer := h.Viewer(req.Auth.Principal)
	status := QAny(req, "status")
	var (
		items []*py.OD
		total int64
	)
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		items, total, err = h.Svc.Repos.ListRequests(ctx, tx, repos.ListRequestsInput{
			Viewer: viewer, Status: status, Limit: limit, Offset: offset,
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return py.NewOD("items", NonNil(items), "total", total, "limit", int64(limit), "offset", int64(offset)), nil
}

// get_access_request：单条申请；不是自己的按 404 回答。
func (h *Handlers) getAccessRequest(ctx context.Context, req *Request) (any, error) {
	viewer := h.Viewer(req.Auth.Principal)
	var item *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		item, err = h.Svc.Repos.GetRequest(ctx, tx, req.Path["request_id"], viewer)
		return err
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}

// cancel_access_request：撤回自己的待审申请。
func (h *Handlers) cancelAccessRequest(ctx context.Context, req *Request) (any, error) {
	user := userOf(req)
	var item *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		item, err = h.Svc.Repos.CancelRequest(ctx, tx, req.Path["request_id"], user.Username)
		return err
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}

// decide_access_request：审批接入申请（管理员）：approve=true 打开接入并给出仓库行，false 驳回。
//
// 批准接入时顺带识别一次这个仓库在托管平台上是公开还是私有（ADR-008 D5）：平台上是公开的，从这一刻起对外展示。
// 识别要问接入层，是出站调用——放在事务之外，分三步：
//  1. 一个短事务：与 DecideRequest 相同的入参校验（422）、「申请不存在」（404）、「申请已处理」（409），带回仓库名与平台；
//  2. 事务之外：问接入层。问不到不算错——批准照常进行，平台上是不是公开记成「不知道」、不对外展示，等刷新循环再问；
//  3. 审批的事务：DecideRequest（登记仓库、把申请人记成负责人），批准成功后把识别结果记到仓库行上（NoteApproval）。
//
// 两步之间申请被别人处理了：第 3 步的 DecideRequest 照常回 409。驳回不识别。
func (h *Handlers) decideAccessRequest(ctx context.Context, req *Request) (any, error) {
	admin := userOf(req)
	in := repos.DecideRequestInput{
		Approve: BodyGet(req.Body, "approve"),
		Note:    BodyGet(req.Body, "note"),
		Actor:   admin.ActorName(),
	}
	approve, isBool := in.Approve.(bool)
	var answer *repos.SourceDirectAnswer
	if isBool && approve {
		var provider, fullName string
		err := h.Tx(ctx, func(tx pgx.Tx) error {
			var err error
			provider, fullName, err = h.Svc.Repos.PeekRequest(ctx, tx, req.Path["request_id"], in)
			return err
		})
		if err != nil {
			return nil, err
		}
		if asker := h.repoAsker(); asker != nil {
			if asked, err := asker.RepoSourceDirect(ctx, fullName, provider); err == nil {
				answer = asked
			} else {
				// 只记错误的码：不把出站错误的原文（可能带着接入层地址）写进日志
				code := "unknown"
				if de, ok := domain.AsError(err); ok {
					code = de.Code
				}
				slog.Warn("批准接入时没有识别出仓库在托管平台上是不是公开的，稍后由刷新循环再问",
					"provider", provider, "repo", fullName, "code", code)
			}
		}
	}
	var item *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		if item, err = h.Svc.Repos.DecideRequest(ctx, tx, req.Path["request_id"], in); err != nil {
			return err
		}
		if !isBool || !approve {
			return nil
		}
		// 批准了：把识别结果记下（没问到也记——平台上是不是公开记成「不知道」、不对外展示）
		repoID, _ := item.Get("repo_id")
		return h.Svc.Repos.NoteApproval(ctx, tx, py.Str(repoID), answer, in.Actor)
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}

// ─────────────────────────────────────────────────────────────
// 仓库接入状态与设置
// ─────────────────────────────────────────────────────────────

// list_repo_access：已接入的仓库：用户看自己申请的，管理员 / 服务令牌看全部。state = active | suspended | expired。
func (h *Handlers) listRepoAccess(ctx context.Context, req *Request) (any, error) {
	limit, offset := QInt(req, "limit"), QInt(req, "offset")
	viewer := h.Viewer(req.Auth.Principal)
	state := QAny(req, "state")
	var (
		items []*py.OD
		total int64
	)
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		items, total, err = h.Svc.Repos.ListRepos(ctx, tx, repos.ListReposInput{
			Viewer: viewer, State: state, Q: QStr(req, "q"), Limit: limit, Offset: offset,
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return py.NewOD("items", NonNil(items), "total", total, "limit", int64(limit), "offset", int64(offset)), nil
}

// get_repo_access：单个仓库的接入状态。末尾带 worker_groups：这个仓库的工作流里 runs-on.group 可以写哪些
// 工位组。
func (h *Handlers) getRepoAccess(ctx context.Context, req *Request) (any, error) {
	viewer := h.Viewer(req.Auth.Principal)
	var item *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		if item, err = h.Svc.Repos.GetRepo(ctx, tx, req.Path["repo_id"], viewer); err != nil {
			return err
		}
		repoID, _ := item.Get("repo_id")
		var groups []*py.OD
		if groups, err = worker_groups.UsableForRepository(ctx, tx, repoID); err != nil {
			return err
		}
		item.Set("worker_groups", NonNil(groups))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}

// update_repo_access：改仓库设置（管理员）：最低隔离级别。
func (h *Handlers) updateRepoAccess(ctx context.Context, req *Request) (any, error) {
	admin := userOf(req)
	var item *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		item, err = h.Svc.Repos.UpdateSettings(ctx, tx, req.Path["repo_id"], repos.UpdateSettingsInput{
			MinIsolationLevel: BodyGet(req.Body, "min_isolation_level"),
			Actor:             admin.ActorName(),
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}

// renew_repo_access：续期（有 admin 权限的成员——负责人——或管理员）：到期时间往后推 term_days 天。
func (h *Handlers) renewRepoAccess(ctx context.Context, req *Request) (any, error) {
	principal := req.Auth.Principal
	var item *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		item, err = h.Svc.Repos.Renew(ctx, tx, req.Path["repo_id"], repos.RenewInput{
			TermDays: BodyGet(req.Body, "term_days"),
			Viewer:   h.Viewer(principal),
			Actor:    principal.ActorName(),
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}

// suspend_repo_access：停用仓库接入（管理员）：停用期间拒收该仓库的 webhook。
func (h *Handlers) suspendRepoAccess(ctx context.Context, req *Request) (any, error) {
	return h.setSuspended(ctx, req, true)
}

// resume_repo_access：恢复已停用的仓库接入（管理员）。
func (h *Handlers) resumeRepoAccess(ctx context.Context, req *Request) (any, error) {
	return h.setSuspended(ctx, req, false)
}

func (h *Handlers) setSuspended(ctx context.Context, req *Request, suspended bool) (any, error) {
	admin := userOf(req)
	var item *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		item, err = h.Svc.Repos.SetSuspended(ctx, tx, req.Path["repo_id"], repos.SetSuspendedInput{
			Suspended: suspended,
			Actor:     admin.ActorName(),
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}

// ─────────────────────────────────────────────────────────────
// 每仓 webhook 密钥
// ─────────────────────────────────────────────────────────────

// create_webhook_key：生成一把 webhook 密钥（有 secrets 权限的成员或管理员）。响应里的 secret 只出现这一次。
func (h *Handlers) createWebhookKey(ctx context.Context, req *Request) (any, error) {
	principal := req.Auth.Principal
	var item *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		item, err = h.Svc.Repos.CreateWebhookKey(ctx, tx, req.Path["repo_id"], BodyGet(req.Body, "label"),
			h.Viewer(principal), principal.ActorName())
		return err
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}

// list_webhook_keys：某仓库的全部密钥（含已吊销），只有元数据。
func (h *Handlers) listWebhookKeys(ctx context.Context, req *Request) (any, error) {
	viewer := h.Viewer(req.Auth.Principal)
	var items []*py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		items, err = h.Svc.Repos.ListWebhookKeys(ctx, tx, req.Path["repo_id"], viewer)
		return err
	})
	if err != nil {
		return nil, err
	}
	return py.NewOD("items", NonNil(items)), nil
}

// revoke_webhook_key：吊销一把密钥（有 secrets 权限的成员或管理员）。不可恢复。
func (h *Handlers) revokeWebhookKey(ctx context.Context, req *Request) (any, error) {
	principal := req.Auth.Principal
	var item *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		item, err = h.Svc.Repos.RevokeWebhookKey(ctx, tx, req.Path["repo_id"], req.Path["key_id"],
			h.Viewer(principal), principal.ActorName())
		return err
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}

// webhook_key_for_ingress：接入层按密钥编号取验签密钥（服务令牌）。密钥不存在 / 已吊销 → data 为 null（200，不是 404）。
func (h *Handlers) webhookKeyForIngress(ctx context.Context, req *Request) (any, error) {
	var item *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		item, err = h.Svc.Repos.WebhookKeyForIngress(ctx, tx, req.Path["key_id"])
		return err
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}

// ─────────────────────────────────────────────────────────────
// 每仓仓库密钥（Actions 的 secrets 上下文）
// 密钥的值写入后读不回：这三个接口只返回名字、更新时间、更新人。工作流里用 `${{ secrets.<名字> }}` 取值；
// 调度时控制面把作业引用到的密钥列进任务的授权范围（见 runs 包的 schedule）。
// ─────────────────────────────────────────────────────────────

// list_repo_secrets：某仓库的全部仓库密钥（有 secrets 权限的成员或管理员），只有元数据；其他人 404。
func (h *Handlers) listRepoSecrets(ctx context.Context, req *Request) (any, error) {
	viewer := h.Viewer(req.Auth.Principal)
	var items []*py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		items, err = h.Svc.Repos.ListRepoSecrets(ctx, tx, req.Path["repo_id"], viewer)
		return err
	})
	if err != nil {
		return nil, err
	}
	return py.NewOD("items", NonNil(items)), nil
}

// put_repo_secret：新建或替换一个仓库密钥（有 secrets 权限的成员或管理员），同名即替换。值原样交给服务函数，
// 大小（UTF-8 编码后的字节数）与名字的规则都在那里核。
func (h *Handlers) putRepoSecret(ctx context.Context, req *Request) (any, error) {
	principal := req.Auth.Principal
	var item *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		item, err = h.Svc.Repos.PutRepoSecret(ctx, tx, req.Path["repo_id"], req.Path["name"],
			BodyGet(req.Body, "value"), h.Viewer(principal), principal.ActorName())
		return err
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}

// delete_repo_secret：删除一个仓库密钥（有 secrets 权限的成员或管理员）。幂等：删一个不存在的名字也是成功。
func (h *Handlers) deleteRepoSecret(ctx context.Context, req *Request) (any, error) {
	principal := req.Auth.Principal
	var item *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		item, err = h.Svc.Repos.DeleteRepoSecret(ctx, tx, req.Path["repo_id"], req.Path["name"],
			h.Viewer(principal), principal.ActorName())
		return err
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}

// ─────────────────────────────────────────────────────────────
// 每仓仓库变量（Actions 的 vars 上下文的仓库一级）
// 变量是配置、不保密：值原样读写。工作流里用 `${{ vars.<名字> }}` 取值；调度时控制面把仓库变量与
// 作业引用的环境的变量写进任务载荷（见 runs 包的 schedule），同名的环境变量优先。
// ─────────────────────────────────────────────────────────────

// list_repo_variables：某仓库的全部变量，带值。有 secrets 权限的成员或管理员；其他人 404。
func (h *Handlers) listRepoVariables(ctx context.Context, req *Request) (any, error) {
	viewer := h.Viewer(req.Auth.Principal)
	var items []*py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		items, err = h.Svc.Repos.ListRepoVariables(ctx, tx, req.Path["repo_id"], viewer)
		return err
	})
	if err != nil {
		return nil, err
	}
	return py.NewOD("items", NonNil(items)), nil
}

// put_repo_variable：新建或替换一个仓库变量（有 secrets 权限的成员或管理员），同名即替换。名字的规则与值的大小
// （UTF-8 编码后的字节数）在服务函数里核。
func (h *Handlers) putRepoVariable(ctx context.Context, req *Request) (any, error) {
	principal := req.Auth.Principal
	var item *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		item, err = h.Svc.Repos.PutRepoVariable(ctx, tx, req.Path["repo_id"], req.Path["name"],
			BodyGet(req.Body, "value"), h.Viewer(principal), principal.ActorName())
		return err
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}

// delete_repo_variable：删除一个仓库变量（有 secrets 权限的成员或管理员）。幂等：删一个不存在的名字也是成功。
func (h *Handlers) deleteRepoVariable(ctx context.Context, req *Request) (any, error) {
	principal := req.Auth.Principal
	var item *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		item, err = h.Svc.Repos.DeleteRepoVariable(ctx, tx, req.Path["repo_id"], req.Path["name"],
			h.Viewer(principal), principal.ActorName())
		return err
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}
