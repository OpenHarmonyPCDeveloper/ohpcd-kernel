package api

// 工位组 API：组本身、组能用哪些仓库、工位移组、签发注册票据，共 11 条路由。工位列表（GET /v1/workers，只有管理员能用）
// 与看板统计两条接口也在这个文件里（测试口子见 dashboardStubs）。
//
// 只有管理员能用（require_admin）：哪些工位归哪些仓库用，是平台层面的决定。规则见 worker_groups 包的说明；
// 真 PG 上的端到端在 worker_groups 包的连库测试里。

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/registry"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/repos"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/worker_groups"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// groupStore：工位组这几条接口要查库的几步（测试口子；生产与库测试都用真函数）——同 dispatchStore 的做法。
// 测试里换成记调用的桩。
type groupStore struct {
	listGroups            func(ctx context.Context, tx pgx.Tx, tenantID any) ([]*py.OD, error)
	createGroup           func(ctx context.Context, tx pgx.Tx, in worker_groups.CreateInput) (*py.OD, error)
	getGroup              func(ctx context.Context, tx pgx.Tx, groupID any) (*py.OD, error)
	updateGroup           func(ctx context.Context, tx pgx.Tx, in worker_groups.UpdateInput) (*py.OD, error)
	deleteGroup           func(ctx context.Context, tx pgx.Tx, groupID any, actor string) error
	listGroupRepositories func(ctx context.Context, tx pgx.Tx, groupID any) ([]*py.OD, error)
	setGroupRepositories  func(ctx context.Context, tx pgx.Tx, groupID any, repoIDs any, actor string) ([]*py.OD, error)
	addGroupRepository    func(ctx context.Context, tx pgx.Tx, groupID any, repoID any, actor string) ([]*py.OD, error)
	removeGroupRepository func(ctx context.Context, tx pgx.Tx, groupID any, repoID any, actor string) ([]*py.OD, error)
	// moveWorker：真的那个回工位的字典（*registry.Worker）；这里记成 any 是为了让桩可以直接回一个字典。
	moveWorker       func(ctx context.Context, tx pgx.Tx, workerID, groupID any, actor string) (any, error)
	createJoinTicket func(ctx context.Context, tx pgx.Tx, tenantID string, maxUses int, ttl time.Duration, createdBy *string, workerGroupID *string, hostname *string) (*credential.JoinTicket, error)
	// assignRegistrant：平台管理员补写工位的登记人（见 moveWorker）。真的那个写库并记审计；测试口子记调用。
	assignRegistrant func(ctx context.Context, tx pgx.Tx, workerID, registrant, actor string) error
}

// groups：连库那几步——handlers 上的测试口子优先，没有就是真服务。
func (h *Handlers) groups() *groupStore {
	if h.groupStore != nil {
		return h.groupStore
	}
	return &groupStore{
		listGroups:            worker_groups.ListGroups,
		createGroup:           worker_groups.CreateGroup,
		getGroup:              worker_groups.GetGroup,
		updateGroup:           worker_groups.UpdateGroup,
		deleteGroup:           worker_groups.DeleteGroup,
		listGroupRepositories: worker_groups.ListGroupRepositories,
		setGroupRepositories:  worker_groups.SetGroupRepositories,
		addGroupRepository:    worker_groups.AddGroupRepository,
		removeGroupRepository: worker_groups.RemoveGroupRepository,
		moveWorker: func(ctx context.Context, tx pgx.Tx, workerID, groupID any, actor string) (any, error) {
			return worker_groups.MoveWorker(ctx, tx, workerID, groupID, actor)
		},
		createJoinTicket: h.Svc.Credentials.CreateJoinTicket,
		assignRegistrant: assignWorkerRegistrant,
	}
}

// groupSession：这几条接口用的会话（同 tx；测试可以换）。
func (h *Handlers) groupSession(ctx context.Context, fn func(pgx.Tx) error) error {
	if h.groupTx != nil {
		return h.groupTx(ctx, fn)
	}
	return h.Tx(ctx, fn)
}

// dashboardStubs：工位列表（只有管理员能用）与看板统计两条接口的测试口子（nil = 真函数）。工位列表的用例与工位组的
// 用例放在一起。
type dashboardStubs struct {
	session     func(ctx context.Context, fn func(pgx.Tx) error) error
	listWorkers func(ctx context.Context, tx pgx.Tx, tenantID any, aliveWithin time.Duration) ([]registry.Worker, error)
	stats       func(ctx context.Context, tx pgx.Tx) (*scheduler.Stats, error)
	// protocolNames：查列表里每台工位登记的协议版本（见下）。测试口子在场而没接这一项时不查（没有会话可用），列表里
	// 也就没有 protocol_version 这个键。
	protocolNames func(ctx context.Context, tx pgx.Tx, items []registry.Worker) (map[string]string, error)
	// workerStates：查列表里每台工位的登记人与清理状态（见下）。同上，没接这一项时不查。
	workerStates func(ctx context.Context, tx pgx.Tx, items []registry.Worker) (map[string]registry.WorkerState, error)
}

func (h *Handlers) dashboardSession(ctx context.Context, fn func(pgx.Tx) error) error {
	if h.dashboard != nil && h.dashboard.session != nil {
		return h.dashboard.session(ctx, fn)
	}
	return h.Tx(ctx, fn)
}

func (h *Handlers) dashboardStats(ctx context.Context, tx pgx.Tx) (*scheduler.Stats, error) {
	if h.dashboard != nil && h.dashboard.stats != nil {
		return h.dashboard.stats(ctx, tx)
	}
	return h.Svc.Scheduler.Stats(ctx, tx)
}

func (h *Handlers) dashboardListWorkers(ctx context.Context, tx pgx.Tx, tenantID any, aliveWithin time.Duration) ([]registry.Worker, error) {
	if h.dashboard != nil && h.dashboard.listWorkers != nil {
		return h.dashboard.listWorkers(ctx, tx, tenantID, aliveWithin)
	}
	return h.Svc.Registry.ListWorkers(ctx, tx, tenantID, aliveWithin)
}

// dashboardProtocolNames：工位列表里每台工位讲的协议版本，按工位编号（registry.ProtocolNames；列表里的 protocol_version 是协议 1.3 的字段）。
func (h *Handlers) dashboardProtocolNames(ctx context.Context, tx pgx.Tx, items []registry.Worker) (map[string]string, error) {
	if h.dashboard != nil {
		if h.dashboard.protocolNames != nil {
			return h.dashboard.protocolNames(ctx, tx, items)
		}
		return nil, nil
	}
	ids := make([]string, 0, len(items))
	for i := range items {
		ids = append(ids, items[i].WorkerID)
	}
	return registry.ProtocolNames(ctx, tx, ids)
}

// dashboardWorkerStates：工位列表里每台工位的登记人与清理状态，按工位编号（registry.WorkerStates）。一条语句查完这一页。
func (h *Handlers) dashboardWorkerStates(ctx context.Context, tx pgx.Tx, items []registry.Worker) (map[string]registry.WorkerState, error) {
	if h.dashboard != nil {
		if h.dashboard.workerStates != nil {
			return h.dashboard.workerStates(ctx, tx, items)
		}
		return nil, nil
	}
	ids := make([]string, 0, len(items))
	for i := range items {
		ids = append(ids, items[i].WorkerID)
	}
	return registry.WorkerStates(ctx, tx, ids)
}

// tenantOrNone：_tenant——`body.tenant_id or settings.default_tenant_id`。两处都没有时是空串，由服务层按 422
// 回答（tenant_id 必须是 UUID）。
func (h *Handlers) TenantOrNone(body *py.OD) string {
	if tenant := BodyGet(body, "tenant_id"); py.Truthy(tenant) {
		return tenant.(string)
	}
	if d := h.Svc.Settings.DefaultTenantID; d != nil && *d != "" {
		return *d
	}
	return ""
}

// sourceDirectArg：请求体里的 source_direct——这个组里的工位能不能直接向托管平台取源码（Runner 协议 1.2）。
// 请求体模型里没有这个键，校验后的请求体里也就没有它：从校验之前的请求体里取（同 register 的 protocol_version）。
// 没给、或给了 null，都是 nil（建组按关、改组保持不变）；是不是布尔值由服务层校验（不是就 422）。
func sourceDirectArg(req *Request) any {
	if req.Raw == nil {
		return nil
	}
	value, _ := req.Raw.Get("source_direct")
	return value
}

// ─────────────────────────────────────────────────────────────
// 组本身
// ─────────────────────────────────────────────────────────────

// list_worker_groups：工位组列表（每个租户的默认组排在最前面），每项带组里的工位数与授权的仓库数。
// 查询串给了 tenant_id 就只列这个租户的。
func (h *Handlers) listWorkerGroups(ctx context.Context, req *Request) (any, error) {
	var items []*py.OD
	err := h.groupSession(ctx, func(tx pgx.Tx) error {
		var err error
		items, err = h.groups().listGroups(ctx, tx, QAny(req, "tenant_id"))
		return err
	})
	if err != nil {
		return nil, err
	}
	return py.NewOD("items", NonNil(items), "total", len(items)), nil
}

// create_worker_group：新建工位组 → 这个组的全部属性。同名（不分大小写）→ 409 group_exists；
// 把别的组设为默认后，原来那个默认组自动不再是默认。
func (h *Handlers) createWorkerGroup(ctx context.Context, req *Request) (any, error) {
	body := req.Body
	var item *py.OD
	err := h.groupSession(ctx, func(tx pgx.Tx) error {
		var err error
		item, err = h.groups().createGroup(ctx, tx, worker_groups.CreateInput{
			TenantID:     h.TenantOrNone(body),
			Name:         BodyGet(body, "name"),
			Description:  BodyGet(body, "description"),
			Visibility:   BodyGet(body, "visibility"),
			IsDefault:    BodyGet(body, "is_default"),
			Actor:        req.Auth.Principal.ActorName(),
			SourceDirect: sourceDirectArg(req),
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}

// get_worker_group：单个工位组，连同它授权的仓库清单。不存在 → 404。
func (h *Handlers) getWorkerGroup(ctx context.Context, req *Request) (any, error) {
	groupID := req.Path["group_id"]
	var group *py.OD
	err := h.groupSession(ctx, func(tx pgx.Tx) error {
		var err error
		if group, err = h.groups().getGroup(ctx, tx, groupID); err != nil {
			return err
		}
		var repositories []*py.OD
		if repositories, err = h.groups().listGroupRepositories(ctx, tx, groupID); err != nil {
			return err
		}
		group.Set("repositories", NonNil(repositories))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return group, nil
}

// update_worker_group：修改工位组（给了的项才改）→ 这个组的全部属性。同名 → 409 group_exists；
// 对默认组取消默认 → 422（把另一个组设为默认即可）。
func (h *Handlers) updateWorkerGroup(ctx context.Context, req *Request) (any, error) {
	body := req.Body
	var item *py.OD
	err := h.groupSession(ctx, func(tx pgx.Tx) error {
		var err error
		item, err = h.groups().updateGroup(ctx, tx, worker_groups.UpdateInput{
			GroupID:      req.Path["group_id"],
			Actor:        req.Auth.Principal.ActorName(),
			Name:         BodyGet(body, "name"),
			Description:  BodyGet(body, "description"),
			Visibility:   BodyGet(body, "visibility"),
			IsDefault:    BodyGet(body, "is_default"),
			SourceDirect: sourceDirectArg(req),
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}

// delete_worker_group：删除工位组。默认组删不掉（409 default_group）；组里还有工位也删不掉（409 group_not_empty）。
func (h *Handlers) deleteWorkerGroup(ctx context.Context, req *Request) (any, error) {
	groupID := req.Path["group_id"]
	err := h.groupSession(ctx, func(tx pgx.Tx) error {
		return h.groups().deleteGroup(ctx, tx, groupID, req.Auth.Principal.ActorName())
	})
	if err != nil {
		return nil, err
	}
	return py.NewOD("group_id", groupID, "deleted", true), nil
}

// ─────────────────────────────────────────────────────────────
// 组能用哪些仓库
// ─────────────────────────────────────────────────────────────

// list_group_repositories：授权给这个组的仓库。
func (h *Handlers) listGroupRepositories(ctx context.Context, req *Request) (any, error) {
	var items []*py.OD
	err := h.groupSession(ctx, func(tx pgx.Tx) error {
		var err error
		items, err = h.groups().listGroupRepositories(ctx, tx, req.Path["group_id"])
		return err
	})
	if err != nil {
		return nil, err
	}
	return py.NewOD("items", NonNil(items), "total", len(items)), nil
}

// set_group_repositories：整批替换这个组授权的仓库 → 替换后的清单。仓库不存在或不属于这个租户 → 422（整批不写）。
func (h *Handlers) setGroupRepositories(ctx context.Context, req *Request) (any, error) {
	var items []*py.OD
	err := h.groupSession(ctx, func(tx pgx.Tx) error {
		var err error
		items, err = h.groups().setGroupRepositories(ctx, tx, req.Path["group_id"],
			BodyGet(req.Body, "repo_ids"), req.Auth.Principal.ActorName())
		return err
	})
	if err != nil {
		return nil, err
	}
	return py.NewOD("items", NonNil(items), "total", len(items)), nil
}

// add_group_repository：把一个仓库授权给这个组 → 授权后的清单。
func (h *Handlers) addGroupRepository(ctx context.Context, req *Request) (any, error) {
	var items []*py.OD
	err := h.groupSession(ctx, func(tx pgx.Tx) error {
		var err error
		items, err = h.groups().addGroupRepository(ctx, tx, req.Path["group_id"],
			BodyGet(req.Body, "repo_id"), req.Auth.Principal.ActorName())
		return err
	})
	if err != nil {
		return nil, err
	}
	return py.NewOD("items", NonNil(items), "total", len(items)), nil
}

// remove_group_repository：收回这个组对某个仓库的授权 → 收回后的清单。
func (h *Handlers) removeGroupRepository(ctx context.Context, req *Request) (any, error) {
	var items []*py.OD
	err := h.groupSession(ctx, func(tx pgx.Tx) error {
		var err error
		items, err = h.groups().removeGroupRepository(ctx, tx, req.Path["group_id"],
			req.Path["repo_id"], req.Auth.Principal.ActorName())
		return err
	})
	if err != nil {
		return nil, err
	}
	return py.NewOD("items", NonNil(items), "total", len(items)), nil
}

// ─────────────────────────────────────────────────────────────
// 工位与组、注册票据
// ─────────────────────────────────────────────────────────────

// move_worker：把工位移到另一个工位组 → 工位的全部属性。工位、组任一不存在 → 404。
//
// 请求体里可以另带 registered_by——平台管理员给这台工位补写登记人（没有登记人的工位；也可以用来改派）。
// 请求体模型里没有这个键，从校验之前的请求体里取（同 createJoinTicket 的 hostname）：给了就得是不含空白的用户名
// （1–64 个字符），否则 422；没给时只移组。补写时 worker_group_id 必填——填它现在所在的组就不会移组（也不记移组的审计）。
// 这条路由只有平台管理员能用。
// 带了 registered_by 时应答是工位的全部属性，最后多一个 registered_by（改之后的值）。
func (h *Handlers) moveWorker(ctx context.Context, req *Request) (any, error) {
	var registrant *string
	if req.Raw != nil {
		if raw, _ := req.Raw.Get("registered_by"); raw != nil {
			name, err := repos.MemberNameArg(raw, "registered_by")
			if err != nil {
				return nil, err
			}
			registrant = &name
		}
	}
	actor := req.Auth.Principal.ActorName()
	var item any
	err := h.groupSession(ctx, func(tx pgx.Tx) error {
		var err error
		if item, err = h.groups().moveWorker(ctx, tx, req.Path["worker_id"], BodyGet(req.Body, "worker_group_id"), actor); err != nil {
			return err
		}
		if registrant == nil {
			return nil
		}
		assign := h.groups().assignRegistrant
		if assign == nil {
			return ErrWiring("补写工位登记人（groupStore.assignRegistrant）")
		}
		return assign(ctx, tx, req.Path["worker_id"], *registrant, actor)
	})
	if err != nil {
		return nil, err
	}
	if registrant == nil {
		return item, nil
	}
	out, err := workerDictOf(item)
	if err != nil {
		return nil, err
	}
	out.Set("registered_by", *registrant)
	return out, nil
}

// assignWorkerRegistrant：补写工位的登记人。改之前就是这个登记人时不写库、不记审计；否则写库，并在工位链上记一条
// worker.registrant_assigned（载荷带登记人与改之前的登记人）。用户名不分大小写地比较与使用，这里保存给的写法。
// 权限（这条路由只有平台管理员能用）由路由表保证，审计的 actor 是操作的人。
func assignWorkerRegistrant(ctx context.Context, tx pgx.Tx, workerID, registrant, actor string) error {
	before, err := registry.WorkerStateOf(ctx, tx, workerID)
	if err != nil {
		return err
	}
	if before.RegisteredBy != nil && py.Lower(*before.RegisteredBy) == py.Lower(registrant) {
		return nil
	}
	if err := registry.AssignRegistrant(ctx, tx, workerID, py.Strp(registrant)); err != nil {
		return err
	}
	var previous any
	if before.RegisteredBy != nil {
		previous = *before.RegisteredBy
	}
	_, err = audit.RecordWorker(ctx, tx, workerID, audit.Entry{
		Type: audit.WorkerRegistrantAssigned, Actor: actor,
		Payload: py.NewOD("registered_by", registrant, "previous", previous),
	})
	return err
}

// workerDictOf：move_worker 的那个结果写成应答里的字典——真处理器回的是 *registry.Worker，测试口子可能直接回一个字典。
func workerDictOf(item any) (*py.OD, error) {
	switch v := item.(type) {
	case *py.OD:
		return v, nil
	case *registry.Worker:
		return workerDict(*v)
	}
	return nil, ErrWiring("move_worker 的结果（*registry.Worker）")
}

// create_join_ticket：签发一张注册票据 → 票据与它的明文。
//
// 明文（secret）只在这一次响应里出现，库里只存它的哈希：页面要提示管理员当场复制。
// 工位拿票据登记后就进指定的工位组（不指定就是租户的默认组）。
//
// hostname：这张票据只能用来登记这个主机名；不给就是不限定。请求体模型里没有这个键，与工位登记时的 protocol_version
// 一样，从校验之前的请求体里取。给了但不是字符串 → 422，不当成没给（见 credential.TicketHostnameArg）。
func (h *Handlers) createJoinTicket(ctx context.Context, req *Request) (any, error) {
	body := req.Body
	maxUses, err := intArg(BodyGet(body, "max_uses"))
	if err != nil {
		return nil, err
	}
	ttlSeconds, err := intArg(BodyGet(body, "ttl_seconds"))
	if err != nil {
		return nil, err
	}
	actor := req.Auth.Principal.ActorName()
	var hostname *string
	if req.Raw != nil {
		if raw, _ := req.Raw.Get("hostname"); raw != nil {
			if hostname, err = credential.TicketHostnameArg(raw); err != nil {
				return nil, err
			}
		}
	}
	var ticket *credential.JoinTicket
	err = h.groupSession(ctx, func(tx pgx.Tx) error {
		var err error
		ticket, err = h.groups().createJoinTicket(ctx, tx, h.TenantOrNone(body), int(maxUses),
			time.Duration(ttlSeconds)*time.Second, &actor, TextPtr(BodyGet(body, "worker_group_id")), hostname)
		return err
	})
	if err != nil {
		return nil, err
	}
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
	), nil
}
