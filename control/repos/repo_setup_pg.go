// 负责人为自己的仓库签发一次性登记票据、成员看本仓库可用的工位、接入进度要用的几项事实（ADR-008 D7）。
//
// 票据与管理员那条（POST /v1/runners/join-tickets）是同一种票据，规矩更紧：只能用一次、十分钟内有效，登记出来的
// 工位只能进本仓库可用的工位组（不指定就用第一个可用的组）。审计不另起事件：记在已有的 ticket.created 里，
// 载荷多带仓库编号。
//
// 工位清单是脱敏的：不带主机名、租户、隔离级别——成员只需要知道「有没有能干活的工位、它们会什么」。

package repos

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/authz"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/worker_groups"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 负责人签发的登记票据的规矩（比管理员那条紧：管理员可以签多次可用、最长 30 天的）。
const (
	// RepoTicketMaxUses：只能登记一台工位。
	RepoTicketMaxUses = 1
	// RepoTicketTTL：十分钟内有效。
	RepoTicketTTL = 10 * time.Minute
)

// ─────────────────────────────────────────────────────────────
// 登记票据
// ─────────────────────────────────────────────────────────────

// RepoJoinTicketInput：create_repo_join_ticket 的关键字参数。
type RepoJoinTicketInput struct {
	RepoID        string
	WorkerGroupID any     // 可选：登记出来的工位进哪个组；不给 = 本仓库第一个可用的组
	Hostname      *string // 可选：只能用来登记这个主机名（与管理员那条同一个规矩）
	Viewer        *string
	Actor         string
}

// RepoTicket：签出来的票据与它指定的工位组。
type RepoTicket struct {
	Ticket          *credential.JoinTicket
	WorkerGroupID   string // 一定有：负责人这条不许「租户的默认组」，必须是本仓库可用的组
	WorkerGroupName string
}

// CreateJoinTicket：为这个仓库签发一张一次性登记票据（需要 admin 权限：负责人或平台管理员）。
//
// 组不指定就用本仓库第一个可用的组（默认组排在前面）；本仓库没有可用的工位组 → 409 no_usable_worker_group。
// 指定了就得是本仓库可用的组之一（否则 422）：不能借这条入口往别的组的租户里添工位。
// 仓库行锁着做完这几步，与别的成员操作串行。
func (s *Service) CreateJoinTicket(ctx context.Context, tx pgx.Tx, in RepoJoinTicketInput) (*RepoTicket, error) {
	repo, err := s.repoFor(ctx, tx, in.RepoID, in.Viewer, true, authz.PermAdmin)
	if err != nil {
		return nil, err
	}
	cred, err := s.credential()
	if err != nil {
		return nil, err
	}
	groups, err := worker_groups.UsableForRepository(ctx, tx, repo.RepoID.String())
	if err != nil {
		return nil, err
	}
	pick, err := pickWorkerGroup(groups, in.WorkerGroupID)
	if err != nil {
		return nil, err
	}
	groupID := odStr(pick, "group_id")
	actor := in.Actor
	ticket, err := cred.CreateJoinTicketFor(ctx, tx, repo.TenantID.String(), RepoTicketMaxUses, RepoTicketTTL,
		&actor, &groupID, in.Hostname, map[string]any{"repo_id": repo.RepoID.String()})
	if err != nil {
		return nil, err
	}
	return &RepoTicket{Ticket: ticket, WorkerGroupID: groupID, WorkerGroupName: odStr(pick, "name")}, nil
}

// pickWorkerGroup：在可用的组里选一个。wanted 为空 = 第一个；否则按编号找（写法不对 → 422）。
func pickWorkerGroup(groups []*py.OD, wanted any) (*py.OD, error) {
	if wanted == nil {
		if len(groups) == 0 {
			return nil, domain.Conflict("这个仓库没有可用的工位组，签不出登记票据").WithCode(CodeNoUsableWorkerGroup)
		}
		return groups[0], nil
	}
	text, ok := wanted.(string)
	if !ok || text == "" {
		return nil, domain.Validation("worker_group_id 必须是 UUID")
	}
	id, err := control.ParseUUID(text)
	if err != nil {
		return nil, domain.Validation("worker_group_id 必须是 UUID")
	}
	for _, group := range groups {
		if odStr(group, "group_id") == id.String() {
			return group, nil
		}
	}
	if len(groups) == 0 {
		return nil, domain.Conflict("这个仓库没有可用的工位组，签不出登记票据").WithCode(CodeNoUsableWorkerGroup)
	}
	return nil, domain.Validation("worker_group_id 不是这个仓库可用的工位组: " + id.String())
}

// odStr：py.OD 里某个键的字符串值（键必须存在）。
func odStr(od *py.OD, key string) string {
	v, _ := od.Get(key)
	s, _ := v.(string)
	return s
}

// ─────────────────────────────────────────────────────────────
// 本仓库可用的工位（脱敏）
// ─────────────────────────────────────────────────────────────

var repoWorkersStmt = control.MustCompile(`
    SELECT w.worker_id, w.worker_group_id, g.name, w.os::text, w.capabilities::text, w.version,
           w.last_heartbeat_at,
           w.last_heartbeat_at > now() - make_interval(secs => :alive_secs) AS online,
           w.registered_by, w.cleaning
    FROM workers w
    JOIN worker_groups g ON g.group_id = w.worker_group_id
    JOIN repositories r ON r.tenant_id = g.tenant_id
    WHERE r.repo_id = CAST(:repo_id AS uuid)
      AND (g.visibility = 'all' OR EXISTS (
          SELECT 1 FROM worker_group_repositories gr
          WHERE gr.group_id = g.group_id AND gr.repo_id = r.repo_id))
    ORDER BY g.name, w.hostname, w.worker_id`)

// RepoWorker：本仓库可用的一个工位——不带主机名、租户、隔离级别。
type RepoWorker struct {
	WorkerID        string
	WorkerGroupID   string
	WorkerGroupName *string
	Online          bool
	OS              string
	Capabilities    []any // 能力标签（jsonb 数组；不是数组时是空列表）
	Version         string
	LastHeartbeatAt *time.Time
	// RegisteredBy：登记人；没有就是 nil（没有登记人的工位）。
	// 降级任务只派给仓库负责人自己登记的工位与平台的公共机器，门户在工位页据此标出哪些工位是自己的。
	RegisteredBy *string
	// Cleaning：清理未完成（协议 1.4）：这样的工位不接任务，直到 Runner 清理完成。
	Cleaning bool
}

// Dict：{worker_id, worker_group_id, worker_group_name, online, os, capabilities, version, last_heartbeat_at,
// registered_by, cleaning}。
func (w *RepoWorker) Dict() *py.OD {
	caps := w.Capabilities
	if caps == nil {
		caps = []any{}
	}
	return py.NewOD(
		"worker_id", w.WorkerID,
		"worker_group_id", w.WorkerGroupID,
		"worker_group_name", textValue(w.WorkerGroupName),
		"online", w.Online,
		"os", w.OS,
		"capabilities", caps,
		"version", w.Version,
		"last_heartbeat_at", iso(w.LastHeartbeatAt),
		"registered_by", textValue(w.RegisteredBy),
		"cleaning", w.Cleaning,
	)
}

// ListWorkers：本仓库可用的工位组里的全部工位（需要 read 权限）。在线的判定与管理员看工位列表的同一个口径
// （最近一次心跳在 lease.WorkerDeadAfter 之内）。
func (s *Service) ListWorkers(ctx context.Context, tx pgx.Tx, repoID string, viewer *string) ([]*py.OD, error) {
	repo, err := s.repoFor(ctx, tx, repoID, viewer, false, authz.PermRead)
	if err != nil {
		return nil, err
	}
	values, err := repoWorkersStmt.Args(map[string]any{
		"repo_id": repo.RepoID, "alive_secs": lease.WorkerDeadAfter.Seconds(),
	})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, repoWorkersStmt.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*py.OD{}
	for rows.Next() {
		var (
			one       RepoWorker
			workerID  control.UUID
			groupID   control.UUID
			caps      string
			heartbeat *time.Time
		)
		if err := rows.Scan(&workerID, &groupID, &one.WorkerGroupName, &one.OS, &caps, &one.Version,
			&heartbeat, &one.Online, &one.RegisteredBy, &one.Cleaning); err != nil {
			return nil, err
		}
		one.WorkerID, one.WorkerGroupID, one.LastHeartbeatAt = workerID.String(), groupID.String(), heartbeat
		if err := json.Unmarshal([]byte(caps), &one.Capabilities); err != nil {
			one.Capabilities = nil
		}
		out = append(out, one.Dict())
	}
	return out, rows.Err()
}

// 本仓库可用的工位组里的在线工位，连同判断「能不能接一条任务」要用的几项事实（可用的工位组与在线的判定
// 同 repoWorkersStmt）。authorized：这个仓库被授权用这台工位所在的组（组对全部仓库开放时也是 true）。
var repoOnlineWorkerFactsStmt = control.MustCompile(`
    SELECT w.worker_group_id, g.visibility, w.capabilities::text, w.task_types::text, w.isolation_level,
           w.available, w.running_tasks, w.max_concurrent_tasks,
           EXISTS (SELECT 1 FROM worker_group_repositories gr
                   WHERE gr.group_id = g.group_id AND gr.repo_id = r.repo_id) AS authorized,
           w.registered_by, w.cleaning
    FROM workers w
    JOIN worker_groups g ON g.group_id = w.worker_group_id
    JOIN repositories r ON r.tenant_id = g.tenant_id
    WHERE r.repo_id = CAST(:repo_id AS uuid)
      AND (g.visibility = 'all' OR EXISTS (
          SELECT 1 FROM worker_group_repositories gr
          WHERE gr.group_id = g.group_id AND gr.repo_id = r.repo_id))
      AND w.last_heartbeat_at > now() - make_interval(secs => :alive_secs)`)

// OnlineWorkerFacts：本仓库可用的工位组里的在线工位，每台带着能不能接任务要用的几项事实（接入进度核对隔离级别、
// 运行页说明排队原因共用；判断在 domain.WorkerBlocks）。调用方先判过仓库的可见范围，这里不再判。
// 这些事实不直接给出门户——单台工位的隔离级别不出控制面（ADR-008 D7），出去的是按它们算出来的汇总。
// 登记人与清理状态也在这里读：降级任务派给谁的判断、清理未完成的工位不算有空位。
func (s *Service) OnlineWorkerFacts(ctx context.Context, tx pgx.Tx, repoID string) ([]domain.WorkerFacts, error) {
	values, err := repoOnlineWorkerFactsStmt.Args(map[string]any{
		"repo_id": repoID, "alive_secs": lease.WorkerDeadAfter.Seconds(),
	})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, repoOnlineWorkerFactsStmt.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.WorkerFacts{}
	for rows.Next() {
		var (
			one        domain.WorkerFacts
			groupID    control.UUID
			visibility string
			caps       string
			types      string
			isolation  string
			registrant *string
		)
		if err := rows.Scan(&groupID, &visibility, &caps, &types, &isolation, &one.Available, &one.Running,
			&one.MaxRunning, &one.RepoAuthorized, &registrant, &one.Cleaning); err != nil {
			return nil, err
		}
		one.WorkerGroupID, one.Isolation = groupID.String(), isolation
		one.GroupOpen = visibility == "all"
		if registrant != nil {
			one.RegisteredBy = *registrant
		}
		if err := json.Unmarshal([]byte(caps), &one.Capabilities); err != nil {
			one.Capabilities = nil
		}
		if err := json.Unmarshal([]byte(types), &one.TaskTypes); err != nil {
			one.TaskTypes = nil
		}
		// 登记人是不是平台管理员（所在组对全部仓库开放时，这台工位是平台运营的公共机器）
		one.RegisteredByAdmin = registrant != nil && s.PlatformAdmins[py.Lower(*registrant)]
		out = append(out, one)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// 登记人是不是本仓库的负责人（申请人，或者成员表里角色为 owner 的成员）：仓库的这一项事实只查一次，
	// 逐台工位在 Go 里比（结果集读完之前不能在同一事务里再发查询）
	applicant, owners, err := s.repoOwners(ctx, tx, repoID)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].OwnerRegistered = domain.RegistrantOwnsRepo(out[i].RegisteredBy, applicant, owners)
	}
	return out, nil
}

// repoOwnersStmt：仓库的申请人与成员表里角色为 owner 的成员——判断一台工位的登记人是不是仓库负责人要用。
var repoOwnersStmt = control.MustCompile(`
    SELECT r.requested_by,
           (SELECT array_agg(m.username) FROM repo_members m
            WHERE m.repo_id = r.repo_id AND m.role = 'owner') AS owners
    FROM repositories r WHERE r.repo_id = CAST(:repo_id AS uuid)`)

// repoOwners：仓库的申请人（没有就是空串）与成员表里角色为 owner 的成员（没有就是空）。
func (s *Service) repoOwners(ctx context.Context, tx pgx.Tx, repoID string) (string, []string, error) {
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return "", nil, err
	}
	values, err := repoOwnersStmt.Args(map[string]any{"repo_id": rid})
	if err != nil {
		return "", nil, err
	}
	var applicant *string
	owners := []string(nil)
	if err := tx.QueryRow(ctx, repoOwnersStmt.SQL, values...).Scan(&applicant, &owners); err != nil {
		return "", nil, err
	}
	if applicant == nil {
		return "", owners, nil
	}
	return *applicant, owners, nil
}

// ─────────────────────────────────────────────────────────────
// 接入进度
// ─────────────────────────────────────────────────────────────

var (
	repoHasWebhookKey = control.MustCompile(`
    SELECT EXISTS (SELECT 1 FROM repository_webhook_keys k
                   WHERE k.repo_id = CAST(:repo_id AS uuid) AND k.revoked_at IS NULL)`)

	// 本仓库可用的工位组里有没有在线的工位（条件与 repoWorkersStmt 相同）。
	repoOnlineWorker = control.MustCompile(`
    SELECT EXISTS (
        SELECT 1 FROM workers w
        JOIN worker_groups g ON g.group_id = w.worker_group_id
        JOIN repositories r ON r.tenant_id = g.tenant_id
        WHERE r.repo_id = CAST(:repo_id AS uuid)
          AND (g.visibility = 'all' OR EXISTS (
              SELECT 1 FROM worker_group_repositories gr
              WHERE gr.group_id = g.group_id AND gr.repo_id = r.repo_id))
          AND w.last_heartbeat_at > now() - make_interval(secs => :alive_secs))`)
)

// SetupFacts：接入进度要用的几项事实（ADR-008 D7）。
type SetupFacts struct {
	RepoID          string
	WebhookBaseURL  string   // 接入地址前缀；没配置时是空串
	HasWebhookKey   bool     // 有没有未吊销的 Webhook 密钥
	WorkflowCount   int64    // 控制面已见到的工作流个数（按工作流路径去重）
	HasOnlineWorker bool     // 本仓库可用的工位组里有没有在线的工位
	RunCount        int64    // 构建次数
	WorkerGroups    []*py.OD // 可用的工位组：{group_id, name, visibility, is_default}
	Isolation       IsolationFacts
}

// IsolationFacts：仓库的最低隔离级别与在线工位对不对得上。级别比工位高的仓库，构建会一直排队（没有工位能领），
// 门户据这几项说明原因与改法。只给汇总的个数，不给任何一台工位的隔离级别（ADR-008 D7）。
type IsolationFacts struct {
	Required       string // 仓库的最低隔离级别（strong / workspace / degraded）
	OnlineWorkers  int64  // 本仓库可用的工位组里在线的工位数
	CapableWorkers int64  // 其中隔离级别够得上的工位数
	// CanChange：调用方能不能改这个仓库的最低隔离级别——仓库负责人（有管理权限的成员）或平台管理员。
	CanChange bool
	// Lowerable：从当前级别往下降、并且仓库现在真有工位能接的 strong 以下的级别，由高到低（改到这些级别才不会
	// 一直排队）。已经在最低一级 degraded 时、或者还没有能接降级任务的工位时是空表。
	Lowerable []string
}

// Dict：{required, online_workers, capable_workers, can_change, lowerable}。
func (f *IsolationFacts) Dict() *py.OD {
	lowerable := f.Lowerable
	if lowerable == nil {
		lowerable = []string{}
	}
	levels := make([]any, len(lowerable))
	for i, lvl := range lowerable {
		levels[i] = lvl
	}
	return py.NewOD(
		"required", f.Required,
		"online_workers", f.OnlineWorkers,
		"capable_workers", f.CapableWorkers,
		"can_change", f.CanChange,
		"lowerable", levels,
	)
}

// Dict：{repo_id, webhook_base_url, has_webhook_key, workflow_count, has_online_worker, run_count, worker_groups,
// isolation: {required, online_workers, capable_workers, can_change, lowerable}}。
func (f *SetupFacts) Dict() *py.OD {
	groups := make([]any, len(f.WorkerGroups))
	for i, g := range f.WorkerGroups {
		groups[i] = g
	}
	return py.NewOD(
		"repo_id", f.RepoID,
		"webhook_base_url", f.WebhookBaseURL,
		"has_webhook_key", f.HasWebhookKey,
		"workflow_count", f.WorkflowCount,
		"has_online_worker", f.HasOnlineWorker,
		"run_count", f.RunCount,
		"worker_groups", groups,
		"isolation", f.Isolation.Dict(),
	)
}

// Setup：接入进度要用的几项事实（需要 read 权限）。
func (s *Service) Setup(ctx context.Context, tx pgx.Tx, repoID string, viewer *string) (*py.OD, error) {
	repo, err := s.repoFor(ctx, tx, repoID, viewer, false, authz.PermRead)
	if err != nil {
		return nil, err
	}
	args := map[string]any{"repo_id": repo.RepoID}
	facts := &SetupFacts{RepoID: repo.RepoID.String(), WebhookBaseURL: py.Strip(s.WebhookBaseURL)}
	// 构建次数与工作流个数由功能包登记的读取入口给出（run_facts.go）：没有功能包登记、或这个仓库一次构建都没有时是零
	built, err := s.runFactsOf(ctx, tx, repo.RepoID)
	if err != nil {
		return nil, err
	}
	facts.WorkflowCount, facts.RunCount = built.WorkflowCount, built.RunCount
	values, err := repoHasWebhookKey.Args(args)
	if err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, repoHasWebhookKey.SQL, values...).Scan(&facts.HasWebhookKey); err != nil {
		return nil, err
	}
	values, err = repoOnlineWorker.Args(map[string]any{
		"repo_id": repo.RepoID, "alive_secs": lease.WorkerDeadAfter.Seconds(),
	})
	if err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, repoOnlineWorker.SQL, values...).Scan(&facts.HasOnlineWorker); err != nil {
		return nil, err
	}
	if facts.WorkerGroups, err = worker_groups.UsableForRepository(ctx, tx, repo.RepoID.String()); err != nil {
		return nil, err
	}
	// 隔离级别：仓库的最低隔离级别，在线的工位里有没有够得上的（只看隔离这一项：能力要等具体作业才知道）
	online, err := s.OnlineWorkerFacts(ctx, tx, repo.RepoID.String())
	if err != nil {
		return nil, err
	}
	match := domain.SummarizeMatch(online, domain.TaskNeeds{Isolation: repo.MinIsolationLevel, HasRepo: true})
	facts.Isolation = IsolationFacts{
		Required:       repo.MinIsolationLevel,
		OnlineWorkers:  int64(match.Online),
		CapableWorkers: int64(match.Matched),
		// 调用方是不是负责人（或平台管理员），以及现在能降到哪几级
		CanChange: repo.member.Can(authz.PermAdmin),
		Lowerable: []string{},
	}
	if facts.Isolation.Lowerable, err = s.LowerableLevels(ctx, tx, repo.RepoID, repo.TenantID, repo.MinIsolationLevel); err != nil {
		return nil, err
	}
	return facts.Dict(), nil
}
