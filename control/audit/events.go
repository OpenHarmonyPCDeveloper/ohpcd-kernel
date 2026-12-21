// Package audit 是审计链的写入与校验：按任务 / 工位 / 系统 / run
// 分链的 SHA-256 哈希链 + 周期 Merkle 锚。
//
// 链：每条链一个 chain_id，事件按 seq 递增；每条 entry_hash 覆盖「前一条的 entry_hash + 本条内容」。于是：
//   - 改任何一条的内容（payload / actor / event_type / 时间）→ 这一条重算对不上；
//   - 改任何一条的 entry_hash、删一条 → 后面的 prev_hash 串不上或 seq 断档。
//
// 锚：周期性把所有链的当前链尾做成 Merkle 树，根写进 anchor_hash，锚与锚再串成链。
// 整条链被「自洽地重写」（每条都重算、链头也改）时 VerifyChain 仍会通过——这正是锚的用处：
// 只要 anchor_hash 发布在数据库之外，重写后的链尾就对不上历史锚。
//
// 叶子包：只依赖 domain 与数据库驱动，不 import 任何业务模块。事务边界由调用方负责——这里只执行语句，
// 不 commit（函数收 pgx.Tx）。同一事务里写多条链时保持固定顺序（如先 task 后 system），避免两个事务交叉加锁。
//
// payload 的硬边界（CanonicalPayload）：必须是键为字符串的 JSON 对象；敏感键规范化后精确匹配即拒；
// 浮点数必须有限、非 -0.0、绝对值 < 1e16——最后这条不是挑剔：PostgreSQL JSONB 把 1e16 存成整数、把 -0.0
// 存成 0.0，读回来再算摘要就和写入时不一样，链会无故断裂。写入前拒绝，好过事后查不出原因。
//
// 哈希原语（规范 JSON、entry_hash、anchor_hash、整链 / 叶子的纯校验）在 domain 包里，这里不重复实现。
//
// 事件名：这里只有内核自己的（下面的常量）。功能包的事件名由功能包登记（RegisterEventTypes，设计文档
// docs/server-split.md 第 6.1、6.5 节）；审计链的校验、锚定、列表不区分事件名是谁登记的。
package audit

import (
	"errors"
	"fmt"
	"regexp"
	"sync"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// 事件名常量——内核的各模块与审计之间的契约。
//
// Record 只接受登记过的名字（内核自己的，或功能包登记的）：事件名拼错在写入时就被拒（422），而不是悄悄入链、
// 等到查轨迹时才发现对不上。常量的值就是入链的 event_type 字符串，可直接与字符串比较。
const (
	// 任务生命周期
	TaskCreated        = "task.created"
	TaskClaimed        = "task.claimed"
	TaskStarted        = "task.started"
	TaskProgress       = "task.progress"
	TaskCheckpoint     = "task.checkpoint"
	TaskResultReported = "task.result_reported"
	TaskCompleted      = "task.completed"
	TaskFailed         = "task.failed"
	TaskRequeued       = "task.requeued"
	TaskLeaseExpired   = "task.lease_expired"
	TaskDeadLetter     = "task.dead_letter"
	TaskCancelled      = "task.cancelled"
	// 任务在工位手上时取消只是请求——只在请求头一次记下时写这一条
	TaskCancelRequested = "task.cancel_requested"
	TaskWaitingHuman    = "task.waiting_human"
	TaskApproved        = "task.approved"
	TaskRejected        = "task.rejected"

	// 工位
	WorkerRegistered   = "worker.registered"
	WorkerTokenRenewed = "worker.token_renewed"
	WorkerRevoked      = "worker.revoked"
	// 工位组：建 / 改 / 删 / 换授权的仓库；moved 记在工位自己的链上（载荷带原组、新组与新组名字）
	WorkerGroupCreated             = "worker_group.created"
	WorkerGroupUpdated             = "worker_group.updated"
	WorkerGroupDeleted             = "worker_group.deleted"
	WorkerGroupRepositoriesUpdated = "worker_group.repositories_updated"
	WorkerGroupMoved               = "worker_group.moved"

	// 凭证（payload 只放 id / 标签，永不放令牌或明文）
	CredentialIssued        = "credential.issued"
	CredentialUsed          = "credential.used"
	CredentialRevoked       = "credential.revoked"
	CredentialRevokedWorker = "credential.revoked_worker"
	// 领凭据（IssueForClaim）时标签在本租户不存在的跳过并记这一条，所以事件名必须登记，否则写入时会被拒
	CredentialMissing = "credential.missing"
	CredentialStored  = "credential.stored"
	TicketCreated     = "ticket.created"

	// 人工审批与注入筛查
	ApprovalRequested = "approval.requested"
	ApprovalGranted   = "approval.granted"
	ApprovalRejected  = "approval.rejected"
	InjectionBlocked  = "injection.blocked"

	// 独立验收
	VerificationPassed = "verification.passed"
	VerificationFailed = "verification.failed"

	// 仓库登记（内核的仓库包；run 的事件随 CI 功能包登记）
	RepositoryRegistered        = "repository.registered"
	RepositoryAccessRequested   = "repository.access_requested"
	RepositoryAccessGranted     = "repository.access_granted"
	RepositoryAccessRejected    = "repository.access_rejected"
	RepositoryAccessCancelled   = "repository.access_cancelled"
	RepositorySettingsUpdated   = "repository.settings_updated"
	RepositoryRenewed           = "repository.renewed"
	RepositorySuspended         = "repository.suspended"
	RepositoryResumed           = "repository.resumed"
	RepositoryWebhookKeyCreated = "repository.webhook_key_created"
	RepositoryWebhookKeyRevoked = "repository.webhook_key_revoked"
	// 仓库密钥——payload 只有 repo_id / name（库里的写法，大写），stored 另带 created；值不入链
	RepositorySecretStored  = "repository.secret_stored"
	RepositorySecretDeleted = "repository.secret_deleted"
	// 仓库变量（Actions 的 vars 上下文的仓库一级；payload 只放仓库编号、名字与是不是新建，不放值）
	RepositoryVariableStored  = "repository.variable_stored"
	RepositoryVariableDeleted = "repository.variable_deleted"
	// 工作流停用 / 启用（Actions 的 Disable workflow；payload 带仓库编号、工作流路径与之前的状态）
	WorkflowDisabled = "workflow.disabled"
	WorkflowEnabled  = "workflow.enabled"

	// 审计锚本身
	AnchorCreated = "anchor.created"

	// 按任务的短期凭据（Runner 协议 1.3）。载荷只放标识、时间与原因，永不放凭据：
	// 签发与吊销记在任务链上（任务编号、工位编号、栅栏代数、签发编号 jti、时间、原因），拒绝记在凭据里那个
	// 工位的工位链上（被拒绝的接口路径、原因、凭据里声称的任务与工位、签发编号）。
	TaskCredentialIssued   = "task_credential.issued"
	TaskCredentialRevoked  = "task_credential.revoked"
	TaskCredentialRejected = "task_credential.rejected"

	// 任务级凭据记录的清理：周期循环删掉已经用不上的 task_credentials 记录之后记在系统链上。
	// 载荷只有删了多少行、截止到哪个时间、保留期是多少天——不记任何一条凭据的标识或内容。
	TaskCredentialsPruned = "task_credentials.pruned"

	// 仓库成员、对外展示与鉴权拒绝（ADR-008）。都记在系统链上。
	//   - 成员名单的三种变更：载荷带仓库编号、成员的用户名、（改角色时）改之前之后的角色；
	//   - 对外展示的变更：载荷带仓库编号、改之前之后是否展示、平台上是不是公开的；
	//   - authz_denied：已登录的用户在某次请求里因为不是仓库的成员（404）或角色不够（403）被拒。没有登录
	//     身份的请求不记（接口被扫描的噪声，记了只会撑大审计链）。
	RepoMemberAdded       = "repo_member_added"
	RepoMemberUpdated     = "repo_member_updated"
	RepoMemberRemoved     = "repo_member_removed"
	RepoVisibilityUpdated = "repo_visibility_updated"
	AuthzDenied           = "authz_denied"

	// 仓库自己的平台访问令牌（ADR-009）。记在系统链上：写入（申请时附带、批准时转到仓库
	// 名下、之后替换）与删除各一种。载荷只有仓库或申请的编号与仓库名——令牌不进审计。
	RepoForgeTokenStored  = "repo_forge_token_stored"
	RepoForgeTokenDeleted = "repo_forge_token_deleted"

	// 补写工位的登记人。记在工位链上：平台管理员给工位补写登记人时各一条，载荷带登记人与改之前的登记人。
	WorkerRegistrantAssigned = "worker.registrant_assigned"
)

// GoOnlyEventTypes：内核的事件名里不在 Python 事件名金样里的那些——按任务的短期凭据（协议 1.3）、仓库成员与鉴权拒绝
// （ADR-008）、仓库的平台访问令牌（ADR-009）、补写工位的登记人，都是金样录制之后才有的，由 Go 版写入。回退到
// Python 版之后这些事件已经在链上，Python 版读链时把 event_type 当普通文本，不认识的名字不影响校验与列表。
// 比对金样时（golden_test.go 的 TestGoldenEventTypes），内核多出来的名字只能在这里声明过。功能包的事件名不在这里：
// 它们不在内核里，比对见装配层的测试（`control/app`）。
var GoOnlyEventTypes = map[string]bool{
	TaskCredentialIssued: true, TaskCredentialRevoked: true, TaskCredentialRejected: true,
	TaskCredentialsPruned: true,

	RepoMemberAdded: true, RepoMemberUpdated: true, RepoMemberRemoved: true,
	RepoVisibilityUpdated: true, AuthzDenied: true,

	RepoForgeTokenStored: true, RepoForgeTokenDeleted: true,

	WorkerRegistrantAssigned: true,
}

// ─────────────────────────────────────────────────────────────
// 登记表
// ─────────────────────────────────────────────────────────────

var eventNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)

type registeredEvent struct {
	owner       string
	programOnly bool
}

var (
	// registryMu：保护下面两张表。登记只在装配时做，读（每次写审计事件）远多于写。
	registryMu sync.RWMutex
	// kernelEventTypes：内核自己的事件名（上面的常量）。
	kernelEventTypes = map[string]bool{
		TaskCreated: true, TaskClaimed: true, TaskStarted: true, TaskProgress: true, TaskCheckpoint: true,
		TaskResultReported: true, TaskCompleted: true, TaskFailed: true, TaskRequeued: true,
		TaskLeaseExpired: true, TaskDeadLetter: true, TaskCancelled: true, TaskCancelRequested: true,
		TaskWaitingHuman: true, TaskApproved: true,
		TaskRejected: true,

		WorkerRegistered: true, WorkerTokenRenewed: true, WorkerRevoked: true,
		WorkerGroupCreated: true, WorkerGroupUpdated: true, WorkerGroupDeleted: true,
		WorkerGroupRepositoriesUpdated: true, WorkerGroupMoved: true,

		CredentialIssued: true, CredentialUsed: true, CredentialRevoked: true, CredentialRevokedWorker: true,
		CredentialMissing: true, CredentialStored: true, TicketCreated: true,

		ApprovalRequested: true, ApprovalGranted: true, ApprovalRejected: true, InjectionBlocked: true,

		VerificationPassed: true, VerificationFailed: true,

		RepositoryRegistered: true, RepositoryAccessRequested: true, RepositoryAccessGranted: true,
		RepositoryAccessRejected: true, RepositoryAccessCancelled: true, RepositorySettingsUpdated: true,
		RepositoryRenewed: true, RepositorySuspended: true, RepositoryResumed: true,
		RepositoryWebhookKeyCreated: true, RepositoryWebhookKeyRevoked: true,
		RepositorySecretStored: true, RepositorySecretDeleted: true,
		RepositoryVariableStored: true, RepositoryVariableDeleted: true,
		WorkflowDisabled: true, WorkflowEnabled: true,

		AnchorCreated: true,

		TaskCredentialIssued: true, TaskCredentialRevoked: true, TaskCredentialRejected: true,
		TaskCredentialsPruned: true,

		RepoMemberAdded: true, RepoMemberUpdated: true, RepoMemberRemoved: true,
		RepoVisibilityUpdated: true, AuthzDenied: true,

		RepoForgeTokenStored: true, RepoForgeTokenDeleted: true,

		WorkerRegistrantAssigned: true,
	}
	// featureEventTypes：功能包登记的事件名 → 登记它的功能包与「只供程序使用」。
	featureEventTypes = map[string]registeredEvent{}
)

// RegisterEventTypes：登记一个功能包的审计事件名。装配时由功能包的登记调用（app.register）。名字的写法不合规、
// 与内核的或别的功能包的重名，都是登记错误；同一个功能包再登记一次（内容相同）不算错。重复登记的名字以第一次为准。
func RegisterEventTypes(owner string, decls []domain.EventTypeDecl) error {
	if owner == "" {
		return errors.New("audit: 登记审计事件名时没有给功能包的名字")
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	seen := make(map[string]bool, len(decls))
	for _, d := range decls {
		if !eventNamePattern.MatchString(d.Name) {
			return fmt.Errorf("audit: 功能包 %s 登记的事件名 %q 不是合规的写法（小写字母、数字、下划线与点，以字母开头）", owner, d.Name)
		}
		if seen[d.Name] {
			return fmt.Errorf("audit: 功能包 %s 把事件名 %s 登记了两次", owner, d.Name)
		}
		seen[d.Name] = true
		if kernelEventTypes[d.Name] {
			return fmt.Errorf("audit: 功能包 %s 登记的事件名 %s 是内核自己的事件名", owner, d.Name)
		}
		if known, ok := featureEventTypes[d.Name]; ok && known.owner != owner {
			return fmt.Errorf("audit: 事件名 %s 已经由功能包 %s 登记，功能包 %s 不能再用", d.Name, known.owner, owner)
		}
	}
	for _, d := range decls {
		if _, ok := featureEventTypes[d.Name]; !ok {
			featureEventTypes[d.Name] = registeredEvent{owner: owner, programOnly: d.ProgramOnly}
		}
	}
	return nil
}

// KnownEventType：event_type 是否登记过（内核自己的，或功能包登记的）。
func KnownEventType(eventType string) bool {
	registryMu.RLock()
	defer registryMu.RUnlock()
	return kernelEventTypes[eventType] || featureEventTypes[eventType] != registeredEvent{}
}

// EventTypes：全部登记过的事件名（内核自己的与功能包登记的；测试与文档用）。给的是副本——登记表不能被调用方改掉。
func EventTypes() map[string]bool {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make(map[string]bool, len(kernelEventTypes)+len(featureEventTypes))
	for name, ok := range kernelEventTypes {
		out[name] = ok
	}
	for name := range featureEventTypes {
		out[name] = true
	}
	return out
}

// EventDeclaration：一个登记过的事件名，以及它是谁登记的、是不是只供程序使用。内核自己的事件名的 owner 是 "kernel"。
type EventDeclaration struct {
	Name        string
	Owner       string
	ProgramOnly bool
}

// EventOwner：登记了这个事件名的功能包；内核自己的事件名返回 "kernel"，没有登记返回空串。
func EventOwner(eventType string) string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	if kernelEventTypes[eventType] {
		return "kernel"
	}
	return featureEventTypes[eventType].owner
}

// EventDeclarations：内核自己的事件名与功能包登记的事件名，连同归属与「只供程序使用」（文档用）。先后不确定。
func EventDeclarations() []EventDeclaration {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]EventDeclaration, 0, len(kernelEventTypes)+len(featureEventTypes))
	for name := range kernelEventTypes {
		out = append(out, EventDeclaration{Name: name, Owner: "kernel"})
	}
	for name, r := range featureEventTypes {
		out = append(out, EventDeclaration{Name: name, Owner: r.owner, ProgramOnly: r.programOnly})
	}
	return out
}
