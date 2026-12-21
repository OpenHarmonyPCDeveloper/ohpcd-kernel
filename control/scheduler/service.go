package scheduler

// Package scheduler 是任务的入口与视图：提交、查询、取消、结果登记、
// 看板统计、验收结论落地，以及控制面的周期循环（loops.go）。
//
// 认领本身在 lease（全系统唯一写租约列的模块）；这里不碰租约列，只经 lease 推进状态。两条硬规则：
//
//	payload 必须带 type 与 acceptance：没有验收依据的任务不允许进入系统
//	隔离要求默认 strong：不可信代码的兜底（ADR-004）；只有登记为受信任来源的任务才允许降到 workspace / degraded
//
// 所有函数只执行语句、不 commit——事务边界由调用方负责（一律收 pgx.Tx）。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/authz"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/registry"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/repos"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// Service：scheduler 的服务对象。
type Service struct {
	// Now：应用时钟（看板的 generated_at）。nil → time.Now。
	Now func() time.Time

	// Repos：仓库接入服务——任务详情按仓库可见范围判定时用（repos.RequireVisible）。nil → 零值（判定只用 tx）。
	Repos *repos.Service

	// CancelApprovals：取消任务时作废它名下还没人审的审批请求（approval.cancel_for_task）。approval 包以函数注入
	// （对应 Python 里的模块 import）；Python 那一步是无条件的，所以没接线就调用 Cancel 属于接线错误——直接报错，
	// 不悄悄跳过。
	CancelApprovals func(ctx context.Context, tx pgx.Tx, taskID string) ([]string, error)

	// Credentials：凭证服务——取消与验收收尾时吊销任务名下的 grant（credential.revoke_for_task）。nil → 零值服务
	// （吊销这一步不读配置，只用它自己的时钟）。
	Credentials *credential.Service

	// deps：经手的别的模块的函数（见 serviceDeps）。零值 = 全是真函数；只有同包的单测换它。
	deps serviceDeps
}

// serviceDeps：Submit / Cancel / ApplyVerification 经手的别的模块的函数（Python 里是模块级的 import，测试可以直接换成桩）。
// 每一项 nil = 真函数。单测对着金样重放调用序与实参时换成记调用的桩（真函数各有自己的 SQL，金样只记到这一层）；
// 库测试与生产都用零值。
type serviceDeps struct {
	leaseCancel func(ctx context.Context, tx pgx.Tx, taskID, reason string) (string, error)
	// leaseComplete：验收通过时推进状态，返回任务的结局（lease.OutcomeCompleted / lease.OutcomeCancelled）。
	leaseComplete  func(ctx context.Context, tx pgx.Tx, f lease.Fenced) (string, error)
	leaseFail      func(ctx context.Context, tx pgx.Tx, in lease.Failure) (string, error)
	revokeForTask  func(ctx context.Context, tx pgx.Tx, taskID, reason string) (int, error)
	recordTask     func(ctx context.Context, tx pgx.Tx, taskID string, e audit.Entry) (*audit.Event, error)
	newUUID4       func() (control.UUID, error)
	requireVisible func(ctx context.Context, tx pgx.Tx, repoID *string, viewer *string, missing string) error
	getTask        func(ctx context.Context, tx pgx.Tx, taskID string) (*Task, error)
}

// 七个取用口：桩在就用桩，不在用真函数。

func (s *Service) requireVisible(ctx context.Context, tx pgx.Tx, repoID *string, viewer *string, missing string) error {
	if s.deps.requireVisible != nil {
		return s.deps.requireVisible(ctx, tx, repoID, viewer, missing)
	}
	return s.repos().RequireVisible(ctx, tx, repoID, viewer, missing)
}

// requireOperate：取消任务这类写操作——除了仓库可见，还要有 operate 权限（ADR-008 D2；不是成员 404，只是只读成员 403）。
// 单测换掉可见范围判定的那个口子同样管它。
func (s *Service) requireOperate(ctx context.Context, tx pgx.Tx, repoID *string, viewer *string, missing string) error {
	if s.deps.requireVisible != nil {
		return s.deps.requireVisible(ctx, tx, repoID, viewer, missing)
	}
	return s.repos().RequirePermission(ctx, tx, repoID, viewer, missing, authz.PermOperate)
}

// CheckOperate：取消任务之前判调用方（门户用户）是不是任务所属仓库里有 operate 权限的成员。viewer 为 nil（管理员 /
// 服务令牌）不查。任务不存在、任务不带仓库、仓库行不在，对普通用户都按 404 回答，与 CheckVisible 相同。
func (s *Service) CheckOperate(ctx context.Context, tx pgx.Tx, taskID string, viewer *string) error {
	return s.checkTaskPermission(ctx, tx, taskID, viewer, s.requireOperate)
}

func (s *Service) leaseCancel(ctx context.Context, tx pgx.Tx, taskID, reason string) (string, error) {
	if s.deps.leaseCancel != nil {
		return s.deps.leaseCancel(ctx, tx, taskID, reason)
	}
	return lease.Cancel(ctx, tx, taskID, reason, false)
}

func (s *Service) newUUID4() (control.UUID, error) {
	if s.deps.newUUID4 != nil {
		return s.deps.newUUID4()
	}
	return control.NewUUID4()
}

// getTask：Cancel 收尾时回读任务详情（Python 的模块级 get——单测直接把它换成桩）。
func (s *Service) getTask(ctx context.Context, tx pgx.Tx, taskID string) (*Task, error) {
	if s.deps.getTask != nil {
		return s.deps.getTask(ctx, tx, taskID)
	}
	return s.Get(ctx, tx, taskID)
}

// leaseComplete：验收通过时推进状态，返回任务的结局——完成，或任务已被请求取消时按取消终结。
func (s *Service) leaseComplete(ctx context.Context, tx pgx.Tx, f lease.Fenced) (string, error) {
	if s.deps.leaseComplete != nil {
		return s.deps.leaseComplete(ctx, tx, f)
	}
	return lease.CompleteChecked(ctx, tx, f)
}

func (s *Service) leaseFail(ctx context.Context, tx pgx.Tx, in lease.Failure) (string, error) {
	if s.deps.leaseFail != nil {
		return s.deps.leaseFail(ctx, tx, in)
	}
	return lease.FailVerification(ctx, tx, in)
}

func (s *Service) revokeForTask(ctx context.Context, tx pgx.Tx, taskID, reason string) (int, error) {
	if s.deps.revokeForTask != nil {
		return s.deps.revokeForTask(ctx, tx, taskID, reason)
	}
	return s.credentials().RevokeForTask(ctx, tx, taskID, reason)
}

func (s *Service) recordTask(ctx context.Context, tx pgx.Tx, taskID string, e audit.Entry) (*audit.Event, error) {
	if s.deps.recordTask != nil {
		return s.deps.recordTask(ctx, tx, taskID, e)
	}
	return audit.RecordTask(ctx, tx, taskID, e)
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// repos：仓库接入服务的取用口（nil → 零值服务）——可见范围判定只用到 tx。
func (s *Service) repos() *repos.Service {
	if s.Repos != nil {
		return s.Repos
	}
	return &repos.Service{}
}

// credentials：凭证服务的取用口（nil → 零值服务）。
func (s *Service) credentials() *credential.Service {
	if s.Credentials != nil {
		return s.Credentials
	}
	return &credential.Service{}
}

// ─────────────────────────────────────────────────────────────
// 纯函数：时间、入参校验
// ─────────────────────────────────────────────────────────────

// ISO：iso——时间 → ISO8601 UTC、Z 结尾（前后端契约）；nil → nil。runs 包也从这里取。
func ISO(t *time.Time) *string {
	if t == nil {
		return nil
	}
	out := isoformat(t.UTC())
	return &out
}

// isoformat：dt.astimezone(UTC).isoformat().replace("+00:00", "Z")——微秒为 0 不带小数位，否则 6 位。
func isoformat(t time.Time) string {
	if t.Nanosecond() == 0 {
		return t.Format("2006-01-02T15:04:05Z")
	}
	return t.Format("2006-01-02T15:04:05.000000Z")
}

// parseDT：_parse_dt——`datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None`。假值 → 没有这个时间；
// 字符串把 Z 换成 +00:00 再解析（CPython 3.11 起自己认 Z，这里照搬写法——报错文案里带的是换过的串）。回 py.DT
// （墙钟 + 时区偏移，与 Python 的 datetime 一一对应；不带时区的与 UTC 的同一时刻在这里分得开），要时刻的调用方自己
// 取 Instant()。解析不了是 ValueError（Python 那边没被 except，往上冒成 500）；真值却不是字符串是 AttributeError。
func parseDT(value any) (py.DT, bool, error) {
	if !truthy(value) {
		return py.DT{}, false, nil
	}
	text, ok := value.(string)
	if !ok {
		return py.DT{}, false, &py.InternalError{Kind: "AttributeError", Msg: "'" + py.TypeName(value) + "' object has no attribute 'replace'"}
	}
	replaced := strings.ReplaceAll(text, "Z", "+00:00")
	dt, ok := py.FromISO(replaced)
	if !ok {
		return py.DT{}, false, &py.ValueError{Msg: "Invalid isoformat string: " + py.ReprStr(replaced)}
	}
	return dt, true, nil
}

// asDict：Python 的 isinstance(x, dict)。JSON 解出来的对象是 *py.OD（保序）；调用方手拼的可能是 map——map 没有
// 顺序可言，按键排序后当作 dict（进 jsonb 列时 PG 自己会重排键序，存储结果一样）。
func asDict(v any) (*py.OD, bool) {
	switch x := v.(type) {
	case *py.OD:
		if x != nil {
			return x, true
		}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for key := range x {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		od := py.NewOD()
		for _, key := range keys {
			od.Set(key, x[key])
		}
		return od, true
	}
	return nil, false
}

// dictGet：dict.get(key)——不是 dict 就当没有。
func dictGet(v any, key string) any {
	if od, ok := asDict(v); ok {
		value, _ := od.Get(key)
		return value
	}
	return nil
}

// truthy：Python 的真值判断，另认 *py.OD（空的 {} 是假值——py.Truthy 不认这个类型）。
func truthy(v any) bool {
	if od, ok := v.(*py.OD); ok {
		return od != nil && len(od.Keys) > 0
	}
	return py.Truthy(v)
}

// labelsArg：_labels——None → []；否则必须是非空字符串组成的数组（逐项非空白），原样返回：不去空白、不去重，
// 空数组合法。别的类型（None 以外）与空白项一律 422。
func labelsArg(value any, field string) ([]any, error) {
	if value == nil {
		return []any{}, nil
	}
	var items []any
	switch x := value.(type) {
	case []any:
		items = x
	case []string:
		items = make([]any, len(x))
		for i, s := range x {
			items[i] = s
		}
	default:
		return nil, domain.Validation(field + " 必须是非空字符串组成的数组")
	}
	for _, item := range items {
		if text, ok := item.(string); !ok || py.Strip(text) == "" {
			return nil, domain.Validation(field + " 必须是非空字符串组成的数组")
		}
	}
	return items, nil
}

// isolationArg：`isolation_requirement or "strong"` 再 IsolationLevel(level)——假值（None / "" …）落到 strong；
// 不在三个级别里的（含非字符串）422，文案带 str(level)。
func isolationArg(value any) (string, error) {
	level := any("strong")
	if truthy(value) {
		level = value
	}
	if text, ok := level.(string); ok {
		switch text {
		case domain.IsolationStrong, domain.IsolationWorkspace, domain.IsolationDegraded:
			return text, nil
		}
	}
	return "", domain.Validation("未知的隔离级别: " + py.Str(level))
}

// lessThanOne：Python 的 `value < 1`——只对数字成立（bool 按整数算：True 是 1、False 是 0）；别的类型是 TypeError
// （Python 那边没被 except，往上冒成 500）。
func lessThanOne(value any) (bool, error) {
	switch x := value.(type) {
	case int64:
		return x < 1, nil
	case int:
		return x < 1, nil
	case float64:
		return x < 1, nil
	case bool:
		return !x, nil
	case json.Number:
		if i, err := strconv.ParseInt(x.String(), 10, 64); err == nil {
			return i < 1, nil
		}
		return py.ParseFloat(x.String()) < 1, nil
	}
	return false, &py.InternalError{Kind: "TypeError", Msg: "'<' not supported between instances of '" + py.TypeName(value) + "' and 'int'"}
}

// maxAttemptsCheck：`max_attempts < 1` → 422（submit_ex 里的那一步；int() 转换在后面拼实参时才做）。
func maxAttemptsCheck(value any) error {
	lt, err := lessThanOne(value)
	if err != nil {
		return err
	}
	if lt {
		return domain.Validation("max_attempts 必须 ≥ 1")
	}
	return nil
}

// intOrDefault：Python 签名里带缺省值的参数（`priority: int = 0` / `max_attempts: int = 3`）→ int(x)。nil 是没给，
// 取缺省；给了就照 int() 转——假值也照转（空串 / 空列表转不了，照 Python 报错，不是悄悄落回缺省）。
func intOrDefault(value any, def int64) (int64, error) {
	if value == nil {
		return def, nil
	}
	return py.Int(value)
}

// numOf：_num——isinstance(value, (int, float)) 时 float(value)（bool 也算整数），否则 0.0。
// Python 的 float(超大整数) 抛 OverflowError（float 只认 JSON 里的整数 / 浮点字面量，这里的整数就是 json.Number）。
func numOf(v any) (float64, error) {
	switch x := v.(type) {
	case int64:
		return float64(x), nil
	case int:
		return float64(x), nil
	case float64:
		return x, nil
	case bool:
		if x {
			return 1, nil
		}
		return 0, nil
	case json.Number:
		out := py.ParseFloat(x.String())
		if math.IsInf(out, 0) && !py.IsFloatLiteral(x.String()) {
			return 0, &py.InternalError{Kind: "OverflowError", Msg: "int too large to convert to float"}
		}
		return out, nil
	}
	return 0, nil
}

// parseUUID：uuid.UUID(value)——失败在 Python 那边是数据库的输入错误（500），不是业务错误。
func parseUUID(value, name string) (control.UUID, error) {
	u, err := control.ParseUUID(value)
	if err != nil {
		return control.UUID{}, fmt.Errorf("scheduler: %s 不是 UUID", name)
	}
	return u, nil
}

// jsonText：json.dumps(value, ensure_ascii=False)——进 jsonb 列的实参（json.dumps 的缺省分隔符）。
func jsonText(v any) (string, error) {
	return py.DumpsSeps(v, py.SpacedJSON)
}

func decodeJSON(text *string) (any, error) {
	if text == nil {
		return nil, nil
	}
	return py.DecodeJSONOrdered([]byte(*text))
}

func timeOf(ts pgtype.Timestamptz) *time.Time {
	if !ts.Valid {
		return nil
	}
	t := ts.Time
	return &t
}

// ─────────────────────────────────────────────────────────────
// SQL（原样照搬：:name 绑定，由 control.Stmt 展开成 $n）
// ─────────────────────────────────────────────────────────────

// taskCols：_COLS——列表与详情共用的列清单（列表不带 payload）。
const taskCols = `
    SELECT t.task_id, t.tenant_id, t.repo_id, t.mode, t.status, t.priority,
           t.payload->>'type' AS type,
           t.capabilities_required, t.isolation_requirement, t.credentials_scope,
           t.attempts, t.infra_failures, t.max_attempts, t.deadline_at,
           t.created_at, t.started_at, t.finished_at, t.next_retry_at, t.error,
           t.cancel_requested_at, t.cancel_reason,
           t.lease_owner, t.fencing_token, t.lease_expires_at,
           t.cost, t.progress, t.result_summary, t.idempotency_key
    FROM tasks t
`

// taskColsBase：_COLS_BASE = _COLS[: _COLS.rindex("    FROM tasks t")]——详情语句在列清单后面接 payload。
var taskColsBase = taskCols[:strings.LastIndex(taskCols, "    FROM tasks t")]

var (
	insertTask = control.MustCompile(`
        INSERT INTO tasks (task_id, tenant_id, repo_id, priority, capabilities_required,
                           payload, isolation_requirement, credentials_scope,
                           max_attempts, deadline_at, idempotency_key, worker_group_id)
        VALUES (:task_id, CAST(:tenant_id AS uuid), CAST(:repo_id AS uuid), :priority,
                CAST(:caps AS jsonb), CAST(:payload AS jsonb), :isolation,
                CAST(:scope AS jsonb), :max_attempts, :deadline_at, :idempotency_key,
                CAST(:worker_group_id AS uuid))
        `)

	// setTaskProfileStmt：建任务之后记下标题与任务要求的最低协议次版本（SubmitInput 的 Title、MinProtocolMinor）。
	// 不并进 insertTask：那一条要与 Python 版逐字相同（见 golden_test）。两项里给了哪项写哪项。
	setTaskProfileStmt = control.MustCompile(`
        UPDATE tasks SET
            title = COALESCE(CAST(:title AS text), title),
            min_protocol_minor = CASE WHEN :minor = 0 THEN min_protocol_minor ELSE :minor END,
            updated_at = now()
        WHERE task_id = CAST(:task_id AS uuid)
        `)

	findByIdempotencyKeyStmt = control.MustCompile(`
                SELECT task_id FROM tasks
                WHERE tenant_id = CAST(:tenant_id AS uuid) AND idempotency_key = :key
                `)

	// repositoryExistsSQL：先在应用层验过 uuid 字面量才会走到这里（见 RepositoryExists）。
	repositoryExistsStmt = control.MustCompile(
		"SELECT 1 FROM repositories " +
			"WHERE repo_id = CAST(:repo_id AS uuid) AND tenant_id = CAST(:tenant_id AS uuid)")

	verificationsTableExists = control.MustCompile("SELECT to_regclass('public.verifications') IS NOT NULL")

	latestVerificationsStmt = control.MustCompile(`
                SELECT DISTINCT ON (task_id) task_id, passed, finished_at, ruleset_version, detail
                FROM verifications
                WHERE task_id = ANY(CAST(:ids AS uuid[]))
                ORDER BY task_id, started_at DESC
                `)

	// getTaskStmt：text(_COLS_BASE + ", t.payload FROM tasks t WHERE t.task_id = CAST(:task_id AS uuid)")
	getTaskStmt = control.MustCompile(taskColsBase + ", t.payload FROM tasks t WHERE t.task_id = CAST(:task_id AS uuid)")

	// taskRepoStmt：_TASK_REPO——只取任务所属的仓库：可见范围判定用（任务轨迹 / 链校验接口只要这一列，
	// 不必把 payload 整个读出来）
	taskRepoStmt = control.MustCompile("SELECT repo_id FROM tasks WHERE task_id = CAST(:task_id AS uuid)")

	taskCostOf = control.MustCompile("SELECT cost FROM tasks WHERE task_id = CAST(:id AS uuid)")

	updateTaskResult = control.MustCompile(`
            UPDATE tasks SET
                result_summary = CAST(:summary AS jsonb),
                cost = CAST(:cost AS jsonb),
                result_sha256 = coalesce(:sha256, result_sha256),
                updated_at = now()
            WHERE task_id = CAST(:task_id AS uuid)
            `)

	statsStatusRows = control.MustCompile("SELECT status, count(*) AS n FROM tasks GROUP BY status")

	statsWorkerRows = control.MustCompile(`
                SELECT isolation_level, count(*) AS n,
                       count(*) FILTER (
                           WHERE last_heartbeat_at > now() - make_interval(secs => :dead)
                       ) AS online
                FROM workers GROUP BY isolation_level
                `)

	statsCostRow = control.MustCompile(`
                SELECT coalesce(sum((cost->>'token_in')::bigint), 0) AS token_in,
                       coalesce(sum((cost->>'token_out')::bigint), 0) AS token_out,
                       coalesce(sum((cost->>'money')::numeric), 0) AS money
                FROM tasks
                `)

	approvalsTableExists = control.MustCompile("SELECT to_regclass('public.approval_requests') IS NOT NULL")

	approvalsPendingCount = control.MustCompile("SELECT count(*) FROM approval_requests WHERE status = 'pending'")
)

// listTaskStmts：同一个 WHERE 子句的两条语句（计数 / 取行）。子句只有有限的几种组合，编一次就留着。
type listTaskStmts struct {
	count *control.Stmt
	rows  *control.Stmt
}

var listTaskCache sync.Map // WHERE 子句 → *listTaskStmts

func listTaskStmtsFor(clause string) (*listTaskStmts, error) {
	if cached, ok := listTaskCache.Load(clause); ok {
		return cached.(*listTaskStmts), nil
	}
	count, err := control.Compile("SELECT count(*) FROM tasks t" + clause)
	if err != nil {
		return nil, err
	}
	rows, err := control.Compile(taskCols + clause + " ORDER BY t.created_at DESC LIMIT :limit OFFSET :offset")
	if err != nil {
		return nil, err
	}
	pair := &listTaskStmts{count: count, rows: rows}
	actual, _ := listTaskCache.LoadOrStore(clause, pair)
	return actual.(*listTaskStmts), nil
}

// ─────────────────────────────────────────────────────────────
// 提交
// ─────────────────────────────────────────────────────────────

// SubmitInput：提交任务的入参（Python submit_ex 的关键字参数）。
//
// Python 那边什么类型都传得进来的字段这里收 any，校验逐条对应（isinstance / 真值 / int() 转换）；nil 就是 None，
// 带缺省值的字段（priority / max_attempts / created_by）没给就按缺省。带缺省的可空参数用指针，区分「没给」与「给了零值」。
type SubmitInput struct {
	TenantID string
	Payload  any // dict：必须带 type（字符串）与 acceptance（dict）

	Priority             any // 缺省 0；int(priority)
	CapabilitiesRequired any // list[str] | None
	IsolationRequirement any // str | None（None 或别的假值 → strong）
	CredentialsScope     any // list[str] | None
	MaxAttempts          any // 缺省 3；先比 `< 1`，拼实参时再 int()
	DeadlineAt           *time.Time
	RepoID               *string
	CreatedBy            *string // 缺省 "system"
	TrustedSource        bool
	IdempotencyKey       *string
	AuditExtra           any // dict | None：并进 task.created 载荷的附加字段
	// WorkerGroupID：工作流用 `runs-on.group` 指定的工位组——只有这个组里的工位能领这个任务；
	// nil（None）是不指定，哪个组的工位都能领（前提是它的组用得上这个仓库）。给了就必须是 UUID 的字符串写法。
	WorkerGroupID any

	// Title / MinProtocolMinor：任务的标题与它要求的最低 Runner 协议次版本（10 表示 1.0，11 表示 1.1）。功能包建
	// 任务时给（AI 的任务树按任务类型定协议要求）；不给时任务上是空标题、要求 1.0（表上的缺省）。
	Title            *string
	MinProtocolMinor int
}

// Submit：提交一个任务，返回 task_id。
func (s *Service) Submit(ctx context.Context, tx pgx.Tx, in SubmitInput) (string, error) {
	taskID, _, err := s.SubmitEx(ctx, tx, in)
	return taskID, err
}

// SubmitEx：提交一个任务，返回 (task_id, replayed)。
//
// TrustedSource=true 表示任务来自本仓库受信任分支——只有这时才允许把隔离要求降到 strong 以下。fork PR、首次贡献者、
// Agent 生成的代码一律保持默认 strong。
//
// IdempotencyKey（接入层建任务时必带）：同一租户内这个键只对应一条任务——已经有同键的任务就返回 (那条的 task_id, true)：
// 不再建、不再写 task.created。两个同键请求并发时由唯一索引裁决：输家拿到赢家的 task_id，同样返回 true。
// 新建成功返回 (task_id, false)。
//
// AuditExtra：并进 task.created 载荷的附加字段（run 编排用它记 run_id / 作业名，审计链里就能从任务追到它属于哪次 run）。
func (s *Service) SubmitEx(ctx context.Context, tx pgx.Tx, in SubmitInput) (string, bool, error) {
	// 校验全部在任何 SQL 之前
	typeText, isText := dictGet(in.Payload, "type").(string)
	if !isText {
		return "", false, domain.Validation("payload.type 必填（任务类型，如 ci.job / wish.adapt）")
	}
	if _, ok := asDict(dictGet(in.Payload, "acceptance")); !ok {
		return "", false, domain.Validation("payload.acceptance 必填（独立验收的依据）")
	}
	caps, err := labelsArg(in.CapabilitiesRequired, "capabilities_required")
	if err != nil {
		return "", false, err
	}
	scope, err := labelsArg(in.CredentialsScope, "credentials_scope")
	if err != nil {
		return "", false, err
	}
	level, err := isolationArg(in.IsolationRequirement)
	if err != nil {
		return "", false, err
	}
	if level != domain.IsolationStrong && !in.TrustedSource {
		return "", false, domain.Validation("不可信来源的任务不得降低隔离要求（默认 strong）；受信任分支请传 trusted_source=true")
	}
	// max_attempts 没给就是 Python 的缺省（3），不做 < 1 的检查
	if in.MaxAttempts != nil {
		if err = maxAttemptsCheck(in.MaxAttempts); err != nil {
			return "", false, err
		}
	}
	// 协议要求：没给（0）是表上的缺省 1.0；给了只能是任务类型能要求的两个版本
	if in.MinProtocolMinor != 0 && in.MinProtocolMinor != domain.ProtocolMin10 && in.MinProtocolMinor != domain.ProtocolMin11 {
		return "", false, domain.Validation("min_protocol_minor 只能是 10（协议 1.0）或 11（协议 1.1）")
	}
	var repo *control.UUID
	// tenant_id：Python 那边是原样绑进 SQL 的，写法不规范要到第一条用它的语句才炸（数据库输入错误 → 500）。这里在
	// 发 SQL 之前先验 uuid 字面量——报错的时点早一点，对外一样是 500（有 repo_id / 幂等键时先查库，顺序照搬）。
	var tenant control.UUID
	if in.RepoID != nil {
		if tenant, err = parseUUID(in.TenantID, "tenant_id"); err != nil {
			return "", false, err
		}
		exists, err := RepositoryExists(ctx, tx, tenant, *in.RepoID)
		if err != nil {
			return "", false, err
		}
		if !exists {
			return "", false, domain.Validation("repo_id 不存在或不属于该租户: " + py.Str(*in.RepoID))
		}
		id, err := control.ParseUUID(*in.RepoID)
		if err != nil {
			return "", false, fmt.Errorf("scheduler: repo_id 不是 UUID")
		}
		repo = &id
	}
	var groupID any
	if in.WorkerGroupID != nil {
		if groupID, err = uuidOr422(in.WorkerGroupID, "worker_group_id"); err != nil {
			return "", false, err
		}
	}
	if in.IdempotencyKey != nil {
		if tenant, err = parseUUID(in.TenantID, "tenant_id"); err != nil {
			return "", false, err
		}
		existing, err := FindByIdempotencyKey(ctx, tx, tenant, *in.IdempotencyKey)
		if err != nil {
			return "", false, err
		}
		if existing != "" {
			return existing, true, nil
		}
	}
	generated, err := s.newUUID4()
	if err != nil {
		return "", false, err
	}
	taskID := generated.String()
	// 拼实参（Python 的 params 字典）：int(priority) / int(max_attempts) 在这里才做，求值顺序照搬——
	// priority → caps → payload → max_attempts → scope
	priority, err := intOrDefault(in.Priority, 0)
	if err != nil {
		return "", false, err
	}
	capsText, err := jsonText(caps)
	if err != nil {
		return "", false, err
	}
	payloadText, err := jsonText(in.Payload)
	if err != nil {
		return "", false, err
	}
	maxAttempts, err := intOrDefault(in.MaxAttempts, 3)
	if err != nil {
		return "", false, err
	}
	scopeText, err := jsonText(scope)
	if err != nil {
		return "", false, err
	}
	if tenant, err = parseUUID(in.TenantID, "tenant_id"); err != nil {
		return "", false, err
	}
	var repoArg any
	if repo != nil {
		repoArg = *repo
	}
	var keyArg any
	if in.IdempotencyKey != nil {
		keyArg = *in.IdempotencyKey
	}
	var deadlineArg any
	if in.DeadlineAt != nil {
		deadlineArg = *in.DeadlineAt
	}
	values, err := insertTask.Args(map[string]any{
		"task_id": generated, "tenant_id": tenant, "repo_id": repoArg, "priority": priority,
		"caps": capsText, "payload": payloadText, "isolation": level, "scope": scopeText,
		"max_attempts": maxAttempts, "deadline_at": deadlineArg, "idempotency_key": keyArg,
		"worker_group_id": groupID,
	})
	if err != nil {
		return "", false, err
	}
	if in.IdempotencyKey == nil {
		if _, err = tx.Exec(ctx, insertTask.SQL, values...); err != nil {
			return "", false, err
		}
	} else {
		// SAVEPOINT：并发重投撞唯一索引时只回滚这一条 INSERT，外层事务还能继续查
		err = control.InSavepoint(ctx, tx, func(sp pgx.Tx) error {
			_, err := sp.Exec(ctx, insertTask.SQL, values...)
			return err
		})
		if err != nil {
			if !control.IsIntegrityError(err) {
				return "", false, err
			}
			existing, lookupErr := FindByIdempotencyKey(ctx, tx, tenant, *in.IdempotencyKey)
			if lookupErr != nil {
				return "", false, lookupErr
			}
			if existing == "" {
				return "", false, err // 没查到赢家：原样抛
			}
			return existing, true, nil
		}
	}
	// 标题与协议要求：功能包给了才写（幂等重放在上面已经返回，这里一定是新建的任务）
	if in.Title != nil || in.MinProtocolMinor != 0 {
		if err = setTaskProfile(ctx, tx, generated, in); err != nil {
			return "", false, err
		}
	}
	// 别的进程里等着认领的工位（任务由调度器进程入库、接口进程多实例）靠数据库的事件通知醒来
	// （control.ListenWake）；事务提交时才送达，回滚了就不发。与 Python 同一个位置：INSERT 之后、审计之前
	if err := control.NotifyWake(ctx, tx, control.WakeTaskEnqueued); err != nil {
		return "", false, err
	}
	createdBy := "system"
	if in.CreatedBy != nil {
		createdBy = *in.CreatedBy
	}
	auditPayload, err := taskCreatedPayload(typeText, level, caps, scope, priority, maxAttempts, in.IdempotencyKey, groupID, in.AuditExtra)
	if err != nil {
		return "", false, err
	}
	if _, err = s.recordTask(ctx, tx, taskID, audit.Entry{
		Type:    audit.TaskCreated,
		Actor:   createdBy,
		Payload: auditPayload,
	}); err != nil {
		return "", false, err
	}
	// 有新任务入库：等这个事务提交之后再叫醒正在长轮询认领的工位（control.NotifyTaskEnqueued）。
	// 提交之前叫醒的话，工位来认领时这一行还看不见；事务回滚了就不叫。
	control.AfterCommit(tx, control.NotifyTaskEnqueued)
	return taskID, false, nil
}

// uuidOr422：Python 的 _uuid_or_422——只认字符串，且要能按 uuid.UUID() 读出来；读不出来是 422（worker_group_id 必须是 UUID）。
// 返回规范化后的写法（小写、带连字符），与 Python 的 str(uuid.UUID(value)) 相同。
func uuidOr422(value any, name string) (string, error) {
	if text, ok := value.(string); ok {
		if u, err := control.ParseUUID(text); err == nil {
			return u.String(), nil
		}
	}
	return "", domain.Validation(name + " 必须是 UUID")
}

// taskCreatedPayload：task.created 的载荷。键序照 Python：任务自身的属性在前（带幂等键时多一个 idempotency_key，
// 指定了工位组时再多一个 worker_group_id），附加字段在后——且不许盖掉前面这些。
func taskCreatedPayload(typeText, level string, caps, scope []any, priority, maxAttempts int64, key *string, groupID any, extra any) (*py.OD, error) {
	payload := py.NewOD(
		"type", typeText,
		"isolation_requirement", level,
		"capabilities_required", caps,
		"credentials_scope", scope,
		"priority", priority,
		"max_attempts", maxAttempts,
	)
	if key != nil {
		payload.Set("idempotency_key", *key)
	}
	if groupID != nil {
		payload.Set("worker_group_id", groupID)
	}
	if truthy(extra) {
		// Python 是 (audit_extra or {}).items()：真值却不是 dict → AttributeError（500）
		od, ok := asDict(extra)
		if !ok {
			return nil, &py.InternalError{Kind: "AttributeError", Msg: "'" + py.TypeName(extra) + "' object has no attribute 'items'"}
		}
		for _, k := range od.Keys {
			if _, exists := payload.Get(k); !exists {
				payload.Set(k, od.Vals[k])
			}
		}
	}
	return payload, nil
}

// setTaskProfile：建任务之后记下标题与任务要求的最低协议次版本（SubmitInput 的 Title、MinProtocolMinor，给了的才写）。
func setTaskProfile(ctx context.Context, tx pgx.Tx, taskID control.UUID, in SubmitInput) error {
	var title any
	if in.Title != nil {
		title = *in.Title
	}
	values, err := setTaskProfileStmt.Args(map[string]any{
		"task_id": taskID, "title": title, "minor": in.MinProtocolMinor,
	})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, setTaskProfileStmt.SQL, values...)
	return err
}

// FindByIdempotencyKey：同租户同幂等键的任务；没有返回空串。
func FindByIdempotencyKey(ctx context.Context, tx pgx.Tx, tenantID control.UUID, key string) (string, error) {
	values, err := findByIdempotencyKeyStmt.Args(map[string]any{"tenant_id": tenantID, "key": key})
	if err != nil {
		return "", err
	}
	var id control.UUID
	err = tx.QueryRow(ctx, findByIdempotencyKeyStmt.SQL, values...).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

// RepositoryExists：repo_id 是否是本租户登记过的仓库（不是 → 调用方提交 422，而不是让外键在库里炸成 500）。
//
// 先验 uuid 字面量：不是 uuid 的字符串直接判「不存在」，不进 SQL（CAST 一个坏字面量是 DB 的输入错误，会污染当前事务）。
func RepositoryExists(ctx context.Context, tx pgx.Tx, tenantID control.UUID, repoID string) (bool, error) {
	repo, err := control.ParseUUID(repoID)
	if err != nil {
		return false, nil
	}
	values, err := repositoryExistsStmt.Args(map[string]any{"repo_id": repo, "tenant_id": tenantID})
	if err != nil {
		return false, err
	}
	var one int
	// scalar()：没有行就是 None（不是 NoRowsFound）
	err = tx.QueryRow(ctx, repositoryExistsStmt.SQL, values...).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// ─────────────────────────────────────────────────────────────
// 查询
// ─────────────────────────────────────────────────────────────

// LeaseView：详情里的租约栏。
type LeaseView struct {
	Owner        *string `json:"owner"`
	FencingToken int64   `json:"fencing_token"`
	ExpiresAt    *string `json:"expires_at"`
}

// Verification：最近一次验收结论（_latest_verifications 的一项）。passed 为 null 表示那一轮还没出结论。
type Verification struct {
	Passed         *bool   `json:"passed"`
	FinishedAt     *string `json:"finished_at"`
	RulesetVersion string  `json:"ruleset_version"`
	Detail         any     `json:"detail"`
}

// CancelRequest：任务被请求取消、但还没结束（工位正在执行收尾步骤）时非空——Python 的
// {"reason": ..., "requested_at": ...}；任务终结后为 nil。
type CancelRequest struct {
	Reason      *string `json:"reason"`
	RequestedAt *string `json:"requested_at"`
}

// onWorker：_ON_WORKER——任务「在工位手上」的四种状态。
var onWorker = []string{domain.StatusClaimed, domain.StatusRunning, domain.StatusVerifying, domain.StatusWaitingHuman}

// cancelRequestOf：任务里的 cancel_request——被请求取消、任务还没结束时给出；任务终结后不再给出。
func cancelRequestOf(status string, requestedAt *time.Time, reason *string) *CancelRequest {
	if requestedAt == nil || !slices.Contains(onWorker, status) {
		return nil
	}
	return &CancelRequest{Reason: reason, RequestedAt: ISO(requestedAt)}
}

// Task：任务详情的形状（_to_dict，规格书 §7）：snake_case 键、时间 ISO8601 UTC、Z 结尾。列表项不带 payload。
type Task struct {
	TaskID               string         `json:"task_id"`
	TenantID             string         `json:"tenant_id"`
	RepoID               *string        `json:"repo_id"`
	Mode                 string         `json:"mode"`
	Status               string         `json:"status"`
	Type                 *string        `json:"type"`
	Priority             int64          `json:"priority"`
	CapabilitiesRequired any            `json:"capabilities_required"`
	IsolationRequirement string         `json:"isolation_requirement"`
	CredentialsScope     any            `json:"credentials_scope"`
	Attempts             int64          `json:"attempts"`
	InfraFailures        int64          `json:"infra_failures"`
	MaxAttempts          int64          `json:"max_attempts"`
	DeadlineAt           *string        `json:"deadline_at"`
	CreatedAt            *string        `json:"created_at"`
	StartedAt            *string        `json:"started_at"`
	FinishedAt           *string        `json:"finished_at"`
	NextRetryAt          *string        `json:"next_retry_at"`
	Error                *string        `json:"error"`
	CancelRequest        *CancelRequest `json:"cancel_request"` // 任务还在工位手上且被请求取消时才有
	Lease                LeaseView      `json:"lease"`
	Cost                 any            `json:"cost"`
	Progress             any            `json:"progress"`
	ResultSummary        any            `json:"result_summary"`
	IdempotencyKey       *string        `json:"idempotency_key"`
	Verification         *Verification  `json:"verification"`
	Payload              any            `json:"payload"`

	withPayload bool
}

// Custom：详情在末尾多一个 payload 键，列表项没有——键序照 Python 的 _to_dict。
func (t *Task) Custom() *py.OD {
	out := py.NewOD(
		"task_id", t.TaskID,
		"tenant_id", t.TenantID,
		"repo_id", t.RepoID,
		"mode", t.Mode,
		"status", t.Status,
		"type", t.Type,
		"priority", t.Priority,
		"capabilities_required", t.CapabilitiesRequired,
		"isolation_requirement", t.IsolationRequirement,
		"credentials_scope", t.CredentialsScope,
		"attempts", t.Attempts,
		"infra_failures", t.InfraFailures,
		"max_attempts", t.MaxAttempts,
		"deadline_at", t.DeadlineAt,
		"created_at", t.CreatedAt,
		"started_at", t.StartedAt,
		"finished_at", t.FinishedAt,
		"next_retry_at", t.NextRetryAt,
		"error", t.Error,
		"cancel_request", t.CancelRequest,
		"lease", t.Lease,
		"cost", t.Cost,
		"progress", t.Progress,
		"result_summary", t.ResultSummary,
		"idempotency_key", t.IdempotencyKey,
		"verification", t.Verification,
	)
	if t.withPayload {
		out.Set("payload", t.Payload)
	}
	return out
}

// scanTask：读一行任务（_COLS 的列序；带 payload 时多最后一列）。行读完才返回——同一事务里结果集没读完就再发查询，
// pgx 会报 conn busy。
func scanTask(row pgx.Row, withPayload bool) (*Task, error) {
	var t Task
	var id, tenant, repo, owner control.UUID
	var taskType, errText, key *string
	var caps, scope, cost, progress, summary, payload *string
	var cancelReason *string
	var deadline, created, started, finished, nextRetry, cancelRequested, leaseExpires pgtype.Timestamptz
	dest := []any{&id, &tenant, &repo, &t.Mode, &t.Status, &t.Priority, &taskType, &caps, &t.IsolationRequirement, &scope,
		&t.Attempts, &t.InfraFailures, &t.MaxAttempts, &deadline, &created, &started, &finished, &nextRetry, &errText,
		&cancelRequested, &cancelReason,
		&owner, &t.Lease.FencingToken, &leaseExpires, &cost, &progress, &summary, &key}
	if withPayload {
		dest = append(dest, &payload)
	}
	if err := row.Scan(dest...); err != nil {
		return nil, err
	}
	t.TaskID = id.String()
	t.TenantID = tenant.String()
	if repo.Valid {
		// str(r["repo_id"]) if r["repo_id"] else None
		t.RepoID = py.Strp(repo.String())
	}
	t.Type = taskType
	t.Error = errText
	t.CancelRequest = cancelRequestOf(t.Status, timeOf(cancelRequested), cancelReason)
	t.IdempotencyKey = key
	var err error
	if t.CapabilitiesRequired, err = decodeJSON(caps); err != nil {
		return nil, err
	}
	if t.CredentialsScope, err = decodeJSON(scope); err != nil {
		return nil, err
	}
	if t.Cost, err = decodeJSON(cost); err != nil {
		return nil, err
	}
	if t.Progress, err = decodeJSON(progress); err != nil {
		return nil, err
	}
	if t.ResultSummary, err = decodeJSON(summary); err != nil {
		return nil, err
	}
	t.DeadlineAt = ISO(timeOf(deadline))
	t.CreatedAt = ISO(timeOf(created))
	t.StartedAt = ISO(timeOf(started))
	t.FinishedAt = ISO(timeOf(finished))
	t.NextRetryAt = ISO(timeOf(nextRetry))
	if owner.Valid {
		t.Lease.Owner = py.Strp(owner.String())
	}
	t.Lease.ExpiresAt = ISO(timeOf(leaseExpires))
	t.withPayload = withPayload
	if withPayload {
		if t.Payload, err = decodeJSON(payload); err != nil {
			return nil, err
		}
		if t.Payload == nil {
			// r.get("payload", {}): 列是 NOT NULL，读不到才落到这里
			t.Payload = py.NewOD()
		}
	}
	return &t, nil
}

// latestVerifications：_latest_verifications——每个任务最近一次验收结论，键是库里那一行的 task_id 的字符串写法
// （小写带连字符）。verifications 表尚未建立时返回空表。
func latestVerifications(ctx context.Context, tx pgx.Tx, taskIDs []string) (map[string]*Verification, error) {
	out := map[string]*Verification{}
	if len(taskIDs) == 0 {
		return out, nil
	}
	var exists bool
	// Python 那边是 .scalar()：没有行是 None，按假值算
	if err := tx.QueryRow(ctx, verificationsTableExists.SQL).Scan(&exists); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if !exists {
		return out, nil
	}
	ids := make([]control.UUID, 0, len(taskIDs))
	for _, id := range taskIDs {
		u, err := parseUUID(id, "ids")
		if err != nil {
			return nil, err
		}
		ids = append(ids, u)
	}
	rows, err := tx.Query(ctx, latestVerificationsStmt.SQL, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id control.UUID
		var v Verification
		var finished pgtype.Timestamptz
		var detail *string
		if err = rows.Scan(&id, &v.Passed, &finished, &v.RulesetVersion, &detail); err != nil {
			return nil, err
		}
		if v.Detail, err = decodeJSON(detail); err != nil {
			return nil, err
		}
		v.FinishedAt = ISO(timeOf(finished))
		out[id.String()] = &v
	}
	return out, rows.Err()
}

// visibleTask：_VISIBLE_TASK——Python 版的可见范围：非管理员只看「自己是成员的仓库」上的任务（与
// repos.sameUser 同口径，比较不分大小写）。不带仓库的任务（repo_id 为空）、仓库行不在或申请人一栏为空的任务都
// 不在里面。实际查询用的是下面的 memberVisibleTask；这个常量只由金样钉着原文（golden_test.go），查询不用它。
const visibleTask = "EXISTS (SELECT 1 FROM repositories rp WHERE rp.repo_id = t.repo_id " +
	"AND lower(rp.requested_by) = :viewer)"

// memberVisibleTask：实际查询使用的可见范围（ADR-008 D3）：非管理员只看「自己申请接入的、或者自己是成员的仓库」
// 上的任务（条件是 registry.MemberVisible）。不带仓库的任务、仓库行不在的任务都不在里面。
var memberVisibleTask = "EXISTS (SELECT 1 FROM repositories rp WHERE rp.repo_id = t.repo_id " +
	"AND " + registry.MemberVisible("rp") + ")"

// CheckVisible：check_visible——任务对 viewer 可不可见：非管理员只看「自己是成员的仓库」上的任务，不可见一律 404。
//
// viewer 为 nil（管理员 / 服务令牌）不查。任务不存在、任务不带仓库（repo_id 为空）、仓库行不在，对普通用户都按
// 404 回答；管理员不经过这里，读取方对不存在的任务怎么回答各有各的做法（任务轨迹返回空页，链校验 404）。
func (s *Service) CheckVisible(ctx context.Context, tx pgx.Tx, taskID string, viewer *string) error {
	return s.checkTaskPermission(ctx, tx, taskID, viewer, s.requireVisible)
}

// checkTaskPermission：CheckVisible / CheckOperate 共用的几步——找到任务所属的仓库，再按给的那一种判定过一遍。
func (s *Service) checkTaskPermission(ctx context.Context, tx pgx.Tx, taskID string, viewer *string,
	check func(ctx context.Context, tx pgx.Tx, repoID *string, viewer *string, missing string) error) error {
	if viewer == nil {
		return nil
	}
	missing := "task not found: " + taskID
	// 规范成小写 UUID 再查：坏字面量不进 SQL（CAST 一个坏字面量是 DB 的输入错误，会污染事务）；
	// 不是 UUID 时库里不可能有这个任务
	id, err := control.ParseUUID(taskID)
	if err != nil {
		return domain.NotFound(missing)
	}
	values, err := taskRepoStmt.Args(map[string]any{"task_id": id})
	if err != nil {
		return err
	}
	var repoID control.UUID
	if err := tx.QueryRow(ctx, taskRepoStmt.SQL, values...).Scan(&repoID); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if !repoID.Valid {
		return domain.NotFound(missing)
	}
	return check(ctx, tx, py.Strp(repoID.String()), viewer, missing)
}

// Get：任务详情（含 payload 与最近一次验收结论）。不存在 → not_found。不按可见范围判定（等同于管理员）。
func (s *Service) Get(ctx context.Context, tx pgx.Tx, taskID string) (*Task, error) {
	return s.GetVisible(ctx, tx, taskID, nil)
}

// GetVisible：get——任务详情。viewer 为 nil 看全部，否则只能看自己是成员的仓库上的任务
// （不可见 → 404，与任务不存在同一回答）。
func (s *Service) GetVisible(ctx context.Context, tx pgx.Tx, taskID string, viewer *string) (*Task, error) {
	id, err := parseUUID(taskID, "task_id")
	if err != nil {
		return nil, err
	}
	values, err := getTaskStmt.Args(map[string]any{"task_id": id})
	if err != nil {
		return nil, err
	}
	task, err := scanTask(tx.QueryRow(ctx, getTaskStmt.SQL, values...), true)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.NotFound("task not found: " + taskID)
	}
	if err != nil {
		return nil, err
	}
	if err := s.requireVisible(ctx, tx, task.RepoID, viewer, "task not found: "+taskID); err != nil {
		return nil, err
	}
	verifications, err := latestVerifications(ctx, tx, []string{taskID})
	if err != nil {
		return nil, err
	}
	// 照 Python：拿调用方给的原文去查，不是库里那一行的规范写法——uuid 写法不同（大小写、花括号…）时任务查得到、
	// 验收结论却是 None。
	task.Verification = verifications[taskID]
	return task, nil
}

// ListTasksInput：list_tasks 的过滤与分页。
type ListTasksInput struct {
	Status   string // 空串 = 不过滤
	WorkerID string // 按当前租约持有者
	TenantID string
	Q        string // task_id 前缀 / error / type 模糊匹配
	// Viewer：可见范围。nil 看全部，否则只看自己是成员的仓库上的任务（total 与 items 用同一组条件）。
	Viewer *string
	// Limit / Offset：nil 就是 Python 的缺省（50 / 0）。
	Limit  *int
	Offset *int
}

// ListTasks：任务列表（不含 payload）。最近创建的在前。返回 (列表, 过滤后的总数)。
func (s *Service) ListTasks(ctx context.Context, tx pgx.Tx, in ListTasksInput) ([]Task, int64, error) {
	limit, offset := 50, 0
	if in.Limit != nil {
		limit = *in.Limit
	}
	if in.Offset != nil {
		offset = *in.Offset
	}
	limit = max(1, min(limit, 200))
	offset = max(0, offset)
	args := map[string]any{"limit": int64(limit), "offset": int64(offset)}
	var where []string
	if in.Status != "" {
		where = append(where, "t.status = :status")
		args["status"] = in.Status
	}
	if in.WorkerID != "" {
		worker, err := parseUUID(in.WorkerID, "worker_id")
		if err != nil {
			return nil, 0, err
		}
		where = append(where, "t.lease_owner = CAST(:worker_id AS uuid)")
		args["worker_id"] = worker
	}
	if in.TenantID != "" {
		tenant, err := parseUUID(in.TenantID, "tenant_id")
		if err != nil {
			return nil, 0, err
		}
		where = append(where, "t.tenant_id = CAST(:tenant_id AS uuid)")
		args["tenant_id"] = tenant
	}
	if in.Q != "" {
		where = append(where, "(t.task_id::text LIKE :q OR t.error ILIKE :q2 OR t.payload->>'type' ILIKE :q2)")
		args["q"] = in.Q + "%"
		args["q2"] = "%" + in.Q + "%"
	}
	if in.Viewer != nil {
		// 可见范围（ADR-008 D3：申请人本人或成员）：筛选是在可见范围之内再筛（与上面的条件用 AND 连在一起）
		where = append(where, memberVisibleTask)
		args["viewer"] = py.Lower(*in.Viewer)
	}
	clause := ""
	if len(where) > 0 {
		clause = " WHERE " + strings.Join(where, " AND ")
	}
	stmts, err := listTaskStmtsFor(clause)
	if err != nil {
		return nil, 0, err
	}
	// 计数语句里没有 limit / offset：绑定必须与语句里的名字一一对应
	countArgs := map[string]any{}
	for _, name := range stmts.count.Names {
		countArgs[name] = args[name]
	}
	values, err := stmts.count.Args(countArgs)
	if err != nil {
		return nil, 0, err
	}
	var total int64
	if err = tx.QueryRow(ctx, stmts.count.SQL, values...).Scan(&total); err != nil {
		return nil, 0, err
	}
	values, err = stmts.rows.Args(args)
	if err != nil {
		return nil, 0, err
	}
	rows, err := tx.Query(ctx, stmts.rows.SQL, values...)
	if err != nil {
		return nil, 0, err
	}
	tasks := []Task{}
	ids := make([]string, 0)
	for rows.Next() {
		task, err := scanTask(rows, false)
		if err != nil {
			rows.Close()
			return nil, 0, err
		}
		tasks = append(tasks, *task)
		ids = append(ids, task.TaskID)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, 0, err
	}
	rows.Close()
	// 空列表时 Python 不过库（`if not task_ids: return {}`）
	if len(ids) > 0 {
		verifications, err := latestVerifications(ctx, tx, ids)
		if err != nil {
			return nil, 0, err
		}
		for i := range tasks {
			tasks[i].Verification = verifications[ids[i]]
		}
	}
	return tasks, total, nil
}

// ─────────────────────────────────────────────────────────────
// 取消 / 结果登记
// ─────────────────────────────────────────────────────────────

// Cancel：取消任务。任务还在工位手上时只是**请求取消**：租约不动，工位从心跳应答里看到之后自己收尾、上报
// （只记一条 task.cancel_requested，且只在这一次新记下请求时记；凭证留给收尾步骤用，审批请求等任务终结时再作废）。
// 没人认领的任务（或已被强制收回的）照旧终结：未决的审批请求作废、凭证撤销、审计入链。返回任务详情。
func (s *Service) Cancel(ctx context.Context, tx pgx.Tx, taskID, actor, reason string) (*Task, error) {
	final, err := s.leaseCancel(ctx, tx, taskID, reason)
	if err != nil {
		return nil, err
	}
	if lease.IsCancelRequest(final) {
		if final == lease.CancelRequested {
			if _, err = s.recordTask(ctx, tx, taskID, audit.Entry{
				Type: audit.TaskCancelRequested, Actor: actor, Payload: py.NewOD("reason", reason),
			}); err != nil {
				return nil, err
			}
		}
		return s.getTask(ctx, tx, taskID)
	}
	if s.CancelApprovals == nil {
		return nil, errors.New("scheduler: CancelApprovals 未接线（approval.cancel_for_task）")
	}
	// 任务走了，它名下还没人审的请求一并作废（此时已持有任务行锁，任务已不在 waiting_human）
	if _, err = s.CancelApprovals(ctx, tx, taskID); err != nil {
		return nil, err
	}
	if _, err = s.revokeForTask(ctx, tx, taskID, "cancelled"); err != nil {
		return nil, err
	}
	if _, err = s.recordTask(ctx, tx, taskID, audit.Entry{
		Type:    audit.TaskCancelled,
		Actor:   actor,
		Payload: py.NewOD("reason", reason, "final_status", final),
	}); err != nil {
		return nil, err
	}
	return s.getTask(ctx, tx, taskID)
}

// RecordResult：工位上报结果时记下自报摘要与用量（不碰租约列；状态推进由 lease 完成）。
//
// cost 取较大值而非累加：LiteLLM 的 spend 是累计值，重复上报不应该翻倍。
func (s *Service) RecordResult(ctx context.Context, tx pgx.Tx, taskID string, resultSummary any, cost any) (err error) {
	id, err := parseUUID(taskID, "task_id")
	if err != nil {
		return err
	}
	values, err := taskCostOf.Args(map[string]any{"id": id})
	if err != nil {
		return err
	}
	var current *string
	// scalar_one()：没有这一行就是 500
	if err = tx.QueryRow(ctx, taskCostOf.SQL, values...).Scan(&current); err != nil {
		return err
	}
	currentValue, err := decodeJSON(current)
	if err != nil {
		return err
	}
	currentCost, ok := asDict(currentValue)
	if !ok {
		// cost 列存的不是对象（只有手改过库才会这样）：Python 那边是 AttributeError → 500
		return &py.InternalError{Kind: "AttributeError", Msg: "'" + py.TypeName(currentValue) + "' object has no attribute 'get'"}
	}
	// `(cost or {})`：假值按空字典算
	costDict := py.NewOD()
	if truthy(cost) {
		if costDict, ok = asDict(cost); !ok {
			return &py.InternalError{Kind: "AttributeError", Msg: "'" + py.TypeName(cost) + "' object has no attribute 'get'"}
		}
	}
	merged := py.NewOD()
	for _, key := range []string{"token_in", "token_out", "money"} {
		have, err := numOf(currentCost.Vals[key])
		if err != nil {
			return err
		}
		incoming, err := numOf(costDict.Vals[key])
		if err != nil {
			return err
		}
		best := have // Python 的 max(a, b)：后者不严格大于前者就取前者
		if incoming > have {
			best = incoming
		}
		merged.Set(key, best)
	}
	for _, key := range []string{"token_in", "token_out"} {
		tokens, err := py.FloatToInt(merged.Vals[key].(float64))
		if err != nil {
			return err
		}
		merged.Set(key, tokens)
	}
	// 实参按 Python 字典的顺序求值：summary → cost → sha256（最后这个要求 result_summary 是 dict）
	summaryText, err := jsonText(resultSummary)
	if err != nil {
		return err
	}
	costText, err := jsonText(merged)
	if err != nil {
		return err
	}
	summary, ok := asDict(resultSummary)
	if !ok {
		return &py.InternalError{Kind: "AttributeError", Msg: "'" + py.TypeName(resultSummary) + "' object has no attribute 'get'"}
	}
	sha, _ := summary.Get("sha256")
	var shaArg any
	switch x := sha.(type) {
	case nil:
	case string:
		shaArg = x
	default:
		// 参数是 text：非字符串在 Python 那边被驱动拒掉（DataError → 500）
		return fmt.Errorf("scheduler: result_summary.sha256 必须是字符串（%s）", py.TypeName(sha))
	}
	values, err = updateTaskResult.Args(map[string]any{
		"summary": summaryText, "cost": costText, "sha256": shaArg, "task_id": id,
	})
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, updateTaskResult.SQL, values...); err != nil {
		return err
	}
	return nil
}

// ─────────────────────────────────────────────────────────────
// 看板
// ─────────────────────────────────────────────────────────────

// Stats：看板数字（stats 的返回值）：状态分布、工位（在线数 / 按隔离级别）、待审数、成本合计、生成时间。
type Stats struct {
	Tasks            *py.OD      `json:"tasks"`
	Workers          WorkerStats `json:"workers"`
	ApprovalsPending int64       `json:"approvals_pending"`
	Cost             CostTotals  `json:"cost"`
	GeneratedAt      string      `json:"generated_at"`
}

// WorkerStats：工位总数、在线数（近 WORKER_DEAD_AFTER 内有心跳）、按隔离级别的计数。
type WorkerStats struct {
	Total       int64  `json:"total"`
	Online      int64  `json:"online"`
	ByIsolation *py.OD `json:"by_isolation"`
}

// CostTotals：全部任务的成本合计（token 数是整数、金额是浮点）。
type CostTotals struct {
	TokenIn  int64   `json:"token_in"`
	TokenOut int64   `json:"token_out"`
	Money    float64 `json:"money"`
}

// Stats：看板数字。状态与隔离级别都按枚举声明序先补零，再填库里数出来的值；功能包登记的状态只在库里有任务
// 停下等待时才补（见 domain.FeatureStatuses）。
func (s *Service) Stats(ctx context.Context, tx pgx.Tx) (*Stats, error) {
	out := &Stats{Tasks: py.NewOD(), Workers: WorkerStats{ByIsolation: py.NewOD()}}
	for _, status := range taskStatuses {
		out.Tasks.Set(status, int64(0))
	}
	for _, level := range isolationLevels {
		out.Workers.ByIsolation.Set(level, int64(0))
	}

	rows, err := tx.Query(ctx, statsStatusRows.SQL)
	if err != nil {
		return nil, err
	}
	type statusCount struct {
		status string
		n      int64
	}
	var statusRows []statusCount
	for rows.Next() {
		var r statusCount
		if err = rows.Scan(&r.status, &r.n); err != nil {
			rows.Close()
			return nil, err
		}
		statusRows = append(statusRows, r)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	// 功能包登记的状态：库里有功能包登记的状态的任务才补（按登记的先后，排在内核的十个状态之后），应答在没有这种
	// 任务时与 Python 版相同。按登记的归属判断，不按状态的类别：等着续做的任务登记为「可认领」，不是「停下等待」，
	// 库里只有这种任务时，其余几个登记的状态同样要列出来（各补 0）。
	featureSeen := false
	for _, r := range statusRows {
		if domain.StatusOwner(r.status) != "" {
			featureSeen = true
			break
		}
	}
	if featureSeen {
		for _, status := range domain.FeatureStatuses() {
			out.Tasks.Set(status, int64(0))
		}
	}
	for _, r := range statusRows {
		out.Tasks.Set(r.status, r.n)
	}

	// int(WORKER_DEAD_AFTER.total_seconds())：make_interval 的 secs 在 PG 那边是 double precision，pgx 只收 float64
	dead := float64(int64(lease.WorkerDeadAfter / time.Second))
	values, err := statsWorkerRows.Args(map[string]any{"dead": dead})
	if err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, statsWorkerRows.SQL, values...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var level string
		var n, online int64
		if err = rows.Scan(&level, &n, &online); err != nil {
			rows.Close()
			return nil, err
		}
		out.Workers.ByIsolation.Set(level, n)
		out.Workers.Online += online
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	// total = sum(by_isolation.values())
	for _, level := range out.Workers.ByIsolation.Keys {
		out.Workers.Total += out.Workers.ByIsolation.Vals[level].(int64)
	}

	var tokenIn, tokenOut, money pgtype.Numeric
	if err = tx.QueryRow(ctx, statsCostRow.SQL).Scan(&tokenIn, &tokenOut, &money); err != nil {
		return nil, err
	}
	// token 两列是 sum(bigint)：整数；money 是 numeric：float()
	in, err := tokenIn.Int64Value()
	if err != nil {
		return nil, err
	}
	outIn, err := tokenOut.Int64Value()
	if err != nil {
		return nil, err
	}
	amount, err := money.Float64Value()
	if err != nil {
		return nil, err
	}
	out.Cost = CostTotals{TokenIn: in.Int64, TokenOut: outIn.Int64, Money: amount.Float64}

	// approval_requests 表尚未建立（迁移之前）时待审数按 0 算
	var hasApprovals bool
	// Python 那边是 .scalar()：没有行是 None，按假值算
	if err = tx.QueryRow(ctx, approvalsTableExists.SQL).Scan(&hasApprovals); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if hasApprovals {
		if err = tx.QueryRow(ctx, approvalsPendingCount.SQL).Scan(&out.ApprovalsPending); err != nil {
			return nil, err
		}
	}
	out.GeneratedAt = isoformat(s.now().UTC())
	return out, nil
}

// ─────────────────────────────────────────────────────────────
// 验收结论落地
// ─────────────────────────────────────────────────────────────

// VerificationSubmission：验收结论的提交（Python 的 `submission`；字段与 VerificationBody / VerdictSubmission 一致）。
type VerificationSubmission struct {
	TaskID       string
	Passed       bool
	WorkerID     string
	FencingToken int64
	Detail       any // dict；不是 dict 按 {} 处理
	Attempts     int64
}

// ApplyVerification：按验收结论推进任务并收尾：状态推进（经 lease 门面）、撤销凭证、审计入链。返回任务的最终状态。
//
// 两条路都走这里：独立进程的验收器经 /internal/verifications 提交，单进程模式下直接传入——保证终态事件与凭证撤销
// 不漏。
//
// 验收通过时任务已被请求取消的，按取消终结：最终状态是 dead_letter，审计记 task.cancelled。
func (s *Service) ApplyVerification(ctx context.Context, tx pgx.Tx, sub VerificationSubmission) (string, error) {
	taskID := sub.TaskID
	fenced := lease.Fenced{TaskID: taskID, WorkerID: sub.WorkerID, FencingToken: sub.FencingToken}
	var final string
	cancelled := false
	var err error
	if sub.Passed {
		outcome, err := s.leaseComplete(ctx, tx, fenced)
		if err != nil {
			return "", err
		}
		final = domain.StatusCompleted
		if outcome == lease.OutcomeCancelled {
			final, cancelled = domain.StatusDeadLetter, true
		}
	} else {
		task, err := s.Get(ctx, tx, taskID)
		if err != nil {
			return "", err
		}
		// str(detail.get("error") or "verification failed")
		errorText := "verification failed"
		if v := dictGet(sub.Detail, "error"); truthy(v) {
			errorText = py.Str(v)
		}
		var deadline *time.Time
		if task.DeadlineAt != nil {
			// 详情里的时间是自己 iso() 出来的，一定解析得回来；解析不了（列被手改成怪值）是
			// ValueError → 500
			var parsed py.DT
			var hasDeadline bool
			if parsed, hasDeadline, err = parseDT(*task.DeadlineAt); err != nil {
				return "", err
			}
			if hasDeadline {
				at := parsed.Instant()
				deadline = &at
			}
		}
		final, err = s.leaseFail(ctx, tx, lease.Failure{
			Fenced:      fenced,
			Error:       errorText,
			MaxAttempts: int(task.MaxAttempts),
			DeadlineAt:  deadline,
			Attempts:    int(sub.Attempts),
		})
		if err != nil {
			return "", err
		}
	}
	if _, err = s.revokeForTask(ctx, tx, taskID, "verified"); err != nil {
		return "", err
	}
	eventType := audit.TaskFailed
	if e, ok := finalEvents[final]; ok {
		eventType = e
	}
	if cancelled {
		eventType = audit.TaskCancelled
	}
	if _, err = s.recordTask(ctx, tx, taskID, audit.Entry{
		Type:    eventType,
		Actor:   "verifier",
		Payload: py.NewOD("passed", sub.Passed, "final_status", final),
	}); err != nil {
		return "", err
	}
	return final, nil
}

// taskStatuses：TaskStatus 的声明序——看板的状态分布按这个顺序补零。
var taskStatuses = []string{
	domain.StatusQueued, domain.StatusClaimed, domain.StatusRunning, domain.StatusVerifying,
	domain.StatusWaitingHuman, domain.StatusCompleted, domain.StatusFailed, domain.StatusLeaseExpired,
	domain.StatusDeadLetter, domain.StatusSuspendedSession,
}

// isolationLevels：IsolationLevel 的声明序。
var isolationLevels = []string{domain.IsolationStrong, domain.IsolationWorkspace, domain.IsolationDegraded}

// finalEvents：_FINAL_EVENT——验收之后任务的去向 → 审计事件；不在表里的一律按 task.failed。
var finalEvents = map[string]string{
	domain.StatusCompleted:  audit.TaskCompleted,
	domain.StatusQueued:     audit.TaskRequeued,
	domain.StatusDeadLetter: audit.TaskDeadLetter,
}
