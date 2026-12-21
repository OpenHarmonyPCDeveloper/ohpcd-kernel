package registry

// Package registry 是租户、工位与仓库的登记。
//
// RegisterWorker 是一台设备加入联邦的唯一入口，闸门是 join ticket：
//
//	1 字段校验（纯内存，不碰库）：os 在 os_kind 枚举内、isolation_level 在 IsolationLevel 内、
//	  capabilities 是非空字符串列表、max_concurrent_tasks >= 1；
//	2 票据：按 sha256(secret) 查到票据，未吊销、未过期、用量未满。行锁（FOR UPDATE）下判定并扣用量——
//	  同一张多次票的并发注册在这里排队，绝不会超发；
//	3 工位行：按 (tenant_id, hostname) upsert。workers 表没有这个唯一约束（原因见迁移 005 的说明），
//	  所以用事务级 advisory 锁把同一 (tenant_id, hostname) 的并发注册串行化，再「查到则更新、查不到则插入」；
//	  这一步之前先按票据限定的主机名把关（见下）；
//	4 签发 worker_token（24h，credential 模块）；审计 worker.registered。
//
// 重新注册（同租户同主机名）复用原 worker_id：running_tasks 归零、available 置回 TRUE，能力 / 版本 / 隔离级别 /
// 并发上限以本次为准，registered_at 保留首次时间。重新登记成功后，这个工位此前签发、还没有作废的 worker_token
// 全部作废（这一次签出的那一枚除外），作废了几枚记在 worker.registered 的审计载荷里（revoked_tokens）。
// 要单独提前作废一个工位的全部凭证仍然用 credential.Service.RevokeWorker。
// 登记与重新登记的审计 worker.registered 都带着这一次登记成的 Runner 协议版本（载荷的 protocol_version）：
// 工位从 1.3 重新登记成 1.1 之后又能用长期工位令牌调用任务级接口，审计链上要看得出这次变化。
//
// 票据限定的主机名——判定在锁住票据行之后、任何写入之前：
//
//	票据限定了主机名：登记的主机名必须与它相同；
//	票据没限定主机名：只能登记这个租户里还没有工位记录的主机名。主机名已经有工位记录（重新登记）的，必须用
//	  为这个主机名签发的票据。
//
// 两种拒绝都是 403 ticket_hostname_mismatch。主机名是登记时客户端自己报的，这条规矩不是设备认证：它挡的是
// 「拿一张通用票据顶掉已有的工位」，挡不住在同一台机器上冒用同一个主机名。
//
// 不变量：
//
//	R1 票据错误 / 过期 / 吊销 / 用尽 → 401，且工位表、票据用量、审计链都不留痕
//	R2 字段不合法 → 422，同样不留痕（校验全部在第一条 SQL 之前）
//	R3 max_uses=N 的票据无论多少并发注册，成功次数恰为 N，used_count == N
//	R4 同一 (tenant_id, hostname) 无论并发注册多少次，workers 里只有一行
//	R5 ListWorkers 的 online <=> 心跳在 lease.WorkerDeadAfter 之内
//	R6 限定了主机名的票据只能登记这个主机名；没限定的票据登记不了已有工位记录的主机名（都是 403，同样不留痕）
//	R7 重新登记之后，这个工位旧的 worker_token 一律失效，只有新签的那一枚可用
//
// 在线判定用 PG 的 now()：心跳时间戳由 lease 模块用 now() 写入，同一个时钟才可比。
// 票据过期用应用侧时钟（与签发 join ticket 时用的是同一个）。
// 事务边界由调用方负责；本包不 commit。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// Service：registry 的入口。零值不可用——注册成功后签发 worker_token 要用 credential.Service。
type Service struct {
	Cred *credential.Service
	Now  func() time.Time // 应用时钟（票据过期判定）；nil → time.Now()
}

// clock：读应用时钟。
func (s *Service) clock() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// 票据被拒的四个错误码。
const (
	CodeTicketInvalid   = "ticket_invalid"
	CodeTicketRevoked   = "ticket_revoked"
	CodeTicketExpired   = "ticket_expired"
	CodeTicketExhausted = "ticket_exhausted"

	// CodeTicketHostnameMismatch：登记的主机名与票据限定的不一致，或者已有工位记录的主机名拿了一张
	// 不限定的票据——403。
	CodeTicketHostnameMismatch = "ticket_hostname_mismatch"
)

// ticketHostnameMismatch：403 ticket_hostname_mismatch。文案对两种情况都成立：这台主机名要用为它签发的票据。
func ticketHostnameMismatch() *domain.Error {
	return domain.NewError(403, CodeTicketHostnameMismatch, "这台主机名已经有工位记录，需要用为这个主机名签发的票据")
}

// osKinds：与库里的 os_kind 枚举逐项一致（按码点升序放着，报错文案里要原样列出）。集成测试用 enum_range 钉住
// 两边同步。
var osKinds = []string{"arm", "browser", "container", "harmonyos", "linux", "macos", "windows"}

// OSKinds：受支持的 os 取值（码点升序）。
func OSKinds() []string { return append([]string(nil), osKinds...) }

// 各项上限。
const (
	MaxCapabilities    = 64
	MaxCapabilityChars = 64
	MaxHostnameChars   = 255
	MaxVersionChars    = 64
	MaxTenantNameChars = 128
	MaxConcurrentTasks = 1024
	MaxTaskTypes       = 32
	MaxProviderChars   = 32
	MaxFullNameChars   = 200
)

// RegisteredWorker：注册（或重新注册）成功的返回值。
type RegisteredWorker struct {
	WorkerID             string
	TenantID             string
	WorkerToken          string // String() 不带令牌：一句 log 不该把它写出去
	ExpiresAt            time.Time
	HeartbeatIntervalSec int
}

func (r RegisteredWorker) String() string {
	return fmt.Sprintf("RegisteredWorker{WorkerID:%s TenantID:%s ExpiresAt:%s HeartbeatIntervalSec:%d}",
		r.WorkerID, r.TenantID, r.ExpiresAt.UTC().Format(time.RFC3339), r.HeartbeatIntervalSec)
}

// GoString：%#v 也走脱敏后的文本。
func (r RegisteredWorker) GoString() string { return r.String() }

// Worker 的形状（snake_case 键、时间 ISO8601 Z 结尾）。字段声明序就是 JSON 的键序。
type Worker struct {
	WorkerID           string  `json:"worker_id"`
	TenantID           string  `json:"tenant_id"`
	Hostname           string  `json:"hostname"`
	OS                 string  `json:"os"`
	Capabilities       any     `json:"capabilities"` // jsonb 列读回的值（数组 → []any）
	TaskTypes          any     `json:"task_types"`
	MaxConcurrentTasks int     `json:"max_concurrent_tasks"`
	RunningTasks       int     `json:"running_tasks"`
	Available          bool    `json:"available"`
	Version            string  `json:"version"`
	IsolationLevel     string  `json:"isolation_level"`
	LastHeartbeatAt    *string `json:"last_heartbeat_at"` // nil → null
	Online             bool    `json:"online"`
	RegisteredAt       *string `json:"registered_at"`
	// 所在的工位组
	WorkerGroup WorkerGroupRef `json:"worker_group"`
}

// WorkerGroupRef：工位所在的工位组——Worker 形状里的 worker_group（组编号与组名；组查不到时名字是 null）。
type WorkerGroupRef struct {
	GroupID string  `json:"group_id"`
	Name    *string `json:"name"`
}

// Repository：登记过的仓库。字段声明序就是 JSON 的键序。
type Repository struct {
	RepoID    string  `json:"repo_id"`
	TenantID  string  `json:"tenant_id"`
	Provider  string  `json:"provider"`
	FullName  string  `json:"full_name"`
	CreatedAt *string `json:"created_at"`
}

// ─────────────────────────────────────────────────────────────
// 入参校验（全部在 SQL 之前；不合法一律 422 且不留痕）
// ─────────────────────────────────────────────────────────────

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

func hasControlChars(s string) bool {
	for _, r := range s {
		if isControl(r) {
			return true
		}
	}
	return false
}

// textArg：_text——标识类文本：非空、无首尾空白、无控制字符、长度受限（按字符数）。
func textArg(value any, name string, maxChars int) (string, error) {
	s, ok := value.(string)
	if !ok || s == "" || s != py.Strip(s) {
		return "", domain.Validation(name + " 必须是非空字符串（不含首尾空白）")
	}
	if py.Len(s) > maxChars || hasControlChars(s) {
		return "", domain.Validation(fmt.Sprintf("%s 长度须 ≤ %d 且不能含控制字符", name, maxChars))
	}
	return s, nil
}

// VersionArg：登记时对 version 的那一套校验（非空、无首尾空白、无控制字符、长度不超过 MaxVersionChars）。心跳带来的
// runner_version（协议 1.4）写的也是这一列，照同一套来；版本号会显示在管理后台与门户的工位页上，不当成可以随意长的文字。
func VersionArg(value any, name string) (string, error) {
	return textArg(value, name, MaxVersionChars)
}

// listOf：isinstance(value, list)——还没定型的数组值（API 层解出来的 JSON）。
func listOf(value any) ([]any, bool) {
	switch v := value.(type) {
	case []any:
		return v, true
	case []string:
		out := make([]any, len(v))
		for i, s := range v {
			out[i] = s
		}
		return out, true
	}
	return nil, false
}

func containsString(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// dedupeItems：_capabilities / _task_types 共用的逐项校验——去空白、去重（保序）、数量上限。
func dedupeItems(items []any, name string, maxItems int) ([]string, error) {
	out := make([]string, 0, len(items))
	for i, item := range items {
		s, ok := item.(string)
		if !ok || py.Strip(s) == "" {
			return nil, domain.Validation(fmt.Sprintf("%s[%d] 必须是非空字符串", name, i))
		}
		clean := py.Strip(s)
		if py.Len(clean) > MaxCapabilityChars || hasControlChars(clean) {
			return nil, domain.Validation(fmt.Sprintf("%s[%d] 非法（过长或含控制字符）", name, i))
		}
		if !containsString(out, clean) {
			out = append(out, clean)
		}
	}
	if len(out) > maxItems {
		return nil, domain.Validation(fmt.Sprintf("%s 最多 %d 项", name, maxItems))
	}
	return out, nil
}

// capabilitiesArg：_capabilities——非空字符串列表；空白项或非字符串项一律拒绝。
func capabilitiesArg(value any) ([]string, error) {
	items, ok := listOf(value)
	if !ok || len(items) == 0 {
		return nil, domain.Validation("capabilities 必须是非空数组")
	}
	return dedupeItems(items, "capabilities", MaxCapabilities)
}

// maxConcurrentArg：_max_concurrent——必须是整数（布尔不算），1..MaxConcurrentTasks。
func maxConcurrentArg(value any) (int, error) {
	n, ok := pyInt(value)
	if !ok {
		return 0, domain.Validation("max_concurrent_tasks 必须是整数")
	}
	if n < 1 || n > MaxConcurrentTasks {
		return 0, domain.Validation(fmt.Sprintf("max_concurrent_tasks 必须在 1..%d", MaxConcurrentTasks))
	}
	return int(n), nil
}

// pyInt：isinstance(value, int) 且不是 bool。小数不算整数——1.0 也不算，Python 那边同样拒（API 层的
// 请求体模型先把 JSON 的数整型化，到这里的 int 是已经过 pydantic 的）。过了 pydvalid 的整数在 Go 这边是
// 整数字面量的 json.Number，同样算。超出 int64 的整数也是 Python 的 int：按同号的极值带回——调用方随后
// 比大小，结论与任意精度的一致。
func pyInt(value any) (int64, bool) {
	switch v := value.(type) {
	case bool:
		return 0, false
	case int:
		return int64(v), true
	case int64:
		return v, true
	case json.Number:
		if py.IsFloatLiteral(v.String()) {
			return 0, false
		}
		n, err := strconv.ParseInt(v.String(), 10, 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// taskTypesArg：_task_types——工位会执行的任务类型（payload.type）。nil = 不限（空数组）。
func taskTypesArg(value any) ([]string, error) {
	if value == nil {
		return []string{}, nil
	}
	items, ok := listOf(value)
	if !ok {
		return nil, domain.Validation("task_types 必须是数组")
	}
	return dedupeItems(items, "task_types", MaxTaskTypes)
}

// isolationLevels：IsolationLevel 的成员，按声明序（报错文案里要原样列出）。
var isolationLevels = []string{domain.IsolationStrong, domain.IsolationWorkspace, domain.IsolationDegraded}

// isolationArg：_isolation——IsolationLevel(value).value；不是三级之一就 422，文案里列出全部级别。
func isolationArg(value any) (string, error) {
	s, ok := value.(string)
	if ok && containsString(isolationLevels, s) {
		return s, nil
	}
	return "", domain.Validation("isolation_level 必须是 " + pyListRepr(isolationLevels) + " 之一")
}

// uuidArg：_uuid_or_422——必须是 UUID，返回规范写法（小写带连字符）。
func uuidArg(value any, name string) (control.UUID, error) {
	if s, ok := value.(string); ok {
		if u, err := control.ParseUUID(s); err == nil {
			return u, nil
		}
	}
	return control.UUID{}, domain.Validation(name + " 必须是 UUID")
}

// aliveSecs：_alive_secs——必须是正的时长；返回秒数。
func aliveSecs(within time.Duration) (float64, error) {
	if within <= 0 {
		return 0, domain.Validation("alive_within 必须是正的 timedelta")
	}
	return within.Seconds(), nil
}

// providerArg：_provider——去空白、转小写，再按 ^[a-z0-9][a-z0-9_-]{0,31}$ 校验。
func providerArg(value any) (string, error) {
	provider := ""
	if s, ok := value.(string); ok {
		provider = py.Lower(py.Strip(s))
	}
	if !providerRe.MatchString(provider) {
		return "", domain.Validation("provider 必须是小写字母数字（atomgit / github / gitee …）")
	}
	return provider, nil
}

// fullNameArg：_full_name——owner/repo 或 group/subgroup/repo，统一存小写。
//
// 每一小段都得是一个普通的名字：单独的 . 与 .. 虽然过了正则（字符都在允许的范围里），却不是仓库在平台上
// 可能的名字，还会被有的工具当成路径来解释（接入层按仓库名拼本地目录、拼取源码包的地址）。
func fullNameArg(value any) (string, error) {
	name := ""
	if s, ok := value.(string); ok {
		name = py.Lower(py.Strip(s))
	}
	if py.Len(name) > MaxFullNameChars || !fullNameRe.MatchString(name) || hasDotSegment(name) {
		return "", domain.Validation("full_name 必须是 owner/repo 形式（只含字母、数字、. _ -）")
	}
	return name, nil
}

// hasDotSegment：`any(seg in (".", "..") for seg in name.split("/"))`。
func hasDotSegment(name string) bool {
	for _, seg := range strings.Split(name, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// ─────────────────────────────────────────────────────────────
// 给别的包用的三个入参校验（多仓接入起对外公开：normalize_provider / normalize_full_name /
// uuid_or_422 就是上面三个私有函数的别名，语义与文案不变）
// ─────────────────────────────────────────────────────────────

// UUIDOr422：uuid_or_422——必须是 UUID，返回规范写法（小写带连字符）；不是就 422。
func UUIDOr422(value any, name string) (string, error) {
	u, err := uuidArg(value, name)
	if err != nil {
		return "", err
	}
	return u.String(), nil
}

// NormalizeProvider：normalize_provider——去空白、转小写，再按 ^[a-z0-9][a-z0-9_-]{0,31}$ 校验。
func NormalizeProvider(value any) (string, error) { return providerArg(value) }

// NormalizeFullName：normalize_full_name——owner/repo 或 group/subgroup/repo，统一存小写。
func NormalizeFullName(value any) (string, error) { return fullNameArg(value) }

// pyListRepr：Python 的 repr(list[str])——['strong', 'workspace', 'degraded']。
func pyListRepr(items []string) string {
	parts := make([]string, len(items))
	for i, s := range items {
		parts[i] = py.ReprStr(s)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// ─────────────────────────────────────────────────────────────
// 时间
// ─────────────────────────────────────────────────────────────

// ISO：_iso——时间 → ISO8601 UTC、Z 结尾（前后端契约）；nil → nil。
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

// ─────────────────────────────────────────────────────────────
// SQL（:name 绑定，由 control.Stmt 展开成 $n）
// ─────────────────────────────────────────────────────────────

var insertTenant = control.MustCompile("INSERT INTO tenants (tenant_id, name) VALUES (CAST(:tenant_id AS uuid), :name) " +
	"ON CONFLICT (name) DO NOTHING")
var insertTenantByID = control.MustCompile("INSERT INTO tenants (tenant_id, name) VALUES (CAST(:tenant_id AS uuid), :name) " +
	"ON CONFLICT (tenant_id) DO NOTHING")
var tenantByName = control.MustCompile("SELECT tenant_id FROM tenants WHERE name = :name")

// 每个租户有一个默认工位组：票据没指定组时，登记出来的工位进这里。
// 并发调用安全：部分唯一索引 worker_groups_one_default_per_tenant 挡住重复建立。
const DefaultGroupName = "Default"

var insertDefaultGroup = control.MustCompile(`
    INSERT INTO worker_groups (group_id, tenant_id, name, description, visibility, is_default,
                               created_by, updated_by)
    SELECT gen_random_uuid(), CAST(:tenant_id AS uuid), :name,
           '自动建立：对全部仓库可用', 'all', TRUE, 'system', 'system'
    WHERE NOT EXISTS (
        SELECT 1 FROM worker_groups g
        WHERE g.tenant_id = CAST(:tenant_id AS uuid) AND g.is_default
    )
    ON CONFLICT (tenant_id) WHERE is_default DO NOTHING
`)
var defaultGroupOfTenant = control.MustCompile(
	"SELECT group_id FROM worker_groups " +
		"WHERE tenant_id = CAST(:tenant_id AS uuid) AND is_default")
var groupOfTicket = control.MustCompile(
	"SELECT g.group_id, g.tenant_id FROM worker_groups g " +
		"WHERE g.group_id = CAST(:group_id AS uuid)")

// 行锁：判定与扣用量在同一把锁下完成，多次票的并发注册在这里排队。
// worker_group_id：用这张票据登记的工位进哪个组；空 = 租户的默认组。
var lockTicket = control.MustCompile(`
    SELECT ticket_id, tenant_id, expires_at, revoked_at, used_count, max_uses, worker_group_id
    FROM join_tickets WHERE secret_hash = :secret_hash FOR UPDATE
`)
var consumeTicket = control.MustCompile(
	"UPDATE join_tickets SET used_count = used_count + 1 WHERE ticket_id = CAST(:ticket_id AS uuid)")

// 事务级 advisory 锁：同一 (tenant_id, hostname) 的注册串行化。hashtext 只有 32 位，
// 不同键撞上只是多排一次队，不影响正确性。
var lockRegistration = control.MustCompile("SELECT pg_advisory_xact_lock(hashtext(:key))")

// 票据限定的主机名；空 = 不限定。
//
// 单独发一条语句，不并进 lockTicket 的列表：那一条的原文被 Python 金样逐字钉着（golden_flows_test.go），
// Python 版的语句里没有这一列。调用之前票据行已经 FOR UPDATE 锁住，读到的值不会再变。
var ticketHostnameStmt = control.MustCompile(
	"SELECT hostname FROM join_tickets WHERE ticket_id = CAST(:ticket_id AS uuid)")

// ticketHostnameOf：读票据限定的主机名；没限定回 nil。
func ticketHostnameOf(ctx context.Context, tx pgx.Tx, ticketID control.UUID) (*string, error) {
	values, err := ticketHostnameStmt.Args(map[string]any{"ticket_id": ticketID})
	if err != nil {
		return nil, err
	}
	var bound *string
	if err := tx.QueryRow(ctx, ticketHostnameStmt.SQL, values...).Scan(&bound); err != nil {
		return nil, err
	}
	return bound, nil
}

// workers 表已有同主机名的多行时（历史数据）取最早登记的那一行。
var findWorker = control.MustCompile("SELECT worker_id FROM workers WHERE tenant_id = CAST(:tenant_id AS uuid) " +
	"AND hostname = :hostname ORDER BY registered_at, worker_id LIMIT 1")

// 重新注册：计数归零、重新可领。旧租约到期后由 reaper 回收并 GREATEST(0, n-1) 回落。
var updateWorker = control.MustCompile(`
    UPDATE workers
    SET os = :os, capabilities = CAST(:capabilities AS jsonb),
        task_types = CAST(:task_types AS jsonb),
        max_concurrent_tasks = :max_concurrent_tasks, version = :version,
        isolation_level = :isolation_level,
        available = TRUE, running_tasks = 0, last_heartbeat_at = now()
    WHERE worker_id = CAST(:worker_id AS uuid)
`)
var insertWorker = control.MustCompile(`
    INSERT INTO workers (worker_id, tenant_id, hostname, os, capabilities, task_types,
                         max_concurrent_tasks, version, isolation_level, worker_group_id)
    VALUES (CAST(:worker_id AS uuid), CAST(:tenant_id AS uuid), :hostname, :os,
            CAST(:capabilities AS jsonb), CAST(:task_types AS jsonb),
            :max_concurrent_tasks, :version, :isolation_level, CAST(:worker_group_id AS uuid))
`)

// online 用 PG 的 now()：心跳时间戳是 lease 模块用 now() 写的，同一个时钟才可比。
// 连表读出所在的工位组；两张表都有 tenant_id，所以条件里要写表别名。
var workerSelect = `
    SELECT w.worker_id, w.tenant_id, w.hostname, w.os, w.capabilities, w.task_types,
           w.max_concurrent_tasks, w.running_tasks, w.available, w.version, w.isolation_level,
           w.last_heartbeat_at, w.registered_at, w.worker_group_id, g.name AS group_name,
           w.last_heartbeat_at > now() - make_interval(secs => :alive_secs) AS online
    FROM workers w LEFT JOIN worker_groups g ON g.group_id = w.worker_group_id
`
var workerOrder = "ORDER BY w.last_heartbeat_at DESC, w.hostname, w.worker_id"

var listWorkersStmt = control.MustCompile(workerSelect + workerOrder)
var listWorkersOfTenant = control.MustCompile(
	workerSelect + "WHERE w.tenant_id = CAST(:tenant_id AS uuid) " + workerOrder)
var getWorkerStmt = control.MustCompile(workerSelect + "WHERE w.worker_id = CAST(:worker_id AS uuid)")

// ─────────────────────────────────────────────────────────────
// 仓库登记（CI 接入：tasks.repo_id / runs.repo_id 的来源）
// ─────────────────────────────────────────────────────────────
// 接入层拿到 webhook 里的 repository.full_name 后先来这里登记（幂等：同租户 + provider + full_name 只有一行），
// 之后建 run / 建任务才能带 repo_id。
//
// full_name 统一存小写：GitHub / AtomGit 的 owner/repo 大小写不敏感，webhook 里的写法
// 却不一定一致——不归一化，同一个仓库会登记成两行。展示时需要原始写法的话由接入层自己带。

var providerRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// owner/repo 或 group/subgroup/repo：每一段是字母数字加 . _ -，不允许空段
var fullNameRe = regexp.MustCompile(`^[a-z0-9_.\-]+(?:/[a-z0-9_.\-]+)+$`)

// listRepositories 的 q：full_name 的前缀，只许字母数字和 . _ - /
var listQRe = regexp.MustCompile(`^[a-z0-9_./\-]*$`)

var insertRepository = control.MustCompile(`
    INSERT INTO repositories (repo_id, tenant_id, provider, full_name)
    VALUES (CAST(:repo_id AS uuid), CAST(:tenant_id AS uuid), :provider, :full_name)
`)
var repositorySelect = `
    SELECT repo_id, tenant_id, provider, full_name, created_at
    FROM repositories
`
var repositoryByName = control.MustCompile(repositorySelect +
	"WHERE tenant_id = CAST(:tenant_id AS uuid) AND provider = :provider " +
	"AND full_name = :full_name")
var getRepositoryStmt = control.MustCompile(repositorySelect + "WHERE repo_id = CAST(:repo_id AS uuid)")
var tenantExists = control.MustCompile("SELECT 1 FROM tenants WHERE tenant_id = CAST(:tenant_id AS uuid)")

// 按（托管平台, 仓库名）找登记过的仓库——不分租户，登记得早的排在前面。接入层建构建时只知道「托管平台 + 仓库名」：
// 同一个仓库可能登记在多个租户下，调用方据此决定挂在哪一行上（见 runs 的建 run）。
var repositoriesNamedStmt = control.MustCompile(repositorySelect +
	"WHERE provider = :provider AND full_name = :full_name ORDER BY created_at, repo_id")

// visibleRepository：只按申请人过滤的可见范围条件（非管理员只看「自己申请接入的仓库」；申请人一栏为空的系统登记仓库
// 不在里面；比较不分大小写）。实际查询用的是下面的 MemberVisible，这个常量只为与 Python 版的金样对照而保留
// （registry/golden_test.go 的 rgTexts 钉着它的原文）。
const visibleRepository = "lower(requested_by) = :viewer"

// MemberVisible：仓库对某个登录用户可见的 SQL 条件（ADR-008 D3）——「申请人本人，或者成员表里有这个人」。
// 仓库、构建记录、任务、仓库登记四处按可见范围过滤的 SQL 都用它：放在 registry 里是因为这四个包
// （repos、runs、scheduler 与本包）只有本包是被其余三个都引用的那一个。
//
// alias 是 repositories 在这条语句里的别名（没有别名时给空串，条件里就写表名）。条件用到命名参数 :viewer——
// 调用方给小写的用户名（与 lower(requested_by) 比较的既有约定相同）；username_lower 是写入成员表时按
// lower(username) 算的。没有申请人的系统登记仓库（requested_by 为空）只有成员表里有的人才看得到。
//
// 子查询里对外层仓库的引用必须带上别名或表名：裸写 repo_id 会被解析成 rm.repo_id（内层作用域优先），
// 条件就成了「任何仓库的任何成员」——那样一个人只要是某一个仓库的成员，就看得到全部仓库。
func MemberVisible(alias string) string {
	repo := alias
	if repo == "" {
		repo = "repositories"
	}
	return "(lower(" + repo + ".requested_by) = :viewer OR EXISTS (SELECT 1 FROM repo_members rm" +
		" WHERE rm.repo_id = " + repo + ".repo_id AND rm.username_lower = :viewer))"
}

// listRepoCache：listRepositories 按 WHERE 子句拼出来的两条语句（子句只有固定的几种组合），编译一次反复用。
var listRepoCache sync.Map // string -> *listRepoStmts

type listRepoStmts struct {
	count *control.Stmt
	rows  *control.Stmt
}

func listRepoStmtsFor(clause string) (*listRepoStmts, error) {
	if cached, ok := listRepoCache.Load(clause); ok {
		return cached.(*listRepoStmts), nil
	}
	count, err := control.Compile("SELECT count(*) FROM repositories" + clause)
	if err != nil {
		return nil, err
	}
	rows, err := control.Compile(repositorySelect + clause + " ORDER BY provider, full_name LIMIT :limit OFFSET :offset")
	if err != nil {
		return nil, err
	}
	actual, _ := listRepoCache.LoadOrStore(clause, &listRepoStmts{count: count, rows: rows})
	return actual.(*listRepoStmts), nil
}

// ─────────────────────────────────────────────────────────────
// 查询小工具
// ─────────────────────────────────────────────────────────────

// run：执行一条不取结果的语句。
func run(ctx context.Context, tx pgx.Tx, stmt *control.Stmt, args map[string]any) error {
	values, err := stmt.Args(args)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, stmt.SQL, values...)
	return err
}

func anySlice(items []string) []any {
	out := make([]any, len(items))
	for i, s := range items {
		out[i] = s
	}
	return out
}

// jsonText：json.dumps(value, ensure_ascii=False)——进 jsonb 列的实参。分隔符是 json.dumps 的缺省值
// （逗号与冒号后面带空格）：PG 解析后无差别，但 SQL 实参的原文要与 Python 一致。
func jsonText(items []string) (string, error) {
	return py.DumpsSeps(anySlice(items), py.SpacedJSON)
}

// decodeJSON：jsonb 列的文本 → 值（NULL → nil）；键序照 PG 的输出。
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
// 接口
// ─────────────────────────────────────────────────────────────

// EnsureTenant：按名字取租户 id；不存在就建。并发调用安全（tenants.name 唯一）。返回 tenant_id。
func (s *Service) EnsureTenant(ctx context.Context, tx pgx.Tx, name string) (string, error) {
	clean, err := textArg(name, "name", MaxTenantNameChars)
	if err != nil {
		return "", err
	}
	id, err := control.NewUUID4()
	if err != nil {
		return "", err
	}
	if err := run(ctx, tx, insertTenant, map[string]any{"tenant_id": id, "name": clean}); err != nil {
		return "", err
	}
	values, err := tenantByName.Args(map[string]any{"name": clean})
	if err != nil {
		return "", err
	}
	var found control.UUID
	if err := tx.QueryRow(ctx, tenantByName.SQL, values...).Scan(&found); err != nil {
		return "", err
	}
	// 新租户同时有它的默认工位组；已有的租户这一条什么都不做
	if _, err := EnsureDefaultGroup(ctx, tx, found.String()); err != nil {
		return "", err
	}
	return found.String(), nil
}

// DefaultTenantName：控制面给配置里的默认租户补建那一行时用的名字（名字被别的租户占了就在后面加序号）。
const DefaultTenantName = "default"

// EnsureConfiguredTenant：配置里的默认租户（OHPCD_CONTROL_DEFAULT_TENANT_ID）在表里要有对应的一行——申请接入的仓库、
// 登记的工位、任务都挂在它下面。安装脚本只生成编号、不建这一行，所以控制面启动时在这里补上：
// 这个编号已经有行了就什么都不做；没有就建一行（名字 default，被占了换一个），再建它的默认工位组。
// 返回这一回有没有建。编号不是 UUID 时是 422（配置写错了，启动时就该发现）。
func (s *Service) EnsureConfiguredTenant(ctx context.Context, tx pgx.Tx, tenantID string) (bool, error) {
	tid, err := control.ParseUUID(tenantID)
	if err != nil {
		return false, domain.Validation("默认租户的编号必须是 UUID")
	}
	exists, err := tenantRowExists(ctx, tx, tid)
	if err != nil {
		return false, err
	}
	if exists {
		return false, nil
	}
	created := false
	for attempt := 1; attempt < 10 && !created; attempt++ {
		name := DefaultTenantName
		if attempt > 1 {
			name = fmt.Sprintf("%s-%d", DefaultTenantName, attempt)
		}
		err := control.InSavepoint(ctx, tx, func(tx pgx.Tx) error {
			return run(ctx, tx, insertTenantByID, map[string]any{"tenant_id": tid, "name": name})
		})
		if err == nil {
			created = true
			break
		}
		if !control.IsIntegrityError(err) {
			return false, err
		}
		// 名字被别的租户占了（tenants.name 唯一）：换一个名字再试
	}
	// 没建上也不再按失败处理：查一遍，这一刻表里有这一行就行（比如两个进程同时启动，另一个已经建了）
	exists, err = tenantRowExists(ctx, tx, tid)
	if err != nil {
		return false, err
	}
	if !exists {
		return false, domain.Conflict("无法建立配置里的默认租户").WithCode("default_tenant_missing")
	}
	if _, err := EnsureDefaultGroup(ctx, tx, tid.String()); err != nil {
		return false, err
	}
	return created, nil
}

// tenantRowExists：tenants 表里有没有这个编号的一行。
func tenantRowExists(ctx context.Context, tx pgx.Tx, tid control.UUID) (bool, error) {
	values, err := tenantExists.Args(map[string]any{"tenant_id": tid})
	if err != nil {
		return false, err
	}
	var one int
	err = tx.QueryRow(ctx, tenantExists.SQL, values...).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// EnsureDefaultGroup：这个租户的默认工位组；没有就建一个，返回组编号。
//
// 自动建出来的组名叫 Default，对全部仓库可用。极少数情况下这个名字已经被别的组占用（默认组被改名，之后又建了一个
// 叫 Default 的组，而租户又没有默认组）：换一个名字再试。建不出来（九个名字都撞上）是 409 default_group_missing。
// 包级函数：建租户（EnsureTenant）与新工位进默认组（RegisterWorker）都走它，工位组模块不需要另存一份。
func EnsureDefaultGroup(ctx context.Context, tx pgx.Tx, tenantID string) (string, error) {
	tid, err := control.ParseUUID(tenantID)
	if err != nil {
		return "", fmt.Errorf("registry: tenant_id 不是 UUID")
	}
	for attempt := 1; attempt < 10; attempt++ {
		name := DefaultGroupName
		if attempt > 1 {
			name = fmt.Sprintf("%s-%d", DefaultGroupName, attempt)
		}
		insertErr := control.InSavepoint(ctx, tx, func(tx pgx.Tx) error {
			return run(ctx, tx, insertDefaultGroup, map[string]any{"tenant_id": tid, "name": name})
		})
		if insertErr == nil {
			break
		}
		if !control.IsIntegrityError(insertErr) {
			return "", insertErr
		}
	}
	values, err := defaultGroupOfTenant.Args(map[string]any{"tenant_id": tid})
	if err != nil {
		return "", err
	}
	var groupID *control.UUID
	if err := tx.QueryRow(ctx, defaultGroupOfTenant.SQL, values...).Scan(&groupID); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	if groupID == nil || err != nil {
		return "", domain.Conflict("无法建立租户的默认工位组").WithCode("default_group_missing")
	}
	return groupID.String(), nil
}

// groupForNewWorker：新登记的工位进哪个工位组。
//
// 票据指定了组就用那个组；没指定就进租户的默认组。组记在库里，工位自己说了不算：票据指定的组不存在或不属于这张
// 票据的租户，按票据无效处理（抛出时还没有任何写入）。
func groupForNewWorker(ctx context.Context, tx pgx.Tx, tenantID string, wanted *control.UUID) (string, error) {
	if wanted == nil {
		return EnsureDefaultGroup(ctx, tx, tenantID)
	}
	values, err := groupOfTicket.Args(map[string]any{"group_id": *wanted})
	if err != nil {
		return "", err
	}
	var groupID, groupTenant *control.UUID
	err = tx.QueryRow(ctx, groupOfTicket.SQL, values...).Scan(&groupID, &groupTenant)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	if err != nil {
		return "", err
	}
	if groupID == nil || groupTenant == nil || groupTenant.String() != tenantID {
		return "", domain.UnauthorizedCode(CodeTicketInvalid, "join ticket 无效")
	}
	return wanted.String(), nil
}

// setWorkerProtocol：工位讲的 Runner 协议次版本（协议 1.1；列 protocol_minor 缺省 10）。
var setWorkerProtocol = control.MustCompile(
	"UPDATE workers SET protocol_minor = :protocol_minor WHERE worker_id = :worker_id")

// protocolArg：登记时的 protocol_version——nil 或空串按 1.0，其余交给 domain.ProtocolWorkerMinor（认 1.0、1.1、1.2 与 1.3；
// 讲 1.2 的工位认领时可以得到源码直连的指示，见 api 包的源码直连那一部分；讲 1.3 的工位
// 得到任务级凭据，见 credential 的任务级凭据那一部分）。
func protocolArg(value any) (int, error) {
	text, _ := value.(string)
	if text == "" && value != nil {
		return 0, domain.Validation("protocol_version 必须是字符串")
	}
	return domain.ProtocolWorkerMinor(text)
}

// RegisterInput：注册请求的字段。值多半还没定型——逐项校验类型。
type RegisterInput struct {
	TicketSecret       any
	Hostname           any
	OS                 any
	Capabilities       any
	MaxConcurrentTasks any
	Version            any
	IsolationLevel     any
	TaskTypes          any // nil = 不限
	// ProtocolVersion：工位讲的 Runner 协议版本（协议 1.1 的字段，登记时可以带；nil / 空串 = 1.0）。
	ProtocolVersion any
}

// RegisterWorker：凭 join ticket 注册（或重新注册）一个工位，返回 worker_token 等信息。
//
// 失败一律在任何写入之前：票据问题 401（ticket_invalid / ticket_expired / ticket_revoked / ticket_exhausted），
// 字段问题 422，主机名与票据对不上 403（ticket_hostname_mismatch，见包说明）。成功时扣一次票据用量。
func (s *Service) RegisterWorker(ctx context.Context, tx pgx.Tx, in RegisterInput) (*RegisteredWorker, error) {
	host, err := textArg(in.Hostname, "hostname", MaxHostnameChars)
	if err != nil {
		return nil, err
	}
	osName, _ := in.OS.(string)
	if !containsString(osKinds, osName) {
		return nil, domain.Validation("os 必须是 " + pyListRepr(osKinds) + " 之一")
	}
	caps, err := capabilitiesArg(in.Capabilities)
	if err != nil {
		return nil, err
	}
	maxTasks, err := maxConcurrentArg(in.MaxConcurrentTasks)
	if err != nil {
		return nil, err
	}
	ver, err := textArg(in.Version, "version", MaxVersionChars)
	if err != nil {
		return nil, err
	}
	level, err := isolationArg(in.IsolationLevel)
	if err != nil {
		return nil, err
	}
	types, err := taskTypesArg(in.TaskTypes)
	if err != nil {
		return nil, err
	}
	minor, err := protocolArg(in.ProtocolVersion)
	if err != nil {
		return nil, err
	}
	secret, _ := in.TicketSecret.(string)
	if secret == "" {
		return nil, domain.UnauthorizedCode(CodeTicketInvalid, "缺少 join ticket")
	}

	sum := sha256.Sum256([]byte(secret))
	values, err := lockTicket.Args(map[string]any{"secret_hash": hex.EncodeToString(sum[:])})
	if err != nil {
		return nil, err
	}
	var ticket struct {
		id                 control.UUID
		tenant             control.UUID
		expiresAt, revoked pgtype.Timestamptz
		used, max          int
		group              *control.UUID // 票据指定的工位组；空 = 租户的默认组
	}
	err = tx.QueryRow(ctx, lockTicket.SQL, values...).Scan(
		&ticket.id, &ticket.tenant, &ticket.expiresAt, &ticket.revoked, &ticket.used, &ticket.max, &ticket.group)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.UnauthorizedCode(CodeTicketInvalid, "join ticket 无效")
	}
	if err != nil {
		return nil, err
	}
	switch {
	case ticket.revoked.Valid:
		return nil, domain.UnauthorizedCode(CodeTicketRevoked, "join ticket 已吊销")
	case !s.clock().Before(ticket.expiresAt.Time):
		return nil, domain.UnauthorizedCode(CodeTicketExpired, "join ticket 已过期")
	case ticket.used >= ticket.max:
		return nil, domain.UnauthorizedCode(CodeTicketExhausted, "join ticket 的使用次数已用尽")
	}

	tenantID := ticket.tenant.String()
	if err := run(ctx, tx, lockRegistration, map[string]any{
		"key": "ohpcd_control.registry.register:" + tenantID + ":" + host,
	}); err != nil {
		return nil, err
	}
	// 同一 (tenant_id, hostname) 的注册到这里已经串行化
	bound, err := ticketHostnameOf(ctx, tx, ticket.id)
	if err != nil {
		return nil, err
	}
	values, err = findWorker.Args(map[string]any{"tenant_id": ticket.tenant, "hostname": host})
	if err != nil {
		return nil, err
	}
	var existing control.UUID
	err = tx.QueryRow(ctx, findWorker.SQL, values...).Scan(&existing)
	reRegister := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	// 票据限定的主机名：两种拒绝都在任何写入之前，票据用量也不扣
	switch {
	case bound != nil && *bound != host:
		// 限定了主机名的票据只能登记这个主机名
		return nil, ticketHostnameMismatch()
	case reRegister && bound == nil:
		// 这个主机名已经有工位记录：重新登记只能用为它签发的票据
		return nil, ticketHostnameMismatch()
	}

	capsText, err := jsonText(caps)
	if err != nil {
		return nil, err
	}
	typesText, err := jsonText(types)
	if err != nil {
		return nil, err
	}
	params := map[string]any{
		"hostname":             host,
		"os":                   osName,
		"capabilities":         capsText,
		"task_types":           typesText,
		"max_concurrent_tasks": maxTasks,
		"version":              ver,
		"isolation_level":      level,
	}
	var workerID string
	var groupID any // 新登记的工位进了哪个组；重新登记时是 nil（组没动，审计载荷里是 null）
	// 登记人：首次登记取所用票据的签发人，重新登记沿用这一台工位原来的登记人（重新登记不改这一列）。
	var registrant *string
	workerUUID := existing
	if reRegister {
		workerID = existing.String()
		state, err := WorkerStateOf(ctx, tx, workerID)
		if err != nil {
			return nil, err
		}
		registrant = state.RegisteredBy
		// 重新登记只更新属性：工位所在的组由管理员在门户里调整，拿一张别的组的票据重新登记不会把它挪走
		// UPDATE 按 worker_id 定位，语句里没有 :hostname。control.Stmt.Args 对多出来的键报错（拼错的键当场暴露），所以这里只给它要的
		if err := run(ctx, tx, updateWorker, map[string]any{
			"worker_id":            existing,
			"os":                   osName,
			"capabilities":         capsText,
			"task_types":           typesText,
			"max_concurrent_tasks": maxTasks,
			"version":              ver,
			"isolation_level":      level,
		}); err != nil {
			return nil, err
		}
	} else {
		id, err := control.NewUUID4()
		if err != nil {
			return nil, err
		}
		workerID = id.String()
		workerUUID = id
		params["worker_id"] = id
		params["tenant_id"] = ticket.tenant
		if groupID, err = groupForNewWorker(ctx, tx, tenantID, ticket.group); err != nil {
			return nil, err
		}
		params["worker_group_id"] = groupID
		if err := run(ctx, tx, insertWorker, params); err != nil {
			return nil, err
		}
		// 登记人：所用票据的签发人。insertWorker 的原文被 Python 金样逐字钉着，这一列单独写一句。
		if registrant, err = ticketIssuerOf(ctx, tx, ticket.id); err != nil {
			return nil, err
		}
		if err := run(ctx, tx, setWorkerRegistrant, map[string]any{
			"worker_id": workerUUID, "registered_by": registrant,
		}); err != nil {
			return nil, err
		}
	}

	// 协议版本（协议 1.1）：记在工位上，认领时按它筛任务。两条登记语句的原文被 Python 金样逐字钉着，
	// 这一列单独写一句。没带 protocol_version 按 1.0——老工位重新登记时也就回到 10。
	if err := run(ctx, tx, setWorkerProtocol, map[string]any{
		"worker_id": workerUUID, "protocol_minor": minor,
	}); err != nil {
		return nil, err
	}
	if err := run(ctx, tx, consumeTicket, map[string]any{"ticket_id": ticket.id}); err != nil {
		return nil, err
	}
	// 重新登记：此前签发、还没作废的 worker_token 全部作废——先作废旧的，再签新的（新的不在其中）
	revokedTokens := 0
	if reRegister {
		if revokedTokens, err = s.Cred.RevokeWorkerTokens(ctx, tx, workerID); err != nil {
			return nil, err
		}
	}
	issued, err := s.Cred.IssueWorkerToken(ctx, tx, workerID, tenantID, credential.WorkerTokenTTL, nil)
	if err != nil {
		return nil, err
	}
	_, err = audit.RecordWorker(ctx, tx, workerID, audit.Entry{
		Type:  audit.WorkerRegistered,
		Actor: "system",
		Payload: registeredPayload(registeredEvent{
			tenantID: tenantID, hostname: host, os: osName, isolationLevel: level,
			capabilities: caps, taskTypes: types, maxConcurrentTasks: maxTasks, version: ver,
			ticketID: ticket.id.String(), jti: issued.JTI, reRegister: reRegister, groupID: groupID,
			revokedTokens: revokedTokens, protocolMinor: minor, registeredBy: registrant,
		}),
	})
	if err != nil {
		return nil, err
	}
	return &RegisteredWorker{
		WorkerID:             workerID,
		TenantID:             tenantID,
		WorkerToken:          issued.Token,
		ExpiresAt:            issued.ExpiresAt,
		HeartbeatIntervalSec: int(lease.HeartbeatInterval / time.Second),
	}, nil
}

// registeredEvent：一次登记（或重新登记）里要写进审计 worker.registered 的几项事实。
type registeredEvent struct {
	tenantID           string
	hostname           string
	os                 string
	isolationLevel     string
	capabilities       []string
	taskTypes          []string
	maxConcurrentTasks int
	version            string
	ticketID           string
	jti                string
	reRegister         bool
	groupID            any // 新登记的工位进了哪个组；重新登记时是 nil（组没动，审计载荷里是 null）
	revokedTokens      int
	protocolMinor      int     // 这一次登记成的 Runner 协议次版本（10 / 11 / 13）
	registeredBy       *string // 登记人：首次登记是票据的签发人，重新登记是原来的登记人；没有就是 nil
}

// registeredPayload：审计 worker.registered 的载荷。登记与重新登记是同一件事的两回，载荷的形状相同。
//
// protocol_version 是这一次登记成的 Runner 协议版本：工位从 1.3 重新登记成 1.1
// 之后又能用长期工位令牌调用任务级接口，审计链上要看得出这次变化。没带 protocol_version 的登记是 1.0。
// revoked_tokens 是重新登记时作废了几枚旧令牌；首次登记是 0。
// registered_by 是登记人：首次登记是所用票据的签发人，重新登记是这一台工位原来的登记人；没有就是 null。
func registeredPayload(e registeredEvent) *py.OD {
	return py.NewOD(
		"tenant_id", e.tenantID, "hostname", e.hostname, "os", e.os, "isolation_level", e.isolationLevel,
		"capabilities", anySlice(e.capabilities), "task_types", anySlice(e.taskTypes),
		"max_concurrent_tasks", e.maxConcurrentTasks, "version", e.version, "ticket_id", e.ticketID,
		"jti", e.jti, "re_registered", e.reRegister, "worker_group_id", e.groupID,
		"revoked_tokens", e.revokedTokens,
		"protocol_version", domain.ProtocolName(e.protocolMinor),
		"registered_by", registrantArg(e.registeredBy),
	)
}

// registrantArg：登记人进审计载荷的写法——有就是字符串，没有是不带类型的 nil（进链是 null）。
// 审计的规范化不收 *string。
func registrantArg(registrant *string) any {
	if registrant == nil {
		return nil
	}
	return *registrant
}

// GetWorker：单个工位（Worker 的形状）；不存在 → 404。
func (s *Service) GetWorker(ctx context.Context, tx pgx.Tx, workerID any) (*Worker, error) {
	return GetWorker(ctx, tx, workerID)
}

// GetWorker：同上，不依赖 Service 的实例——工位组模块移组之后回读工位用的就是它（Python 的 registry.get_worker）。
func GetWorker(ctx context.Context, tx pgx.Tx, workerID any) (*Worker, error) {
	wid, err := uuidArg(workerID, "worker_id")
	if err != nil {
		return nil, err
	}
	// 语句里带着 online 的阈值（_WORKER_SELECT 里的 :alive_secs）：缺省就是 lease.WorkerDeadAfter，每次都传
	secs, err := aliveSecs(lease.WorkerDeadAfter)
	if err != nil {
		return nil, err
	}
	values, err := getWorkerStmt.Args(map[string]any{"worker_id": wid, "alive_secs": secs})
	if err != nil {
		return nil, err
	}
	worker, err := scanWorker(tx.QueryRow(ctx, getWorkerStmt.SQL, values...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.NotFound("worker not found: " + wid.String())
	}
	return worker, err
}

// ListWorkers：工位列表（规格书 §7 的 Worker 形状），最近心跳的在前。
//
// aliveWithin 只决定 online 的阈值（通常传 lease.WorkerDeadAfter），不过滤——离线的工位也在列表里，只是 online=false。
// tenantID 为 nil 列全部。
func (s *Service) ListWorkers(ctx context.Context, tx pgx.Tx, tenantID any, aliveWithin time.Duration) ([]Worker, error) {
	secs, err := aliveSecs(aliveWithin)
	if err != nil {
		return nil, err
	}
	stmt := listWorkersStmt
	args := map[string]any{"alive_secs": secs}
	if tenantID != nil {
		tid, err := uuidArg(tenantID, "tenant_id")
		if err != nil {
			return nil, err
		}
		stmt = listWorkersOfTenant
		args["tenant_id"] = tid
	}
	values, err := stmt.Args(args)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, stmt.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	// 空列表是 []，不是 null
	out := []Worker{}
	for rows.Next() {
		worker, err := scanWorker(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *worker)
	}
	return out, rows.Err()
}

// scanWorker：读一行工位。行读完才返回——同一事务里结果集没读完就再发查询，pgx 会报 conn busy。
func scanWorker(row pgx.Row) (*Worker, error) {
	var w Worker
	var id, tenant, group control.UUID
	var caps, types, groupName *string
	var heartbeat, registered pgtype.Timestamptz
	if err := row.Scan(&id, &tenant, &w.Hostname, &w.OS, &caps, &types, &w.MaxConcurrentTasks,
		&w.RunningTasks, &w.Available, &w.Version, &w.IsolationLevel, &heartbeat, &registered,
		&group, &groupName, &w.Online); err != nil {
		return nil, err
	}
	w.WorkerID = id.String()
	w.TenantID = tenant.String()
	w.WorkerGroup = WorkerGroupRef{GroupID: group.String(), Name: groupName}
	var err error
	if w.Capabilities, err = decodeJSON(caps); err != nil {
		return nil, err
	}
	if w.TaskTypes, err = decodeJSON(types); err != nil {
		return nil, err
	}
	w.LastHeartbeatAt = ISO(timeOf(heartbeat))
	w.RegisteredAt = ISO(timeOf(registered))
	return &w, nil
}

// workerProtocolMinors：一批工位登记的协议次版本号。workerSelect 不读这一列（它的文本由金样盯着），所以单独查。
var workerProtocolMinors = control.MustCompile(
	"SELECT worker_id, protocol_minor FROM workers WHERE worker_id = ANY(CAST(:ids AS uuid[]))")

// ProtocolNames：一批工位登记的 Runner 协议版本（"1.0" / "1.1" / "1.3"），按工位编号查，一条语句查完。
//
// 这是 Go 版独有的内容（工位列表接口 GET /v1/workers 用它告诉门户哪些工位已经升级到 Runner 协议 1.3）。
// Worker 的形状与 Python 版逐键对应、由金样盯着，所以协议版本不放进 Worker，而是由接口层另加一个键
// protocol_version（见 api 包的 workers 处理器）。workerSelect 不读这一列，这里单独查。
// 列表为空时不查库。查不到的工位（列出之后被删掉）不在结果里。
func ProtocolNames(ctx context.Context, tx pgx.Tx, workerIDs []string) (map[string]string, error) {
	if len(workerIDs) == 0 {
		return nil, nil
	}
	ids := make([]control.UUID, 0, len(workerIDs))
	for _, workerID := range workerIDs {
		id, err := uuidArg(workerID, "worker_id")
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	values, err := workerProtocolMinors.Args(map[string]any{"ids": ids})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, workerProtocolMinors.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := make(map[string]string, len(workerIDs))
	for rows.Next() {
		var id control.UUID
		var minor int
		if err := rows.Scan(&id, &minor); err != nil {
			return nil, err
		}
		names[id.String()] = domain.ProtocolName(minor)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return names, nil
}

// UpsertRepository：登记仓库：已有同 (租户, provider, full_name) 的行就返回它；没有才插入并记审计。
//
// 两个同键请求并发时由表上的唯一约束裁决：输家取赢家的行。
func (s *Service) UpsertRepository(ctx context.Context, tx pgx.Tx, tenantID, provider, fullName any,
	actor string) (*Repository, error) {
	tid, err := uuidArg(tenantID, "tenant_id")
	if err != nil {
		return nil, err
	}
	prov, err := providerArg(provider)
	if err != nil {
		return nil, err
	}
	name, err := fullNameArg(fullName)
	if err != nil {
		return nil, err
	}
	exists, err := tenantHas(ctx, tx, tid)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, domain.Validation("tenant_id 不存在: " + tid.String())
	}
	byKey := map[string]any{"tenant_id": tid, "provider": prov, "full_name": name}
	repo, err := repositoryOf(ctx, tx, repositoryByName, byKey)
	if err != nil {
		return nil, err
	}
	if repo == nil {
		repoID, err := control.NewUUID4()
		if err != nil {
			return nil, err
		}
		// SAVEPOINT：并发登记撞唯一索引时只回滚这一条 INSERT，外层事务还能继续查
		insertErr := control.InSavepoint(ctx, tx, func(tx pgx.Tx) error {
			return run(ctx, tx, insertRepository, map[string]any{
				"repo_id": repoID, "tenant_id": tid, "provider": prov, "full_name": name,
			})
		})
		switch {
		case insertErr == nil:
			if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
				Type:    audit.RepositoryRegistered,
				Actor:   actor,
				Payload: py.NewOD("repo_id", repoID.String(), "provider", prov, "full_name", name),
			}); err != nil {
				return nil, err
			}
			// 新登记的仓库：事务提交之后叫醒「能不能直连」的刷新循环（Runner 协议 1.2，Go 版独有）——它去向接入层
			// 问一次并记下。只是发一个信号，不在这里回调接入层（不在登记的事务里等 HTTP）。
			control.AfterCommit(tx, control.NotifySourceRefresh)
			byID := map[string]any{"repo_id": repoID}
			repo, err = repositoryOf(ctx, tx, getRepositoryStmt, byID)
			if err != nil {
				return nil, err
			}
			if repo == nil {
				// Python 那边是 .mappings().one()：刚插入的行读不到就是意外的错
				return nil, pgx.ErrNoRows
			}
		case control.IsIntegrityError(insertErr):
			// 输家：取赢家的行；还取不到就把数据库的错原样抛出去
			repo, err = repositoryOf(ctx, tx, repositoryByName, byKey)
			if err != nil {
				return nil, err
			}
			if repo == nil {
				return nil, insertErr
			}
		default:
			return nil, insertErr
		}
	}
	return repo, nil
}

// tenantHas：_tenant_exists。
func tenantHas(ctx context.Context, tx pgx.Tx, tid control.UUID) (bool, error) {
	values, err := tenantExists.Args(map[string]any{"tenant_id": tid})
	if err != nil {
		return false, err
	}
	var one int
	err = tx.QueryRow(ctx, tenantExists.SQL, values...).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// TenantExists：租户在不在（Python 的 registry.tenant_exists）。工位组模块建组前要确认租户存在。
func TenantExists(ctx context.Context, tx pgx.Tx, tenantID string) (bool, error) {
	tid, err := control.ParseUUID(tenantID)
	if err != nil {
		return false, fmt.Errorf("registry: tenant_id 不是 UUID")
	}
	return tenantHas(ctx, tx, tid)
}

// RepositoriesNamed：按（托管平台, 仓库名）找登记过的仓库——不分租户，登记得早的排在前面。
//
// 接入层建构建时只知道「托管平台 + 仓库名」：同一个仓库可能登记在多个租户下，调用方据此决定挂在哪一行上
// （见 runs 包的建 run）。
func RepositoriesNamed(ctx context.Context, tx pgx.Tx, provider, fullName any) ([]Repository, error) {
	p, err := providerArg(provider)
	if err != nil {
		return nil, err
	}
	name, err := fullNameArg(fullName)
	if err != nil {
		return nil, err
	}
	values, err := repositoriesNamedStmt.Args(map[string]any{"provider": p, "full_name": name})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, repositoriesNamedStmt.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	// 空列表是 []，不是 null
	out := []Repository{}
	for rows.Next() {
		repo, err := scanRepository(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *repo)
	}
	return out, rows.Err()
}

// repositoryOf：按语句读一行仓库；没有 → nil, nil。
func repositoryOf(ctx context.Context, tx pgx.Tx, stmt *control.Stmt, args map[string]any) (*Repository, error) {
	values, err := stmt.Args(args)
	if err != nil {
		return nil, err
	}
	repo, err := scanRepository(tx.QueryRow(ctx, stmt.SQL, values...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return repo, err
}

// GetRepository：单个仓库；不存在 → 404。
func (s *Service) GetRepository(ctx context.Context, tx pgx.Tx, repoID any) (*Repository, error) {
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	repo, err := repositoryOf(ctx, tx, getRepositoryStmt, map[string]any{"repo_id": rid})
	if err != nil {
		return nil, err
	}
	if repo == nil {
		return nil, domain.NotFound("repository not found: " + rid.String())
	}
	return repo, nil
}

// ListRepositoriesInput：list_repositories 的关键字参数。
type ListRepositoriesInput struct {
	TenantID any    // nil = 不限
	Provider any    // 假值 = 不限
	Q        string // full_name 的前缀（大小写不敏感；可只给 owner）
	// Viewer：可见范围。nil 看全部（管理员 / 服务令牌），否则只看自己是成员的仓库；total 与 items 用同一组条件。
	Viewer *string
	// Limit / Offset：nil 就是 Python 的缺省（50 / 0）。给了就照给——limit=0 夹到 1，不是「用缺省」。
	Limit  *int
	Offset *int
}

// ListRepositories：仓库列表（provider, full_name 升序），连同总数。
func (s *Service) ListRepositories(ctx context.Context, tx pgx.Tx,
	in ListRepositoriesInput) ([]Repository, int, error) {
	limit, offset := 50, 0
	if in.Limit != nil {
		limit = *in.Limit
	}
	if in.Offset != nil {
		offset = *in.Offset
	}
	if limit < 1 {
		limit = 1
	} else if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	var where []string
	// 计数语句用不上分页参数（Python 那边是同一个字典，多出来的键被忽略），所以分开放
	args := map[string]any{"limit": limit, "offset": offset}
	countArgs := map[string]any{}
	if in.Viewer != nil {
		// 可见范围（ADR-008 D3）：非管理员只看「自己申请接入的、或者自己是成员的仓库」；申请人一栏为空、成员表里
		// 也没有这个人的系统登记仓库不在里面。列表在 SQL 里过滤，用户名比较不分大小写
		where = append(where, MemberVisible(""))
		args["viewer"] = py.Lower(*in.Viewer)
		countArgs["viewer"] = args["viewer"]
	}
	if in.TenantID != nil {
		tid, err := uuidArg(in.TenantID, "tenant_id")
		if err != nil {
			return nil, 0, err
		}
		where = append(where, "tenant_id = CAST(:tenant_id AS uuid)")
		args["tenant_id"] = tid
		countArgs["tenant_id"] = tid
	}
	if py.Truthy(in.Provider) {
		prov, err := providerArg(in.Provider)
		if err != nil {
			return nil, 0, err
		}
		where = append(where, "provider = :provider")
		args["provider"] = prov
		countArgs["provider"] = prov
	}
	if in.Q != "" {
		prefix := py.Lower(py.Strip(in.Q))
		if py.Len(prefix) > MaxFullNameChars || !listQRe.MatchString(prefix) {
			return nil, 0, domain.Validation("q 只能含字母、数字和 . _ - /")
		}
		// ESCAPE：full_name 里的下划线很常见（ohpcd_runner），不转义会在 LIKE 里当单字符通配
		where = append(where, `full_name LIKE :q ESCAPE '\'`)
		escaped := strings.ReplaceAll(prefix, "_", `\_`) + "%"
		args["q"] = escaped
		countArgs["q"] = escaped
	}
	clause := ""
	if len(where) > 0 {
		clause = " WHERE " + strings.Join(where, " AND ")
	}
	stmts, err := listRepoStmtsFor(clause)
	if err != nil {
		return nil, 0, err
	}
	countValues, err := stmts.count.Args(countArgs)
	if err != nil {
		return nil, 0, err
	}
	var total int
	if err := tx.QueryRow(ctx, stmts.count.SQL, countValues...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rowValues, err := stmts.rows.Args(args)
	if err != nil {
		return nil, 0, err
	}
	rows, err := tx.Query(ctx, stmts.rows.SQL, rowValues...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Repository{}
	for rows.Next() {
		repo, err := scanRepository(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *repo)
	}
	return out, total, rows.Err()
}

// scanRepository：读一行仓库。
func scanRepository(row pgx.Row) (*Repository, error) {
	var r Repository
	var id, tenant control.UUID
	var created pgtype.Timestamptz
	if err := row.Scan(&id, &tenant, &r.Provider, &r.FullName, &created); err != nil {
		return nil, err
	}
	r.RepoID = id.String()
	r.TenantID = tenant.String()
	r.CreatedAt = ISO(timeOf(created))
	return &r, nil
}
