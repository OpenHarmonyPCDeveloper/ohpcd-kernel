// Package repos 是仓库接入（多仓接入）的服务：接入申请与审批、租期与状态、每仓最低隔离级别、每仓 webhook 密钥、
// 每仓仓库密钥、每个工作流的启用 / 停用状态。
//
// 规则：
//   - A1 登录用户在门户申请接入；控制面管理员名单内的人审批（批准或驳回）。
//   - A2 租期缺省 365 天，可选 30 / 90 天或自定义（1–365 天）。到期后接入层拒收该仓库的 webhook，
//     续期后恢复；停用同理。
//   - A3 每仓最多 2 把未吊销的 webhook 密钥。密钥由控制面生成，明文只在生成时返回一次，库里只有
//     密文；吊销不可恢复，密文随即销毁。
//   - A4 每仓一个「最低隔离级别」，缺省 strong。run 作业按它建任务（见 runs 包的 schedule）；需要
//     人工放行的运行不受它影响，仍一律 strong。
//   - A5 现阶段只有一个租户：批准后的仓库落在配置的默认租户，申请人记在 requested_by 上。
//   - A6 系统登记的仓库（建 run / 登记接口带 repo 自动进来的）保持原样：已接入、不到期、没有申请人，
//     只有管理员和服务令牌看得到。
//   - A7 手动触发与重新运行只对已接入的仓库开放：停用 / 到期的仓库按约定不建 run——webhook
//     那一头由接入层拦，这两个入口绕过了 webhook，所以由 RequireActive 在控制面补上同一道闸。
//   - A8 仓库密钥（Actions 的 secrets 上下文）每仓最多 100 个，名字与大小照 GitHub（见 domain 包的
//     reposecrets.go）。值写入后读不回：接口只返回名字、更新时间、更新人，库里只有密文。
//   - A9 工作流的启用 / 停用状态（Actions 的 Disable workflow）按「仓库 + 工作流路径」记，
//     没有记录就是启用。停用后事件不再触发它，也不能手动触发、重新触发、重新运行；已经在跑的
//     构建不受影响。谁能改与手动触发同一个口径：仓库里有 operate 权限的成员（负责人、维护者）、管理员、服务令牌（ADR-008）。
//
// 可见范围的约定贯穿本包：viewer 为 nil = 看全部（管理员 / 服务令牌）；viewer 是用户名 = 只看
// requested_by 是自己的仓库与申请，别人的按「不存在」回答（404），不透露它确实存在。
// 规则在这里定（RequireVisible）：run、任务、仓库登记的读接口（列表、详情、任务轨迹、任务链校验）复用它。
//
// 事务边界由调用方负责：本包的函数只在传入的 tx 上执行语句、记审计，不 commit。
// 审计载荷里不出现密钥明文与密文：webhook 密钥只有密钥编号与指纹，仓库密钥只有名字。
//
// 两个文件：service.go 是不连库的常量、小工具与对外字典，service_pg.go 是全部 SQL 与连库函数。
package repos

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/registry"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	MaxActiveKeys   = 2    // 每仓最多几把未吊销的 webhook 密钥
	DefaultTermDays = 365  // 租期缺省（天）
	MaxTermDays     = 365  // 租期上限（天）
	MaxPurposeChars = 500  // 申请用途的长度上限（字符）
	MaxNoteChars    = 500  // 审批意见的长度上限（字符）
	MaxLabelChars   = 64   // 密钥名字的长度上限（字符）
	DefaultKeyLabel = "默认" // 没给密钥名字时的缺省

	// SecretBytes：密钥明文的随机字节数，写成十六进制后是 32 个字符（128 位熵）。只用十六进制是因为
	// 托管平台的「密钥 / 密码」输入框对长度和字符集的限制没有查到，32 位十六进制是最不容易被拒的写法。
	SecretBytes = 16
	// FingerprintChars：指纹取明文 sha256 的前几个十六进制字符。
	FingerprintChars = 16
)

// ISOLATION_LEVELS：每仓最低隔离级别的可选值（Python 的元组，按声明序；报错文案里要原样列出）。
var ISOLATION_LEVELS = []string{domain.IsolationStrong, domain.IsolationWorkspace, domain.IsolationDegraded}

// REQUEST_STATUSES：接入申请的状态。
var REQUEST_STATUSES = []string{"pending", "approved", "rejected", "cancelled"}

// STATES：仓库接入的状态（读时派生：管理员停用 → suspended；到期 → expired；其余 active）。
var STATES = []string{"active", "suspended", "expired"}

// Service：仓库接入服务的依赖。
//
// 配置在构造时取好（DefaultTenantID 空 = 没配置，
// WebhookBaseURL 空 = 不拼地址）。Now 是应用时钟，nil → time.Now()。只读配置 / 不连库的函数
// （WebhookURL、MinIsolationLevel）零值就能用。
type Service struct {
	Registry        *registry.Service
	Credential      *credential.Service
	DefaultTenantID string // OHPCD_CONTROL_DEFAULT_TENANT_ID；空 = 没配置
	WebhookBaseURL  string // OHPCD_CONTROL_WEBHOOK_BASE_URL；空 = 不拼 webhook 地址
	Now             func() time.Time
	// PlatformAdmins：平台管理员的用户名（小写；control.Settings.AdminSet）。判断哪些工位是平台运营的公共机器要用
	// （改最低隔离级别的前提、接入进度里「现在能降到哪一级」）。不给 = 没有工位算公共机器。
	PlatformAdmins map[string]bool

	// runFacts、runFactsBy：功能包登记的构建情况的读取入口与登记它的功能包（SetRunFacts）。没有功能包登记时为空，
	// 构建的个数是零、任何一次构建都当作不存在（见 run_facts.go）。
	runFacts   RunFacts
	runFactsBy string
}

// adminNames：平台管理员的用户名清单（小写），给 SQL 里的 text[] 实参用；顺序稳定（按名字排）。
// 名单在 Go 里按小写查（认领时认公共机器、接入进度里的 RegisteredByAdmin 都是 lower(登记人) 再查表）；
// 这里也先转小写，SQL 这一条路与它们是同一个答案——即使调用方给的名字带着别的大小写。
func (s *Service) adminNames() []string {
	names := make([]string, 0, len(s.PlatformAdmins))
	for name := range s.PlatformAdmins {
		names = append(names, py.Lower(name))
	}
	sort.Strings(names)
	return names
}

// clock：datetime.now(UTC)——应用时钟，微秒精度（Python 的 datetime 没有更细的位）。
func (s *Service) clock() time.Time {
	if s.Now != nil {
		return s.Now().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

// ─────────────────────────────────────────────────────────────
// 校验与小工具
// ─────────────────────────────────────────────────────────────

// iso：_iso——时间 → ISO8601、UTC、Z 结尾（与 registry._iso 同一种写法）；nil → nil。
func iso(t *time.Time) *string {
	if t == nil {
		return nil
	}
	out := isoformat(*t)
	return &out
}

// isoformat：astimezone(UTC).isoformat().replace("+00:00", "Z")——微秒为 0 不带小数位，否则 6 位。
func isoformat(t time.Time) string {
	t = t.UTC()
	if t.Nanosecond() == 0 {
		return t.Format("2006-01-02T15:04:05Z")
	}
	return t.Format("2006-01-02T15:04:05.000000Z")
}

// isoValue：_iso 的值形式（给审计载荷用）：nil → nil，否则字符串。审计载荷里不能放 *string。
func isoValue(t *time.Time) any {
	if t == nil {
		return nil
	}
	return isoformat(*t)
}

// hasControlChars：any(ord(ch) < 32 or ord(ch) == 127 for ch in text)。
func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// clean：_clean——可选的短文本：去掉首尾空白、空串按 None、限长、不许控制字符。
// 返回 nil 表示 None；入参不是字符串 → 422。
func clean(value any, name string, maxChars int) (*string, error) {
	if value == nil {
		return nil, nil
	}
	s, ok := value.(string)
	if !ok {
		return nil, domain.Validation(name + " 必须是字符串")
	}
	cleaned := py.Strip(s)
	if cleaned == "" {
		return nil, nil
	}
	if py.Len(cleaned) > maxChars || hasControlChars(cleaned) {
		return nil, domain.Validation(fmt.Sprintf("%s 过长（> %d 字符）或含控制字符", name, maxChars))
	}
	return &cleaned, nil
}

// pyInt：isinstance(value, int) 且不是 bool（True 是 int 的子类，单独挡掉）。请求体模型先把 JSON 的数
// 整型化，到这里的 int 是已经过 pydantic 的。过了 pydvalid 的整数在 Go 这边是整数字面量的 json.Number，
// 同样算；超出 int64 的整数按同号的极值带回（调用方随后比大小，结论与任意精度的一致）。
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

// termDays：_term_days——租期天数：1–MaxTermDays 的整数，否则 422。
func termDays(value any) (int64, error) {
	n, ok := pyInt(value)
	if !ok || n < 1 || n > MaxTermDays {
		return 0, domain.Validation(fmt.Sprintf("term_days 必须是 1–%d 的整数", MaxTermDays))
	}
	return n, nil
}

// pyListRepr：Python 的 repr(list[str])——['strong', 'workspace', 'degraded']。
func pyListRepr(items []string) string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = py.ReprStr(s)
	}
	return "[" + strings.Join(out, ", ") + "]"
}

// level：_level——最低隔离级别必须是三级之一，否则 422（文案里列出全部级别）。
func level(value any) (string, error) {
	s, ok := value.(string)
	if !ok || !containsString(ISOLATION_LEVELS, s) {
		return "", domain.Validation("min_isolation_level 必须是 " + pyListRepr(ISOLATION_LEVELS) + " 之一")
	}
	return s, nil
}

func containsString(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// uuidArg：_uuid——必须是 UUID，返回规范写法（小写带连字符）；不是就 422。
func uuidArg(value, name string) (control.UUID, error) {
	u, err := control.ParseUUID(value)
	if err != nil {
		return control.UUID{}, domain.Validation(name + " 必须是 UUID")
	}
	return u, nil
}

// ParseUUIDArg：uuidArg 给接口层用的版本——路径上的仓库编号在开会话之前先校验一遍：编号写法不对时不用连库就回
// 422。会话一开就要占一个连接，所以这一步放在接口层做（查库的那几个函数里照旧再校验）。
func ParseUUIDArg(value, name string) (control.UUID, error) {
	return uuidArg(value, name)
}

// sameUser：用户名比较不分大小写（与平台管理员名单的比较同口径）；没有申请人 → 不是。
func sameUser(stored *string, viewer string) bool {
	return stored != nil && py.Lower(*stored) == py.Lower(viewer)
}

// SameUser：同 sameUser，导出的版本。
func SameUser(stored *string, viewer string) bool { return sameUser(stored, viewer) }

// newSecret：secrets.token_hex(SecretBytes)——密钥明文，32 个十六进制字符。
func newSecret() (string, error) {
	raw := make([]byte, SecretBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// fingerprint：sha256(明文) 的前 FingerprintChars 个十六进制字符——只用于辨认，还原不出密钥。
func fingerprint(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])[:FingerprintChars]
}

// ─────────────────────────────────────────────────────────────
// 对外的字典（键序照 Python 的字典字面量；可空值是 nil → JSON 的 null）
// ─────────────────────────────────────────────────────────────

// WebhookURL：webhook_url——密钥对应的 webhook 地址 <接入地址前缀>/webhook/<provider>/<密钥编号>。
//
// 前缀没配置（OHPCD_CONTROL_WEBHOOK_BASE_URL）时返回 nil——界面上如实显示「未配置」，不拼一个猜的地址。
func (s *Service) WebhookURL(provider, keyID string) *string {
	base := strings.TrimRight(py.Strip(s.WebhookBaseURL), "/")
	if base == "" {
		return nil
	}
	out := base + "/webhook/" + provider + "/" + keyID
	return &out
}

// keyDict：_key_dict——密钥元数据。url 在接入地址前缀没配置时是 None（界面显示「未配置」）。
func (s *Service) keyDict(row *keyRow, provider string) *py.OD {
	return py.NewOD(
		"key_id", row.KeyID.String(),
		"label", row.Label,
		"fingerprint", row.Fingerprint,
		"url", textValue(s.WebhookURL(provider, row.KeyID.String())),
		"created_by", row.CreatedBy,
		"created_at", iso(row.CreatedAt),
		"revoked_at", iso(row.RevokedAt),
		"revoked_by", textValue(row.RevokedBy),
	)
}

// repoDict：_repo_dict——仓库接入（state 是读时派生的）。
func repoDict(row *repoRow) *py.OD {
	return py.NewOD(
		"repo_id", row.RepoID.String(),
		"tenant_id", row.TenantID.String(),
		"provider", row.Provider,
		"full_name", row.FullName,
		"created_at", iso(row.CreatedAt),
		"state", row.State,
		"requested_by", textValue(row.RequestedBy),
		"purpose", textValue(row.Purpose),
		"expires_at", iso(row.ExpiresAt),
		"min_isolation_level", row.MinIsolationLevel,
		"active_keys", row.ActiveKeys,
		"updated_at", iso(row.UpdatedAt),
		"updated_by", textValue(row.UpdatedBy),
	)
}

// requestDict：_request_dict——接入申请。
func requestDict(row *requestRow) *py.OD {
	var repoID any
	if row.RepoID.Valid {
		repoID = row.RepoID.String()
	}
	return py.NewOD(
		"request_id", row.RequestID.String(),
		"tenant_id", row.TenantID.String(),
		"provider", row.Provider,
		"full_name", row.FullName,
		"purpose", textValue(row.Purpose),
		"term_days", row.TermDays,
		"requested_by", row.RequestedBy,
		"status", row.Status,
		"note", textValue(row.Note),
		"decided_by", textValue(row.DecidedBy),
		"decided_at", iso(row.DecidedAt),
		"repo_id", repoID,
		"created_at", iso(row.CreatedAt),
	)
}

// textValue：可空文本的值形式：nil → nil（JSON 的 null），否则字符串。
func textValue(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}
