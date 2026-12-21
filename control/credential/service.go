package credential

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 凭据服务的不变量：
//
//	C1 secrets 表里只有密文；tasks / 审计事件里明文出现 0 次
//	C2 签发出去的令牌验得回来；篡改、过期、吊销、typ 不符一律 401
//	C3 scoped 令牌可用 <=> grant 仍 active、未过期、且任务仍在持有租约的状态
//	C4 scope 里本租户不存在的 label 不颁令牌、不报错，记 credential.missing；仓库密钥的标签（repo:<仓库 id>:<名字>）
//	   不该发给这个任务时（不是 Actions 作业、不是密钥所属的仓库、不是构建编排排出的）同样记 missing，载荷带 reason
//	C5 所有票据 / 令牌的时间比较都用应用侧时钟，revoked_at 用 :now 参数写入——PG 的 now() 是事务开始时间，
//	   同一事务里等多久都不会「过期」
//	C6 续期只认仍有效的令牌；续期链有上限；成功后该工位其余仍有效的令牌立即作废、出示的那枚只活一个宽限期
//
// 事务边界由调用方负责：这里只执行语句、不 commit（函数收 pgx.Tx）。IssueForClaim 由 API 层在同一事务里
// 紧跟租约认领调用，并要求该任务此刻确实被这个工位持有。配置缺失（JWTSecret / MasterKey）在任何 SQL 之前报 500。

const (
	WorkerTokenTTL         = 24 * time.Hour
	WorkerTokenRenewBefore = 6 * time.Hour    // Runner 在剩余有效期不足这个量时续期
	WorkerTokenRenewGrace  = 10 * time.Minute // 续期成功后，出示的那枚旧令牌最多再活这么久
	DefaultTicketTTL       = time.Hour

	MaxLabelChars  = 128
	MaxSecretChars = 65536
	MaxNoteChars   = 256
	// MaxTicketHostnameChars：票据限定的主机名最长多少个字符（库里的 CHECK 约束与它一致）。登记时的主机名
	// 允许到 255（registry.MaxHostnameChars）；超过 253 的主机名没法有为自己签发的票据，也就不能重新登记。
	MaxTicketHostnameChars = 253

	ticketSecretNBytes = 32 // 256 bit
	jtiNBytes          = 16

	// Superseded：任务被重新认领时，上一轮 grant 的吊销原因。
	Superseded = "superseded_by_reclaim"
)

// 按任务的短期凭据（Runner 协议 1.3）。
const (
	// DefaultTaskCredentialTTL：凭据有效期上限的缺省值（配置项 task_credential_ttl_seconds，24 小时）。
	DefaultTaskCredentialTTL = 24 * time.Hour
	// TaskCredentialDeadlineMargin：任务有截止时间时，到期时间取「截止时间 + 这段余量」与「签发时间 + 上限」里较早的
	// 一个。余量要比租约 TTL（缺省 5 分钟）长得多：验收中、等待人工批准的任务没有截止时间也一直被续租，
	// 有截止时间的任务在截止之后的收尾（上传产物、上报结果）还要用得上凭据。
	TaskCredentialDeadlineMargin = time.Hour
	// TaskCredentialMinLife：到期时间的下限——任务的截止时间早就过了的时候，也不能签出一张一出生就过期的凭据。
	TaskCredentialMinLife = time.Minute

	// 签发起因（task_credentials.issued_for）：认领时下发，或心跳换新。
	IssuedForClaim = "claim"
	IssuedForRenew = "renew"

	// 吊销原因之一（其余沿用现有的：result_reported / failed / cancelled / verified / lease_expired /
	// approval_rejected / superseded_by_reclaim / 管理员填写的原因）。
	// WaitingAnswer：任务交还控制面——向人提问 / 申请审批之后任务停在等人回答的状态，租约已经清掉
	// （trees.Service.Ask / RequestApproval）。交还工位的另外几处（带着摘要交还、执行中被控制面直接终结）也经
	// RevokeForTask 留了吊销记录，任务级凭据挂在那里。
	WaitingAnswer = "waiting_answer"
)

// 任务级凭据的错误码（Runner 协议 1.3）。签名不对、类型不对、已吊销、已过期沿用上面 tokens.go 里的三个码。
const (
	// CodeTaskCredentialMismatch：把一个任务的凭据用到另一个任务的接口路径上（401）。
	CodeTaskCredentialMismatch = "task_credential_mismatch"
	// CodeWorkerTokenNotAllowed：工位已登记为协议 1.3，任务级接口却仍然带工位令牌（401）。
	CodeWorkerTokenNotAllowed = "worker_token_not_allowed"
	// CodeFencingConflict：租约冲突的码，与 lease.CodeFencingConflict 是同一个值（这里不 import lease 包；
	// TestTaskCredentialFencingCodeMatchesLease 盯着两边一致）。
	CodeFencingConflict = "fencing_conflict"
)

// 错误码。
const (
	CodeCredentialError         = "credential_error"
	CodeCredentialNotConfigured = "credential_not_configured"
	CodeTokenRevoked            = "auth_token_revoked"
	CodeLineageExpired          = "auth_token_lineage_expired"
	CodeTaskNotClaimed          = "credential_task_not_claimed"
	// CodeLabelReserved：租户凭证库的接口不收 repo: / env: 开头的标签（留给仓库密钥与环境密钥）。
	CodeLabelReserved = "label_reserved"
)

// Service：凭证库服务的依赖——配置与应用时钟。
//
// 配置显式传进来，测试换一把密钥或拨动时钟不用动全局状态。
// 零值不可用：缺配置的方法在碰库之前报 500 credential_not_configured。
type Service struct {
	JWTSecret      string           // OHPCD_CONTROL_JWT_SECRET
	MasterKey      string           // OHPCD_CONTROL_CREDENTIAL_ENCRYPTION_KEY
	MaxLineageDays int              // worker_token_max_lineage_days：续期链上限（天）；0 = 不封顶，只靠吊销
	Now            func() time.Time // 应用时钟；nil → time.Now

	// TaskCredentialTTL：任务级凭据的有效期上限（配置项 task_credential_ttl_seconds，Runner 协议 1.3）；0 = 缺省 24 小时。
	TaskCredentialTTL time.Duration

	// scopedSecretJudge、scopedSecretJudgeBy：功能包登记的任务范围的判定与登记它的功能包（SetScopedSecretJudge）。
	// 没有功能包登记时为空，仓库密钥与环境密钥一律不签发（见 scoped_secret.go）。
	scopedSecretJudge   ScopedSecretJudge
	scopedSecretJudgeBy string

	// taskRejections：已经记过审计的「凭据 + 原因」（见 rememberTaskRejection 的去重），taskRejectionCount 是它的条数。
	// 只在进程内有效。
	taskRejections     sync.Map
	taskRejectionCount atomic.Int32
}

// taskCredentialTTL：任务级凭据的有效期上限（没配按缺省值）。
func (s *Service) taskCredentialTTL() time.Duration {
	if s.TaskCredentialTTL > 0 {
		return s.TaskCredentialTTL
	}
	return DefaultTaskCredentialTTL
}

// clock：读应用时钟。
func (s *Service) clock() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// now：整秒的应用侧 UTC 时间（_now）。exp 是整数秒，expires_at 与它对齐，两者永远相等。
func (s *Service) now() time.Time {
	return s.clock().UTC().Truncate(time.Second)
}

// maxLineage：续期链上限；0 = 不封顶（nil）。
func (s *Service) maxLineage() (time.Duration, bool) {
	if s.MaxLineageDays == 0 {
		return 0, false
	}
	return time.Duration(s.MaxLineageDays) * 24 * time.Hour, true
}

func (s *Service) jwtSecret() (string, error) {
	if s.JWTSecret == "" {
		return "", domain.NewError(500, CodeCredentialNotConfigured, "控制面未配置 OHPCD_CONTROL_JWT_SECRET，无法签发或验证令牌")
	}
	return s.JWTSecret, nil
}

func (s *Service) masterKey() (string, error) {
	if s.MasterKey == "" {
		return "", domain.NewError(500, CodeCredentialNotConfigured, "控制面未配置 OHPCD_CONTROL_CREDENTIAL_ENCRYPTION_KEY，无法加解密凭证")
	}
	return s.MasterKey, nil
}

// CurrentMasterKey：current_master_key——当前的凭证主密钥。别的包加解密自己保管的秘密时用
// （如每仓 webhook 密钥的密文）；没配置时 500 credential_not_configured，与凭证库的加解密同一个错。
func (s *Service) CurrentMasterKey() (string, error) { return s.masterKey() }

// verify：tokens.verify(token, secret, typ)，时钟取 Now（Python 那边是 time.time()）。
func (s *Service) verify(token, secret, typ string) (*py.OD, *domain.Error) {
	return VerifyAt(token, secret, typ, float64(s.clock().UnixNano())/1e9)
}

// ─────────────────────────────────────────────────────────────
// 错误
// ─────────────────────────────────────────────────────────────

// （_invalid 在 tokens.go：令牌层面的无效令牌，与验签失败共用。）

func expired(message string) *domain.Error {
	return domain.UnauthorizedCode(CodeExpired, message)
}

func revoked(message string) *domain.Error {
	return domain.UnauthorizedCode(CodeTokenRevoked, message)
}

// taskNotClaimed：CredentialError 的子类 TaskNotClaimed——任务此刻不由这个工位持有（409）。
func taskNotClaimed(message string) *domain.Error {
	return domain.NewError(409, CodeTaskNotClaimed, message)
}

func lineageExpired(message string) *domain.Error {
	return domain.UnauthorizedCode(CodeLineageExpired, message)
}

// ─────────────────────────────────────────────────────────────
// 返回类型
// ─────────────────────────────────────────────────────────────
// 带令牌 / 明文票据的类型实现 String / GoString：文本形式里令牌一律是 ***——一句 log.Infof("%v", grant)
// 不会把令牌写进日志。要拿令牌只能读字段。

// JoinTicket：一张注册票据。Secret 只在 CreateJoinTicket 返回的这一刻可见，库里只有哈希。
type JoinTicket struct {
	TicketID  string
	TenantID  string
	Secret    string
	MaxUses   int
	ExpiresAt time.Time
	// WorkerGroupID：用这张票据登记的工位进哪个工位组；nil = 租户的默认组
	WorkerGroupID *string
	// Hostname：用这张票据只能登记这个主机名；nil = 不限定主机名
	Hostname *string
}

func (t JoinTicket) String() string {
	return fmt.Sprintf("JoinTicket{TicketID:%s TenantID:%s Secret:*** MaxUses:%d ExpiresAt:%s}",
		t.TicketID, t.TenantID, t.MaxUses, t.ExpiresAt.UTC().Format(time.RFC3339))
}

// GoString：%#v 也走脱敏后的文本。
func (t JoinTicket) GoString() string { return t.String() }

// IssuedToken：签发出来的一枚令牌（工位令牌或续期后的新令牌）。
type IssuedToken struct {
	Token     string
	JTI       string
	ExpiresAt time.Time
}

func (t IssuedToken) String() string {
	return fmt.Sprintf("IssuedToken{Token:*** JTI:%s ExpiresAt:%s}", t.JTI, t.ExpiresAt.UTC().Format(time.RFC3339))
}

// GoString：%#v 也走脱敏后的文本。
func (t IssuedToken) GoString() string { return t.String() }

// WorkerIdentity：authenticate_worker 认定的工位身份。
type WorkerIdentity struct {
	WorkerID  string
	TenantID  string
	JTI       string
	ExpiresAt time.Time
	// ProtocolMinor：这台工位登记的 Runner 协议次版本号（1.0 → 10，1.1 → 11，1.3 → 13）。决定认领时要不要下发
	// 任务级凭据、任务级接口还认不认工位令牌（Runner 协议 1.3）。由数据库里的工位记录填；只用于验签、
	// 不查库的调用方（测试夹具）不填，按 0 处理——不满足「不低于 13」，与讲更低协议版本的工位同样处理。
	ProtocolMinor int
}

// TaskCredential：签发出来的一张任务级凭据（Runner 协议 1.3）。Token 只在签发与认领应答里出现，
// 数据库里只有它的摘要；文本形式里一律是 ***。
type TaskCredential struct {
	Token     string
	JTI       string
	ExpiresAt time.Time
}

func (c TaskCredential) String() string {
	return fmt.Sprintf("TaskCredential{Token:*** JTI:%s ExpiresAt:%s}", c.JTI, c.ExpiresAt.UTC().Format(time.RFC3339))
}

// GoString：%#v 也走脱敏后的文本。
func (c TaskCredential) GoString() string { return c.String() }

// TaskIdentity：一张任务级凭据认定的身份——凭据里的工位身份（任务级接口据此认工位），以及凭据只对哪个任务、
// 哪一代租约有效。Fencing 是签发时任务的栅栏代数。
type TaskIdentity struct {
	Worker    WorkerIdentity
	TaskID    string
	Fencing   int64
	JTI       string
	ExpiresAt time.Time
}

// TaskRejection：一张签名有效的任务级凭据被拒绝的经过（审计事件 task_credential.rejected 的素材）。里面只有标识，
// 没有凭据。WorkerID / TaskID 是凭据里**声称**的工位与任务——签名有效，所以它们就是签发时写进去的那两个。
type TaskRejection struct {
	Reason   string // 拒绝原因（与应答的错误码同一个词，或吊销相关的几个固定值）
	WorkerID string
	TaskID   string
	JTI      string
}

// ScopedIdentity：scoped 令牌换到的身份，是换明文的凭据（见 ResolveSecret）。
type ScopedIdentity struct {
	TaskID   string
	WorkerID string
	GrantID  string
	Label    string
	JTI      string
}

// ScopedGrant：颁给任务的一个 label 的 scoped 令牌。
type ScopedGrant struct {
	Label     string
	GrantID   string
	Token     string
	ExpiresAt time.Time
}

func (g ScopedGrant) String() string {
	return fmt.Sprintf("ScopedGrant{Label:%s GrantID:%s Token:*** ExpiresAt:%s}",
		g.Label, g.GrantID, g.ExpiresAt.UTC().Format(time.RFC3339))
}

// GoString：%#v 也走脱敏后的文本。
func (g ScopedGrant) GoString() string { return g.String() }

// ─────────────────────────────────────────────────────────────
// 入参校验（全部在 SQL 之前）
// ─────────────────────────────────────────────────────────────

// uuidArg：_uuid(value, name)——必须是 UUID，返回规范写法（小写带连字符）。
func uuidArg(value, name string) (control.UUID, error) {
	u, err := control.ParseUUID(value)
	if err != nil {
		return control.UUID{}, domain.Validation(name + " 必须是 UUID")
	}
	return u, nil
}

// tokenUUID：_token_uuid——令牌载荷里的 UUID 字段，不是 UUID 就是 401 无效令牌。
func tokenUUID(value any, name string) (control.UUID, *domain.Error) {
	s, _ := value.(string)
	u, err := control.ParseUUID(s)
	if err != nil {
		return control.UUID{}, invalid("令牌载荷的 " + name + " 不是 UUID")
	}
	return u, nil
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// LabelArg：标签是标识符：非空、无首尾空白、无控制字符、长度受限（按字符数）。
func LabelArg(s, name string) (string, error) {
	if s == "" || s != py.Strip(s) {
		return "", domain.Validation(name + " 必须是非空字符串（不含首尾空白）")
	}
	if py.Len(s) > MaxLabelChars || hasControlChars(s) {
		return "", domain.Validation(fmt.Sprintf("%s 长度须 ≤ %d 且不能含控制字符", name, MaxLabelChars))
	}
	return s, nil
}

// labelValue：还没定型成字符串的标签（任务行里 credentials_scope 的元素）。
func labelValue(v any, name string) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", domain.Validation(name + " 必须是非空字符串（不含首尾空白）")
	}
	return LabelArg(s, name)
}

// noteOf：description / updated_by / created_by 这类自由文本：可空，不可为空串。
func noteOf(v *string, name string) (pgtype.Text, error) {
	if v == nil {
		return pgtype.Text{}, nil
	}
	s := *v
	if s == "" || py.Len(s) > MaxNoteChars {
		return pgtype.Text{}, domain.Validation(fmt.Sprintf("%s 必须是非空字符串（长度 ≤ %d）或 null", name, MaxNoteChars))
	}
	if hasControlChars(s) {
		return pgtype.Text{}, domain.Validation(name + " 不能含控制字符")
	}
	return pgtype.Text{String: s, Valid: true}, nil
}

// hostnameArg：票据限定的主机名——与登记时的主机名同一条规矩（registry 的 textArg）：非空字符串、
// 无首尾空白、无控制字符，长度不超过 MaxTicketHostnameChars；nil = 不限定（SQL 的 NULL）。不合法一律 422。
func hostnameArg(value *string) (pgtype.Text, error) {
	if value == nil {
		return pgtype.Text{}, nil
	}
	s := *value
	if s == "" || s != py.Strip(s) {
		return pgtype.Text{}, domain.Validation("hostname 必须是非空字符串（不含首尾空白）")
	}
	if py.Len(s) > MaxTicketHostnameChars || hasControlChars(s) {
		return pgtype.Text{}, domain.Validation(fmt.Sprintf("hostname 长度须 ≤ %d 且不能含控制字符", MaxTicketHostnameChars))
	}
	return pgtype.Text{String: s, Valid: true}, nil
}

// TicketHostnameArg：请求体里给的 hostname（校验之前的原值）→ 交给 CreateJoinTicket 的指针。没给、null → nil
// （不限定）；不是字符串 → 422。不能把不是字符串的值当成没给：管理员以为票据限定了主机名，签出来的却是不限定的。
func TicketHostnameArg(value any) (*string, error) {
	if value == nil {
		return nil, nil
	}
	s, ok := value.(string)
	if !ok {
		return nil, domain.Validation("hostname 必须是非空字符串（不含首尾空白）")
	}
	return &s, nil
}

// dedupeLabels：_dedupe_labels——字符串数组 → 合法标签列表（逐项校验、去重、保序）。
func dedupeLabels(items []any, name string) ([]string, error) {
	labels := make([]string, 0, len(items))
	for _, item := range items {
		lbl, err := labelValue(item, name+" 里的 label")
		if err != nil {
			return nil, err
		}
		if !containsString(labels, lbl) {
			labels = append(labels, lbl)
		}
	}
	return labels, nil
}

// reasonArg：吊销原因必填：每一条吊销都要说清楚为什么，审计链里不留「原因不明」的记录。
func reasonArg(s string) (string, error) {
	if s == "" || py.Len(s) > MaxNoteChars || hasControlChars(s) {
		return "", domain.Validation(fmt.Sprintf("reason 必须是非空字符串（长度 ≤ %d，不含控制字符）", MaxNoteChars))
	}
	return s, nil
}

// TTLArg：_ttl——必须是正的时长。先截到微秒：Python 的 timedelta 只有微秒精度。
func TTLArg(ttl time.Duration, name string) (time.Duration, error) {
	ttl = ttl.Truncate(time.Microsecond)
	if ttl <= 0 {
		return 0, domain.Validation(name + " 必须是正的 timedelta")
	}
	return ttl, nil
}

// ─────────────────────────────────────────────────────────────
// 小工具
// ─────────────────────────────────────────────────────────────

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func randomBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// tokenURLSafe：secrets.token_urlsafe(n)——urlsafe base64、无填充。
func tokenURLSafe(n int) (string, error) {
	buf, err := randomBytes(n)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// tokenHex：secrets.token_hex(n)。
func tokenHex(n int) (string, error) {
	buf, err := randomBytes(n)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// sortedCopy：sorted(...)——按码点升序（Go 的字符串比较对合法 UTF-8 与码点序一致）。空切片返回空切片，不是 nil。
func sortedCopy(items []string) []string {
	out := append(make([]string, 0, len(items)), items...)
	sort.Strings(out)
	return out
}

// sortStrings：list.sort()——原地排序，不拷贝。
func sortStrings(items []string) { sort.Strings(items) }

func containsString(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

func anySlice(items []string) []any {
	out := make([]any, len(items))
	for i, s := range items {
		out[i] = s
	}
	return out
}

// claim：载荷的一个字段；不存在时是 nil。
func claim(claims *py.OD, key string) any {
	v, _ := claims.Get(key)
	return v
}

// isoformat：datetime.isoformat()——带时区的 UTC 时间写成 +00:00；微秒为 0 不带小数位，否则 6 位。
// 审计载荷里的时间用它（API 层对外的 iso() 是另一种写法：换成 Z）。
func isoformat(t time.Time) string {
	t = t.UTC()
	if t.Nanosecond() == 0 {
		return t.Format("2006-01-02T15:04:05+00:00")
	}
	return t.Format("2006-01-02T15:04:05.000000+00:00")
}

// run：执行一条不取结果的语句。
func run(ctx context.Context, tx pgx.Tx, stmt *control.Stmt, args map[string]any) error {
	values, err := stmt.Args(args)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, stmt.SQL, values...)
	return err
}

// ─────────────────────────────────────────────────────────────
// 任务级凭据：不连库的两条规则（Runner 协议 1.3）
// ─────────────────────────────────────────────────────────────

// TaskCredentialExpiry：一张任务级凭据的到期时间。真正决定它能不能用的是任务此刻是否仍在这台工位手上
// （AuthenticateTask 每个请求都查），到期时间只是兜底：
//
//	任务有截止时间：min(截止时间 + 余量, 签发时间 + 上限)；
//	没有截止时间：签发时间 + 上限。
//
// 结果截到整秒（令牌里的 exp 是整数秒），并且不早于「签发时间 + TaskCredentialMinLife」。
func TaskCredentialExpiry(now time.Time, deadline *time.Time, cap time.Duration) time.Time {
	now = now.UTC().Truncate(time.Second)
	limit := now.Add(cap)
	if deadline != nil {
		if until := deadline.Add(TaskCredentialDeadlineMargin); until.Before(limit) {
			limit = until
		}
	}
	if floor := now.Add(TaskCredentialMinLife); limit.Before(floor) {
		limit = floor
	}
	return limit.UTC().Truncate(time.Second)
}

// TaskCredentialNeedsRenew：带任务的心跳要不要给这张凭据换新——剩余有效期不足它自己有效期的三分之一时才换。
// 刚签发的凭据不换；已经过了到期时间的也换（任务仍在工位手上时，状态判断还放行着它）。
func TaskCredentialNeedsRenew(now, issuedAt, expiresAt time.Time) bool {
	if !expiresAt.After(now) {
		return true
	}
	// 剩余 × 3 < 有效期：全是整数时长上的比较，不做除法，临界点上（恰好三分之一）不算不足
	return expiresAt.Sub(now)*3 < expiresAt.Sub(issuedAt)
}

// taskRejectionKey：去重用的键——同一张凭据（jti）、同一个原因只记第一次。
type taskRejectionKey struct{ jti, reason string }

// maxRememberedTaskRejections：去重表的条数上限（见 rememberTaskRejection）。
const maxRememberedTaskRejections = 4096

// rememberTaskRejection：这次拒绝要不要记审计。第一次见到这一对返回 true 并记下；之后同样的返回 false。
//
// 只在进程内去重（没有共享的计数器可放）：多实例部署时每个进程各记第一次。表只增不减，所以设了上限——
// 超过之后整体清空重来（宁可多记几条，不让内存无界增长）。jti 为空（拿不出签发编号）的拒绝不去重，照常记。
func (s *Service) rememberTaskRejection(jti, reason string) bool {
	if jti == "" {
		return true
	}
	key := taskRejectionKey{jti, reason}
	if _, seen := s.taskRejections.LoadOrStore(key, true); seen {
		return false
	}
	if s.taskRejectionCount.Add(1) > maxRememberedTaskRejections {
		s.taskRejections.Clear()
		s.taskRejectionCount.Store(1)
		s.taskRejections.Store(key, true)
	}
	return true
}
