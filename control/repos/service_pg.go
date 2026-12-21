package repos

import (
	"context"
	"errors"
	"fmt"
	"regexp"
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
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/registry"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// ─────────────────────────────────────────────────────────────
// SQL（原样照搬：:name 绑定，由 control.Stmt 展开成 $n）
// ─────────────────────────────────────────────────────────────

// repoStateSQL：_REPO_STATE_SQL——仓库状态的式子（读时派生）：管理员停用 → suspended；到期 → expired；其余
// active。仓库列表 / 详情的列（repoCols）与只取状态的那条语句（RepoStateStmt）用的是同一份。
const repoStateSQL = "CASE WHEN r.status = 'suspended' THEN 'suspended' " +
	"WHEN r.expires_at IS NOT NULL AND r.expires_at <= now() THEN 'expired' " +
	"ELSE 'active' END"

// repoCols：_REPO_COLS。
const repoCols = `
    SELECT r.repo_id, r.tenant_id, r.provider, r.full_name, r.created_at,
           r.status, r.requested_by, r.purpose, r.expires_at, r.min_isolation_level,
           r.updated_at, r.updated_by,
           ` + repoStateSQL + ` AS state,
           (SELECT count(*) FROM repository_webhook_keys k
             WHERE k.repo_id = r.repo_id AND k.revoked_at IS NULL) AS active_keys
    FROM repositories r
`

var getRepo = control.MustCompile(repoCols + "WHERE r.repo_id = CAST(:repo_id AS uuid)")

// RepoStateStmt：_REPO_STATE——只取仓库的状态（建 run 之前看，见 RepoState）：与列表、详情里读出来的是同一个式子。
// 导出只为 runs 包的单元测试按语句对象认它（同 WorkflowStateStmt）。
var RepoStateStmt = control.MustCompile(
	"SELECT " + repoStateSQL + " FROM repositories r WHERE r.repo_id = CAST(:repo_id AS uuid)")

// lockRepo：_LOCK_REPO——行锁：生成密钥时「数一数已有几把」与「插入新密钥」要在同一把锁下完成，否则两个
// 并发请求能同时数到 1、各插一把，突破每仓 2 把的上限。
var lockRepo = control.MustCompile(repoCols + "WHERE r.repo_id = CAST(:repo_id AS uuid) FOR UPDATE OF r")

var repoByName = control.MustCompile(
	"SELECT repo_id, requested_by FROM repositories " +
		"WHERE tenant_id = CAST(:tenant_id AS uuid) AND provider = :provider AND full_name = :full_name")

var repoLevel = control.MustCompile(
	"SELECT min_isolation_level FROM repositories WHERE repo_id = CAST(:repo_id AS uuid)")

var tenantExists = control.MustCompile("SELECT 1 FROM tenants WHERE tenant_id = CAST(:tenant_id AS uuid)")

// requestCols：_REQUEST_COLS。
const requestCols = `
    SELECT request_id, tenant_id, provider, full_name, purpose, term_days, requested_by, status,
           note, decided_by, decided_at, repo_id, created_at
    FROM repo_access_requests
`

var getRequest = control.MustCompile(requestCols + "WHERE request_id = CAST(:request_id AS uuid)")
var lockRequest = control.MustCompile(requestCols + "WHERE request_id = CAST(:request_id AS uuid) FOR UPDATE")

// pendingFor：_PENDING_FOR——同一仓库（同租户）当前的待审申请。
var pendingFor = control.MustCompile(requestCols +
	"WHERE status = 'pending' AND tenant_id = CAST(:tenant_id AS uuid) " +
	"AND provider = :provider AND full_name = :full_name")

var insertRequest = control.MustCompile(`
    INSERT INTO repo_access_requests (request_id, tenant_id, provider, full_name, purpose,
                                      term_days, requested_by, status)
    VALUES (CAST(:request_id AS uuid), CAST(:tenant_id AS uuid), :provider, :full_name, :purpose,
            :term_days, :requested_by, 'pending')
    `)

var decideRequest = control.MustCompile(`
    UPDATE repo_access_requests
    SET status = :status, note = :note, decided_by = :decided_by, decided_at = :decided_at,
        repo_id = CAST(:repo_id AS uuid)
    WHERE request_id = CAST(:request_id AS uuid)
    `)

var cancelRequest = control.MustCompile(`
    UPDATE repo_access_requests
    SET status = 'cancelled', decided_at = :decided_at
    WHERE request_id = CAST(:request_id AS uuid)
    `)

var approveRepo = control.MustCompile(`
    UPDATE repositories
    SET status = 'approved', requested_by = :requested_by, purpose = :purpose,
        expires_at = :expires_at, updated_at = :now, updated_by = :updated_by
    WHERE repo_id = CAST(:repo_id AS uuid)
    `)

var updateSettings = control.MustCompile(`
    UPDATE repositories
    SET min_isolation_level = :min_isolation_level, updated_at = :now, updated_by = :updated_by
    WHERE repo_id = CAST(:repo_id AS uuid)
    `)

var renewRepo = control.MustCompile(`
    UPDATE repositories
    SET expires_at = :expires_at, updated_at = :now, updated_by = :updated_by
    WHERE repo_id = CAST(:repo_id AS uuid)
    `)

var setSuspended = control.MustCompile(`
    UPDATE repositories
    SET status = :status, updated_at = :now, updated_by = :updated_by
    WHERE repo_id = CAST(:repo_id AS uuid)
    `)

// keyCols：_KEY_COLS——密钥的元数据（明文与密文都不在这里）。
const keyCols = `
    SELECT key_id, repo_id, tenant_id, label, fingerprint, created_by, created_at,
           revoked_at, revoked_by
    FROM repository_webhook_keys
`

var listKeys = control.MustCompile(keyCols + "WHERE repo_id = CAST(:repo_id AS uuid) ORDER BY created_at, key_id")
var getKey = control.MustCompile(keyCols + "WHERE key_id = CAST(:key_id AS uuid)")

var insertKey = control.MustCompile(`
    INSERT INTO repository_webhook_keys (key_id, tenant_id, repo_id, label, fingerprint, ciphertext,
                                         iv, master_key_id, created_by)
    VALUES (CAST(:key_id AS uuid), CAST(:tenant_id AS uuid), CAST(:repo_id AS uuid), :label,
            :fingerprint, :ciphertext, :iv, :master_key_id, :created_by)
    `)

// lockKey：_LOCK_KEY。
var lockKey = control.MustCompile(`
    SELECT key_id, revoked_at
    FROM repository_webhook_keys
    WHERE key_id = CAST(:key_id AS uuid) AND repo_id = CAST(:repo_id AS uuid)
    FOR UPDATE
    `)

// revokeKey：_REVOKE_KEY——吊销的同时销毁密文。
var revokeKey = control.MustCompile(`
    UPDATE repository_webhook_keys
    SET revoked_at = :revoked_at, revoked_by = :revoked_by,
        ciphertext = NULL, iv = NULL, master_key_id = NULL
    WHERE key_id = CAST(:key_id AS uuid)
    `)

// keyForIngress：_KEY_FOR_INGRESS——接入层按密钥编号取验签密钥：未吊销的密钥 + 所属仓库的状态。
var keyForIngress = control.MustCompile(`
    SELECT k.key_id, k.repo_id, k.tenant_id, k.ciphertext, k.iv, k.master_key_id,
           r.provider, r.full_name, r.status, r.expires_at
    FROM repository_webhook_keys k
    JOIN repositories r ON r.repo_id = k.repo_id
    WHERE k.key_id = CAST(:key_id AS uuid) AND k.revoked_at IS NULL
    `)

// listQRe：list_repos 的 q 归一化之后只许字母数字和 . _ - /（re.fullmatch）。
var listQRe = regexp.MustCompile(`^[a-z0-9_./\-]*$`)

// ─────────────────────────────────────────────────────────────
// 行
// ─────────────────────────────────────────────────────────────

// repoRow：_REPO_COLS 的一行。
type repoRow struct {
	RepoID            control.UUID
	TenantID          control.UUID
	Provider          string
	FullName          string
	CreatedAt         *time.Time
	Status            string
	RequestedBy       *string // nil = 系统登记的仓库，没有申请人
	Purpose           *string
	ExpiresAt         *time.Time // nil = 不到期
	MinIsolationLevel string
	UpdatedAt         *time.Time
	UpdatedBy         *string
	State             string // 读时派生
	ActiveKeys        int64  // 未吊销的密钥数
	// member：查看的这个用户在仓库里的身份（ADR-008 D3）。visibleRepo / repoFor 取到行之后填，随后的判定与
	// 对外的回答都用它；不是经这两条语句读出来的行上为零值。
	member Membership
}

// requestRow：_REQUEST_COLS 的一行。
type requestRow struct {
	RequestID   control.UUID
	TenantID    control.UUID
	Provider    string
	FullName    string
	Purpose     *string
	TermDays    int64
	RequestedBy string
	Status      string
	Note        *string
	DecidedBy   *string
	DecidedAt   *time.Time
	RepoID      pgtype.UUID // 批准后才有；Valid=false = NULL
	CreatedAt   *time.Time
}

// keyRow：_KEY_COLS 的一行。
type keyRow struct {
	KeyID       control.UUID
	RepoID      control.UUID
	TenantID    control.UUID
	Label       string
	Fingerprint string
	CreatedBy   string
	CreatedAt   *time.Time
	RevokedAt   *time.Time // nil = 未吊销
	RevokedBy   *string
}

// ingressRow：_KEY_FOR_INGRESS 的一行。
type ingressRow struct {
	KeyID       control.UUID
	RepoID      control.UUID
	TenantID    control.UUID
	Ciphertext  []byte
	IV          []byte
	MasterKeyID pgtype.Text
	Provider    string
	FullName    string
	Status      string
	ExpiresAt   *time.Time
}

func timeOf(ts pgtype.Timestamptz) *time.Time {
	if !ts.Valid {
		return nil
	}
	t := ts.Time
	return &t
}

func textOf(t pgtype.Text) *string {
	if !t.Valid {
		return nil
	}
	s := t.String
	return &s
}

// uuidValue：uuid 参数的值形式（None → nil，交给 CAST(:x AS uuid)）。
func uuidValue(u *control.UUID) any {
	if u == nil {
		return nil
	}
	return *u
}

func scanRepoRow(row pgx.Row) (*repoRow, error) {
	var r repoRow
	var created, expires, updated pgtype.Timestamptz
	var requestedBy, purpose, updatedBy pgtype.Text
	err := row.Scan(&r.RepoID, &r.TenantID, &r.Provider, &r.FullName, &created, &r.Status, &requestedBy, &purpose,
		&expires, &r.MinIsolationLevel, &updated, &updatedBy, &r.State, &r.ActiveKeys)
	if err != nil {
		return nil, err
	}
	r.CreatedAt, r.ExpiresAt, r.UpdatedAt = timeOf(created), timeOf(expires), timeOf(updated)
	r.RequestedBy, r.Purpose, r.UpdatedBy = textOf(requestedBy), textOf(purpose), textOf(updatedBy)
	return &r, nil
}

func scanRequestRow(row pgx.Row) (*requestRow, error) {
	var r requestRow
	var created, decidedAt pgtype.Timestamptz
	var purpose, note, decidedBy pgtype.Text
	err := row.Scan(&r.RequestID, &r.TenantID, &r.Provider, &r.FullName, &purpose, &r.TermDays, &r.RequestedBy,
		&r.Status, &note, &decidedBy, &decidedAt, &r.RepoID, &created)
	if err != nil {
		return nil, err
	}
	r.Purpose, r.Note, r.DecidedBy = textOf(purpose), textOf(note), textOf(decidedBy)
	r.CreatedAt, r.DecidedAt = timeOf(created), timeOf(decidedAt)
	return &r, nil
}

func scanKeyRow(row pgx.Row) (*keyRow, error) {
	var k keyRow
	var created, revokedAt pgtype.Timestamptz
	var revokedBy pgtype.Text
	err := row.Scan(&k.KeyID, &k.RepoID, &k.TenantID, &k.Label, &k.Fingerprint, &k.CreatedBy, &created, &revokedAt,
		&revokedBy)
	if err != nil {
		return nil, err
	}
	k.CreatedAt, k.RevokedAt, k.RevokedBy = timeOf(created), timeOf(revokedAt), textOf(revokedBy)
	return &k, nil
}

func scanIngressRow(row pgx.Row) (*ingressRow, error) {
	var k ingressRow
	var expires pgtype.Timestamptz
	err := row.Scan(&k.KeyID, &k.RepoID, &k.TenantID, &k.Ciphertext, &k.IV, &k.MasterKeyID, &k.Provider,
		&k.FullName, &k.Status, &expires)
	if err != nil {
		return nil, err
	}
	k.ExpiresAt = timeOf(expires)
	return &k, nil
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

// queryCount：count 语句 → 总数。
func queryCount(ctx context.Context, tx pgx.Tx, stmt *control.Stmt, args map[string]any) (int64, error) {
	values, err := stmt.Args(args)
	if err != nil {
		return 0, err
	}
	var total int64
	err = tx.QueryRow(ctx, stmt.SQL, values...).Scan(&total)
	return total, err
}

// whereClause：where 片段拼成子句（前面带空格）；没有条件就是空串。
func whereClause(where []string) string {
	if len(where) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(where, " AND ")
}

// clampPage：max(1, min(limit, 200)) 与 max(0, offset)。
func clampPage(limit, offset int) (int, int) {
	if limit > 200 {
		limit = 200
	}
	if limit < 1 {
		limit = 1
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

// optionalChoice：`None = 不限；否则必须是 choices 之一`（status / state 这类查询参数）。
func optionalChoice(value any, name string, choices []string) (string, error) {
	if value == nil {
		return "", nil
	}
	s, ok := value.(string)
	if !ok || !containsString(choices, s) {
		return "", domain.Validation(name + " 必须是 " + pyListRepr(choices) + " 之一")
	}
	return s, nil
}

// listStmts：列表查询按 WHERE 子句拼出来的两条语句（子句只有固定的几种组合），编译一次反复用。
type listStmts struct {
	count *control.Stmt
	rows  *control.Stmt
}

func listStmtsFor(cache *sync.Map, clause, countSrc, rowsSrc string) (*listStmts, error) {
	if cached, ok := cache.Load(clause); ok {
		return cached.(*listStmts), nil
	}
	count, err := control.Compile(countSrc)
	if err != nil {
		return nil, err
	}
	stmt, err := control.Compile(rowsSrc)
	if err != nil {
		return nil, err
	}
	actual, _ := cache.LoadOrStore(clause, &listStmts{count: count, rows: stmt})
	return actual.(*listStmts), nil
}

var (
	listRequestCache sync.Map // WHERE 子句 -> *listStmts
	listRepoCache    sync.Map
)

// errWiring：接线错误——一律 500。
func errWiring(what string) error {
	return &py.InternalError{Kind: "RuntimeError", Msg: "仓库接入服务没有接线：" + what}
}

func (s *Service) registry() (*registry.Service, error) {
	if s.Registry == nil {
		return nil, errWiring("Registry")
	}
	return s.Registry, nil
}

func (s *Service) credential() (*credential.Service, error) {
	if s.Credential == nil {
		return nil, errWiring("Credential")
	}
	return s.Credential, nil
}

// tenantHas：_TENANT_EXISTS 的一行有没有。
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

// defaultTenant：_default_tenant——申请与批准都落在配置的默认租户（规则 A5）。没配置 → 422，与登记仓库的
// 接口同口径；租户不存在也是 422。
func (s *Service) defaultTenant(ctx context.Context, tx pgx.Tx) (control.UUID, error) {
	if s.DefaultTenantID == "" {
		return control.UUID{}, domain.Validation("tenant_id 必填（或配置 OHPCD_CONTROL_DEFAULT_TENANT_ID）")
	}
	tid, err := registry.UUIDOr422(s.DefaultTenantID, "tenant_id")
	if err != nil {
		return control.UUID{}, err
	}
	parsed, err := control.ParseUUID(tid)
	if err != nil {
		return control.UUID{}, err
	}
	exists, err := tenantHas(ctx, tx, parsed)
	if err != nil {
		return control.UUID{}, err
	}
	if !exists {
		return control.UUID{}, domain.Validation("tenant_id 不存在: " + tid)
	}
	return parsed, nil
}

// repoByID：按语句读一行仓库；没有 → nil, nil。
func repoByID(ctx context.Context, tx pgx.Tx, stmt *control.Stmt, rid control.UUID) (*repoRow, error) {
	values, err := stmt.Args(map[string]any{"repo_id": rid})
	if err != nil {
		return nil, err
	}
	row, err := scanRepoRow(tx.QueryRow(ctx, stmt.SQL, values...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return row, err
}

// visibleRepo：_visible_repo——按可见范围取仓库行，不存在或不可见一律 404。lock=true 时顺带锁住仓库行。
// 可见范围的规则与权限判定都在 members.go（ADR-008 D3）：管理员 / 服务令牌看全部，其余要是这个仓库的成员；
// 这里按「能看」（read）取行，要动仓库的各入口用 repoFor 指明需要哪项权限。
func (s *Service) visibleRepo(ctx context.Context, tx pgx.Tx, repoID string, viewer *string, lock bool) (*repoRow, error) {
	return s.repoFor(ctx, tx, repoID, viewer, lock, authz.PermRead)
}

// RepoView：仓库行里环境模块（environments 包）用得到的那几栏。
type RepoView struct {
	RepoID      control.UUID
	TenantID    control.UUID
	State       string     // 读时派生的状态（active / suspended / expired）
	RequestedBy *string    // 申请人；系统登记的仓库没有
	Membership  Membership // 查看的这个用户在仓库里的身份（环境模块据此判断能不能改配置）
}

// VisibleRepo：visible_repo——按可见范围取仓库行（同 visibleRepo），导出给环境模块用，只带回环境模块要用的
// 几栏。
func (s *Service) VisibleRepo(ctx context.Context, tx pgx.Tx, repoID string, viewer *string, lock bool) (*RepoView, error) {
	row, err := s.visibleRepo(ctx, tx, repoID, viewer, lock)
	if err != nil {
		return nil, err
	}
	return &RepoView{RepoID: row.RepoID, TenantID: row.TenantID, State: row.State, RequestedBy: row.RequestedBy,
		Membership: row.member}, nil
}

// RequireVisible：require_visible——挂在某个仓库上的对象（run、任务）对 viewer 可不可见；不可见一律 404。
//
// 规则同 visibleRepo：viewer 为 nil（管理员 / 服务令牌）看全部，否则必须是这个仓库的成员。区别在对象行上
// 带的 repoID 可能为空（不带仓库提交的任务）、或仓库行已经不在——这两种情况只有 viewer 为 nil 才看得到。
// missing 是 404 的文案：调用方写成「对象不存在」，与对象真的不存在时一字不差，不透露仓库或对象是否存在
// （不是成员而被拒时错误上带着鉴权拒绝的标记，接口层据此记 authz_denied 审计，见 domain.Error.AuthzDenied）。
func (s *Service) RequireVisible(ctx context.Context, tx pgx.Tx, repoID *string, viewer *string, missing string) error {
	return s.RequirePermission(ctx, tx, repoID, viewer, missing, authz.PermRead)
}

// RequirePermission：挂在某个仓库上的对象（run、任务）——先按可见范围判（不是成员 → 404，文案同对象不存在），再看
// 这个人的角色够不够 perm 这项权限（不够 → 403 repository_role_insufficient，附上需要哪项权限）。写操作用它
// （取消 / 重新运行 / 审查部署要 operate），读操作用 RequireVisible。viewer 为空（平台管理员 / 服务令牌）一律通过。
func (s *Service) RequirePermission(ctx context.Context, tx pgx.Tx, repoID *string, viewer *string, missing string,
	perm authz.Permission) error {
	if viewer == nil {
		return nil
	}
	if repoID == nil {
		return domain.NotFound(missing)
	}
	if _, err := s.repoFor(ctx, tx, *repoID, viewer, false, perm); err != nil {
		if e, ok := domain.AsError(err); ok && e.Code == domain.CodeNotFound {
			if e.AuthzDenied != nil {
				return hiddenNotFound(missing, *repoID)
			}
			return domain.NotFound(missing)
		}
		return err
	}
	return nil
}

// RequireOperate：挂在仓库上的写操作里不在 runs 包判权限的那几条接口用（手动触发）——同 RequirePermission 的
// operate：不是成员 → 404（文案 repository not found: <编号>），是成员但只是只读成员 → 403。
func (s *Service) RequireOperate(ctx context.Context, tx pgx.Tx, repoID string, viewer *string) error {
	return s.RequirePermission(ctx, tx, &repoID, viewer, "repository not found: "+repoID, authz.PermOperate)
}

// requestByID：按语句读一行申请；没有 → nil, nil。
func requestByID(ctx context.Context, tx pgx.Tx, stmt *control.Stmt, rid control.UUID) (*requestRow, error) {
	values, err := stmt.Args(map[string]any{"request_id": rid})
	if err != nil {
		return nil, err
	}
	row, err := scanRequestRow(tx.QueryRow(ctx, stmt.SQL, values...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return row, err
}

// pendingRequestFor：_PENDING_FOR 的一行；没有 → nil, nil。
func pendingRequestFor(ctx context.Context, tx pgx.Tx, tid control.UUID, provider, fullName string) (*requestRow, error) {
	values, err := pendingFor.Args(map[string]any{"tenant_id": tid, "provider": provider, "full_name": fullName})
	if err != nil {
		return nil, err
	}
	row, err := scanRequestRow(tx.QueryRow(ctx, pendingFor.SQL, values...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return row, err
}

// storedRequest：_GET_REQUEST 的 .one()——刚写过的申请再读回来。
func storedRequest(ctx context.Context, tx pgx.Tx, rid control.UUID) (*requestRow, error) {
	row, err := requestByID(ctx, tx, getRequest, rid)
	if err != nil {
		return nil, err
	}
	if row == nil {
		// 刚写过的行读不到就是意外的错
		return nil, pgx.ErrNoRows
	}
	return row, nil
}

// storedRepo：_GET_REPO 的 .one()。
func storedRepo(ctx context.Context, tx pgx.Tx, rid control.UUID) (*repoRow, error) {
	row, err := repoByID(ctx, tx, getRepo, rid)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, pgx.ErrNoRows
	}
	return row, nil
}

// storedKey：_GET_KEY 的 .one()。
func storedKey(ctx context.Context, tx pgx.Tx, kid control.UUID) (*keyRow, error) {
	values, err := getKey.Args(map[string]any{"key_id": kid})
	if err != nil {
		return nil, err
	}
	row, err := scanKeyRow(tx.QueryRow(ctx, getKey.SQL, values...))
	if errors.Is(err, pgx.ErrNoRows) {
		// 刚写过的行读不到就是意外的错
		return nil, pgx.ErrNoRows
	}
	return row, err
}

// ─────────────────────────────────────────────────────────────
// 接入申请
// ─────────────────────────────────────────────────────────────

// CreateRequestInput：create_request 的关键字参数。
type CreateRequestInput struct {
	Provider    any
	FullName    any
	Purpose     any
	TermDays    any
	RequestedBy any
}

// CreateRequest：create_request——提交接入申请，返回 (申请, 是否新建)。
//
// 同一仓库已有待审申请（谁提的都算）时不再新建，返回那一条 (…, false)——重复点「提交」不会堆出一串
// 待审。仓库已由申请人本人接入 → 409 repository_already_connected；已由别人接入 → 409
// repository_owned_by_other（申请人需要联系管理员，而不是再申请一次）。
func (s *Service) CreateRequest(ctx context.Context, tx pgx.Tx, in CreateRequestInput) (*py.OD, bool, error) {
	prov, err := registry.NormalizeProvider(in.Provider)
	if err != nil {
		return nil, false, err
	}
	name, err := registry.NormalizeFullName(in.FullName)
	if err != nil {
		return nil, false, err
	}
	term, err := termDays(in.TermDays)
	if err != nil {
		return nil, false, err
	}
	why, err := clean(in.Purpose, "purpose", MaxPurposeChars)
	if err != nil {
		return nil, false, err
	}
	requestedBy, ok := in.RequestedBy.(string)
	if !ok || py.Strip(requestedBy) == "" {
		return nil, false, domain.Validation("requested_by 必填")
	}
	tid, err := s.defaultTenant(ctx, tx)
	if err != nil {
		return nil, false, err
	}

	values, err := repoByName.Args(map[string]any{"tenant_id": tid, "provider": prov, "full_name": name})
	if err != nil {
		return nil, false, err
	}
	var ownedID control.UUID
	var ownedBy pgtype.Text
	err = tx.QueryRow(ctx, repoByName.SQL, values...).Scan(&ownedID, &ownedBy)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, err
	}
	if err == nil && ownedBy.Valid {
		owner := ownedBy.String
		if sameUser(&owner, requestedBy) {
			return nil, false, domain.Conflict("该仓库已由你接入，无需重复申请").
				WithCode("repository_already_connected").
				WithDetailsOD("repo_id", ownedID.String())
		}
		return nil, false, domain.Conflict("该仓库已由其他用户接入，请联系管理员").WithCode("repository_owned_by_other")
	}

	if existing, err := pendingRequestFor(ctx, tx, tid, prov, name); err != nil {
		return nil, false, err
	} else if existing != nil {
		return requestDict(existing), false, nil
	}

	requestID, err := control.NewUUID4()
	if err != nil {
		return nil, false, err
	}
	// SAVEPOINT：并发提交撞「同一仓库只能有一条待审」的唯一索引时只回滚这一段，外层事务还要查赢家的那条
	insertErr := control.InSavepoint(ctx, tx, func(tx pgx.Tx) error {
		if err := run(ctx, tx, insertRequest, map[string]any{
			"request_id": requestID, "tenant_id": tid, "provider": prov, "full_name": name,
			"purpose": textValue(why), "term_days": term, "requested_by": requestedBy,
		}); err != nil {
			return err
		}
		payload := py.NewOD("request_id", requestID.String(), "provider", prov, "full_name", name, "term_days", term)
		if why != nil {
			payload.Set("purpose", *why)
		}
		_, err := audit.RecordSystem(ctx, tx, audit.Entry{
			Type: audit.RepositoryAccessRequested, Actor: requestedBy, Payload: payload,
		})
		return err
	})
	if insertErr != nil {
		// 并发提交撞了唯一索引：输家返回赢家的那一条；还查不到就把数据库的错原样抛出去
		if !control.IsIntegrityError(insertErr) {
			return nil, false, insertErr
		}
		existing, err := pendingRequestFor(ctx, tx, tid, prov, name)
		if err != nil {
			return nil, false, err
		}
		if existing == nil {
			return nil, false, insertErr
		}
		return requestDict(existing), false, nil
	}
	row, err := storedRequest(ctx, tx, requestID)
	if err != nil {
		return nil, false, err
	}
	return requestDict(row), true, nil
}

// ListRequestsInput：list_requests 的关键字参数。
type ListRequestsInput struct {
	Viewer *string // nil = 看全部（管理员 / 服务令牌）；否则只看自己提的
	Status any     // nil = 不限；否则必须是 REQUEST_STATUSES 之一
	Limit  int     // 接口层的缺省值 50；夹到 1–200
	Offset int     // 缺省 0；负数按 0
}

// ListRequests：list_requests——接入申请列表，新的在前，连同总数。
func (s *Service) ListRequests(ctx context.Context, tx pgx.Tx, in ListRequestsInput) ([]*py.OD, int64, error) {
	status, err := optionalChoice(in.Status, "status", REQUEST_STATUSES)
	if err != nil {
		return nil, 0, err
	}
	limit, offset := clampPage(in.Limit, in.Offset)
	var where []string
	// 计数语句用不上分页参数，所以分开放
	countArgs := map[string]any{}
	args := map[string]any{"limit": limit, "offset": offset}
	if in.Viewer != nil {
		where = append(where, "lower(requested_by) = :viewer")
		countArgs["viewer"] = py.Lower(*in.Viewer)
		args["viewer"] = py.Lower(*in.Viewer)
	}
	if status != "" {
		where = append(where, "status = :status")
		countArgs["status"] = status
		args["status"] = status
	}
	clause := whereClause(where)
	stmts, err := listStmtsFor(&listRequestCache, clause,
		"SELECT count(*) FROM repo_access_requests"+clause,
		requestCols+clause+" ORDER BY created_at DESC, request_id LIMIT :limit OFFSET :offset")
	if err != nil {
		return nil, 0, err
	}
	total, err := queryCount(ctx, tx, stmts.count, countArgs)
	if err != nil {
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
	out := []*py.OD{}
	for rows.Next() {
		row, err := scanRequestRow(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, requestDict(row))
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// GetRequest：get_request——单条申请；不存在或不可见 → 404。
func (s *Service) GetRequest(ctx context.Context, tx pgx.Tx, requestID string, viewer *string) (*py.OD, error) {
	rid, err := uuidArg(requestID, "request_id")
	if err != nil {
		return nil, err
	}
	row, err := requestByID(ctx, tx, getRequest, rid)
	if err != nil {
		return nil, err
	}
	if row == nil || (viewer != nil && !sameUser(&row.RequestedBy, *viewer)) {
		return nil, domain.NotFound("repo access request not found: " + requestID)
	}
	return requestDict(row), nil
}

// CancelRequest：cancel_request——申请人撤回自己的待审申请。已处理的申请不能撤（409 request_not_pending）。
func (s *Service) CancelRequest(ctx context.Context, tx pgx.Tx, requestID string, viewer string) (*py.OD, error) {
	rid, err := uuidArg(requestID, "request_id")
	if err != nil {
		return nil, err
	}
	// _LOCK_REQUEST：撤回与审批互斥
	row, err := requestByID(ctx, tx, lockRequest, rid)
	if err != nil {
		return nil, err
	}
	if row == nil || !sameUser(&row.RequestedBy, viewer) {
		return nil, domain.NotFound("repo access request not found: " + requestID)
	}
	if row.Status != "pending" {
		return nil, domain.Conflict("该申请已处理，不能撤回").WithCode("request_not_pending")
	}
	if err := run(ctx, tx, cancelRequest, map[string]any{"request_id": rid, "decided_at": s.clock()}); err != nil {
		return nil, err
	}
	// 申请附带的平台访问令牌随申请一起作废（ADR-009）
	if err := dropRequestToken(ctx, tx, rid); err != nil {
		return nil, err
	}
	if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
		Type:    audit.RepositoryAccessCancelled,
		Actor:   viewer,
		Payload: py.NewOD("request_id", rid.String(), "provider", row.Provider, "full_name", row.FullName),
	}); err != nil {
		return nil, err
	}
	stored, err := storedRequest(ctx, tx, rid)
	if err != nil {
		return nil, err
	}
	return requestDict(stored), nil
}

// DecideRequestInput：decide_request 的关键字参数。
type DecideRequestInput struct {
	Approve any
	Note    any
	Actor   string
}

// DecideRequest：decide_request——审批接入申请（管理员）。批准 = 登记仓库并打开接入；驳回只记结论。
//
// 批准后的仓库：状态 approved、申请人取申请里的人、到期时间 = 现在 + 租期、最低隔离级别取缺省 strong
// （以后由管理员在仓库设置里改）。仓库已存在（系统登记过、或以前接入过被停用 / 到期）时沿用原行。
// 已处理的申请再审批 → 409 request_not_pending。
func (s *Service) DecideRequest(ctx context.Context, tx pgx.Tx, requestID string, in DecideRequestInput) (*py.OD, error) {
	approve, ok := in.Approve.(bool)
	if !ok {
		return nil, domain.Validation("approve 必须是布尔值")
	}
	why, err := clean(in.Note, "note", MaxNoteChars)
	if err != nil {
		return nil, err
	}
	rid, err := uuidArg(requestID, "request_id")
	if err != nil {
		return nil, err
	}
	row, err := requestByID(ctx, tx, lockRequest, rid)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, domain.NotFound("repo access request not found: " + requestID)
	}
	if row.Status != "pending" {
		return nil, domain.Conflict("该申请已处理").WithCode("request_not_pending")
	}

	now := s.clock()
	var repoID *control.UUID
	if approve {
		reg, err := s.registry()
		if err != nil {
			return nil, err
		}
		repo, err := reg.UpsertRepository(ctx, tx, row.TenantID.String(), row.Provider, row.FullName, in.Actor)
		if err != nil {
			return nil, err
		}
		id, err := control.ParseUUID(repo.RepoID)
		if err != nil {
			return nil, err
		}
		repoID = &id
		if err := run(ctx, tx, approveRepo, map[string]any{
			"repo_id":      id,
			"requested_by": row.RequestedBy,
			"purpose":      textValue(row.Purpose),
			"expires_at":   now.Add(time.Duration(row.TermDays) * 24 * time.Hour),
			"now":          now,
			"updated_by":   in.Actor,
		}); err != nil {
			return nil, err
		}
		// 申请人从此是这个仓库的负责人（ADR-008 D1：批准接入时同步写成员表）
		if err := s.AdoptApplicant(ctx, tx, id, in.Actor, now); err != nil {
			return nil, err
		}
	}
	status := "rejected"
	event := audit.RepositoryAccessRejected
	if approve {
		status, event = "approved", audit.RepositoryAccessGranted
	}
	if err := run(ctx, tx, decideRequest, map[string]any{
		"request_id": rid, "status": status, "note": textValue(why),
		"decided_by": in.Actor, "decided_at": now, "repo_id": uuidValue(repoID),
	}); err != nil {
		return nil, err
	}
	// 申请附带的平台访问令牌（ADR-009）：批准 → 转到仓库名下（替换仓库原有的）；驳回 → 作废
	if repoID != nil {
		moved, err := s.moveRequestToken(ctx, tx, rid, *repoID, row.RequestedBy, now)
		if err != nil {
			return nil, err
		}
		if moved {
			if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
				Type: audit.RepoForgeTokenStored, Actor: in.Actor,
				Payload: py.NewOD("repo_id", repoID.String(), "request_id", rid.String(), "via", "approval"),
			}); err != nil {
				return nil, err
			}
		}
	} else if err := dropRequestToken(ctx, tx, rid); err != nil {
		return nil, err
	}
	payload := py.NewOD("request_id", rid.String(), "provider", row.Provider, "full_name", row.FullName,
		"requested_by", row.RequestedBy, "term_days", row.TermDays)
	if repoID != nil {
		payload.Set("repo_id", repoID.String())
	}
	if why != nil {
		payload.Set("note", *why)
	}
	if _, err := audit.RecordSystem(ctx, tx, audit.Entry{Type: event, Actor: in.Actor, Payload: payload}); err != nil {
		return nil, err
	}
	stored, err := storedRequest(ctx, tx, rid)
	if err != nil {
		return nil, err
	}
	return requestDict(stored), nil
}

// ─────────────────────────────────────────────────────────────
// 仓库接入状态与设置
// ─────────────────────────────────────────────────────────────

// PeekRequest：批准接入之前接口层要先问接入层「这个仓库在托管平台上是不是公开的」（ADR-008 D5），而问接入层是
// 出站调用、不能放在审批的事务里。这个函数在审批之前的那个事务里做 DecideRequest 开头的几步——同样的入参
// 校验（422）、同样的「申请不存在」（404）与「申请已处理」（409）——带回接入层要的仓库名与平台。
// 真正的审批仍然是之后那个事务里的 DecideRequest：两步之间申请被别人处理了，DecideRequest 照常回 409。
func (s *Service) PeekRequest(ctx context.Context, tx pgx.Tx, requestID string, in DecideRequestInput) (provider, fullName string, err error) {
	if _, ok := in.Approve.(bool); !ok {
		return "", "", domain.Validation("approve 必须是布尔值")
	}
	if _, err := clean(in.Note, "note", MaxNoteChars); err != nil {
		return "", "", err
	}
	rid, err := uuidArg(requestID, "request_id")
	if err != nil {
		return "", "", err
	}
	// 只读不锁：这个事务读完就提交，锁留不住；真正审批的事务里 DecideRequest 自己会锁
	row, err := requestByID(ctx, tx, getRequest, rid)
	if err != nil {
		return "", "", err
	}
	if row == nil {
		return "", "", domain.NotFound("repo access request not found: " + requestID)
	}
	if row.Status != "pending" {
		return "", "", domain.Conflict("该申请已处理").WithCode("request_not_pending")
	}
	return row.Provider, row.FullName, nil
}

// ListReposInput：list_repos 的关键字参数。
type ListReposInput struct {
	Viewer *string // nil = 看全部；否则只看自己申请的
	State  any     // nil = 不限；否则必须是 STATES 之一
	Q      string  // full_name 的前缀（大小写不敏感；可只给 owner）；空 = 不限
	Limit  int     // 接口层的缺省值 50；夹到 1–200
	Offset int     // 缺省 0；负数按 0
}

// ListRepos：list_repos——仓库接入列表：名字升序，可按状态与名字前缀过滤，连同总数。
func (s *Service) ListRepos(ctx context.Context, tx pgx.Tx, in ListReposInput) ([]*py.OD, int64, error) {
	state, err := optionalChoice(in.State, "state", STATES)
	if err != nil {
		return nil, 0, err
	}
	limit, offset := clampPage(in.Limit, in.Offset)
	var where []string
	countArgs := map[string]any{}
	args := map[string]any{"limit": limit, "offset": offset}
	if in.Viewer != nil {
		// 可见范围（ADR-008 D3）：申请人本人，或者成员表里有这个人（registry.MemberVisible）；比较不分大小写
		where = append(where, registry.MemberVisible("r"))
		countArgs["viewer"] = py.Lower(*in.Viewer)
		args["viewer"] = py.Lower(*in.Viewer)
	}
	if state != "" {
		// state 是读时派生的（见 repoCols 的 CASE），过滤条件照同一口径再写一遍
		switch state {
		case "suspended":
			where = append(where, "r.status = 'suspended'")
		case "expired":
			where = append(where, "r.status <> 'suspended' AND r.expires_at IS NOT NULL AND r.expires_at <= now()")
		default:
			where = append(where, "r.status <> 'suspended' AND (r.expires_at IS NULL OR r.expires_at > now())")
		}
	}
	if in.Q != "" {
		prefix := py.Lower(py.Strip(in.Q))
		if py.Len(prefix) > registry.MaxFullNameChars || !listQRe.MatchString(prefix) {
			return nil, 0, domain.Validation("q 只能含字母、数字和 . _ - /")
		}
		// ESCAPE：full_name 里的下划线很常见，不转义会在 LIKE 里当单字符通配
		where = append(where, `r.full_name LIKE :q ESCAPE '\'`)
		escaped := strings.ReplaceAll(prefix, "_", `\_`) + "%"
		countArgs["q"] = escaped
		args["q"] = escaped
	}
	clause := whereClause(where)
	stmts, err := listStmtsFor(&listRepoCache, clause, "SELECT count(*) FROM repositories r"+clause,
		repoCols+clause+" ORDER BY r.provider, r.full_name LIMIT :limit OFFSET :offset")
	if err != nil {
		return nil, 0, err
	}
	total, err := queryCount(ctx, tx, stmts.count, countArgs)
	if err != nil {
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
	out := []*py.OD{}
	for rows.Next() {
		row, err := scanRepoRow(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, repoDict(row))
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// GetRepo：get_repo——单个仓库的接入状态；不存在或不可见 → 404。
func (s *Service) GetRepo(ctx context.Context, tx pgx.Tx, repoID string, viewer *string) (*py.OD, error) {
	row, err := s.visibleRepo(ctx, tx, repoID, viewer, false)
	if err != nil {
		return nil, err
	}
	return repoDict(row), nil
}

// RequireActive：require_active——仓库必须处于已接入状态（没停用、没到期），否则 409 repository_not_active
// （规则 A7：手动触发与重新运行只对已接入的仓库开放——webhook 那一头由接入层拦，这两个入口绕过了 webhook，
// 所以在这里补上同一道闸）。与生成 webhook 密钥是同一个口径；仓库行不在了按不存在回答（404）。
// 只需要 tx，Service 的零值就能调。
func (s *Service) RequireActive(ctx context.Context, tx pgx.Tx, repoID string) error {
	row, err := s.visibleRepo(ctx, tx, repoID, nil, false)
	if err != nil {
		return err
	}
	if row.State != "active" {
		return domain.Conflict("仓库已停用或已到期，不能手动触发构建").WithCode("repository_not_active")
	}
	return nil
}

// MinIsolationLevel：min_isolation_level——仓库的最低隔离级别（runs.service 的 schedule 建任务时用）。
// 仓库行不在、或者没设 → 缺省 strong。只需要 tx，Service 的零值就能调。
func (s *Service) MinIsolationLevel(ctx context.Context, tx pgx.Tx, repoID string) (string, error) {
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return "", err
	}
	values, err := repoLevel.Args(map[string]any{"repo_id": rid})
	if err != nil {
		return "", err
	}
	var lvl *string
	err = tx.QueryRow(ctx, repoLevel.SQL, values...).Scan(&lvl)
	if errors.Is(err, pgx.ErrNoRows) {
		return "strong", nil
	}
	if err != nil {
		return "", err
	}
	if lvl == nil || *lvl == "" {
		return "strong", nil
	}
	return *lvl, nil
}

// UpdateSettingsInput：update_settings 的关键字参数。
type UpdateSettingsInput struct {
	MinIsolationLevel any
	// Viewer：改设置的人（nil = 平台管理员或服务令牌，不限仓库）。放权第二批：仓库负责人（有管理权限的成员）
	// 也可以改自己仓库的最低隔离级别。
	Viewer *string
	Actor  string
}

// UpdateSettings：update_settings——改仓库设置：目前只有最低隔离级别。审计里带上改之前的值。
//
// 谁能改（放权第二批）：平台管理员可以改任何仓库；仓库负责人（有管理权限的成员）可以改自己的仓库——
// 由 repoFor 按 admin 权限判定，别的成员 403、不是成员 404。
//
// 往下降、且降到了 strong 以下时（strong → workspace / degraded，workspace → degraded），仓库要先有一台能接降级任务的工位：
// 隔离级别够得上目标级别，所在的工位组用得上这个仓库，并且是降级任务可以派给的两类之一——仓库负责人自己登记的，
// 或者平台运营的公共机器（见 lease.DelegatedWorkerSQL）。没有就拒绝（409 no_delegated_worker）：降级任务只会派给
// 这两类工位，没有的话这个仓库的构建会一直排队。往上收紧不受这个限制。
func (s *Service) UpdateSettings(ctx context.Context, tx pgx.Tx, repoID string, in UpdateSettingsInput) (*py.OD, error) {
	lvl, err := level(in.MinIsolationLevel)
	if err != nil {
		return nil, err
	}
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	current, err := s.repoFor(ctx, tx, rid.String(), in.Viewer, true, authz.PermAdmin)
	if err != nil {
		return nil, err
	}
	if domain.LoweringBelowStrong(current.MinIsolationLevel, lvl) {
		has, err := s.HasDelegatedWorker(ctx, tx, rid, current.TenantID, lvl)
		if err != nil {
			return nil, err
		}
		if !has {
			return nil, domain.Conflict("这个仓库还没有能接降级任务的工位，不能把最低隔离级别降到 strong 以下：" +
				"先登记一台自己的工位，或者等平台提供公共机器").WithCode(CodeNoDelegatedWorker)
		}
	}
	if err := run(ctx, tx, updateSettings, map[string]any{
		"repo_id": rid, "min_isolation_level": lvl, "now": s.clock(), "updated_by": in.Actor,
	}); err != nil {
		return nil, err
	}
	if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
		Type: audit.RepositorySettingsUpdated, Actor: in.Actor,
		Payload: py.NewOD("repo_id", rid.String(), "min_isolation_level", lvl, "previous", current.MinIsolationLevel),
	}); err != nil {
		return nil, err
	}
	row, err := storedRepo(ctx, tx, rid)
	if err != nil {
		return nil, err
	}
	return repoDict(row), nil
}

// RenewInput：renew 的关键字参数。
type RenewInput struct {
	TermDays any
	Viewer   *string // nil = 管理员（不限仓库）；否则要是这个仓库的成员
	Actor    string
}

// Renew：renew——续期：到期时间往后推 term_days 天（有 admin 权限的成员——负责人——或管理员）。
//
// 没到期时从原到期时间起算（不白送已经过去的天数），已到期时从现在起算——到期时间只会往后走，一个更短
// 的租期不会把现成的到期时间提前。停用中的仓库不能续期（先恢复）。
func (s *Service) Renew(ctx context.Context, tx pgx.Tx, repoID string, in RenewInput) (*py.OD, error) {
	term, err := termDays(in.TermDays)
	if err != nil {
		return nil, err
	}
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	row, err := s.repoFor(ctx, tx, rid.String(), in.Viewer, true, authz.PermAdmin)
	if err != nil {
		return nil, err
	}
	if row.Status == "suspended" {
		return nil, domain.Conflict("仓库已停用，先恢复再续期").WithCode("repository_suspended")
	}
	now := s.clock()
	base := now
	if row.ExpiresAt != nil && !row.ExpiresAt.Before(now) {
		base = *row.ExpiresAt
	}
	expiresAt := base.Add(time.Duration(term) * 24 * time.Hour)
	if err := run(ctx, tx, renewRepo, map[string]any{
		"repo_id": rid, "expires_at": expiresAt, "now": now, "updated_by": in.Actor,
	}); err != nil {
		return nil, err
	}
	if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
		Type:  audit.RepositoryRenewed,
		Actor: in.Actor,
		Payload: py.NewOD("repo_id", rid.String(), "term_days", term, "expires_at", isoformat(expiresAt),
			"previous_expires_at", isoValue(row.ExpiresAt)),
	}); err != nil {
		return nil, err
	}
	stored, err := storedRepo(ctx, tx, rid)
	if err != nil {
		return nil, err
	}
	return repoDict(stored), nil
}

// SetSuspendedInput：set_suspended 的关键字参数。
type SetSuspendedInput struct {
	Suspended any
	Actor     string
}

// SetSuspended：set_suspended——停用 / 恢复仓库接入（管理员）。停用期间接入层拒收该仓库的 webhook；
// 密钥保留，恢复后继续可用。状态没变时不写库、不记审计。
func (s *Service) SetSuspended(ctx context.Context, tx pgx.Tx, repoID string, in SetSuspendedInput) (*py.OD, error) {
	suspended, ok := in.Suspended.(bool)
	if !ok {
		return nil, domain.Validation("suspended 必须是布尔值")
	}
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	row, err := s.visibleRepo(ctx, tx, rid.String(), nil, true)
	if err != nil {
		return nil, err
	}
	if (row.Status == "suspended") != suspended {
		status, event := "approved", audit.RepositoryResumed
		if suspended {
			status, event = "suspended", audit.RepositorySuspended
		}
		if err := run(ctx, tx, setSuspended, map[string]any{
			"repo_id": rid, "status": status, "now": s.clock(), "updated_by": in.Actor,
		}); err != nil {
			return nil, err
		}
		if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
			Type: event, Actor: in.Actor,
			Payload: py.NewOD("repo_id", rid.String(), "provider", row.Provider, "full_name", row.FullName),
		}); err != nil {
			return nil, err
		}
	}
	stored, err := storedRepo(ctx, tx, rid)
	if err != nil {
		return nil, err
	}
	return repoDict(stored), nil
}

// ─────────────────────────────────────────────────────────────
// webhook 密钥
// ─────────────────────────────────────────────────────────────

// CreateWebhookKey：create_webhook_key——生成一把 webhook 密钥（有 secrets 权限的成员或管理员），返回值里带
// secret——明文只在这一处出现一次。
//
// 仓库必须是已接入、未到期、未停用（409 repository_not_active）；未吊销的密钥已达上限（409
// webhook_key_limit）。上限的判定与插入在同一把仓库行锁下完成。
func (s *Service) CreateWebhookKey(ctx context.Context, tx pgx.Tx, repoID string, label any, viewer *string,
	actor string) (*py.OD, error) {
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	name, err := clean(label, "label", MaxLabelChars)
	if err != nil {
		return nil, err
	}
	if name == nil {
		name = py.Strp(DefaultKeyLabel)
	}
	row, err := s.repoFor(ctx, tx, rid.String(), viewer, true, authz.PermSecrets)
	if err != nil {
		return nil, err
	}
	if row.State != "active" {
		return nil, domain.Conflict("仓库已停用或已到期，不能生成密钥").WithCode("repository_not_active")
	}
	if row.ActiveKeys >= MaxActiveKeys {
		return nil, domain.Conflict(fmt.Sprintf("每个仓库最多保留 %d 把密钥，请先吊销一把", MaxActiveKeys)).
			WithCode("webhook_key_limit").WithDetailsOD("limit", MaxActiveKeys)
	}

	secret, err := newSecret()
	if err != nil {
		return nil, err
	}
	cred, err := s.credential()
	if err != nil {
		return nil, err
	}
	master, err := cred.CurrentMasterKey()
	if err != nil {
		return nil, err
	}
	ciphertext, iv, masterKeyID, err := credential.Encrypt([]byte(secret), master)
	if err != nil {
		return nil, err
	}
	keyID, err := control.NewUUID4()
	if err != nil {
		return nil, err
	}
	fp := fingerprint(secret)
	if err := run(ctx, tx, insertKey, map[string]any{
		"key_id": keyID, "tenant_id": row.TenantID, "repo_id": rid, "label": *name, "fingerprint": fp,
		"ciphertext": ciphertext, "iv": iv, "master_key_id": masterKeyID, "created_by": actor,
	}); err != nil {
		return nil, err
	}
	if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
		Type: audit.RepositoryWebhookKeyCreated, Actor: actor,
		Payload: py.NewOD("repo_id", rid.String(), "webhook_key_id", keyID.String(), "label", *name, "fingerprint", fp),
	}); err != nil {
		return nil, err
	}
	stored, err := storedKey(ctx, tx, keyID)
	if err != nil {
		return nil, err
	}
	out := s.keyDict(stored, row.Provider)
	out.Set("secret", secret)
	return out, nil
}

// ListWebhookKeys：list_webhook_keys——某仓库的全部密钥（含已吊销的），只有元数据——密钥明文与密文都不在这里。
func (s *Service) ListWebhookKeys(ctx context.Context, tx pgx.Tx, repoID string, viewer *string) ([]*py.OD, error) {
	repo, err := s.repoFor(ctx, tx, repoID, viewer, false, authz.PermSecrets)
	if err != nil {
		return nil, err
	}
	values, err := listKeys.Args(map[string]any{"repo_id": repo.RepoID})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, listKeys.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*py.OD{}
	for rows.Next() {
		row, err := scanKeyRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s.keyDict(row, repo.Provider))
	}
	return out, rows.Err()
}

// RevokeWebhookKey：revoke_webhook_key——吊销一把密钥（有 secrets 权限的成员或管理员）。幂等：已吊销的再吊一次仍是成功，
// 不重复记审计。
func (s *Service) RevokeWebhookKey(ctx context.Context, tx pgx.Tx, repoID, keyID string, viewer *string,
	actor string) (*py.OD, error) {
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	kid, err := uuidArg(keyID, "key_id")
	if err != nil {
		return nil, err
	}
	repo, err := s.repoFor(ctx, tx, rid.String(), viewer, false, authz.PermSecrets)
	if err != nil {
		return nil, err
	}
	values, err := lockKey.Args(map[string]any{"key_id": kid, "repo_id": rid})
	if err != nil {
		return nil, err
	}
	var gotID control.UUID
	var revokedAt pgtype.Timestamptz
	err = tx.QueryRow(ctx, lockKey.SQL, values...).Scan(&gotID, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.NotFound("webhook key not found: " + keyID)
	}
	if err != nil {
		return nil, err
	}
	if !revokedAt.Valid {
		if err := run(ctx, tx, revokeKey, map[string]any{
			"key_id": kid, "revoked_at": s.clock(), "revoked_by": actor,
		}); err != nil {
			return nil, err
		}
		if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
			Type:    audit.RepositoryWebhookKeyRevoked,
			Actor:   actor,
			Payload: py.NewOD("repo_id", rid.String(), "webhook_key_id", kid.String()),
		}); err != nil {
			return nil, err
		}
	}
	stored, err := storedKey(ctx, tx, kid)
	if err != nil {
		return nil, err
	}
	return s.keyDict(stored, repo.Provider), nil
}

// WebhookKeyForIngress：webhook_key_for_ingress——接入层按密钥编号取验签密钥（只给服务令牌的内部接口用）。
//
// 返回 nil = 没有这把密钥（或已吊销）。仓库停用 / 到期时照常返回仓库信息但 state 不是 active、不带
// secret——接入层据此拒收，不必再查一次仓库。调用方应缓存 ≤30 秒：密钥吊销、仓库停用、到期都靠这层
// 缓存的上限保证最迟 30 秒生效。
func (s *Service) WebhookKeyForIngress(ctx context.Context, tx pgx.Tx, keyID string) (*py.OD, error) {
	kid, err := control.ParseUUID(keyID)
	if err != nil {
		return nil, nil
	}
	values, err := keyForIngress.Args(map[string]any{"key_id": kid})
	if err != nil {
		return nil, err
	}
	row, err := scanIngressRow(tx.QueryRow(ctx, keyForIngress.SQL, values...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	now := s.clock()
	state := "active"
	switch {
	case row.Status == "suspended":
		state = "suspended"
	case row.ExpiresAt != nil && !row.ExpiresAt.After(now):
		state = "expired"
	}
	out := py.NewOD(
		"key_id", kid.String(),
		"repo_id", row.RepoID.String(),
		"tenant_id", row.TenantID.String(),
		"provider", row.Provider,
		"full_name", row.FullName,
		"state", state,
	)
	if state != "active" {
		return out, nil
	}
	cred, err := s.credential()
	if err != nil {
		return nil, err
	}
	master, err := cred.CurrentMasterKey()
	if err != nil {
		return nil, err
	}
	// master_key_id 为空只可能是行被改坏：交给 Decrypt 报「key_id 不符」
	masterKeyID := ""
	if row.MasterKeyID.Valid {
		masterKeyID = row.MasterKeyID.String
	}
	secret, err := credential.Decrypt(row.Ciphertext, row.IV, masterKeyID, master)
	if err != nil {
		return nil, err
	}
	out.Set("secret", secret)
	return out, nil
}

// ─────────────────────────────────────────────────────────────
// 仓库密钥
// ─────────────────────────────────────────────────────────────

// secretCols：_SECRET_COLS——仓库密钥的元数据。值写入后读不回：这里没有密文列，接口也只给这几项。
const secretCols = "SELECT label, created_at, updated_at, updated_by FROM secrets"

// 仓库密钥存在租户凭证库（secrets 表）里，按标签前缀 repo:<仓库 id>: 归到各个仓库名下（规则 A8）。
var listRepoSecretsStmt = control.MustCompile(secretCols +
	" WHERE tenant_id = CAST(:tenant_id AS uuid) AND starts_with(label, :prefix) ORDER BY label")
var countRepoSecretsStmt = control.MustCompile(
	"SELECT count(*) FROM secrets WHERE tenant_id = CAST(:tenant_id AS uuid) AND starts_with(label, :prefix)")
var getRepoSecret = control.MustCompile(secretCols +
	" WHERE tenant_id = CAST(:tenant_id AS uuid) AND label = :label")
var deleteRepoSecret = control.MustCompile(
	"DELETE FROM secrets WHERE tenant_id = CAST(:tenant_id AS uuid) AND label = :label RETURNING secret_id")

// secretRow：_SECRET_COLS 的一行。
type secretRow struct {
	Label     string
	CreatedAt *time.Time
	UpdatedAt *time.Time
	UpdatedBy *string
}

// secretPrefix：_secret_prefix——某仓库全部密钥的标签前缀。
func secretPrefix(repoID string) string { return domain.RepoSecretPrefix + repoID + ":" }

// secretDict：_secret_dict——仓库密钥的元数据：名字是标签里最后一个冒号之后的那一段（库里的写法，大写）。
func secretDict(row *secretRow) *py.OD {
	return py.NewOD("name", row.Label[strings.LastIndex(row.Label, ":")+1:], "updated_at", isoValue(row.UpdatedAt),
		"updated_by", textValue(row.UpdatedBy))
}

// repoSecretRow：按语句读一行仓库密钥；没有 → nil, nil。
func repoSecretRow(ctx context.Context, tx pgx.Tx, stmt *control.Stmt, args map[string]any) (*secretRow, error) {
	values, err := stmt.Args(args)
	if err != nil {
		return nil, err
	}
	var r secretRow
	var created, updated pgtype.Timestamptz
	var updatedBy pgtype.Text
	err = tx.QueryRow(ctx, stmt.SQL, values...).Scan(&r.Label, &created, &updated, &updatedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.CreatedAt, r.UpdatedAt, r.UpdatedBy = timeOf(created), timeOf(updated), textOf(updatedBy)
	return &r, nil
}

// PutRepoSecret：put_repo_secret——新建或替换一个仓库密钥（有 secrets 权限的成员或管理员）。值写入后读不回：返回值里
// 只有名字、更新时间、更新人与 created（这次是不是新建）。
//
// 名字与值的规则在 domain（RepoSecretNameProblem / RepoSecretValueProblem），不对就 422（repo_secret_name /
// repo_secret_value）。仓库必须是已接入、未到期、未停用（409 repository_not_active）；这个仓库的密钥已到上限
// 且这次是新建（409 repo_secret_limit）。数上限与写入在同一把仓库行锁下完成。
// 值经凭证库加密落库（StoreSecret，不记那边的审计），这里记 repository.secret_stored——载荷只有仓库 id 与名字。
func (s *Service) PutRepoSecret(ctx context.Context, tx pgx.Tx, repoID, name string, value any,
	viewer *string, actor string) (*py.OD, error) {
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	if problem := domain.RepoSecretNameProblem(name); problem != "" {
		return nil, domain.Validation("name " + problem).WithCode("repo_secret_name")
	}
	if problem := domain.RepoSecretValueProblem(value); problem != "" {
		return nil, domain.Validation("value " + problem).WithCode("repo_secret_value")
	}
	repo, err := s.repoFor(ctx, tx, rid.String(), viewer, true, authz.PermSecrets)
	if err != nil {
		return nil, err
	}
	if repo.State != "active" {
		return nil, domain.Conflict("仓库已停用或已到期，不能管理它的密钥").WithCode("repository_not_active")
	}
	tenant := repo.TenantID
	label := domain.RepoSecretLabel(rid.String(), name)
	args := map[string]any{"tenant_id": tenant, "label": label}
	existing, err := repoSecretRow(ctx, tx, getRepoSecret, args)
	if err != nil {
		return nil, err
	}
	exists := existing != nil
	if !exists {
		count, err := queryCount(ctx, tx, countRepoSecretsStmt,
			map[string]any{"tenant_id": tenant, "prefix": secretPrefix(rid.String())})
		if err != nil {
			return nil, err
		}
		if count >= domain.RepoSecretMaxPerRepo {
			return nil, domain.Conflict(fmt.Sprintf("每个仓库最多 %d 个密钥，请先删掉一个", domain.RepoSecretMaxPerRepo)).
				WithCode("repo_secret_limit").WithDetailsOD("limit", domain.RepoSecretMaxPerRepo)
		}
	}
	cred, err := s.credential()
	if err != nil {
		return nil, err
	}
	plaintext, _ := value.(string)
	by := actor
	if _, err := cred.StoreSecret(ctx, tx, tenant.String(), label, plaintext, nil, &by); err != nil {
		return nil, err
	}
	if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
		Type:    audit.RepositorySecretStored,
		Actor:   actor,
		Payload: py.NewOD("repo_id", rid.String(), "name", domain.RepoSecretStoredName(name), "created", !exists),
	}); err != nil {
		return nil, err
	}
	stored, err := repoSecretRow(ctx, tx, getRepoSecret, args)
	if err != nil {
		return nil, err
	}
	if stored == nil {
		// 刚写进去的行读不回 → 500
		return nil, &py.InternalError{Kind: "NoResultFound", Msg: "仓库密钥写入后读不回: " + label}
	}
	out := secretDict(stored)
	out.Set("created", !exists)
	return out, nil
}

// ListRepoSecrets：list_repo_secrets——某仓库的全部密钥（有 secrets 权限的成员或管理员），只有元数据。
func (s *Service) ListRepoSecrets(ctx context.Context, tx pgx.Tx, repoID string, viewer *string) ([]*py.OD, error) {
	repo, err := s.repoFor(ctx, tx, repoID, viewer, false, authz.PermSecrets)
	if err != nil {
		return nil, err
	}
	values, err := listRepoSecretsStmt.Args(map[string]any{
		"tenant_id": repo.TenantID, "prefix": secretPrefix(repo.RepoID.String()),
	})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, listRepoSecretsStmt.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*py.OD{}
	for rows.Next() {
		var r secretRow
		var created, updated pgtype.Timestamptz
		var updatedBy pgtype.Text
		if err := rows.Scan(&r.Label, &created, &updated, &updatedBy); err != nil {
			return nil, err
		}
		r.UpdatedAt, r.UpdatedBy = timeOf(updated), textOf(updatedBy)
		out = append(out, secretDict(&r))
	}
	return out, rows.Err()
}

// DeleteRepoSecret：delete_repo_secret——删掉一个仓库密钥（有 secrets 权限的成员或管理员）。幂等：删一个不存在的名字
// 仍是成功（deleted 为 false），不重复记审计。仓库停用 / 到期后仍可删。
func (s *Service) DeleteRepoSecret(ctx context.Context, tx pgx.Tx, repoID, name string, viewer *string,
	actor string) (*py.OD, error) {
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	if problem := domain.RepoSecretNameProblem(name); problem != "" {
		return nil, domain.Validation("name " + problem).WithCode("repo_secret_name")
	}
	repo, err := s.repoFor(ctx, tx, rid.String(), viewer, false, authz.PermSecrets)
	if err != nil {
		return nil, err
	}
	stored := domain.RepoSecretStoredName(name)
	values, err := deleteRepoSecret.Args(map[string]any{
		"tenant_id": repo.TenantID, "label": domain.RepoSecretLabel(rid.String(), name),
	})
	if err != nil {
		return nil, err
	}
	var gone control.UUID
	err = tx.QueryRow(ctx, deleteRepoSecret.SQL, values...).Scan(&gone)
	deleted := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if deleted {
		if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
			Type: audit.RepositorySecretDeleted, Actor: actor,
			Payload: py.NewOD("repo_id", rid.String(), "name", stored),
		}); err != nil {
			return nil, err
		}
	}
	return py.NewOD("name", stored, "deleted", deleted), nil
}

// ─────────────────────────────────────────────────────────────
// 仓库变量（Actions 的 vars 上下文的仓库一级）
// ─────────────────────────────────────────────────────────────

// variableCols：_VARIABLE_COLS——仓库变量的各栏。它是配置、不是密钥，明文存储，接口原样给出。
const variableCols = "SELECT name, value, updated_by, updated_at FROM repo_variables "

// 仓库变量存在自己的表里，明文：它是配置，不是密钥
var listRepoVariablesStmt = control.MustCompile(variableCols + "WHERE repo_id = CAST(:repo_id AS uuid) ORDER BY name")
var repoVariablesStmt = control.MustCompile(
	"SELECT name, value FROM repo_variables WHERE repo_id = CAST(:repo_id AS uuid) ORDER BY name")
var countRepoVariablesStmt = control.MustCompile(
	"SELECT count(*) FROM repo_variables WHERE repo_id = CAST(:repo_id AS uuid)")
var getRepoVariable = control.MustCompile(variableCols + "WHERE repo_id = CAST(:repo_id AS uuid) AND name = :name")
var putRepoVariable = control.MustCompile(
	"INSERT INTO repo_variables (repo_id, name, value, updated_by, updated_at) " +
		"VALUES (CAST(:repo_id AS uuid), :name, :value, :updated_by, :updated_at) " +
		"ON CONFLICT (repo_id, name) DO UPDATE SET value = EXCLUDED.value, " +
		"updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at")
var deleteRepoVariable = control.MustCompile(
	"DELETE FROM repo_variables WHERE repo_id = CAST(:repo_id AS uuid) AND name = :name RETURNING name")

// sumRepoVariableBytesStmt：_SUM_REPO_VARIABLE_BYTES——合计大小：一个仓库的变量会整份写进它每一条任务的载荷，
// 所以除了条数还要卡总字节数
var sumRepoVariableBytesStmt = control.MustCompile(
	"SELECT coalesce(sum(octet_length(value)), 0) FROM repo_variables WHERE repo_id = CAST(:repo_id AS uuid)")

// variableRow：_VARIABLE_COLS 的一行。
type variableRow struct {
	Name      string
	Value     string
	UpdatedBy *string
	UpdatedAt *time.Time
}

// variableDict：_variable_dict——仓库变量：名字（库里一律大写）、值、更新时间与更新人。值是配置，原样给出。
func variableDict(row *variableRow) *py.OD {
	return py.NewOD("name", row.Name, "value", row.Value, "updated_at", isoValue(row.UpdatedAt),
		"updated_by", textValue(row.UpdatedBy))
}

// repoVariableRow：按语句读一行仓库变量；没有 → nil, nil。
func repoVariableRow(ctx context.Context, tx pgx.Tx, stmt *control.Stmt, args map[string]any) (*variableRow, error) {
	values, err := stmt.Args(args)
	if err != nil {
		return nil, err
	}
	var r variableRow
	var updatedBy pgtype.Text
	var updated pgtype.Timestamptz
	err = tx.QueryRow(ctx, stmt.SQL, values...).Scan(&r.Name, &r.Value, &updatedBy, &updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.UpdatedBy, r.UpdatedAt = textOf(updatedBy), timeOf(updated)
	return &r, nil
}

// PutRepoVariable：put_repo_variable——新建或替换一个仓库变量（有 secrets 权限的成员或管理员），同名即替换。
// → {name, value, created, updated_at, updated_by}。
//
// 名字与值的规则在 domain（RepoVariableNameProblem / RepoVariableValueProblem），不对就 422
// （repo_variable_name / repo_variable_value）。仓库必须是已接入、未到期、未停用（409 repository_not_active）；
// 新建时条数已达上限（409 repo_variable_limit）；写入后合计超过上限（409 repo_variable_total_limit——变量
// 整份进任务载荷，所以合计也要有上限，同 GitHub 的 256 KB）。「数一数」与写入在同一把仓库行锁下完成。
// 审计记 repository.variable_stored——载荷只有仓库 id、名字与是不是新建，不放值。
func (s *Service) PutRepoVariable(ctx context.Context, tx pgx.Tx, repoID, name string, value any,
	viewer *string, actor string) (*py.OD, error) {
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	if problem := domain.RepoVariableNameProblem(name); problem != "" {
		return nil, domain.Validation("name " + problem).WithCode("repo_variable_name")
	}
	if problem := domain.RepoVariableValueProblem(value); problem != "" {
		return nil, domain.Validation("value " + problem).WithCode("repo_variable_value")
	}
	repo, err := s.repoFor(ctx, tx, rid.String(), viewer, true, authz.PermSecrets)
	if err != nil {
		return nil, err
	}
	if repo.State != "active" {
		return nil, domain.Conflict("仓库已停用或已到期，不能管理它的变量").WithCode("repository_not_active")
	}
	stored := domain.RepoVariableStoredName(name)
	args := map[string]any{"repo_id": rid, "name": stored}
	old, err := repoVariableRow(ctx, tx, getRepoVariable, args)
	if err != nil {
		return nil, err
	}
	if old == nil {
		count, err := queryCount(ctx, tx, countRepoVariablesStmt, map[string]any{"repo_id": rid})
		if err != nil {
			return nil, err
		}
		if count >= domain.RepoVariableMaxPerRepo {
			return nil, domain.Conflict(fmt.Sprintf("每个仓库最多 %d 个变量，请先删掉一个", domain.RepoVariableMaxPerRepo)).
				WithCode("repo_variable_limit").WithDetailsOD("limit", domain.RepoVariableMaxPerRepo)
		}
	}
	total, err := queryCount(ctx, tx, sumRepoVariableBytesStmt, map[string]any{"repo_id": rid})
	if err != nil {
		return nil, err
	}
	text, _ := value.(string)
	if old != nil {
		total -= int64(len(old.Value))
	}
	total += int64(len(text))
	if total > domain.RepoVariableMaxTotalBytes {
		return nil, domain.Conflict(fmt.Sprintf("这个仓库的变量合计最大 %d KB，请先删掉或缩短一个",
			domain.RepoVariableMaxTotalBytes/1024)).
			WithCode("repo_variable_total_limit").
			WithDetailsOD("limit", domain.RepoVariableMaxTotalBytes, "total", total)
	}
	now := s.clock()
	values, err := putRepoVariable.Args(map[string]any{
		"repo_id": rid, "name": stored, "value": text, "updated_by": actor, "updated_at": now,
	})
	if err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, putRepoVariable.SQL, values...); err != nil {
		return nil, err
	}
	if _, err = audit.RecordSystem(ctx, tx, audit.Entry{
		Type: audit.RepositoryVariableStored, Actor: actor,
		Payload: py.NewOD("repo_id", rid.String(), "name", stored, "created", old == nil),
	}); err != nil {
		return nil, err
	}
	// 返回值的时间是这次写入用的那个时刻（不是回读库里的值）
	updatedBy := actor
	return py.NewOD("name", stored, "value", text, "created", old == nil, "updated_at", isoformat(now),
		"updated_by", &updatedBy), nil
}

// ListRepoVariables：list_repo_variables——某仓库的全部变量，带值（有 secrets 权限的成员或管理员）。停用 / 到期的仓库照样列得出。
func (s *Service) ListRepoVariables(ctx context.Context, tx pgx.Tx, repoID string, viewer *string) ([]*py.OD, error) {
	repo, err := s.repoFor(ctx, tx, repoID, viewer, false, authz.PermSecrets)
	if err != nil {
		return nil, err
	}
	values, err := listRepoVariablesStmt.Args(map[string]any{"repo_id": repo.RepoID})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, listRepoVariablesStmt.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*py.OD{}
	for rows.Next() {
		var r variableRow
		var updatedBy pgtype.Text
		var updated pgtype.Timestamptz
		if err := rows.Scan(&r.Name, &r.Value, &updatedBy, &updated); err != nil {
			return nil, err
		}
		r.UpdatedBy, r.UpdatedAt = textOf(updatedBy), timeOf(updated)
		out = append(out, variableDict(&r))
	}
	return out, rows.Err()
}

// DeleteRepoVariable：delete_repo_variable——删掉一个仓库变量（有 secrets 权限的成员或管理员）。幂等：没有这个变量也算成功
// （deleted 为 false），不重复记审计。仓库停用 / 到期后仍可删。
//
// 删掉之后：之后调度的作业取到空串；已经派出去的任务用的是派它那一刻的值。
func (s *Service) DeleteRepoVariable(ctx context.Context, tx pgx.Tx, repoID, name string, viewer *string,
	actor string) (*py.OD, error) {
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	if problem := domain.RepoVariableNameProblem(name); problem != "" {
		return nil, domain.Validation("name " + problem).WithCode("repo_variable_name")
	}
	repo, err := s.repoFor(ctx, tx, rid.String(), viewer, false, authz.PermSecrets)
	if err != nil {
		return nil, err
	}
	stored := domain.RepoVariableStoredName(name)
	values, err := deleteRepoVariable.Args(map[string]any{"repo_id": repo.RepoID, "name": stored})
	if err != nil {
		return nil, err
	}
	var gone string
	err = tx.QueryRow(ctx, deleteRepoVariable.SQL, values...).Scan(&gone)
	deleted := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if deleted {
		if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
			Type: audit.RepositoryVariableDeleted, Actor: actor,
			Payload: py.NewOD("repo_id", rid.String(), "name", stored),
		}); err != nil {
			return nil, err
		}
	}
	return py.NewOD("name", stored, "deleted", deleted), nil
}

// Variables：variables——某个仓库的全部变量 {大写名字: 值}。调度时用（建 run 时的并发组、推进时的作业级 if 与
// 任务载荷）：调用方是控制面自己，不按调用方的可见范围，也不校验仓库编号（编号写法不对由数据库报错）。
func (s *Service) Variables(ctx context.Context, tx pgx.Tx, repoID string) (map[string]string, error) {
	values, err := repoVariablesStmt.Args(map[string]any{"repo_id": repoID})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, repoVariablesStmt.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name, value string
		if err := rows.Scan(&name, &value); err != nil {
			return nil, err
		}
		out[name] = value
	}
	return out, rows.Err()
}

// ─────────────────────────────────────────────────────────────
// 工作流的启用 / 停用状态（Actions 的 Disable workflow / Enable workflow）
// ─────────────────────────────────────────────────────────────

// WorkflowStateStmt：_WORKFLOW_STATE。导出只为 runs 包的单元测试按语句对象认它。
var WorkflowStateStmt = control.MustCompile(
	"SELECT state, updated_by, updated_at FROM workflow_states" +
		" WHERE repo_id = CAST(:repo_id AS uuid) AND workflow_path = :path")
var disabledWorkflowsStmt = control.MustCompile(
	"SELECT workflow_path FROM workflow_states" +
		" WHERE repo_id = CAST(:repo_id AS uuid) AND state <> 'active'")
var putWorkflowStateStmt = control.MustCompile(
	"INSERT INTO workflow_states (repo_id, workflow_path, state, updated_by, updated_at)" +
		" VALUES (CAST(:repo_id AS uuid), :path, :state, :actor, :now)" +
		" ON CONFLICT (repo_id, workflow_path) DO UPDATE" +
		" SET state = EXCLUDED.state, updated_by = EXCLUDED.updated_by," +
		" updated_at = EXCLUDED.updated_at")
var clearWorkflowStateStmt = control.MustCompile(
	"DELETE FROM workflow_states WHERE repo_id = CAST(:repo_id AS uuid) AND workflow_path = :path")

// workflowStateRow：_WORKFLOW_STATE 的一行。
type workflowStateRow struct {
	State     string
	UpdatedBy *string
	UpdatedAt *time.Time
}

// workflowStateRowOf：按语句读一行状态；没有记录 → nil, nil。
func workflowStateRowOf(ctx context.Context, tx pgx.Tx, stmt *control.Stmt, args map[string]any) (*workflowStateRow, error) {
	values, err := stmt.Args(args)
	if err != nil {
		return nil, err
	}
	var (
		row workflowStateRow
		by  pgtype.Text
		at  pgtype.Timestamptz
	)
	err = tx.QueryRow(ctx, stmt.SQL, values...).Scan(&row.State, &by, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	row.UpdatedBy, row.UpdatedAt = textOf(by), timeOf(at)
	return &row, nil
}

// WorkflowState：workflow_state——某个工作流当前的状态；没有记录就是启用（active）。只读，不加锁。
//
// 建 run 时每个工作流查一次：仓库行不在了（被删）也按启用回答，那一步另有判断。
func (s *Service) WorkflowState(ctx context.Context, tx pgx.Tx, repoID, workflowPath string) (string, error) {
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return "", err
	}
	row, err := workflowStateRowOf(ctx, tx, WorkflowStateStmt, map[string]any{
		"repo_id": rid, "path": domain.NormalizeWorkflowPath(workflowPath),
	})
	if err != nil {
		return "", err
	}
	if row == nil {
		return domain.WorkflowActive, nil
	}
	return row.State, nil
}

// RepoState：repo_state——仓库当前的状态（active / suspended / expired），与仓库详情里读出来的是同一个口径。
// 只读，不加锁。
//
// 建 run 之前看它（runs.CreateRun）：停用、到期的仓库不再为事件建 run。仓库行不在了按 active——调用方拿到的
// 是刚从库里读出来的仓库行，正常走不到那一步。
func (s *Service) RepoState(ctx context.Context, tx pgx.Tx, repoID string) (string, error) {
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return "", err
	}
	values, err := RepoStateStmt.Args(map[string]any{"repo_id": rid})
	if err != nil {
		return "", err
	}
	var state *string
	if err := tx.QueryRow(ctx, RepoStateStmt.SQL, values...).Scan(&state); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "active", nil
		}
		return "", err
	}
	if state == nil || *state == "" {
		return "active", nil
	}
	return *state, nil
}

// DisabledWorkflows：disabled_workflows——某仓库里被停用的工作流路径（工作流列表给每一项标状态用）。
func (s *Service) DisabledWorkflows(ctx context.Context, tx pgx.Tx, repoID string) (map[string]bool, error) {
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	values, err := disabledWorkflowsStmt.Args(map[string]any{"repo_id": rid})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, disabledWorkflowsStmt.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var path string
		if err := rows.Scan(&path); err != nil {
			return nil, err
		}
		out[path] = true
	}
	return out, rows.Err()
}

// RequireWorkflowEnabled：require_workflow_enabled——工作流必须是启用状态，否则 409 workflow_disabled。
//
// what 是页面上看到的动作名（「手动触发构建」「重新运行」「重新触发」），只用在提示文字里。
func (s *Service) RequireWorkflowEnabled(ctx context.Context, tx pgx.Tx, repoID, workflowPath, what string) error {
	state, err := s.WorkflowState(ctx, tx, repoID, workflowPath)
	if err != nil {
		return err
	}
	if state != domain.WorkflowActive {
		return domain.Conflict("工作流已停用，不能" + what).WithCode("workflow_disabled")
	}
	return nil
}

// SetWorkflowStateInput：set_workflow_state 的关键字参数。
type SetWorkflowStateInput struct {
	WorkflowPath any
	State        any
	Viewer       *string
	Actor        string
}

// SetWorkflowState：set_workflow_state——启用 / 停用一个工作流（仓库里有 operate 权限的成员、管理员、服务令牌）。
// 幂等：已经是这个状态就什么都不做。
//
// 停用之后：事件不再为这个工作流建 run（建 run 时拦，接入层不用改），也不能手动触发、重新触发、
// 重新运行它的构建；已经在跑或排队的构建不受影响。启用后照常。
// 表里只留停用的记录：停用 = 写一行（记下谁、什么时候停的），启用 = 删掉这一行。启用没有记录，
// 与「从没停用过」是同一个样子；谁启用的记在审计里。
// 不去托管平台核对这个工作流在不在（要出站调用，停用这个动作不该因为托管平台一时连不上而做不了）：
// 路径只按写法校验，写错的路径最多多出一条谁也用不上的记录。
func (s *Service) SetWorkflowState(ctx context.Context, tx pgx.Tx, repoID string, in SetWorkflowStateInput) (*py.OD, error) {
	if problem := domain.WorkflowPathProblem(in.WorkflowPath); problem != "" {
		return nil, domain.Validation("workflow_path " + problem)
	}
	if problem := domain.WorkflowStateProblem(in.State); problem != "" {
		return nil, domain.Validation("state " + problem)
	}
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	path := domain.NormalizeWorkflowPath(in.WorkflowPath)
	state := in.State.(string)
	// 锁仓库行：同一个仓库上的并发改动串行，读「之前是什么」和写入之间不会插进来别人
	repo, err := s.repoFor(ctx, tx, rid.String(), in.Viewer, true, authz.PermOperate)
	if err != nil {
		return nil, err
	}
	before, err := s.WorkflowState(ctx, tx, rid.String(), path)
	if err != nil {
		return nil, err
	}
	if before != state {
		eventType := audit.WorkflowEnabled
		if state == domain.WorkflowDisabled {
			eventType = audit.WorkflowDisabled
			values, err := putWorkflowStateStmt.Args(map[string]any{
				"repo_id": rid, "path": path, "state": state, "actor": in.Actor, "now": s.clock(),
			})
			if err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx, putWorkflowStateStmt.SQL, values...); err != nil {
				return nil, err
			}
		} else {
			values, err := clearWorkflowStateStmt.Args(map[string]any{"repo_id": rid, "path": path})
			if err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx, clearWorkflowStateStmt.SQL, values...); err != nil {
				return nil, err
			}
		}
		if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
			Type: eventType, Actor: in.Actor,
			Payload: py.NewOD("repo_id", rid.String(), "workflow_path", path, "previous", before, "full_name", repo.FullName),
		}); err != nil {
			return nil, err
		}
	}
	// 回读：停用时是刚写的那一行；启用后没有记录，启用的人与时间只在审计里
	row, err := workflowStateRowOf(ctx, tx, WorkflowStateStmt, map[string]any{"repo_id": rid, "path": path})
	if err != nil {
		return nil, err
	}
	out := py.NewOD("repo_id", rid.String(), "workflow_path", path)
	if row == nil {
		out.Set("state", domain.WorkflowActive)
		out.Set("updated_by", nil)
		out.Set("updated_at", nil)
		return out, nil
	}
	out.Set("state", row.State)
	out.Set("updated_by", textValue(row.UpdatedBy))
	out.Set("updated_at", isoValue(row.UpdatedAt))
	return out, nil
}
