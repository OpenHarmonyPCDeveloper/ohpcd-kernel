// 仓库成员：SQL 与连库的函数（说明见 members.go）。

package repos

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/authz"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

var (
	// 某个用户在一个仓库里的角色。比较用 username_lower（SQL 写入时按 lower(username) 算的那一份），所以
	// 这里的用户名也交给 SQL 转小写——两边是同一个 lower，不会因为大小写折叠规则不同而认不出同一个人。
	memberRoleOf = control.MustCompile(`
    SELECT role FROM repo_members
    WHERE repo_id = CAST(:repo_id AS uuid) AND username_lower = lower(:viewer)`)

	// 成员名单：按加入的先后，同时加入的按名字。
	memberRows = control.MustCompile(`
    SELECT username, role, added_by, added_at FROM repo_members
    WHERE repo_id = CAST(:repo_id AS uuid)
    ORDER BY added_at, username_lower`)

	// 仓库里除某个人之外有几个负责人（「最后一个负责人不能走」用）。用户名交给 SQL 转小写后再比。
	ownerCount = control.MustCompile(`
    SELECT count(*) FROM repo_members
    WHERE repo_id = CAST(:repo_id AS uuid) AND role = 'owner' AND username_lower <> lower(:leaving)`)

	insertMember = control.MustCompile(`
    INSERT INTO repo_members (repo_id, username, username_lower, role, added_by, added_at)
    VALUES (CAST(:repo_id AS uuid), :username, lower(:username), :role, :added_by, :added_at)`)

	updateMemberRole = control.MustCompile(`
    UPDATE repo_members SET role = :role
    WHERE repo_id = CAST(:repo_id AS uuid) AND username_lower = lower(:username)`)

	deleteMemberRow = control.MustCompile(`
    DELETE FROM repo_members
    WHERE repo_id = CAST(:repo_id AS uuid) AND username_lower = lower(:username)`)

	// 批准接入时申请人成为负责人（ADR-008 D1）。
	// 已经在表里（比如系统登记的仓库以前被这个人申请过）就不动。
	insertApplicantOwner = control.MustCompile(`
    INSERT INTO repo_members (repo_id, username, username_lower, role, added_by, added_at)
    SELECT r.repo_id, r.requested_by, lower(r.requested_by), 'owner', :added_by, :added_at
    FROM repositories r
    WHERE r.repo_id = CAST(:repo_id AS uuid)
      AND r.requested_by IS NOT NULL AND btrim(r.requested_by) <> ''
    ON CONFLICT (repo_id, username_lower) DO NOTHING`)

	// 某个用户是成员的全部仓库，连同仓库的名字（GET /v1/me 用）。申请人即使成员表里没有他的行也算在内
	// （role 取 owner）——申请人永远是负责人。两边的用户名都交给 SQL 转小写（与 memberRoleOf 同一个规矩）。
	memberReposOf = control.MustCompile(`
    SELECT r.repo_id, r.provider, r.full_name, COALESCE(m.role, 'owner')
    FROM repositories r
    LEFT JOIN repo_members m ON m.repo_id = r.repo_id AND m.username_lower = lower(:viewer)
    WHERE lower(r.requested_by) = lower(:viewer) OR m.username_lower = lower(:viewer)
    ORDER BY r.full_name, r.repo_id`)
)

// ─────────────────────────────────────────────────────────────
// 身份与判定
// ─────────────────────────────────────────────────────────────

// membershipOf：viewer 在这个仓库（已经读出来的行）里的身份。申请人永远是负责人；其余查成员表；
// 都不是就是「不是成员」（零值）。
func membershipOf(ctx context.Context, tx pgx.Tx, row *repoRow, viewer string) (Membership, error) {
	if sameUser(row.RequestedBy, viewer) {
		return Membership{Role: authz.RoleOwner, Applicant: true}, nil
	}
	values, err := memberRoleOf.Args(map[string]any{"repo_id": row.RepoID, "viewer": viewer})
	if err != nil {
		return Membership{}, err
	}
	var role string
	err = tx.QueryRow(ctx, memberRoleOf.SQL, values...).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return Membership{}, nil
	}
	if err != nil {
		return Membership{}, err
	}
	return Membership{Role: authz.Role(role)}, nil
}

// repoFor：按权限取仓库行——仓库接入各入口共用的那一道判定（ADR-008 D3）。
//
//   - 仓库不存在 → 404（文案 missing）；
//   - viewer 为空（管理员 / 服务令牌）→ 取到行即可，不再判角色；
//   - viewer 不是这个仓库的成员 → 404，文案与仓库不存在时一字不差（不透露它存在）；
//   - 是成员但角色没有 perm → 403 repository_role_insufficient，error 对象里带 required_permission。
//
// lock=true 时锁住仓库行（FOR UPDATE OF r）：改仓库的入口都在同一把锁下做「读—判—写」，成员表上的改动
// （加人、改角色）与它串行。被拒的两种情况在错误上留标记（见 members.go 的说明）。
func (s *Service) repoFor(ctx context.Context, tx pgx.Tx, repoID string, viewer *string, lock bool,
	perm authz.Permission) (*repoRow, error) {
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	stmt := getRepo
	if lock {
		stmt = lockRepo
	}
	row, err := repoByID(ctx, tx, stmt, rid)
	if err != nil {
		return nil, err
	}
	missing := "repository not found: " + repoID
	if row == nil {
		return nil, domain.NotFound(missing)
	}
	if viewer == nil {
		row.member = Membership{Admin: true}
		return row, nil
	}
	member, err := membershipOf(ctx, tx, row, *viewer)
	if err != nil {
		return nil, err
	}
	row.member = member
	if !member.Member() {
		return nil, hiddenNotFound(missing, rid.String())
	}
	if !member.Can(perm) {
		return nil, roleInsufficient(perm, rid.String())
	}
	return row, nil
}

// ─────────────────────────────────────────────────────────────
// 成员名单
// ─────────────────────────────────────────────────────────────

// ListMembers：成员名单 → {items: [{username, role, added_by, added_at, is_applicant}], total, can_manage}。
// 仓库要可见（read）；can_manage 是调用方能不能改这份名单（负责人或平台管理员）。
func (s *Service) ListMembers(ctx context.Context, tx pgx.Tx, repoID string, viewer *string) (*py.OD, error) {
	repo, err := s.repoFor(ctx, tx, repoID, viewer, false, authz.PermRead)
	if err != nil {
		return nil, err
	}
	values, err := memberRows.Args(map[string]any{"repo_id": repo.RepoID})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, memberRows.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []any{}
	for rows.Next() {
		m, err := scanMember(rows, repo)
		if err != nil {
			return nil, err
		}
		items = append(items, memberDict(m))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return py.NewOD("items", items, "total", len(items), "can_manage", repo.member.Can(authz.PermMembers)), nil
}

// scanMember：读成员名单的一行（role 列按文本读，再当成角色——列上有取值约束，只可能是三种角色之一）。
func scanMember(row pgx.Row, repo *repoRow) (*Member, error) {
	var (
		m       Member
		addedBy *string
		role    string
	)
	if err := row.Scan(&m.Username, &role, &addedBy, &m.AddedAt); err != nil {
		return nil, err
	}
	m.Role, m.AddedBy = authz.Role(role), addedBy
	m.Applicant = sameUser(repo.RequestedBy, m.Username)
	return &m, nil
}

// AddMemberInput：add_member 的关键字参数。
type AddMemberInput struct {
	RepoID   string
	Username any // 校验之前的原值（请求体里给的）
	Role     any
	Viewer   *string
	Actor    string
}

// AddMember：加一个成员。需要 members 权限（负责人或平台管理员）；用户名不分大小写，已经是成员 → 409
// member_exists；申请人本来就是负责人，再加 → 409（他已经是成员）。
func (s *Service) AddMember(ctx context.Context, tx pgx.Tx, in AddMemberInput) (*py.OD, error) {
	username, err := MemberNameArg(in.Username, "username")
	if err != nil {
		return nil, err
	}
	role, err := RoleArg(in.Role, "role")
	if err != nil {
		return nil, err
	}
	repo, err := s.repoFor(ctx, tx, in.RepoID, in.Viewer, true, authz.PermMembers)
	if err != nil {
		return nil, err
	}
	// 申请人永远是负责人：不能以任何角色再加一次
	if sameUser(repo.RequestedBy, username) {
		return nil, domain.Conflict("仓库的申请人已经是负责人").WithCode(CodeApplicantIsOwner)
	}
	// 已经是成员：仓库行锁着（上面的 repoFor），成员表上没有并发写入会插在这一查一写之间
	member, err := membershipOf(ctx, tx, repo, username)
	if err != nil {
		return nil, err
	}
	if member.Member() {
		return nil, domain.Conflict("这个用户已经是仓库成员").WithCode(CodeMemberExists)
	}
	now := s.clock()
	addedBy, err := clean(in.Actor, "actor", MaxLabelChars)
	if err != nil {
		return nil, err
	}
	if err := run(ctx, tx, insertMember, map[string]any{
		"repo_id": repo.RepoID, "username": username, "role": string(role),
		"added_by": addedBy, "added_at": now,
	}); err != nil {
		return nil, err
	}
	if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
		Type: audit.RepoMemberAdded, Actor: in.Actor,
		Payload: py.NewOD("repo_id", repo.RepoID.String(), "username", username, "role", string(role)),
	}); err != nil {
		return nil, err
	}
	return memberDict(&Member{Username: username, Role: role, AddedBy: addedBy, AddedAt: now}), nil
}

// MemberRoleInput：set_member_role / remove_member 的关键字参数。
type MemberRoleInput struct {
	RepoID   string
	Username string // 路径上的用户名（原样）
	Role     any    // 改角色时给；移除成员时不用
	Viewer   *string
	Actor    string
}

// SetMemberRole：改一个成员的角色。需要 members 权限。申请人不能被改成别的角色（409 applicant_is_owner）；
// 把最后一个负责人降级 → 409 last_owner。角色没变时不写库、不记审计，照常带回这个成员。
func (s *Service) SetMemberRole(ctx context.Context, tx pgx.Tx, in MemberRoleInput) (*py.OD, error) {
	role, err := RoleArg(in.Role, "role")
	if err != nil {
		return nil, err
	}
	repo, current, err := s.memberRow(ctx, tx, in.RepoID, in.Username, in.Viewer)
	if err != nil {
		return nil, err
	}
	if current.Role == role {
		return memberDict(current), nil
	}
	if current.Applicant {
		return nil, domain.Conflict("仓库的申请人永远是负责人，不能改成别的角色").WithCode(CodeApplicantIsOwner)
	}
	if current.Role == authz.RoleOwner {
		if err := s.requireAnotherOwner(ctx, tx, repo, current.Username); err != nil {
			return nil, err
		}
	}
	if err := run(ctx, tx, updateMemberRole, map[string]any{
		"repo_id": repo.RepoID, "username": in.Username, "role": string(role),
	}); err != nil {
		return nil, err
	}
	if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
		Type: audit.RepoMemberUpdated, Actor: in.Actor,
		Payload: py.NewOD("repo_id", repo.RepoID.String(), "username", current.Username,
			"role", string(role), "previous_role", string(current.Role)),
	}); err != nil {
		return nil, err
	}
	current.Role = role
	return memberDict(current), nil
}

// RemoveMember：移除一个成员。需要 members 权限。申请人不能被移除（409 applicant_is_owner）；
// 移除最后一个负责人 → 409 last_owner。应答 {repo_id, username}（与审计载荷的形状一致）。
func (s *Service) RemoveMember(ctx context.Context, tx pgx.Tx, in MemberRoleInput) (*py.OD, error) {
	repo, current, err := s.memberRow(ctx, tx, in.RepoID, in.Username, in.Viewer)
	if err != nil {
		return nil, err
	}
	if current.Applicant {
		return nil, domain.Conflict("仓库的申请人永远是负责人，不能被移除").WithCode(CodeApplicantIsOwner)
	}
	if current.Role == authz.RoleOwner {
		if err := s.requireAnotherOwner(ctx, tx, repo, current.Username); err != nil {
			return nil, err
		}
	}
	if err := run(ctx, tx, deleteMemberRow, map[string]any{
		"repo_id": repo.RepoID, "username": in.Username,
	}); err != nil {
		return nil, err
	}
	if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
		Type: audit.RepoMemberRemoved, Actor: in.Actor,
		Payload: py.NewOD("repo_id", repo.RepoID.String(), "username", current.Username, "role", string(current.Role)),
	}); err != nil {
		return nil, err
	}
	return py.NewOD("repo_id", repo.RepoID.String(), "username", current.Username), nil
}

// memberRow：改名单的两个入口共用的开头——验权限（members，锁仓库行）、验路径上的用户名、取出这一行。
func (s *Service) memberRow(ctx context.Context, tx pgx.Tx, repoID, username string, viewer *string,
) (*repoRow, *Member, error) {
	name, err := MemberNameArg(username, "username")
	if err != nil {
		return nil, nil, err
	}
	repo, err := s.repoFor(ctx, tx, repoID, viewer, true, authz.PermMembers)
	if err != nil {
		return nil, nil, err
	}
	values, err := memberRows.Args(map[string]any{"repo_id": repo.RepoID})
	if err != nil {
		return nil, nil, err
	}
	// 只取这一行：名单通常只有几个人，直接在名单里找，不另写一条按名字取的语句
	rows, err := tx.Query(ctx, memberRows.SQL, values...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		m, err := scanMember(rows, repo)
		if err != nil {
			return nil, nil, err
		}
		if py.Lower(m.Username) == py.Lower(name) {
			return repo, m, nil
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return nil, nil, domain.NotFound("member not found: " + username)
}

// requireAnotherOwner：除了正在被改 / 被移除的这个负责人（leaving）之外，仓库里还得有别的负责人——成员表里的
// 另一个 owner，或者申请人（申请人永远是负责人，即使成员表里还没有他的行）。调用方已经确认目标是负责人；
// 仓库行锁着，两个并发的「降级」不会各自都看到「还有别人」。
func (s *Service) requireAnotherOwner(ctx context.Context, tx pgx.Tx, repo *repoRow, leaving string) error {
	if repo.RequestedBy != nil && strings.TrimSpace(*repo.RequestedBy) != "" && !sameUser(repo.RequestedBy, leaving) {
		return nil
	}
	n, err := queryCount(ctx, tx, ownerCount, map[string]any{"repo_id": repo.RepoID, "leaving": leaving})
	if err != nil {
		return err
	}
	if n < 1 {
		return domain.Conflict("仓库里至少要留一个负责人").WithCode(CodeLastOwner)
	}
	return nil
}

// AdoptApplicant：批准接入之后把申请人记成负责人（ADR-008 D1）。已经在成员表里就不动。
// addedBy 是批准这次申请的人；now 是批准的时刻。
func (s *Service) AdoptApplicant(ctx context.Context, tx pgx.Tx, repoID control.UUID, addedBy string, now time.Time) error {
	by, err := clean(addedBy, "actor", MaxLabelChars)
	if err != nil {
		return err
	}
	return run(ctx, tx, insertApplicantOwner, map[string]any{
		"repo_id": repoID, "added_by": by, "added_at": now,
	})
}

// MyRepo：GET /v1/me 的一项——我在某个仓库里的角色与权限。
type MyRepo struct {
	RepoID      string
	Provider    string
	FullName    string
	Role        authz.Role
	Permissions []authz.Permission
}

// MyRepoDict：MyRepo 的对外表示——{repo_id, provider, full_name, role, permissions}。
func MyRepoDict(r *MyRepo) *py.OD {
	perms := make([]any, len(r.Permissions))
	for i, p := range r.Permissions {
		perms[i] = string(p)
	}
	return py.NewOD("repo_id", r.RepoID, "provider", r.Provider, "full_name", r.FullName,
		"role", string(r.Role), "permissions", perms)
}

// ReposOf：某个用户是成员（或申请人）的全部仓库，带角色与权限清单（GET /v1/me 用）。
// username 是登录用户的用户名（原样写法）。
func ReposOf(ctx context.Context, tx pgx.Tx, username string) ([]*MyRepo, error) {
	values, err := memberReposOf.Args(map[string]any{"viewer": username})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, memberReposOf.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*MyRepo{}
	for rows.Next() {
		var (
			one    MyRepo
			repoID control.UUID
			role   string
		)
		if err := rows.Scan(&repoID, &one.Provider, &one.FullName, &role); err != nil {
			return nil, err
		}
		one.RepoID, one.Role = repoID.String(), authz.Role(role)
		one.Permissions = authz.Permissions(one.Role)
		out = append(out, &one)
	}
	return out, rows.Err()
}
