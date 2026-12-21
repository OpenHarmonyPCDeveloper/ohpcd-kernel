// Package worker_groups 是工位组：与 GitHub Actions 的 runner 组对应。
//
// 一个工位同一时间只在一个组里。组决定组里的工位能领哪些仓库的构建：
//   - visibility = all：组里的工位能领本租户全部仓库的构建；
//   - visibility = selected：组里的工位只领授权给这个组的仓库的构建。
//
// 工作流用 `runs-on: {group: <组名>, labels: [...]}` 把作业派给指定的组（tasks.worker_group_id）；没指定组的作业
// 哪个组的工位都能领。认领条件在 lease 包的认领 SQL 里，这里只管组本身。
//
// 每个租户始终有一个默认组（is_default）：票据没指定组时，登记出来的工位进默认组。所以默认组不能删除，也不能
// 取消默认——把另一个组设为默认，原来那个就自动不再是默认。
//
// 谁能动：只有管理员（路由层 require_admin），每次改动都写审计；载荷只放编号与名字。
// 组是工位在库里的属性——Runner 的登记、认领、令牌都不带组，客户端不声明自己的权限。
//
// 事务边界由调用方负责：本包的函数只在传入的 tx 上执行语句、记审计，不 commit。
// 「新工位进默认组」（ensure_default_group）与租户、仓库、工位的查询在 registry 包里：registry 不能依赖本包
// （它要在登记工位时调用那一段），反过来才行。
package worker_groups

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/registry"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	MaxNameChars        = 64
	MaxDescriptionChars = 500
	// MaxRepositories：一个组最多授权多少个仓库（防止把整张仓库表抄进来）
	MaxRepositories = 500
)

// Visibilities：组的两种可见范围（Python 的 VISIBILITIES）。给的是副本。
func Visibilities() []string { return []string{"all", "selected"} }

// ─────────────────────────────────────────────────────────────
// 输入校验
// ─────────────────────────────────────────────────────────────

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

// hasControlExcept：有没有控制字符；except 是放行的那一个（说明里放行换行）。
func hasControlExcept(s string, except rune) bool {
	for _, r := range s {
		if r != except && isControl(r) {
			return true
		}
	}
	return false
}

// nameArg：_name——组名：非空、无首尾空白、无控制字符、长度受限（按字符数算）。同名与否比较时不分大小写。
func nameArg(value any) (string, error) {
	s, ok := value.(string)
	if !ok || s == "" || s != py.Strip(s) {
		return "", domain.Validation("name 必须是非空字符串（不含首尾空白）")
	}
	if py.Len(s) > MaxNameChars || hasControlExcept(s, -1) {
		return "", domain.Validation(fmt.Sprintf("name 长度须 ≤ %d 且不能含控制字符", MaxNameChars))
	}
	return s, nil
}

// descriptionArg：_description——说明：可空（None 是空串）；除换行外不能有控制字符；存去掉首尾空白之后的。
func descriptionArg(value any) (string, error) {
	if value == nil {
		return "", nil
	}
	s, ok := value.(string)
	if !ok || hasControlExcept(s, '\n') {
		return "", domain.Validation("description 必须是字符串，且不能含控制字符（换行除外）")
	}
	if py.Len(s) > MaxDescriptionChars {
		return "", domain.Validation(fmt.Sprintf("description 长度须 ≤ %d", MaxDescriptionChars))
	}
	return py.Strip(s), nil
}

// visibilityArg：_visibility。
func visibilityArg(value any) (string, error) {
	s, ok := value.(string)
	if !ok || (s != "all" && s != "selected") {
		return "", domain.Validation("visibility 必须是 all（全部仓库）或 selected（选定的仓库）")
	}
	return s, nil
}

// flagArg：_flag——只认真正的布尔值。
func flagArg(value any, name string) (bool, error) {
	b, ok := value.(bool)
	if !ok {
		return false, domain.Validation(name + " 必须是布尔值")
	}
	return b, nil
}

// optionalFlag：可选布尔字段。请求体模型里没有这个键，校验后的请求体里也就没有——由路由层从校验之前的
// 请求体里取，原样递进来。nil / null = 没给（false）；给了就只认真正的布尔值。
func optionalFlag(value any, name string) (bool, error) {
	if value == nil {
		return false, nil
	}
	return flagArg(value, name)
}

// RepoIDs：_repo_ids——仓库编号列表：每项都是 UUID，去重（保序），数量受限。
func RepoIDs(value any) ([]string, error) {
	items, ok := value.([]any)
	if !ok || len(items) == 0 {
		return nil, domain.Validation("repo_ids 必须是非空数组")
	}
	if len(items) > MaxRepositories {
		return nil, domain.Validation(fmt.Sprintf("一个工位组最多授权 %d 个仓库", MaxRepositories))
	}
	out := []string{}
	for _, item := range items {
		rid, err := registry.UUIDOr422(item, "repo_ids")
		if err != nil {
			return nil, err
		}
		if !containsString(out, rid) {
			out = append(out, rid)
		}
	}
	return out, nil
}

func containsString(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// iso：_iso——dt.isoformat()。库里读回来的时间是带时区的 UTC，写出来以 +00:00 结尾（这里与 Python 一样没有换成
// Z）；微秒为 0 不带小数位，否则 6 位。空值是 nil（JSON 里是 null）。
func iso(ts pgtype.Timestamptz) any {
	if !ts.Valid {
		return nil
	}
	t := ts.Time.UTC()
	if t.Nanosecond() == 0 {
		return t.Format("2006-01-02T15:04:05+00:00")
	}
	return t.Format("2006-01-02T15:04:05.000000+00:00")
}

// ─────────────────────────────────────────────────────────────
// SQL（原样照搬：:name 绑定，由 control.Stmt 展开成 $n）
// ─────────────────────────────────────────────────────────────

// groupCols：_GROUP_COLS——组的全部属性，连同组里的工位数与授权的仓库数（两个子查询）。
// 末尾的 g.source_direct（Runner 协议 1.2）：这个组里的工位能不能直接向托管平台取源码。
const groupCols = `
    SELECT g.group_id, g.tenant_id, g.name, g.description, g.visibility, g.is_default,
           g.created_by, g.created_at, g.updated_by, g.updated_at,
           (SELECT count(*) FROM workers w WHERE w.worker_group_id = g.group_id) AS worker_count,
           (SELECT count(*) FROM worker_group_repositories r WHERE r.group_id = g.group_id)
               AS repository_count,
           g.source_direct
    FROM worker_groups g
`
const groupOrder = "ORDER BY g.tenant_id, g.is_default DESC, g.name"

// repoCols：_REPO_COLS——授权给某个组的仓库。
const repoCols = `
    SELECT r.repo_id, r.provider, r.full_name, gr.granted_by, gr.granted_at
    FROM worker_group_repositories gr
    JOIN repositories r ON r.repo_id = gr.repo_id
`

var (
	listGroupsStmt     = control.MustCompile(groupCols + groupOrder)
	listGroupsOfTenant = control.MustCompile(groupCols + "WHERE g.tenant_id = CAST(:tenant_id AS uuid) " + groupOrder)
	getGroupStmt       = control.MustCompile(groupCols + "WHERE g.group_id = CAST(:group_id AS uuid)")
	getGroupStmtSQL    = getGroupStmt.Src
	// 改组、删组前锁住这一行：并发的两次「设为默认」由这里与部分唯一索引一起挡住
	getGroupLock = control.MustCompile(getGroupStmtSQL + " FOR UPDATE OF g")
	byName       = control.MustCompile(groupCols +
		"WHERE g.tenant_id = CAST(:tenant_id AS uuid) AND lower(g.name) = :fold")
	insertGroup = control.MustCompile(`
    INSERT INTO worker_groups (group_id, tenant_id, name, description, visibility, is_default,
                               created_by, updated_by, source_direct)
    VALUES (CAST(:group_id AS uuid), CAST(:tenant_id AS uuid), :name, :description, :visibility,
            :is_default, :actor, :actor, :source_direct)
`)
	updateGroup = control.MustCompile(`
    UPDATE worker_groups SET name = :name, description = :description, visibility = :visibility,
                             is_default = :is_default, updated_by = :actor, updated_at = now(),
                             source_direct = :source_direct
    WHERE group_id = CAST(:group_id AS uuid)
`)
	deleteGroup = control.MustCompile("DELETE FROM worker_groups WHERE group_id = CAST(:group_id AS uuid)")
	// 设为默认：原来那个默认组不再是默认。两步放在同一个保存点里，撞上唯一索引时一起回滚
	clearDefault = control.MustCompile(
		"UPDATE worker_groups SET is_default = FALSE, updated_by = :actor, updated_at = now() " +
			"WHERE tenant_id = CAST(:tenant_id AS uuid) AND is_default " +
			"AND group_id <> CAST(:group_id AS uuid)")
	setDefault = control.MustCompile(
		"UPDATE worker_groups SET is_default = TRUE, updated_by = :actor, updated_at = now() " +
			"WHERE group_id = CAST(:group_id AS uuid)")

	listGroupRepos = control.MustCompile(repoCols +
		"WHERE gr.group_id = CAST(:group_id AS uuid) ORDER BY r.full_name, r.repo_id")
	repoInTenant = control.MustCompile(
		"SELECT repo_id, provider, full_name FROM repositories " +
			"WHERE repo_id = CAST(:repo_id AS uuid) AND tenant_id = CAST(:tenant_id AS uuid)")
	grant = control.MustCompile(`
    INSERT INTO worker_group_repositories (tenant_id, group_id, repo_id, granted_by)
    VALUES (CAST(:tenant_id AS uuid), CAST(:group_id AS uuid), CAST(:repo_id AS uuid), :actor)
    ON CONFLICT (group_id, repo_id) DO NOTHING
`)
	revoke = control.MustCompile(
		"DELETE FROM worker_group_repositories " +
			"WHERE group_id = CAST(:group_id AS uuid) AND repo_id = CAST(:repo_id AS uuid)")

	// 移组时锁住工位行：认领 SQL 锁的也是这一行（FOR UPDATE OF w），两把锁是同一把
	workerGroupLock = control.MustCompile(
		"SELECT tenant_id, worker_group_id FROM workers WHERE worker_id = CAST(:worker_id AS uuid) " +
			"FOR UPDATE")
	setWorkerGroup = control.MustCompile("UPDATE workers SET worker_group_id = CAST(:group_id AS uuid) " +
		"WHERE worker_id = CAST(:worker_id AS uuid)")
	repoGranted = control.MustCompile(
		"SELECT 1 FROM worker_group_repositories " +
			"WHERE group_id = CAST(:group_id AS uuid) AND repo_id = CAST(:repo_id AS uuid)")
	otherDefault = control.MustCompile(
		"SELECT 1 FROM worker_groups WHERE tenant_id = CAST(:tenant_id AS uuid) AND is_default " +
			"AND group_id <> CAST(:group_id AS uuid)")
	previousDefault = control.MustCompile(
		"SELECT group_id FROM worker_groups WHERE tenant_id = CAST(:tenant_id AS uuid) AND is_default " +
			"AND group_id <> CAST(:group_id AS uuid)")
	workersInGroup = control.MustCompile(
		"SELECT count(*) AS n FROM workers WHERE worker_group_id = CAST(:group_id AS uuid)")

	// 一台工位所在组的源码直连开关（认领时用）：与组行 LEFT JOIN——工位不在任何组里时也有一行，开关是假
	workerSourceDirect = control.MustCompile(`
    SELECT COALESCE(g.source_direct, FALSE)
    FROM workers w
    LEFT JOIN worker_groups g ON g.group_id = w.worker_group_id
    WHERE w.worker_id = CAST(:worker_id AS uuid)
`)

	// 某个仓库用得上的组：对全部仓库开放的，加上授权记录里有这个仓库的
	usableForRepo = control.MustCompile(`
    SELECT g.group_id, g.name, g.visibility, g.is_default
    FROM worker_groups g
    JOIN repositories r ON r.tenant_id = g.tenant_id
    WHERE r.repo_id = CAST(:repo_id AS uuid)
      AND (
          g.visibility = 'all'
          OR EXISTS (
              SELECT 1 FROM worker_group_repositories gr
              WHERE gr.group_id = g.group_id AND gr.repo_id = r.repo_id
          )
      )
    ORDER BY g.is_default DESC, g.name
`)
)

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

// query：执行一条取多行的语句。
func query(ctx context.Context, tx pgx.Tx, stmt *control.Stmt, args map[string]any) (pgx.Rows, error) {
	values, err := stmt.Args(args)
	if err != nil {
		return nil, err
	}
	return tx.Query(ctx, stmt.SQL, values...)
}

// ─────────────────────────────────────────────────────────────
// 行与字典
// ─────────────────────────────────────────────────────────────

// groupRow：读出来的一行工位组（_group_dict 的原料）。sourceDirect 见 groupCols。
type groupRow struct {
	groupID, tenantID             control.UUID
	name, description, visibility string
	isDefault                     bool
	createdBy, updatedBy          string
	createdAt, updatedAt          pgtype.Timestamptz
	workerCount, repositoryCount  int64
	sourceDirect                  bool
}

func (g *groupRow) scan(row pgx.Row) error {
	return row.Scan(&g.groupID, &g.tenantID, &g.name, &g.description, &g.visibility, &g.isDefault,
		&g.createdBy, &g.createdAt, &g.updatedBy, &g.updatedAt, &g.workerCount, &g.repositoryCount,
		&g.sourceDirect)
}

// dict：_group_dict，末尾另加 source_direct 键。
func (g *groupRow) dict() *py.OD {
	return py.NewOD(
		"group_id", g.groupID.String(),
		"tenant_id", g.tenantID.String(),
		"name", g.name,
		"description", g.description,
		"visibility", g.visibility,
		"is_default", g.isDefault,
		"worker_count", g.workerCount,
		"repository_count", g.repositoryCount,
		"created_by", g.createdBy,
		"created_at", iso(g.createdAt),
		"updated_by", g.updatedBy,
		"updated_at", iso(g.updatedAt),
		"source_direct", g.sourceDirect,
	)
}

// repoRow：授权给某个组的一个仓库（_repo_dict 的原料）。
type repoRow struct {
	repoID                        control.UUID
	provider, fullName, grantedBy string
	grantedAt                     pgtype.Timestamptz
}

func (r *repoRow) scan(row pgx.Row) error {
	return row.Scan(&r.repoID, &r.provider, &r.fullName, &r.grantedBy, &r.grantedAt)
}

func (r *repoRow) dict() *py.OD {
	return py.NewOD(
		"repo_id", r.repoID.String(),
		"provider", r.provider,
		"full_name", r.fullName,
		"granted_by", r.grantedBy,
		"granted_at", iso(r.grantedAt),
	)
}

// findGroup：取一行工位组；没有这一行时返回 (nil, nil)。
func findGroup(ctx context.Context, tx pgx.Tx, stmt *control.Stmt, args map[string]any) (*groupRow, error) {
	values, err := stmt.Args(args)
	if err != nil {
		return nil, err
	}
	g := &groupRow{}
	err = g.scan(tx.QueryRow(ctx, stmt.SQL, values...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return g, nil
}

// FindByNameMisses 只给连库测试用：返回 true 时「按名字找组」当作没找到，模拟并发——预先检查的时候还没人占着
// 这个名字，改名却撞上了唯一索引。平时是 nil；设了的测试结束前要改回 nil。
var FindByNameMisses func(name string) bool

// findByName：_find_by_name——按名字找一个租户的组（名字不分大小写）；没有就是 (nil, nil)。
func findByName(ctx context.Context, tx pgx.Tx, tenantID, name string) (*groupRow, error) {
	if FindByNameMisses != nil && FindByNameMisses(name) {
		return nil, nil
	}
	return findGroup(ctx, tx, byName, map[string]any{"tenant_id": tenantID, "fold": py.Lower(name)})
}

// getGroupRow：get_group——单个工位组；不存在抛 NotFound。lock=true 时锁住这一行（改组、删组用）。
func getGroupRow(ctx context.Context, tx pgx.Tx, groupID any, lock bool) (*groupRow, error) {
	gid, err := registry.UUIDOr422(groupID, "group_id")
	if err != nil {
		return nil, err
	}
	stmt := getGroupStmt
	if lock {
		stmt = getGroupLock
	}
	g, err := findGroup(ctx, tx, stmt, map[string]any{"group_id": gid})
	if err != nil {
		return nil, err
	}
	if g == nil {
		return nil, domain.NotFound("worker group not found: " + gid)
	}
	return g, nil
}

// listRepoRows：_LIST_GROUP_REPOS 的全部行。
func listRepoRows(ctx context.Context, tx pgx.Tx, groupID string) ([]*repoRow, error) {
	rows, err := query(ctx, tx, listGroupRepos, map[string]any{"group_id": groupID})
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*repoRow{}
	for rows.Next() {
		r := &repoRow{}
		if err := r.scan(rows); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func listRepoDicts(ctx context.Context, tx pgx.Tx, groupID string) ([]*py.OD, error) {
	rows, err := listRepoRows(ctx, tx, groupID)
	if err != nil {
		return nil, err
	}
	out := []*py.OD{}
	for _, r := range rows {
		out = append(out, r.dict())
	}
	return out, nil
}

// countWorkers：_WORKERS_IN_GROUP——组里现在有几个工位。
func countWorkers(ctx context.Context, tx pgx.Tx, groupID string) (int64, error) {
	values, err := workersInGroup.Args(map[string]any{"group_id": groupID})
	if err != nil {
		return 0, err
	}
	var n int64
	err = tx.QueryRow(ctx, workersInGroup.SQL, values...).Scan(&n)
	return n, err
}

// ─────────────────────────────────────────────────────────────
// 组本身
// ─────────────────────────────────────────────────────────────

// ListGroups：list_groups——工位组列表（默认组排在各租户的最前面）。给了 tenant_id 就只列这个租户的。
func ListGroups(ctx context.Context, tx pgx.Tx, tenantID any) ([]*py.OD, error) {
	var (
		rows pgx.Rows
		err  error
	)
	if tenantID == nil {
		rows, err = query(ctx, tx, listGroupsStmt, map[string]any{})
	} else {
		tid, tidErr := registry.UUIDOr422(tenantID, "tenant_id")
		if tidErr != nil {
			return nil, tidErr
		}
		rows, err = query(ctx, tx, listGroupsOfTenant, map[string]any{"tenant_id": tid})
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*py.OD{}
	for rows.Next() {
		g := &groupRow{}
		if err := g.scan(rows); err != nil {
			return nil, err
		}
		out = append(out, g.dict())
	}
	return out, rows.Err()
}

// GetGroup：get_group——单个工位组；不存在抛 NotFound。
func GetGroup(ctx context.Context, tx pgx.Tx, groupID any) (*py.OD, error) {
	g, err := getGroupRow(ctx, tx, groupID, false)
	if err != nil {
		return nil, err
	}
	return g.dict(), nil
}

// GroupNamed：group_named——按名字找一个租户的工位组（名字不分大小写）；找不到抛 NotFound。
func GroupNamed(ctx context.Context, tx pgx.Tx, tenantID any, name any) (*py.OD, error) {
	tid, err := registry.UUIDOr422(tenantID, "tenant_id")
	if err != nil {
		return nil, err
	}
	clean, err := nameArg(name)
	if err != nil {
		return nil, err
	}
	g, err := findByName(ctx, tx, tid, clean)
	if err != nil {
		return nil, err
	}
	if g == nil {
		return nil, domain.NotFound("worker group not found: " + clean)
	}
	return g.dict(), nil
}

// CreateInput：create_group 的入参。各项都按 Python 的「什么值都收得下」写：校验在这里做。
type CreateInput struct {
	TenantID    any
	Name        any
	Description any // nil = 空串（Python 的 None 也是空串）
	Visibility  any // Python 的缺省值 "selected" 由调用方给；给了 None 与 Python 一样是 422
	IsDefault   any // 同上，缺省值 false 由调用方给
	Actor       string
	// SourceDirect：这个组里的工位能不能直接向托管平台取源码（Runner 协议 1.2）。nil = 没给，按关。
	SourceDirect any
}

// CreateGroup：create_group——新建工位组 → 这个组的全部属性。
//
// 同名（不分大小写）→ 409 group_exists；要设成默认而租户已有默认组时，原来那个自动不再是默认
// （两处并发时输家拿到 409 default_group_exists）。
func CreateGroup(ctx context.Context, tx pgx.Tx, in CreateInput) (*py.OD, error) {
	tid, err := registry.UUIDOr422(in.TenantID, "tenant_id")
	if err != nil {
		return nil, err
	}
	clean, err := nameArg(in.Name)
	if err != nil {
		return nil, err
	}
	desc, err := descriptionArg(in.Description)
	if err != nil {
		return nil, err
	}
	vis, err := visibilityArg(in.Visibility)
	if err != nil {
		return nil, err
	}
	isDefault, err := flagArg(in.IsDefault, "is_default")
	if err != nil {
		return nil, err
	}
	direct, err := optionalFlag(in.SourceDirect, "source_direct")
	if err != nil {
		return nil, err
	}
	exists, err := registry.TenantExists(ctx, tx, tid)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, domain.Validation("tenant_id 不存在: " + tid)
	}
	other, err := findByName(ctx, tx, tid, clean)
	if err != nil {
		return nil, err
	}
	if other != nil {
		return nil, domain.Conflict("同名工位组已存在: " + clean).WithCode("group_exists")
	}
	id, err := control.NewUUID4()
	if err != nil {
		return nil, err
	}
	gid := id.String()
	insertErr := control.InSavepoint(ctx, tx, func(tx pgx.Tx) error {
		return run(ctx, tx, insertGroup, map[string]any{
			"group_id": gid, "tenant_id": tid, "name": clean, "description": desc,
			"visibility": vis, "is_default": false, "actor": in.Actor, "source_direct": direct,
		})
	})
	if insertErr != nil {
		if control.IsIntegrityError(insertErr) {
			// 并发建了同名的组：查到了就与上面同一个说法；别的原因照旧抛出
			other, err := findByName(ctx, tx, tid, clean)
			if err != nil {
				return nil, err
			}
			if other != nil {
				return nil, domain.Conflict("同名工位组已存在: " + clean).WithCode("group_exists")
			}
		}
		return nil, insertErr
	}
	var replaced *string
	if isDefault {
		if replaced, err = makeDefault(ctx, tx, tid, gid, in.Actor); err != nil {
			return nil, err
		}
	}
	payload := py.NewOD("group_id", gid, "tenant_id", tid, "name", clean, "visibility", vis, "is_default", isDefault)
	if replaced != nil {
		// 顶替了哪个默认组（它从此不再是默认，自己那行不会再有事件）
		payload.Set("previous_default_group_id", *replaced)
	}
	if direct {
		// 源码直连的开关打开着建的组才记（关着是缺省，不占审计载荷）
		payload.Set("source_direct", true)
	}
	if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
		Type: audit.WorkerGroupCreated, Actor: in.Actor, Payload: payload,
	}); err != nil {
		return nil, err
	}
	return GetGroup(ctx, tx, gid)
}

// makeDefault：_make_default——把这个组设为租户的默认组（原来那个不再是默认）→ 被顶替的默认组（没有就是 nil）。
// 调用方已经锁住了这个组。
func makeDefault(ctx context.Context, tx pgx.Tx, tenantID, groupID, actor string) (*string, error) {
	// Stmt.Args 要求键集与语句正好相等，所以四条语句按语句各给各的参数
	args := map[string]any{"tenant_id": tenantID, "group_id": groupID, "actor": actor}
	lookup := map[string]any{"tenant_id": tenantID, "group_id": groupID}
	mark := map[string]any{"group_id": groupID, "actor": actor}
	values, err := previousDefault.Args(lookup)
	if err != nil {
		return nil, err
	}
	var previous control.UUID
	err = tx.QueryRow(ctx, previousDefault.SQL, values...).Scan(&previous)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	err = control.InSavepoint(ctx, tx, func(tx pgx.Tx) error {
		if err := run(ctx, tx, clearDefault, args); err != nil {
			return err
		}
		return run(ctx, tx, setDefault, mark)
	})
	if err != nil {
		if control.IsIntegrityError(err) {
			// 并发的两次「设为默认」：输家撞上「每个租户至多一个默认组」的唯一索引。确认确实有别的
			// 默认组之后再这样说；别的原因照旧抛出
			rows, qErr := query(ctx, tx, otherDefault, lookup)
			if qErr != nil {
				return nil, qErr
			}
			hasOther := rows.Next()
			if readErr := rows.Err(); readErr != nil {
				rows.Close()
				return nil, readErr
			}
			rows.Close()
			if hasOther {
				return nil, domain.Conflict("这个租户已经有默认组，请刷新后重试").WithCode("default_group_exists")
			}
		}
		return nil, err
	}
	var replaced *string
	if previous.Valid {
		text := previous.String()
		replaced = &text
	}
	return replaced, nil
}

// UpdateInput：update_group 的入参；值为 nil 的项是「没给」，保持不变。
type UpdateInput struct {
	GroupID     any
	Actor       string
	Name        any
	Description any
	Visibility  any
	IsDefault   any
	// SourceDirect：见 CreateInput。nil = 没给，保持不变。
	SourceDirect any
}

// UpdateGroup：update_group——修改工位组；没给的项保持不变。什么都没改时不写库、不写审计。
//
// 同名 → 409 group_exists；对默认组取消默认 → 422（把另一个组设为默认即可）。
func UpdateGroup(ctx context.Context, tx pgx.Tx, in UpdateInput) (*py.OD, error) {
	current, err := getGroupRow(ctx, tx, in.GroupID, true)
	if err != nil {
		return nil, err
	}
	gid, tid := current.groupID.String(), current.tenantID.String()
	changes := py.NewOD()
	finalName, finalDesc, finalVis := current.name, current.description, current.visibility
	finalDefault := current.isDefault
	finalDirect := current.sourceDirect
	if in.Name != nil {
		clean, err := nameArg(in.Name)
		if err != nil {
			return nil, err
		}
		if clean != current.name {
			other, err := findByName(ctx, tx, tid, clean)
			if err != nil {
				return nil, err
			}
			// 只差大小写的改名（Team → team）撞到的是自己，不算重名
			if other != nil && other.groupID.String() != gid {
				return nil, domain.Conflict("同名工位组已存在: " + clean).WithCode("group_exists")
			}
			changes.Set("name", []any{current.name, clean})
			finalName = clean
		}
	}
	if in.Description != nil {
		desc, err := descriptionArg(in.Description)
		if err != nil {
			return nil, err
		}
		if desc != current.description {
			changes.Set("description", []any{current.description, desc})
			finalDesc = desc
		}
	}
	if in.Visibility != nil {
		vis, err := visibilityArg(in.Visibility)
		if err != nil {
			return nil, err
		}
		if vis != current.visibility {
			changes.Set("visibility", []any{current.visibility, vis})
			finalVis = vis
		}
	}
	if in.IsDefault != nil {
		flag, err := flagArg(in.IsDefault, "is_default")
		if err != nil {
			return nil, err
		}
		if flag != current.isDefault {
			if !flag {
				return nil, domain.Validation("默认组不能取消默认；把另一个组设为默认即可")
			}
			changes.Set("is_default", []any{false, true})
			finalDefault = true
		}
	}
	if in.SourceDirect != nil {
		direct, err := flagArg(in.SourceDirect, "source_direct")
		if err != nil {
			return nil, err
		}
		if direct != current.sourceDirect {
			changes.Set("source_direct", []any{current.sourceDirect, direct})
			finalDirect = direct
		}
	}
	if len(changes.Keys) == 0 {
		return current.dict(), nil
	}
	var replaced *string
	if _, becomingDefault := changes.Vals["is_default"]; becomingDefault {
		// 先让原来那个默认组让位，再改这一行——否则「每个租户至多一个默认组」的唯一索引
		// 会拦下这次修改
		if replaced, err = makeDefault(ctx, tx, tid, gid, in.Actor); err != nil {
			return nil, err
		}
	}
	// 改名放在保存点里：撞上唯一索引之后事务已经坏了，不放到保存点里的话下面那次回查做不下去
	updateErr := control.InSavepoint(ctx, tx, func(tx pgx.Tx) error {
		return run(ctx, tx, updateGroup, map[string]any{
			"name": finalName, "description": finalDesc, "visibility": finalVis, "is_default": finalDefault,
			"source_direct": finalDirect, "group_id": gid, "actor": in.Actor,
		})
	})
	if updateErr != nil {
		if control.IsIntegrityError(updateErr) {
			// 并发改名撞了别人的名字：确认之后再按重名回答
			other, err := findByName(ctx, tx, tid, finalName)
			if err != nil {
				return nil, err
			}
			if other != nil && other.groupID.String() != gid {
				return nil, domain.Conflict("同名工位组已存在: " + finalName).WithCode("group_exists")
			}
		}
		return nil, updateErr
	}
	payload := py.NewOD("group_id", gid, "tenant_id", tid, "changes", changes)
	if replaced != nil {
		// 这次设为默认顶替了哪个默认组
		payload.Set("previous_default_group_id", *replaced)
	}
	if _, err := audit.RecordSystem(ctx, tx, audit.Entry{
		Type: audit.WorkerGroupUpdated, Actor: in.Actor, Payload: payload,
	}); err != nil {
		return nil, err
	}
	return GetGroup(ctx, tx, gid)
}

// DeleteGroup：delete_group——删除工位组。默认组删不掉（409 default_group）；组里还有工位也删不掉
// （409 group_not_empty）。授权记录随外键级联删除；票据与历史任务上记的这个组被置空。
func DeleteGroup(ctx context.Context, tx pgx.Tx, groupID any, actor string) error {
	current, err := getGroupRow(ctx, tx, groupID, true)
	if err != nil {
		return err
	}
	gid := current.groupID.String()
	if current.isDefault {
		return domain.Conflict("默认组不能删除；先把另一个组设为默认").WithCode("default_group")
	}
	// 组里的工位数单独数：读到的是锁住这个组之后已提交的数据（get_group 里的 worker_count 是
	// 与加锁同一条语句读的，可能比加锁的时刻早）。移组也是先锁组再锁工位，所以数到 0 之后
	// 不会再有工位移进来
	occupied, err := countWorkers(ctx, tx, gid)
	if err != nil {
		return err
	}
	if occupied > 0 {
		return domain.Conflict(fmt.Sprintf("组里还有 %d 个工位，先把它们移到别的组", occupied)).
			WithCode("group_not_empty")
	}
	deleteErr := control.InSavepoint(ctx, tx, func(tx pgx.Tx) error {
		return run(ctx, tx, deleteGroup, map[string]any{"group_id": gid})
	})
	if deleteErr != nil {
		if control.IsIntegrityError(deleteErr) {
			// 外键是最后一道防线：确认组里确实还有工位之后再这样说
			left, err := countWorkers(ctx, tx, gid)
			if err != nil {
				return err
			}
			if left > 0 {
				return domain.Conflict("组里还有工位，先把它们移到别的组").WithCode("group_not_empty")
			}
		}
		return deleteErr
	}
	_, err = audit.RecordSystem(ctx, tx, audit.Entry{
		Type: audit.WorkerGroupDeleted, Actor: actor,
		Payload: py.NewOD("group_id", gid, "tenant_id", current.tenantID.String(), "name", current.name),
	})
	return err
}

// ─────────────────────────────────────────────────────────────
// 组能用哪些仓库
// ─────────────────────────────────────────────────────────────

// ListGroupRepositories：list_group_repositories——授权给这个组的仓库（按仓库全名排序）。组不存在抛 NotFound。
func ListGroupRepositories(ctx context.Context, tx pgx.Tx, groupID any) ([]*py.OD, error) {
	gid, err := registry.UUIDOr422(groupID, "group_id")
	if err != nil {
		return nil, err
	}
	if _, err := getGroupRow(ctx, tx, gid, false); err != nil {
		return nil, err
	}
	return listRepoDicts(ctx, tx, gid)
}

// repoDiff：_apply_repositories 的结果——这次加上了 / 收回了哪些仓库（仓库编号，各自排好序）。
type repoDiff struct{ added, removed []string }

// applyRepositories：_apply_repositories——把组的授权记录改成 want 这一批。
func applyRepositories(ctx context.Context, tx pgx.Tx, group *groupRow, want []string, actor string) (*repoDiff, error) {
	gid, tid := group.groupID.String(), group.tenantID.String()
	rows, err := listRepoRows(ctx, tx, gid)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, r := range rows {
		have[r.repoID.String()] = true
	}
	wanted := map[string]bool{}
	for _, rid := range want {
		wanted[rid] = true
	}
	diff := &repoDiff{added: []string{}, removed: []string{}}
	for rid := range wanted {
		if !have[rid] {
			diff.added = append(diff.added, rid)
		}
	}
	for rid := range have {
		if !wanted[rid] {
			diff.removed = append(diff.removed, rid)
		}
	}
	sort.Strings(diff.added)
	sort.Strings(diff.removed)
	for _, rid := range diff.added {
		values, err := repoInTenant.Args(map[string]any{"repo_id": rid, "tenant_id": tid})
		if err != nil {
			return nil, err
		}
		var (
			repoID       control.UUID
			provider, fn string
		)
		err = tx.QueryRow(ctx, repoInTenant.SQL, values...).Scan(&repoID, &provider, &fn)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.Validation("repo_id 不存在或不属于该租户: " + rid)
		}
		if err != nil {
			return nil, err
		}
		if err := run(ctx, tx, grant, map[string]any{
			"tenant_id": tid, "group_id": gid, "repo_id": rid, "actor": actor,
		}); err != nil {
			return nil, err
		}
	}
	for _, rid := range diff.removed {
		if err := run(ctx, tx, revoke, map[string]any{"group_id": gid, "repo_id": rid}); err != nil {
			return nil, err
		}
	}
	return diff, nil
}

// recordRepositories：_record_repositories——授权有增有减时才写审计。
func recordRepositories(ctx context.Context, tx pgx.Tx, group *groupRow, diff *repoDiff, actor string) error {
	if len(diff.added) == 0 && len(diff.removed) == 0 {
		return nil
	}
	_, err := audit.RecordSystem(ctx, tx, audit.Entry{
		Type: audit.WorkerGroupRepositoriesUpdated, Actor: actor,
		Payload: py.NewOD(
			"group_id", group.groupID.String(), "tenant_id", group.tenantID.String(),
			"added", diff.added, "removed", diff.removed,
		),
	})
	return err
}

// SetGroupRepositories：set_group_repositories——整批替换这个组授权的仓库 → 替换后的清单。
// 仓库不存在或不属于这个租户 → 422，整批都不写。
func SetGroupRepositories(ctx context.Context, tx pgx.Tx, groupID any, repoIDs any, actor string) ([]*py.OD, error) {
	group, err := getGroupRow(ctx, tx, groupID, true)
	if err != nil {
		return nil, err
	}
	want, err := RepoIDs(repoIDs)
	if err != nil {
		return nil, err
	}
	diff, err := applyRepositories(ctx, tx, group, want, actor)
	if err != nil {
		return nil, err
	}
	if err := recordRepositories(ctx, tx, group, diff, actor); err != nil {
		return nil, err
	}
	return listRepoDicts(ctx, tx, group.groupID.String())
}

// AddGroupRepository：add_group_repository——把一个仓库授权给这个组（已经授权过就不变）→ 授权后的清单。
func AddGroupRepository(ctx context.Context, tx pgx.Tx, groupID any, repoID any, actor string) ([]*py.OD, error) {
	group, err := getGroupRow(ctx, tx, groupID, true)
	if err != nil {
		return nil, err
	}
	rows, err := listRepoRows(ctx, tx, group.groupID.String())
	if err != nil {
		return nil, err
	}
	rid, err := registry.UUIDOr422(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	want := []string{}
	for _, r := range rows {
		want = append(want, r.repoID.String())
	}
	if !containsString(want, rid) {
		want = append(want, rid)
	}
	diff, err := applyRepositories(ctx, tx, group, want, actor)
	if err != nil {
		return nil, err
	}
	if err := recordRepositories(ctx, tx, group, diff, actor); err != nil {
		return nil, err
	}
	return listRepoDicts(ctx, tx, group.groupID.String())
}

// RemoveGroupRepository：remove_group_repository——收回这个组对某个仓库的授权（本来就没有授权时不变）→ 收回后的清单。
func RemoveGroupRepository(ctx context.Context, tx pgx.Tx, groupID any, repoID any, actor string) ([]*py.OD, error) {
	group, err := getGroupRow(ctx, tx, groupID, true)
	if err != nil {
		return nil, err
	}
	rows, err := listRepoRows(ctx, tx, group.groupID.String())
	if err != nil {
		return nil, err
	}
	rid, err := registry.UUIDOr422(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	want := []string{}
	for _, r := range rows {
		if id := r.repoID.String(); id != rid {
			want = append(want, id)
		}
	}
	diff, err := applyRepositories(ctx, tx, group, want, actor)
	if err != nil {
		return nil, err
	}
	if err := recordRepositories(ctx, tx, group, diff, actor); err != nil {
		return nil, err
	}
	return listRepoDicts(ctx, tx, group.groupID.String())
}

// UsableForRepository：usable_for_repository——工作流里 `runs-on.group` 可以为这个仓库写哪些组
// （默认组排在前面）。每一项是 group_id、name、visibility、is_default。
func UsableForRepository(ctx context.Context, tx pgx.Tx, repoID any) ([]*py.OD, error) {
	rid, err := registry.UUIDOr422(repoID, "repo_id")
	if err != nil {
		return nil, err
	}
	rows, err := query(ctx, tx, usableForRepo, map[string]any{"repo_id": rid})
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*py.OD{}
	for rows.Next() {
		var (
			groupID          control.UUID
			name, visibility string
			isDefault        bool
		)
		if err := rows.Scan(&groupID, &name, &visibility, &isDefault); err != nil {
			return nil, err
		}
		out = append(out, py.NewOD(
			"group_id", groupID.String(), "name", name, "visibility", visibility, "is_default", isDefault,
		))
	}
	return out, rows.Err()
}

// ─────────────────────────────────────────────────────────────
// 工位与组
// ─────────────────────────────────────────────────────────────

// MoveWorker：move_worker——把工位移到另一个组 → 工位的全部属性。工位、组任一不存在抛 NotFound；
// 不同租户 → 422。已经在这个组里时不写库、不写审计。
func MoveWorker(ctx context.Context, tx pgx.Tx, workerID any, groupID any, actor string) (*registry.Worker, error) {
	// 先锁组、再锁工位——与删组同一顺序（删组先锁组、再数组里的工位），两边不会交错着改
	group, err := getGroupRow(ctx, tx, groupID, true)
	if err != nil {
		return nil, err
	}
	gid := group.groupID.String()
	wid, err := registry.UUIDOr422(workerID, "worker_id")
	if err != nil {
		return nil, err
	}
	values, err := workerGroupLock.Args(map[string]any{"worker_id": wid})
	if err != nil {
		return nil, err
	}
	var tenantID, previous control.UUID
	err = tx.QueryRow(ctx, workerGroupLock.SQL, values...).Scan(&tenantID, &previous)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.NotFound("worker not found: " + wid)
	}
	if err != nil {
		return nil, err
	}
	if tenantID.String() != group.tenantID.String() {
		return nil, domain.Validation("工位与工位组必须属于同一个租户")
	}
	var fromGroup any
	if previous.Valid {
		fromGroup = previous.String()
	}
	if previous.Valid && previous.String() == gid {
		return registry.GetWorker(ctx, tx, wid)
	}
	if err := run(ctx, tx, setWorkerGroup, map[string]any{"worker_id": wid, "group_id": gid}); err != nil {
		return nil, err
	}
	if _, err := audit.RecordWorker(ctx, tx, wid, audit.Entry{
		Type: audit.WorkerGroupMoved, Actor: actor,
		Payload: py.NewOD("from_group_id", fromGroup, "to_group_id", gid, "to_group_name", group.name),
	}); err != nil {
		return nil, err
	}
	return registry.GetWorker(ctx, tx, wid)
}

// WorkerSourceDirect：这台工位所在组的源码直连开关（worker_groups.source_direct，Runner 协议 1.2）——
// 认领时决定要不要在应答里带 source。工位不在任何组里（历史数据）时是 false；工位不存在抛 NotFound。
func WorkerSourceDirect(ctx context.Context, tx pgx.Tx, workerID string) (bool, error) {
	wid, err := registry.UUIDOr422(workerID, "worker_id")
	if err != nil {
		return false, err
	}
	values, err := workerSourceDirect.Args(map[string]any{"worker_id": wid})
	if err != nil {
		return false, err
	}
	var enabled bool
	err = tx.QueryRow(ctx, workerSourceDirect.SQL, values...).Scan(&enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, domain.NotFound("worker not found: " + wid)
	}
	return enabled, err
}

// ResolveJobGroup：resolve_job_group——作业写的 `runs-on.group` 在这个仓库里能不能用。
//
// 返回 (组编号, 不能用的原因)：组不存在、或组只对选定的仓库开放而仓库不在其中 → 原因非空；否则组编号非空、
// 原因为空。
func ResolveJobGroup(ctx context.Context, tx pgx.Tx, tenantID, repoID, name string) (string, string, error) {
	row, err := findByName(ctx, tx, tenantID, name)
	if err != nil {
		return "", "", err
	}
	if row == nil {
		return "", "指定的工位组不存在: " + name, nil
	}
	gid := row.groupID.String()
	if row.visibility == "all" {
		return gid, "", nil
	}
	values, err := repoGranted.Args(map[string]any{"group_id": gid, "repo_id": repoID})
	if err != nil {
		return "", "", err
	}
	var one int
	err = tx.QueryRow(ctx, repoGranted.SQL, values...).Scan(&one)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", "", err
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "工位组 " + row.name + " 只对选定的仓库开放，这个仓库不在其中", nil
	}
	return gid, "", nil
}
