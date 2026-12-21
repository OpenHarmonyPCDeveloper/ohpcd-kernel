package repos

// 仓库成员、角色权限、对外展示、负责人签发的登记票据、迁移 029 的回填——ADR-008（D1、D3–D7）的库测试，直接调
// 服务函数（不经 HTTP；接口层的用例在 api 包的 handlers_ci_portal_pgtest_test.go）。每个测试证明什么写在它的开头。
//
// 夹具沿用 service_pgtest_test.go（newPGEnv 等）；每个测试开头清空全部表。没给 OHPCD_CONTROL_TEST_DB_URL 时整组跳过。
// 迁移那一条另开连接池、落在测试库上一张一次性的空模式里（相当于一个空库），测试结束整张模式删掉；模式里的库按拆分前
// 的迁移文件建（pgtest.ApplyLegacy），因为拆分后的迁移程序不接手没升到 032 的旧库。

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/authz"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/registry"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/worker_groups"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// ── 小件 ─────────────────────────────────────────────────────────────────────

// pgActor：以 who 的身份操作时审计里记的操作者（nil = 平台管理员）。
func pgActor(who *string) string {
	if who == nil {
		return "admin"
	}
	return *who
}

// memberAdd：以 who 的身份（nil = 平台管理员）给仓库加一个成员，返回成员。
func (e *pgEnv) memberAdd(rid, username string, role authz.Role, who *string) *py.OD {
	e.t.Helper()
	return pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.AddMember(ctx, tx, AddMemberInput{RepoID: rid, Username: username, Role: string(role),
			Viewer: who, Actor: pgActor(who)})
	})
}

// pgMemberErr：以 who 的身份调一次，只带回错误。
func pgMemberErr(e *pgEnv, who *string, fn func(ctx context.Context, tx pgx.Tx) error) error {
	e.t.Helper()
	_, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (struct{}, error) { return struct{}{}, fn(ctx, tx) })
	return err
}

// pgWantHidden：不是这个仓库的成员时得到的回答——404，文案与对象真的不存在时一字不差，错误上带着「按不存在处理」
// 的标记（接口层据此记 authz_denied 审计）。
func pgWantHidden(e *pgEnv, err error, message, repoID string) {
	e.t.Helper()
	berr, ok := domain.AsError(err)
	if !ok || berr.Status != 404 || berr.Code != domain.CodeNotFound || berr.Message != message {
		e.t.Fatalf("想要 404 %q，得到 %v", message, err)
	}
	if berr.AuthzDenied == nil || berr.AuthzDenied.Reason != domain.AuthzDeniedHidden ||
		berr.AuthzDenied.RepoID != repoID || berr.AuthzDenied.RequiredPermission != "" {
		e.t.Errorf("被拒的标记不对：%+v", berr.AuthzDenied)
	}
}

// pgWantRole：是成员但角色不够时得到的回答——403 repository_role_insufficient，error 对象里带需要的那项权限，
// 错误上也带着「角色不够」的标记。
func pgWantRole(e *pgEnv, err error, perm authz.Permission, repoID string) {
	e.t.Helper()
	berr, ok := domain.AsError(err)
	if !ok || berr.Status != 403 || berr.Code != CodeRoleInsufficient {
		e.t.Fatalf("想要 403 %s（需要 %s），得到 %v", CodeRoleInsufficient, perm, err)
	}
	got, has := any(nil), false
	if berr.Extras != nil {
		got, has = berr.Extras.Get("required_permission")
	}
	if !has || got != string(perm) {
		e.t.Errorf("error 对象里的 required_permission = %v，应为 %s", got, perm)
	}
	if berr.AuthzDenied == nil || berr.AuthzDenied.Reason != domain.AuthzDeniedRole ||
		berr.AuthzDenied.RepoID != repoID || berr.AuthzDenied.RequiredPermission != string(perm) {
		e.t.Errorf("被拒的标记不对：%+v", berr.AuthzDenied)
	}
}

// pgVisibility：仓库此刻的三个值——平台上是不是公开（nil = 还没识别出来）、要不要对外展示、有没有识别过。
func (e *pgEnv) pgVisibility(rid string) (platform *bool, listing, identified bool) {
	e.t.Helper()
	rows := e.pgRows("SELECT platform_public, public_listing, visibility_checked_at IS NOT NULL"+
		" FROM repositories WHERE repo_id = CAST($1 AS uuid)", rid)
	if len(rows) != 1 || len(rows[0]) != 3 {
		e.t.Fatalf("仓库 %s 的对外展示设置读不出来：%v", rid, rows)
	}
	if v, ok := rows[0][0].(bool); ok { // pgx 把非空的布尔列读成 bool，别的驱动 / 路径上可能是 *bool
		platform = &v
	} else if v, ok := rows[0][0].(*bool); ok {
		platform = v
	}
	listing, _ = rows[0][1].(bool)
	identified, _ = rows[0][2].(bool)
	return platform, listing, identified
}

// pgPublicRepos：匿名的公开仓库目录（每页 10 项）。
func (e *pgEnv) pgPublicRepos() ([]*PublicRepo, int64) {
	e.t.Helper()
	type page struct {
		items []*PublicRepo
		total int64
	}
	out := pgDo(e, func(ctx context.Context, tx pgx.Tx) (page, error) {
		// 这一组用例不登记构建情况：目录里构建的那几项都是零（登记之后的读法见 run_facts_pgtest_test.go）
		items, total, err := (&Service{}).ListPublicRepos(ctx, tx, 10, 0)
		return page{items: items, total: total}, err
	})
	return out.items, out.total
}

// pgRefresh：以 who 的身份（nil = 平台管理员）手动重新识别。visibility 是接入层答的公开 / 私有（空串 = 识别不出来）。
func (e *pgEnv) pgRefresh(rid, visibility string, who *string) *py.OD {
	e.t.Helper()
	answer := &SourceDirectAnswer{Provider: "atomgit"}
	if visibility != "" {
		answer.Visibility, answer.Supported = visibility, visibility == "public"
		answer.Method, answer.ArchiveURLPrefix = "archive", "https://atomgit.example.test/archive/"
	}
	return pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.RefreshVisibility(ctx, tx, RefreshVisibilityInput{
			RepoID: rid, Viewer: who, Actor: pgActor(who), Answer: answer,
		})
	})
}

// memberTicket：以 who 的身份（nil = 平台管理员）给仓库签一张登记票据，进指定的工位组；hostname 空串 = 不限定主机名。
func (e *pgEnv) memberTicket(rid, groupID, hostname string, who *string) *RepoTicket {
	e.t.Helper()
	var host *string
	if hostname != "" {
		host = &hostname
	}
	return pgDo(e, func(ctx context.Context, tx pgx.Tx) (*RepoTicket, error) {
		return e.svc.CreateJoinTicket(ctx, tx, RepoJoinTicketInput{
			RepoID: rid, WorkerGroupID: groupID, Hostname: host, Viewer: who, Actor: pgActor(who),
		})
	})
}

// pgGroup：给这个测试的租户建一个工位组（全部仓库可用），返回这个组。
func (e *pgEnv) pgGroup(tenant, name string, isDefault bool) *py.OD {
	e.t.Helper()
	return pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return worker_groups.CreateGroup(ctx, tx, worker_groups.CreateInput{
			TenantID: tenant, Name: name, Visibility: "all", IsDefault: isDefault, Actor: "admin",
		})
	})
}

// ─────────────────────────────────────────────────────────────
// 迁移 029 的回填
// ─────────────────────────────────────────────────────────────

// migSchema：测试库上一张一次性的空模式，连到它上的连接池把 search_path 指过去——对迁移来说就是一个空库。
// 不动公用的那套表；测试结束先关连接池、再删模式。
type migSchema struct {
	t    *testing.T
	pool *pgxpool.Pool
	ctx  context.Context
	name string
}

func migrationSchema(t *testing.T, db *pgtest.DB) *migSchema {
	t.Helper()
	raw := os.Getenv("OHPCD_CONTROL_TEST_DB_URL") // Open 没设置时已经跳过了
	name := "mig029_" + strings.ReplaceAll(strings.ToLower(pgtest.NewID(t)), "-", "")
	cfg, err := pgxpool.ParseConfig(control.NormalizeDSN(raw))
	if err != nil {
		t.Fatalf("测试库的连接串解析不了：%s", pgtest.Redact(err.Error()))
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = name
	cfg.MaxConns = 2
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("打开一次性模式用的连接池失败：%s", pgtest.Redact(err.Error()))
	}
	s := &migSchema{t: t, pool: pool, ctx: context.Background(), name: name}
	t.Cleanup(func() {
		pool.Close()
		db.Exec("DROP SCHEMA IF EXISTS " + name + " CASCADE")
	})
	db.Exec("DROP SCHEMA IF EXISTS "+name+" CASCADE", "CREATE SCHEMA "+name)
	return s
}

func (s *migSchema) exec(sql string, args ...any) {
	s.t.Helper()
	if _, err := s.pool.Exec(s.ctx, sql, args...); err != nil {
		s.t.Fatalf("一次性模式上的语句失败：%s\n%s", pgtest.Redact(err.Error()), sql)
	}
}

func (s *migSchema) rows(sql string, args ...any) [][]any {
	s.t.Helper()
	rset, err := s.pool.Query(s.ctx, sql, args...)
	if err != nil {
		s.t.Fatalf("一次性模式上的查询失败：%s\n%s", pgtest.Redact(err.Error()), sql)
	}
	defer rset.Close()
	var out [][]any
	for rset.Next() {
		vals, err := rset.Values()
		if err != nil {
			s.t.Fatalf("一次性模式上的查询读不出来：%s", pgtest.Redact(err.Error()))
		}
		out = append(out, vals)
	}
	if err := rset.Err(); err != nil {
		s.t.Fatalf("一次性模式上的查询没读完：%s", pgtest.Redact(err.Error()))
	}
	return out
}

// pgInPool：在一次性模式的连接池上开一个事务调一次、提交，带回结果。
func pgInPool[A any](s *migSchema, fn func(tx pgx.Tx) (A, error)) (A, error) {
	var out A
	err := control.InTx(s.ctx, s.pool, func(tx pgx.Tx) error {
		var inner error
		out, inner = fn(tx)
		return inner
	})
	return out, err
}

// registerAt028：按系统登记的写法在（停在 028 的）模式里登记一个仓库，返回仓库编号。这一步只用 029 之前就有的表。
func (s *migSchema) registerAt028(reg *registry.Service, tenant, name string) string {
	s.t.Helper()
	repo, err := pgInPool(s, func(tx pgx.Tx) (*registry.Repository, error) {
		return reg.UpsertRepository(s.ctx, tx, tenant, "atomgit", name, "service:ingress")
	})
	pgtest.Check(s.t, err)
	return repo.RepoID
}

// TestMigration029_BackfillsOwnersOnADatabaseAt028：拆分前的迁移 029 能在「停在 028 的库」上执行，并且把已有仓库的
// 申请人回填成负责人——
//   - 有申请人的仓库行补出一条 owner（added_by 为空：回填没有经手人）；申请人是空白的、系统登记的（没有申请人）不补；
//   - 回填之后，这个申请人按成员规矩办事：看得到自己的仓库、是负责人（用户名不分大小写），别人看不到；
//   - 重复执行是空操作：已经有的成员行不被覆盖（先把它改成别的角色，重跑之后还是别的角色），行数不增加；
//   - 拆分后的迁移程序不接手停在 029 的库（旧库要先升到 032）：拒绝，回填出来的成员原样保留；升到 032 之后交给它，
//     内核基线和两个功能包的迁移补上，成员不变，再跑一遍没有待应用的；
//   - 空库上用拆分后的迁移文件建到最新也能过（没有仓库时 repo_members 是 0 行；repositories 带 029 加的两列）。
func TestMigration029_BackfillsOwnersOnADatabaseAt028(t *testing.T) {
	db := pgtest.Open(t)
	legacy, err := pgtest.LegacyMigrations()
	if err != nil {
		t.Fatalf("读拆分前的迁移失败：%v", err)
	}
	m29 := pgtest.LegacyMigration{}
	for _, m := range legacy {
		if m.Version == 29 {
			m29 = m
		}
	}
	if m29.Filename != "029_repo_members_and_visibility.sql" || m29.SQL == "" {
		t.Fatalf("拆分前的迁移里没有找到 029：%+v", m29)
	}
	cred := &credential.Service{JWTSecret: pgJWTSecret, MasterKey: pgEncKey, MaxLineageDays: 30}
	reg := &registry.Service{Cred: cred}
	svc := &Service{Registry: reg, Credential: cred, WebhookBaseURL: pgBaseURL}
	ctx := context.Background()

	// ── 第一段：停在 028 的库 ──
	old := migrationSchema(t, db)
	if _, err := pgtest.ApplyLegacy(ctx, old.pool, 28); err != nil {
		t.Fatalf("把一次性的模式建到 028 失败：%v", err)
	}
	tenant := pgtest.NewID(t)
	old.exec("INSERT INTO tenants (tenant_id, name) VALUES (CAST($1 AS uuid), $2)", tenant, "mig029")
	oldRepo := old.registerAt028(reg, tenant, "org/old")
	blankRepo := old.registerAt028(reg, tenant, "org/blank")
	old.registerAt028(reg, tenant, "org/system")
	// 028 的控制面在批准接入时把申请人写在 repositories.requested_by 上
	old.exec("UPDATE repositories SET requested_by = 'user-old' WHERE repo_id = CAST($1 AS uuid)", oldRepo)
	old.exec("UPDATE repositories SET requested_by = '   ' WHERE repo_id = CAST($1 AS uuid)", blankRepo)
	if got := old.rows(`SELECT to_regclass('repo_members') IS NULL`)[0][0]; got != true {
		t.Fatalf("迁移之前就已经有 repo_members 表了：%v", got)
	}
	if got := old.rows(`SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema()
	    AND table_name = 'repositories' AND column_name IN ('platform_public', 'public_listing', 'visibility_checked_at')`)[0][0]; got != int64(1) {
		t.Fatalf("迁移之前 repositories 上应当只有 visibility_checked_at 这一列（028 加的），实际有 %v 列", got)
	}

	// 拆分前的 029 由拆分前的迁移程序执行——这里直接执行这个文件，并在登记表里记上
	run029 := func() {
		err := control.InTx(ctx, old.pool, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, m29.SQL)
			return err
		})
		pgtest.Check(t, err)
	}
	run029()
	old.exec(`INSERT INTO schema_migrations (version, filename) VALUES (29, $1)`, m29.Filename)
	// 拆分后的迁移程序不接手停在 029 的库：旧库要先升到 032
	if _, err := pgtest.Migrate(ctx, old.pool); !errors.Is(err, control.ErrSchemaNotUpgraded) {
		t.Fatalf("停在 029 的库上迁移程序应当拒绝（旧库要先升到 032），实际错误：%v", err)
	}
	members := func() [][]any {
		return old.rows(`SELECT r.full_name, m.username, m.username_lower, m.role, m.added_by
		    FROM repositories r LEFT JOIN repo_members m ON m.repo_id = r.repo_id ORDER BY r.full_name, m.username`)
	}
	want := [][]any{
		{"org/blank", nil, nil, nil, nil},
		{"org/old", "user-old", "user-old", "owner", nil},
		{"org/system", nil, nil, nil, nil},
	}
	if got := members(); !reflect.DeepEqual(got, want) {
		t.Fatalf("回填之后的成员不对：得到 %v，应为 %v", got, want)
	}
	if got := old.rows(`SELECT count(*) FROM repositories WHERE platform_public IS NULL AND public_listing IS FALSE`)[0][0]; got != int64(3) {
		t.Fatalf("迁移之后三个仓库都应当是「还没识别、不对外展示」，实际 %v 个", got)
	}
	// 回填出来的负责人按成员规矩办事
	out, err := pgInPool(old, func(tx pgx.Tx) (*py.OD, error) {
		return svc.ListMembers(ctx, tx, oldRepo, viewer("USER-Old"))
	})
	pgtest.Check(t, err)
	pgTest := &pgEnv{t: t}
	pgWantFields(pgTest, "回填之后的成员名单", out, map[string]any{"total": 1, "can_manage": true})
	pgWantFields(pgTest, "回填出来的负责人", pgItem(pgTest, out, 0),
		map[string]any{"username": "user-old", "role": "owner", "is_applicant": true, "added_by": nil})
	_, err = pgInPool(old, func(tx pgx.Tx) (*py.OD, error) {
		return svc.ListMembers(ctx, tx, oldRepo, viewer("stranger"))
	})
	pgWantHidden(pgTest, err, "repository not found: "+oldRepo, oldRepo)

	// ── 重复执行是空操作 ──
	old.exec("UPDATE repo_members SET role = 'maintainer', added_by = 'someone' WHERE repo_id = CAST($1 AS uuid)", oldRepo)
	run029()
	if got := old.rows(`SELECT role, added_by FROM repo_members WHERE repo_id = CAST($1 AS uuid)`, oldRepo); !reflect.DeepEqual(got, [][]any{{"maintainer", "someone"}}) {
		t.Fatalf("重跑迁移 029 不应覆盖已有的成员行，实际得到 %v", got)
	}
	old.exec("UPDATE repo_members SET role = 'owner', added_by = NULL WHERE repo_id = CAST($1 AS uuid)", oldRepo)
	run029()
	run029()
	if got := members(); !reflect.DeepEqual(got, want) {
		t.Fatalf("重跑两次迁移 029 之后成员变了：得到 %v，应为 %v", got, want)
	}

	// ── 升到 032 之后交给拆分后的迁移程序 ──
	if _, err := pgtest.ApplyLegacy(ctx, old.pool, pgtest.LastLegacyVersion); err != nil {
		t.Fatalf("把一次性的模式从 029 升到 032 失败：%v", err)
	}
	applied, err := pgtest.Migrate(ctx, old.pool)
	if err != nil {
		t.Fatalf("在升到 032 的库上应用迁移失败：%v", err)
	}
	if !reflect.DeepEqual(applied, newMigrationNames(t)) {
		t.Fatalf("升到 032 的库上应当依次应用拆分后的全部迁移，实际 %v", applied)
	}
	if got := members(); !reflect.DeepEqual(got, want) {
		t.Fatalf("升级之后回填出来的成员变了：得到 %v，应为 %v", got, want)
	}
	if applied, err = pgtest.Migrate(ctx, old.pool); err != nil || len(applied) != 0 {
		t.Fatalf("登记之后再跑迁移不应再应用任何文件：applied=%v err=%v", applied, err)
	}

	// ── 第二段：空库用拆分后的迁移文件建到最新 ──
	fresh := migrationSchema(t, db)
	applied, err = pgtest.Migrate(ctx, fresh.pool)
	if err != nil {
		t.Fatalf("在空库上应用迁移失败：%v", err)
	}
	if !reflect.DeepEqual(applied, newMigrationNames(t)) {
		t.Fatalf("空库上应当把拆分后的全部迁移依次应用，实际 %v", applied)
	}
	if got := fresh.rows(`SELECT (SELECT count(*) FROM repo_members),
	    (SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema()
	        AND table_name = 'repositories' AND column_name IN ('platform_public', 'public_listing', 'visibility_checked_at'))`); !reflect.DeepEqual(got, [][]any{{int64(0), int64(3)}}) {
		t.Fatalf("空库跑完迁移之后：repo_members 应当是 0 行、repositories 应当有 029 加的 3 列，实际 %v", got)
	}
}

// newMigrationNames：内核的全部迁移文件，按应用的次序（这个包的连库测试只装内核的迁移）。
func newMigrationNames(t *testing.T) []string {
	t.Helper()
	var names []string
	for _, set := range []control.MigrationSet{control.KernelMigrations()} {
		migs, err := set.List()
		pgtest.Check(t, err)
		for _, m := range migs {
			names = append(names, m.Filename)
		}
	}
	return names
}

// ─────────────────────────────────────────────────────────────
// 成员名单与可见范围
// ─────────────────────────────────────────────────────────────

// TestMembers_ApplicantIsOwnerAndMembersSeeTheRepository：申请人永远是负责人，加进来的成员看得到这个仓库——
//   - 批准接入时申请人已经写进成员表（负责人，added_by 是批准的人）；他本人（用户名不分大小写）看成员名单是自己这一行、
//     能改名单；平台管理员也看得到；成员表里还没有他的行的申请人（迁移 029 回填之前的旧仓库）同样按负责人算；
//   - 申请人加一个维护者：名单多一行（added_by 是申请人），记一条 repo_member_added 审计；
//   - 新成员在仓库接入列表里看得到这个仓库（只有这一个），看名单时 can_manage 是 false；
//   - 与这个仓库无关的人看名单：404，状态码、错误码、文案都与「仓库真的不存在」一字不差（只差一个不进应答的标记）；
//   - 批准接入之后重复写入申请人（AdoptApplicant）不报错、不重复加行。
func TestMembers_ApplicantIsOwnerAndMembersSeeTheRepository(t *testing.T) {
	e := newPGEnv(t)
	rid := e.pgConnect("alice", "org/team")
	missing := pgtest.NewID(t)

	// 申请人：批准接入时写进去的那一行
	out := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.ListMembers(ctx, tx, rid, viewer("ALICE"))
	})
	pgWantFields(e, "申请人的成员名单", out, map[string]any{"total": 1, "can_manage": true})
	pgWantFields(e, "申请人自己", pgItem(e, out, 0), map[string]any{
		"username": "alice", "role": "owner", "is_applicant": true, "added_by": "admin",
	})
	out = pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.ListMembers(ctx, tx, rid, nil)
	})
	pgWantFields(e, "管理员看的成员名单", out, map[string]any{"total": 1, "can_manage": true})
	// 成员表里还没有他的行的申请人（回填之前的旧仓库）：同样按负责人算，不在名单里凭空多出一行
	legacy := e.pgRegister("org/legacy")
	e.db.ExecSQL("UPDATE repositories SET requested_by = 'ted' WHERE repo_id = CAST($1 AS uuid)", legacy.RepoID)
	out = pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.ListMembers(ctx, tx, legacy.RepoID, viewer("TED"))
	})
	pgWantFields(e, "旧仓库申请人的成员名单", out, map[string]any{"total": 0, "can_manage": true})
	pgWantRows(e, "旧仓库的成员表", e.pgRows("SELECT count(*) FROM repo_members WHERE repo_id = CAST($1 AS uuid)", legacy.RepoID),
		[][]any{{int64(0)}})

	// 申请人加一个维护者
	added := e.memberAdd(rid, "bob", authz.RoleMaintainer, viewer("alice"))
	pgWantFields(e, "新加的成员", added, map[string]any{
		"username": "bob", "role": "maintainer", "is_applicant": false, "added_by": "alice",
	})
	pgWantRows(e, "repo_member_added 审计", e.pgAudit(audit.RepoMemberAdded, "repo_id", "username", "role"),
		[][]any{{"alice", rid, "bob", "maintainer"}})
	// 再写一次申请人（批准接入时的那一步重放）：不重复加行
	pgDo(e, func(ctx context.Context, tx pgx.Tx) (struct{}, error) {
		return struct{}{}, e.svc.AdoptApplicant(ctx, tx, mustUUID(e, rid), "admin", time.Now().UTC())
	})
	if rows := e.pgRows("SELECT username, role, added_by FROM repo_members WHERE repo_id = CAST($1 AS uuid) ORDER BY username", rid); !reflect.DeepEqual(rows,
		[][]any{{"alice", "owner", "admin"}, {"bob", "maintainer", "alice"}}) {
		t.Fatalf("成员表里的行不对：%v", rows)
	}

	// 成员在仓库接入列表里看得到这个仓库
	if got := e.pgNames(ListReposInput{Viewer: viewer("Bob")}); !reflect.DeepEqual(got, []any{"org/team"}) {
		t.Fatalf("成员 bob 的仓库列表应为 [org/team]，实际 %v", got)
	}
	out = pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.ListMembers(ctx, tx, rid, viewer("bob"))
	})
	pgWantFields(e, "维护者看的成员名单", out, map[string]any{"total": 2, "can_manage": false})

	// 无关的人：与仓库真的不存在时一字不差（文案里的仓库编号换成同一个之后整句相同；只差一个不进应答的标记）
	err := pgMemberErr(e, viewer("mallory"), func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.svc.ListMembers(ctx, tx, rid, viewer("mallory"))
		return err
	})
	errMissing := pgMemberErr(e, viewer("mallory"), func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.svc.ListMembers(ctx, tx, missing, viewer("mallory"))
		return err
	})
	hidden, _ := domain.AsError(err)
	reallyMissing, _ := domain.AsError(errMissing)
	if hidden == nil || reallyMissing == nil || hidden.Status != reallyMissing.Status ||
		hidden.Code != reallyMissing.Code ||
		strings.Replace(hidden.Message, rid, missing, 1) != reallyMissing.Message {
		t.Fatalf("不是成员的人看到的 404（%+v）应与仓库不存在时（%+v）一字不差", hidden, reallyMissing)
	}
	pgWantHidden(e, err, "repository not found: "+rid, rid)
	if reallyMissing.AuthzDenied != nil {
		t.Fatalf("仓库真的不存在时不该带鉴权拒绝的标记：%+v", reallyMissing.AuthzDenied)
	}
	// 挂在仓库上的对象也是同一个规矩：文案用调用方给的那一句「对象不存在」
	err = pgMemberErr(e, viewer("mallory"), func(ctx context.Context, tx pgx.Tx) error {
		return e.svc.RequireVisible(ctx, tx, &rid, viewer("mallory"), "run not found: x")
	})
	pgWantHidden(e, err, "run not found: x", rid)
}

// pgItem：成员名单（或别的列表）字典里第 i 项。
func pgItem(e *pgEnv, od *py.OD, i int) *py.OD {
	e.t.Helper()
	v := pgVal(e, od, "items")
	items, ok := v.([]any)
	if !ok || i >= len(items) {
		e.t.Fatalf("第 %d 项不存在：%s", i, py.Repr(v))
	}
	item, ok := items[i].(*py.OD)
	if !ok {
		e.t.Fatalf("第 %d 项不是字典：%s", i, py.Repr(items[i]))
	}
	return item
}

// mustUUID：仓库编号的 UUID 形式。
func mustUUID(e *pgEnv, rid string) control.UUID {
	e.t.Helper()
	id, err := control.ParseUUID(rid)
	if err != nil {
		e.t.Fatalf("仓库编号 %q 不是 UUID：%v", rid, err)
	}
	return id
}

// TestMembers_ReposOfListsMyRepositoriesWithPermissions：GET /v1/me 用的那个查询——我在哪些仓库里、是什么角色、有哪些权限：
// 申请人是负责人（五项权限都有，即使成员表里没有他的行）；维护者三项（read、operate、secrets）；只读成员一项（read）；
// 与我无关的仓库不在列表里；用户名不分大小写。
func TestMembers_ReposOfListsMyRepositoriesWithPermissions(t *testing.T) {
	e := newPGEnv(t)
	rid := e.pgConnect("alice", "org/mine")
	e.memberAdd(rid, "bob", authz.RoleMaintainer, viewer("alice"))
	e.memberAdd(rid, "carol", authz.RoleReader, viewer("alice"))
	e.pgConnect("dave", "org/other") // 与 alice、bob 无关的仓库

	mine := pgDo(e, func(ctx context.Context, tx pgx.Tx) ([]string, error) {
		repos, err := ReposOf(ctx, tx, "alice")
		names := []string{}
		for _, r := range repos {
			names = append(names, r.FullName)
		}
		return names, err
	})
	if !reflect.DeepEqual(mine, []string{"org/mine"}) {
		t.Fatalf("alice 的仓库应为 [org/mine]，实际 %v", mine)
	}
	cases := []struct {
		who, repo, role string
		perms           []authz.Permission
	}{
		{"ALICE", "org/mine", "owner", authz.AllPermissions()},
		{"bob", "org/mine", "maintainer", []authz.Permission{authz.PermRead, authz.PermOperate, authz.PermSecrets}},
		{"carol", "org/mine", "reader", []authz.Permission{authz.PermRead}},
	}
	for _, c := range cases {
		repos := pgDo(e, func(ctx context.Context, tx pgx.Tx) ([]*MyRepo, error) { return ReposOf(ctx, tx, c.who) })
		if len(repos) != 1 || repos[0].FullName != c.repo || repos[0].RepoID != rid || string(repos[0].Role) != c.role ||
			!reflect.DeepEqual(repos[0].Permissions, c.perms) || repos[0].Provider != "atomgit" {
			t.Fatalf("%s 在自己仓库里的角色与权限不对：%+v", c.who, repos)
		}
	}
	if got := pgDo(e, func(ctx context.Context, tx pgx.Tx) (int, error) {
		repos, err := ReposOf(ctx, tx, "stranger")
		return len(repos), err
	}); got != 0 {
		t.Fatalf("与任何仓库无关的人不应有仓库，实际 %d 个", got)
	}
}

// ─────────────────────────────────────────────────────────────
// M3 角色矩阵
// ─────────────────────────────────────────────────────────────

// TestMembers_RoleMatrixAtTheServiceLayer：三种角色在服务层各能做什么——
//   - 维护者（maintainer）：能看（read）、能触发（operate）、能动仓库密钥（secrets）；不能改成员名单（403，需要 members）、
//     不能续期（403，需要 admin）；
//   - 只读成员（reader）：只能看；触发、改密钥、改名单、续期都是 403，每个 403 都附上需要的那项权限；
//   - 负责人（owner，不是申请人）：上面几项都能做（能加成员）；
//   - 申请人（天然是负责人）与平台管理员（viewer 为空）不受限制；
//   - 与仓库无关的人：每一项都是 404，文案与仓库不存在时一字不差。
func TestMembers_RoleMatrixAtTheServiceLayer(t *testing.T) {
	e := newPGEnv(t)
	rid := e.pgConnect("alice", "org/matrix")
	e.memberAdd(rid, "maint", authz.RoleMaintainer, viewer("alice"))
	e.memberAdd(rid, "read", authz.RoleReader, viewer("alice"))
	e.memberAdd(rid, "own", authz.RoleOwner, viewer("alice"))

	const (
		ok      = ""
		hidden  = "hidden"
		roleErr = CodeRoleInsufficient
	)
	read := func(ctx context.Context, tx pgx.Tx, who *string) error {
		_, err := e.svc.ListMembers(ctx, tx, rid, who)
		return err
	}
	operate := func(ctx context.Context, tx pgx.Tx, who *string) error {
		return e.svc.RequireOperate(ctx, tx, rid, who)
	}
	secrets := func(ctx context.Context, tx pgx.Tx, who *string) error {
		_, err := e.svc.PutRepoSecret(ctx, tx, rid, "TEST_TOKEN", "value-not-a-real-secret", who, pgActor(who))
		return err
	}
	members := func(name string) func(ctx context.Context, tx pgx.Tx, who *string) error {
		return func(ctx context.Context, tx pgx.Tx, who *string) error {
			_, err := e.svc.AddMember(ctx, tx, AddMemberInput{RepoID: rid, Username: name, Role: "reader",
				Viewer: who, Actor: pgActor(who)})
			return err
		}
	}
	admin := func(ctx context.Context, tx pgx.Tx, who *string) error {
		_, err := e.svc.Renew(ctx, tx, rid, RenewInput{TermDays: json.Number("30"), Viewer: who, Actor: pgActor(who)})
		return err
	}
	cases := []struct {
		name                                   string
		guest                                  string // 「改成员名单」这一步试着加的人（每行一个不同的名字，免得撞上上一行加进去的）
		who                                    *string
		read, operate, secrets, members, admin string
	}{
		{name: "维护者", guest: "guest-maint", who: viewer("maint"), read: ok, operate: ok, secrets: ok, members: roleErr, admin: roleErr},
		{name: "只读成员", guest: "guest-reader", who: viewer("read"), read: ok, operate: roleErr, secrets: roleErr, members: roleErr, admin: roleErr},
		{name: "负责人", guest: "guest-owner", who: viewer("own"), read: ok, operate: ok, secrets: ok, members: ok, admin: ok},
		{name: "申请人", guest: "guest-applicant", who: viewer("alice"), read: ok, operate: ok, secrets: ok, members: ok, admin: ok},
		{name: "平台管理员", guest: "guest-admin", who: nil, read: ok, operate: ok, secrets: ok, members: ok, admin: ok},
		{name: "无关的人", guest: "guest-stranger", who: viewer("mallory"), read: hidden, operate: hidden, secrets: hidden, members: hidden, admin: hidden},
	}
	for _, c := range cases {
		for _, step := range []struct {
			what, want string
			call       func(ctx context.Context, tx pgx.Tx, who *string) error
			perm       authz.Permission // 被拒（角色不够）时需要的那项权限
		}{
			{"看仓库", c.read, read, authz.PermRead},
			{"触发", c.operate, operate, authz.PermOperate},
			{"写仓库密钥", c.secrets, secrets, authz.PermSecrets},
			{"改成员名单", c.members, members(c.guest), authz.PermMembers},
			{"续期", c.admin, admin, authz.PermAdmin},
		} {
			err := pgMemberErr(e, c.who, func(ctx context.Context, tx pgx.Tx) error { return step.call(ctx, tx, c.who) })
			switch step.want {
			case ok:
				if err != nil {
					t.Errorf("%s：%s 应当可以，实际 %v", c.name, step.what, err)
				}
			case hidden:
				if err == nil {
					t.Errorf("%s：%s 应当被拒（不是成员），实际成功了", c.name, step.what)
					continue
				}
				pgWantHidden(e, err, "repository not found: "+rid, rid)
			case roleErr:
				if err == nil {
					t.Errorf("%s：%s 应当被拒（角色不够），实际成功了", c.name, step.what)
					continue
				}
				pgWantRole(e, err, step.perm, rid)
			}
		}
	}
	// 期望表自检：三种角色都有 read，所以「看仓库」这一步从不因角色被拒；表里也确实没有任何一行这么期望
	for _, c := range cases {
		if c.read == roleErr {
			t.Fatalf("期望表写错了：%s 的 read 不该是角色不够", c.name)
		}
	}
	// 密钥清单与密钥本身是同一项权限：只读成员连清单都看不了，维护者可以
	err := pgMemberErr(e, viewer("read"), func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.svc.ListRepoSecrets(ctx, tx, rid, viewer("read"))
		return err
	})
	pgWantRole(e, err, authz.PermSecrets, rid)
	pgDo(e, func(ctx context.Context, tx pgx.Tx) ([]*py.OD, error) {
		return e.svc.ListRepoSecrets(ctx, tx, rid, viewer("maint"))
	})
}

// ─────────────────────────────────────────────────────────────
// M4 最后一个负责人与申请人
// ─────────────────────────────────────────────────────────────

// TestMembers_LastOwnerAndApplicantCannotBeRemoved：改名单的几条硬规矩——
//   - 已经是成员的不能重复加（用户名不分大小写）：409 member_exists；申请人本来就是负责人，再加：409 applicant_is_owner；
//   - 申请人不能被移除、不能改成别的角色：409 applicant_is_owner；
//   - 最后一个负责人不能被移除或降级：409 last_owner（用系统登记的仓库试——它的负责人不是申请人，才走得通这一条）；
//     仓库里还有别的负责人时，负责人可以走；
//   - 改角色、移除各记一条审计（带之前的角色 / 被移除时的角色）；角色没变时不写库、不记审计。
func TestMembers_LastOwnerAndApplicantCannotBeRemoved(t *testing.T) {
	e := newPGEnv(t)
	rid := e.pgConnect("alice", "org/owners")
	e.memberAdd(rid, "bob", authz.RoleOwner, viewer("alice"))
	e.memberAdd(rid, "carol", authz.RoleMaintainer, viewer("alice"))

	// 重复加、把申请人再加一次
	err := pgMemberErr(e, viewer("alice"), func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.svc.AddMember(ctx, tx, AddMemberInput{RepoID: rid, Username: "BOB", Role: "reader", Viewer: viewer("alice"), Actor: "alice"})
		return err
	})
	pgWantErr(e, err, 409, CodeMemberExists)
	err = pgMemberErr(e, nil, func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.svc.AddMember(ctx, tx, AddMemberInput{RepoID: rid, Username: "alice", Role: "maintainer", Viewer: nil, Actor: "admin"})
		return err
	})
	pgWantErr(e, err, 409, CodeApplicantIsOwner)

	// 申请人：不能降级、不能移除（管理员也不行）
	for _, who := range []*string{viewer("alice"), viewer("bob"), nil} {
		err = pgMemberErr(e, who, func(ctx context.Context, tx pgx.Tx) error {
			_, err := e.svc.SetMemberRole(ctx, tx, MemberRoleInput{RepoID: rid, Username: "Alice", Role: "reader", Viewer: who, Actor: pgActor(who)})
			return err
		})
		pgWantErr(e, err, 409, CodeApplicantIsOwner)
		err = pgMemberErr(e, who, func(ctx context.Context, tx pgx.Tx) error {
			_, err := e.svc.RemoveMember(ctx, tx, MemberRoleInput{RepoID: rid, Username: "alice", Viewer: who, Actor: pgActor(who)})
			return err
		})
		pgWantErr(e, err, 409, CodeApplicantIsOwner)
	}

	// 改角色与移除：各记一条审计；角色没变时什么都不记
	changed := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.SetMemberRole(ctx, tx, MemberRoleInput{RepoID: rid, Username: "carol", Role: "reader", Viewer: viewer("bob"), Actor: "bob"})
	})
	pgWantFields(e, "改过角色的成员", changed, map[string]any{"username": "carol", "role": "reader"})
	same := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.SetMemberRole(ctx, tx, MemberRoleInput{RepoID: rid, Username: "carol", Role: "reader", Viewer: viewer("bob"), Actor: "bob"})
	})
	pgWantFields(e, "角色没变的成员", same, map[string]any{"role": "reader"})
	pgWantRows(e, "repo_member_updated 审计", e.pgAudit(audit.RepoMemberUpdated, "repo_id", "username", "role", "previous_role"),
		[][]any{{"bob", rid, "carol", "reader", "maintainer"}})
	removed := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.RemoveMember(ctx, tx, MemberRoleInput{RepoID: rid, Username: "carol", Viewer: viewer("alice"), Actor: "alice"})
	})
	pgWantFields(e, "移除成员的应答", removed, map[string]any{"repo_id": rid, "username": "carol"})
	pgHasNot(e, "移除成员的应答", removed, "role")
	pgWantRows(e, "repo_member_removed 审计", e.pgAudit(audit.RepoMemberRemoved, "repo_id", "username", "role"),
		[][]any{{"alice", rid, "carol", "reader"}})

	// 仓库里还有申请人这个负责人：另一个负责人可以走（自己走也行）
	pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.RemoveMember(ctx, tx, MemberRoleInput{RepoID: rid, Username: "bob", Viewer: viewer("bob"), Actor: "bob"})
	})
	pgWantRows(e, "bob 走了之后的成员表", e.pgRows("SELECT username, role FROM repo_members WHERE repo_id = CAST($1 AS uuid)", rid),
		[][]any{{"alice", "owner"}})

	// 最后一个负责人：系统登记的仓库没有申请人，它唯一的负责人不是「动不了」的那一种
	sys := e.pgRegister("org/system")
	sysID := sys.RepoID
	e.memberAdd(sysID, "sam", authz.RoleOwner, nil)
	err = pgMemberErr(e, viewer("sam"), func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.svc.SetMemberRole(ctx, tx, MemberRoleInput{RepoID: sysID, Username: "sam", Role: "maintainer", Viewer: viewer("sam"), Actor: "sam"})
		return err
	})
	pgWantErr(e, err, 409, CodeLastOwner)
	err = pgMemberErr(e, nil, func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.svc.RemoveMember(ctx, tx, MemberRoleInput{RepoID: sysID, Username: "sam", Viewer: nil, Actor: "admin"})
		return err
	})
	pgWantErr(e, err, 409, CodeLastOwner)
	if got := e.pgRows("SELECT username, role FROM repo_members WHERE repo_id = CAST($1 AS uuid)", sysID); !reflect.DeepEqual(got, [][]any{{"sam", "owner"}}) {
		t.Fatalf("被拒的改动不该落库：%v", got)
	}
}

// ─────────────────────────────────────────────────────────────
// M5 对外展示
// ─────────────────────────────────────────────────────────────

// TestVisibility_ListingNeverExceedsThePlatform：对外展示的规矩（D5）——
//   - 平台上不是公开的（私有、或还没识别出来）不能设成对外展示：409 repository_not_public，负责人和管理员都一样；
//   - 识别成私有的：对外展示随之关闭，匿名目录里不再有它；
//   - 平台上从私有变成公开：不自动打开（负责人要自己打开）；打开之后，再识别成公开不会把它关掉；
//   - 负责人能关、能开；维护者不能改（403，需要 admin），但能看当前的设置（read）；
//   - 每一次实际的变化记一条 repo_visibility_updated 审计（之前 / 之后的值都在）；没有变化时不记。
func TestVisibility_ListingNeverExceedsThePlatform(t *testing.T) {
	e := newPGEnv(t)
	rid := e.pgConnect("alice", "org/listed")
	e.memberAdd(rid, "maint", authz.RoleMaintainer, viewer("alice"))
	turn := func(on bool, who *string) error {
		return pgMemberErr(e, who, func(ctx context.Context, tx pgx.Tx) error {
			_, err := e.svc.SetPublicListing(ctx, tx, SetPublicListingInput{RepoID: rid, Public: on, Viewer: who, Actor: pgActor(who)})
			return err
		})
	}
	wantNotPublic := func(err error) {
		e.t.Helper()
		pgWantErr(e, err, 409, CodeRepoNotPublic)
	}
	wantAudit := func(n int) {
		e.t.Helper()
		if got := len(e.pgAudit(audit.RepoVisibilityUpdated)); got != n {
			e.t.Fatalf("repo_visibility_updated 审计应有 %d 条，实际 %d 条：%v", n, got, e.pgAudit(audit.RepoVisibilityUpdated))
		}
	}

	// 还没识别出来：不能展示
	wantNotPublic(turn(true, viewer("alice")))
	// 识别成私有：不展示
	e.pgRefresh(rid, "private", viewer("alice"))
	if platform, listing, identified := e.pgVisibility(rid); platform == nil || *platform || listing || !identified {
		t.Fatalf("识别成私有之后应为 私有 / 不展示 / 已识别，实际 %v / %v / %v", platform, listing, identified)
	}
	wantNotPublic(turn(true, nil))
	wantAudit(1)
	// 私有 → 公开：不自动打开
	e.pgRefresh(rid, "public", viewer("alice"))
	if platform, listing, _ := e.pgVisibility(rid); platform == nil || !*platform || listing {
		t.Fatalf("识别成公开之后应为 公开 / 不展示，实际 %v / %v", platform, listing)
	}
	wantAudit(2)
	// 维护者不能改，能看；负责人能打开
	pgWantRole(e, turn(true, viewer("maint")), authz.PermAdmin, rid)
	view := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.Visibility(ctx, tx, rid, viewer("maint"))
	})
	pgWantFields(e, "维护者看的对外展示设置", view, map[string]any{
		"repo_id": rid, "platform_public": true, "public_listing": false,
	})
	if pgText(pgVal(e, view, "visibility_checked_at")) == "" {
		t.Errorf("对外展示设置里应当带上上次识别的时间：%s", py.Repr(view))
	}
	pgtest.Check(t, turn(true, viewer("alice")))
	if platform, listing, _ := e.pgVisibility(rid); platform == nil || !*platform || !listing {
		t.Fatalf("负责人打开之后应为 公开 / 展示，实际 %v / %v", platform, listing)
	}
	wantAudit(3)
	if listed := pgDo(e, func(ctx context.Context, tx pgx.Tx) (bool, error) { return PubliclyVisible(ctx, tx, mustUUID(e, rid)) }); !listed {
		t.Fatal("对外展示的仓库匿名应当看得到")
	}
	items, total := e.pgPublicRepos()
	if total != 1 || len(items) != 1 || items[0].RepoID != rid || items[0].FullName != "org/listed" ||
		items[0].LastRunStatus != nil || items[0].RunCount != 0 {
		t.Fatalf("匿名目录里应当有这一个仓库（还没有构建）：%+v / %d", items, total)
	}
	// 再识别成公开：保持打开
	e.pgRefresh(rid, "public", viewer("alice"))
	if _, listing, _ := e.pgVisibility(rid); !listing {
		t.Fatal("再识别一次公开不该把对外展示关掉")
	}
	wantAudit(3)
	// 负责人能关、能再打开
	pgtest.Check(t, turn(false, viewer("alice")))
	// 关掉之后：平台上还是公开的，但匿名看不到、目录里也没有——对外展示 = 平台上公开 且 没被关掉
	if listed := pgDo(e, func(ctx context.Context, tx pgx.Tx) (bool, error) { return PubliclyVisible(ctx, tx, mustUUID(e, rid)) }); listed {
		t.Fatal("负责人关掉对外展示之后匿名不应当看得到")
	}
	if _, total := e.pgPublicRepos(); total != 0 {
		t.Fatalf("负责人关掉对外展示之后匿名目录里不应当有它，实际 %d 个", total)
	}
	pgtest.Check(t, turn(true, viewer("alice")))
	wantAudit(5)
	// 变回私有：随之关闭，匿名目录里不再有它
	e.pgRefresh(rid, "private", nil)
	if platform, listing, _ := e.pgVisibility(rid); platform == nil || *platform || listing {
		t.Fatalf("识别回私有之后应为 私有 / 不展示，实际 %v / %v", platform, listing)
	}
	wantAudit(6)
	if listed := pgDo(e, func(ctx context.Context, tx pgx.Tx) (bool, error) { return PubliclyVisible(ctx, tx, mustUUID(e, rid)) }); listed {
		t.Fatal("平台上是私有时匿名不应当看得到")
	}
	if _, total := e.pgPublicRepos(); total != 0 {
		t.Fatalf("匿名目录里不应当再有它，实际 %d 个", total)
	}
	wantNotPublic(turn(true, nil))
	// 管理员两个方向都能设（前提还是平台上公开）
	e.pgRefresh(rid, "public", nil)
	pgtest.Check(t, turn(true, nil))
	pgtest.Check(t, turn(false, nil))
	// 与仓库无关的人连设置都看不到（404，按仓库不存在回答）
	errTurn := turn(true, viewer("stranger"))
	pgWantHidden(e, errTurn, "repository not found: "+rid, rid)
	// 审计里记着之前 / 之后的值
	rows := e.pgAudit(audit.RepoVisibilityUpdated, "public_listing", "previous_public_listing", "platform_public")
	pgWantRows(e, "最后一次变化（管理员关掉）", rows[len(rows)-1:],
		[][]any{{"admin", "false", "true", "true"}})
	// 识别不出来：记成「不知道」，不展示；「对外展示」的设置（管理员刚关掉的）不变
	e.pgRefresh(rid, "", viewer("alice"))
	if platform, listing, identified := e.pgVisibility(rid); platform != nil || listing || !identified {
		t.Fatalf("识别不出来之后应为 不知道 / 不展示 / 已识别，实际 %v / %v / %v", platform, listing, identified)
	}
	wantNotPublic(turn(true, viewer("alice")))
	listedNow := func() bool {
		return pgDo(e, func(ctx context.Context, tx pgx.Tx) (bool, error) {
			return PubliclyVisible(ctx, tx, mustUUID(e, rid))
		})
	}
	// 负责人打开着的时候一次识别失败：只是暂时不展示，设置保留；下一次识别成公开就自动恢复，不用负责人再打开
	e.pgRefresh(rid, "public", nil)
	pgtest.Check(t, turn(true, viewer("alice")))
	if !listedNow() {
		t.Fatal("负责人打开之后匿名应当看得到")
	}
	e.pgRefresh(rid, "", viewer("alice"))
	if platform, listing, identified := e.pgVisibility(rid); platform != nil || !listing || !identified {
		t.Fatalf("打开着的时候识别不出来应为 不知道 / 设置保留 / 已识别，实际 %v / %v / %v", platform, listing, identified)
	}
	if listedNow() {
		t.Fatal("识别不出来的时候匿名不应当看得到")
	}
	if _, total := e.pgPublicRepos(); total != 0 {
		t.Fatalf("识别不出来的时候匿名目录里不应当有它，实际 %d 个", total)
	}
	e.pgRefresh(rid, "public", nil)
	if platform, listing, _ := e.pgVisibility(rid); platform == nil || !*platform || !listing {
		t.Fatalf("再识别成公开之后应恢复为 公开 / 展示，实际 %v / %v", platform, listing)
	}
	if !listedNow() {
		t.Fatal("再识别成公开之后应当自动恢复展示，不需要负责人再打开")
	}
	// 停用期间不对外展示；恢复之后自动恢复（设置没变）
	e.pgSuspend(rid, true)
	if listedNow() {
		t.Fatal("停用的仓库不应当对外展示")
	}
	if _, total := e.pgPublicRepos(); total != 0 {
		t.Fatalf("停用的仓库不应当出现在匿名目录里，实际 %d 个", total)
	}
	e.pgSuspend(rid, false)
	if !listedNow() {
		t.Fatal("恢复之后应当自动恢复展示")
	}
	// 到期的仓库同样不对外展示
	pgDo(e, func(ctx context.Context, tx pgx.Tx) (struct{}, error) {
		_, err := tx.Exec(ctx, "UPDATE repositories SET expires_at = now() - interval '1 minute' WHERE repo_id = CAST($1 AS uuid)", rid)
		return struct{}{}, err
	})
	if listedNow() {
		t.Fatal("到期的仓库不应当对外展示")
	}
	pgDo(e, func(ctx context.Context, tx pgx.Tx) (struct{}, error) {
		_, err := tx.Exec(ctx, "UPDATE repositories SET expires_at = now() + interval '1 day' WHERE repo_id = CAST($1 AS uuid)", rid)
		return struct{}{}, err
	})
	if !listedNow() {
		t.Fatal("续期之后应当自动恢复展示")
	}
}

// TestVisibility_IdentificationAtApprovalOpensListingOnlyWhenKnown：批准接入那一刻的识别（D5）——
//   - 接入层答「公开」：批准那一刻起对外展示；
//   - 接入层答不出（连不上、限流）：批准本身不受影响——平台上是不是公开记成不知道、不对外展示，不记审计
//     （什么都没变），等下一次识别；下一次识别成公开时补上展示，识别成私有则不展示；
//   - 负责人关掉之后，哪怕中间有一次识别没答上来、之后又识别成公开，也不替他重新打开。
func TestVisibility_IdentificationAtApprovalOpensListingOnlyWhenKnown(t *testing.T) {
	e := newPGEnv(t)
	rid := e.pgConnect("alice", "org/approved")
	known := e.pgConnect("bob", "org/known")
	publicAnswer := &SourceDirectAnswer{Provider: "atomgit", Visibility: "public", Supported: true,
		Method: "archive", ArchiveURLPrefix: "https://atomgit.example.test/archive/"}

	// 答不出：不知道、不展示、没识别过；不记审计
	pgDo(e, func(ctx context.Context, tx pgx.Tx) (struct{}, error) {
		return struct{}{}, e.svc.NoteApproval(ctx, tx, rid, nil, "admin")
	})
	if platform, listing, identified := e.pgVisibility(rid); platform != nil || listing || identified {
		t.Fatalf("识别失败时应为 不知道 / 不展示 / 没识别过，实际 %v / %v / %v", platform, listing, identified)
	}
	if got := len(e.pgAudit(audit.RepoVisibilityUpdated)); got != 0 {
		t.Fatalf("识别失败时什么都没变，不该记审计，实际 %d 条", got)
	}
	// 答公开：批准那一刻起展示，记一条审计
	pgDo(e, func(ctx context.Context, tx pgx.Tx) (struct{}, error) {
		return struct{}{}, e.svc.NoteApproval(ctx, tx, known, publicAnswer, "admin")
	})
	if platform, listing, identified := e.pgVisibility(known); platform == nil || !*platform || !listing || !identified {
		t.Fatalf("接入层答公开时应为 公开 / 展示 / 已识别，实际 %v / %v / %v", platform, listing, identified)
	}
	pgWantRows(e, "批准时的审计", e.pgAudit(audit.RepoVisibilityUpdated, "public_listing", "previous_public_listing", "platform_public"),
		[][]any{{"admin", "true", "false", "true"}})

	// 批准时没答上来的仓库：之后第一次识别成公开，补上展示
	e.pgRefresh(rid, "public", viewer("alice"))
	if platform, listing, _ := e.pgVisibility(rid); platform == nil || !*platform || !listing {
		t.Fatalf("事后识别成公开应补上展示，实际 %v / %v", platform, listing)
	}
	// 负责人关掉之后：识别不出来、再识别成公开，都不替他打开
	pgtest.Check(t, pgMemberErr(e, viewer("alice"), func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.svc.SetPublicListing(ctx, tx, SetPublicListingInput{RepoID: rid, Public: false, Viewer: viewer("alice"), Actor: "alice"})
		return err
	}))
	e.pgRefresh(rid, "", viewer("alice"))
	e.pgRefresh(rid, "public", viewer("alice"))
	if platform, listing, _ := e.pgVisibility(rid); platform == nil || !*platform || listing {
		t.Fatalf("负责人关掉之后不该被重新打开，实际 %v / %v", platform, listing)
	}
	// 批准时没答上来、之后识别成私有：不展示
	late := e.pgConnect("carol", "org/late")
	pgDo(e, func(ctx context.Context, tx pgx.Tx) (struct{}, error) {
		return struct{}{}, e.svc.NoteApproval(ctx, tx, late, nil, "admin")
	})
	e.pgRefresh(late, "private", viewer("carol"))
	if platform, listing, _ := e.pgVisibility(late); platform == nil || *platform || listing {
		t.Fatalf("事后识别成私有不展示，实际 %v / %v", platform, listing)
	}
}

// ─────────────────────────────────────────────────────────────
// M6 负责人签发的登记票据、本仓库的工位与接入进度
// ─────────────────────────────────────────────────────────────

// TestRepoTicket_OwnerTicketIsSingleUseAndScopedToTheRepository：负责人为自己的仓库签发登记票据（D7）——
//   - 需要 admin 权限：负责人（申请人）可以，维护者、只读成员 403；没有可用的工位组 → 409 no_usable_worker_group；
//   - 指定的工位组必须是本仓库可用的（别的租户的组、没授权给这个仓库的组 → 422）；不指定就用第一个可用的（默认组在前）；
//   - 票据只能用一次、十分钟内有效；用它的工位落在指定的组里；用过之后再登记 → 401 ticket_exhausted；
//   - 记在已有的 ticket.created 审计里，载荷带仓库编号；
//   - 成员看到的工位清单不带主机名、租户、隔离级别；接入进度里的几项事实是对的。
func TestRepoTicket_OwnerTicketIsSingleUseAndScopedToTheRepository(t *testing.T) {
	e := newPGEnv(t)
	rid := e.pgConnect("alice", "org/ticket")
	e.memberAdd(rid, "maint", authz.RoleMaintainer, viewer("alice"))
	e.memberAdd(rid, "read", authz.RoleReader, viewer("alice"))
	issue := func(group any, who *string) (*RepoTicket, error) {
		return pgCall(e, func(ctx context.Context, tx pgx.Tx) (*RepoTicket, error) {
			return e.svc.CreateJoinTicket(ctx, tx, RepoJoinTicketInput{RepoID: rid, WorkerGroupID: group, Viewer: who, Actor: pgActor(who)})
		})
	}

	// 没有可用的工位组
	_, err := issue(nil, viewer("alice"))
	pgWantErr(e, err, 409, CodeNoUsableWorkerGroup)
	// 维护者、只读成员不能签
	_, err = issue(nil, viewer("maint"))
	pgWantRole(e, err, authz.PermAdmin, rid)
	_, err = issue(nil, viewer("read"))
	pgWantRole(e, err, authz.PermAdmin, rid)

	limited := e.pgGroup(e.tenant, "aa-limited", false)
	limitedID := pgText(pgVal(e, limited, "group_id"))
	e.db.ExecSQL("UPDATE worker_groups SET visibility = 'selected' WHERE group_id = CAST($1 AS uuid)", limitedID)
	base := e.pgGroup(e.tenant, "zz-base", true)
	baseID := pgText(pgVal(e, base, "group_id"))
	other := pgtest.NewID(t)
	e.db.ExecSQL("INSERT INTO tenants (tenant_id, name) VALUES (CAST($1 AS uuid), $2)", other, "other-tenant")
	foreign := e.pgGroup(other, "foreign", false)
	foreignID := pgText(pgVal(e, foreign, "group_id"))

	// 别的租户的组、没授权给这个仓库的组都不行
	_, err = issue(foreignID, viewer("alice"))
	pgWantErr(e, err, 422, domain.CodeValidation)
	_, err = issue(limitedID, viewer("alice"))
	pgWantErr(e, err, 422, domain.CodeValidation)
	_, err = issue("not-a-uuid", viewer("alice"))
	pgWantErr(e, err, 422, domain.CodeValidation)

	// 负责人签发：不指定组 → 默认组
	before := time.Now().UTC()
	ticket, issueErr := issue(nil, viewer("alice"))
	pgtest.Check(t, issueErr)
	after := time.Now().UTC()
	if ticket.Ticket.MaxUses != RepoTicketMaxUses || ticket.Ticket.TenantID != e.tenant ||
		ticket.WorkerGroupID != baseID || ticket.WorkerGroupName != "zz-base" || ticket.Ticket.WorkerGroupID == nil ||
		*ticket.Ticket.WorkerGroupID != baseID || ticket.Ticket.Hostname != nil {
		t.Fatalf("签出来的票据不对：%+v / 组 %s %s", ticket.Ticket, ticket.WorkerGroupID, ticket.WorkerGroupName)
	}
	ttl := ticket.Ticket.ExpiresAt.Sub(before)
	if ttl < RepoTicketTTL-20*time.Second || ticket.Ticket.ExpiresAt.After(after.Add(RepoTicketTTL+time.Second)) {
		t.Fatalf("票据应当在十分钟左右过期（签发前的时刻起算 %s），实际到期 %s", ttl, ticket.Ticket.ExpiresAt)
	}
	if ticket.Ticket.Secret == "" {
		t.Fatal("票据应当带密文")
	}
	pgWantRows(e, "ticket.created 审计", e.pgAudit(audit.TicketCreated, "repo_id"),
		[][]any{{"alice", rid}})

	// 用它登记：落在默认组里；再用一次就不行了
	register := func(secret, hostname string) (*registry.RegisteredWorker, error) {
		return pgCall(e, func(ctx context.Context, tx pgx.Tx) (*registry.RegisteredWorker, error) {
			return e.svc.Registry.RegisterWorker(ctx, tx, registry.RegisterInput{
				TicketSecret: secret, Hostname: hostname, OS: "linux", Capabilities: []any{"shell", "python"},
				MaxConcurrentTasks: 1, Version: "runner-protocol/1.0", IsolationLevel: "strong",
			})
		})
	}
	worker, workerErr := register(ticket.Ticket.Secret, "host-a")
	pgtest.Check(t, workerErr)
	if worker.TenantID != e.tenant {
		t.Fatalf("登记出来的工位应当在仓库所在的租户里：%s", worker.TenantID)
	}
	pgWantRows(e, "工位所在的组", e.pgRows(`SELECT g.name FROM workers w JOIN worker_groups g ON g.group_id = w.worker_group_id
		WHERE w.worker_id = CAST($1 AS uuid)`, worker.WorkerID), [][]any{{"zz-base"}})
	_, err = register(ticket.Ticket.Secret, "host-b")
	pgWantErr(e, err, 401, registry.CodeTicketExhausted)
	// 限定主机名的票据：别的主机名不能用
	pinned := e.memberTicket(rid, baseID, "host-pinned", viewer("alice"))
	_, err = register(pinned.Ticket.Secret, "host-other")
	pgWantErr(e, err, 403, registry.CodeTicketHostnameMismatch)
	// 登记不会写心跳时间：工位要报过一次心跳才算在线
	e.db.ExecSQL("UPDATE workers SET last_heartbeat_at = now() WHERE worker_id = CAST($1 AS uuid)", worker.WorkerID)

	// 成员看到的工位清单：脱敏
	for _, who := range []string{"alice", "maint", "read"} {
		workers := pgDo(e, func(ctx context.Context, tx pgx.Tx) ([]*py.OD, error) {
			return e.svc.ListWorkers(ctx, tx, rid, viewer(who))
		})
		if len(workers) != 1 {
			t.Fatalf("%s 应当看到一台工位，实际 %d 台", who, len(workers))
		}
		pgWantFields(e, "工位清单", workers[0], map[string]any{
			"worker_id": worker.WorkerID, "worker_group_id": baseID, "worker_group_name": "zz-base",
			"os": "linux", "version": "runner-protocol/1.0", "capabilities": []any{"shell", "python"}, "online": true,
		})
		for _, key := range []string{"hostname", "tenant_id", "isolation_level", "worker_token"} {
			pgHasNot(e, "工位清单", workers[0], key)
		}
	}
	err = pgMemberErr(e, viewer("stranger"), func(ctx context.Context, tx pgx.Tx) error {
		_, err := e.svc.ListWorkers(ctx, tx, rid, viewer("stranger"))
		return err
	})
	pgWantHidden(e, err, "repository not found: "+rid, rid)

	// 接入进度
	setup := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) { return e.svc.Setup(ctx, tx, rid, viewer("read")) })
	pgWantFields(e, "接入进度", setup, map[string]any{
		"repo_id": rid, "webhook_base_url": pgBaseURL, "has_webhook_key": false, "workflow_count": int64(0),
		"run_count": int64(0), "has_online_worker": true,
	})
	groups, _ := setup.Get("worker_groups")
	if items, ok := groups.([]any); !ok || len(items) != 1 {
		t.Fatalf("接入进度里应当列出 1 个可用的工位组：%s", py.Repr(groups))
	} else {
		pgWantFields(e, "可用的工位组", items[0].(*py.OD), map[string]any{"group_id": baseID, "name": "zz-base", "is_default": true})
	}
	e.pgKey(rid, "webhook", viewer("alice"))
	setup = pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.Setup(ctx, tx, rid, viewer("alice"))
	})
	pgWantFields(e, "生成密钥之后的接入进度", setup, map[string]any{"has_webhook_key": true})
}
