// 仓库在托管平台上的公开 / 私有，与要不要对外展示（ADR-008 的 D5、D6）。
//
// 仓库行上记三样：platform_public（平台上公开 TRUE / 私有 FALSE / 空 = 还没识别出来）、public_listing（要不要
// 对外展示，缺省 FALSE）、visibility_checked_at（上次识别的时间，与源码直连的识别共用）。
//
// 对外展示 = 平台上是公开 且 没有被关掉，并且仓库没有被停用、没有到期（PubliclyListed 的 SQL 条件）。所以：
//   - 识别结果是公开：公开的仓库默认对外展示——批准接入那一刻打开（NoteApproval）；之后负责人关掉了，再识别也
//     不替他打开。唯一的例外是「从没识别过」变成公开（批准时接入层没答上来、事后才第一次识别出来）：那一次补上；
//   - 识别结果是私有：对外展示随之关闭——展示的范围不能超过平台上的范围。负责人想重新打开，平台上得先是公开的
//     （否则 409 repository_not_public）；
//   - 识别不出来（接入层连不上、平台限流）：只把「平台上是不是公开」记成不知道，负责人「对外展示」的设置原样保留。
//     对外展示的条件里要求平台上是公开的，所以这段时间它自然不在公开目录里；下一次识别成公开就自动恢复展示，
//     不需要负责人再手动打开——一次网络故障不该把他的设置改掉；
//   - 负责人可以随时关掉，平台管理员两个方向都能设。
//
// 识别的三个来源写的是同一条记录（RecordSourceDirect）：批准接入时（接口层问接入层，见 api 包的
// decideAccessRequest）、负责人或平台管理员手动重新识别（RefreshVisibility）、后台刷新循环（SourceRefresh）。
// 后两个都是「问一次接入层、把整个答案记下来」——答案里既有源码直连要的几列，也有公开 / 私有，
// 一次写全，不留「两处记着同一个事实、却对不上」的窗口。

package repos

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/authz"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

var (
	visibilityOf = control.MustCompile(`
    SELECT platform_public, public_listing, visibility_checked_at
    FROM repositories WHERE repo_id = CAST(:repo_id AS uuid)`)

	// 设置要不要对外展示。能不能设成展示由调用方先判（平台上得是公开的）。
	setPublicListing = control.MustCompile(`
    UPDATE repositories SET public_listing = :public_listing
    WHERE repo_id = CAST(:repo_id AS uuid)`)

	// 记下识别结果。平台上明确是私有的，对外展示随之关闭；公开、或识别不出来（空）时对外展示保持原样——
	// 识别不出来的一段时间里对外展示的条件不成立（要求平台上是公开的），所以照旧不对外展示，设置留着以后恢复。
	setPlatformPublic = control.MustCompile(`
    UPDATE repositories
    SET platform_public = CAST(:platform_public AS boolean),
        public_listing = CASE WHEN CAST(:platform_public AS boolean) IS FALSE THEN FALSE ELSE public_listing END
    WHERE repo_id = CAST(:repo_id AS uuid)`)

	// 改之前锁住仓库行、读出现在的两个值：记审计要「之前是什么」，并发的两次改动在这里串行。
	// 上次识别的时间也带出来，改完之后的应答里才有它。
	lockListing = control.MustCompile(`
    SELECT platform_public, public_listing, visibility_checked_at FROM repositories
    WHERE repo_id = CAST(:repo_id AS uuid) FOR UPDATE`)
)

// VisibilityFacts：一个仓库「在平台上是不是公开的、要不要对外展示」。
type VisibilityFacts struct {
	RepoID         string
	PlatformPublic *bool // nil = 还没识别出来
	PublicListing  bool
	CheckedAt      *time.Time // nil = 还没识别过
}

// boolValue：*bool 的值形式：nil → nil（JSON 的 null），否则 true / false。
func boolValue(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}

// Dict：对外表示——{repo_id, platform_public, public_listing, visibility_checked_at}。
func (v *VisibilityFacts) Dict() *py.OD {
	return py.NewOD(
		"repo_id", v.RepoID,
		"platform_public", boolValue(v.PlatformPublic),
		"public_listing", v.PublicListing,
		"visibility_checked_at", iso(v.CheckedAt),
	)
}

// samePlatformPublic：两次识别的结果是不是同一个（都识别不出来，或都是同一个值）。
func samePlatformPublic(a, b *bool) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	return a == nil || *a == *b
}

// Visibility：读一个仓库的对外展示设置 → {repo_id, platform_public, public_listing, visibility_checked_at}。
// 仓库要可见（read）。
func (s *Service) Visibility(ctx context.Context, tx pgx.Tx, repoID string, viewer *string) (*py.OD, error) {
	repo, err := s.repoFor(ctx, tx, repoID, viewer, false, authz.PermRead)
	if err != nil {
		return nil, err
	}
	values, err := visibilityOf.Args(map[string]any{"repo_id": repo.RepoID})
	if err != nil {
		return nil, err
	}
	var (
		facts   VisibilityFacts
		public  pgtype.Bool
		checked pgtype.Timestamptz
	)
	err = tx.QueryRow(ctx, visibilityOf.SQL, values...).Scan(&public, &facts.PublicListing, &checked)
	if err != nil {
		return nil, err
	}
	facts.RepoID = repo.RepoID.String()
	if public.Valid {
		v := public.Bool
		facts.PlatformPublic = &v
	}
	if checked.Valid {
		t := checked.Time
		facts.CheckedAt = &t
	}
	return facts.Dict(), nil
}

// SetPublicListingInput：set_public_listing 的关键字参数。
type SetPublicListingInput struct {
	RepoID string
	Public bool
	Viewer *string
	Actor  string
}

// SetPublicListing：设置要不要对外展示（需要 admin 权限：负责人或平台管理员）。设成展示的前提是平台上是公开的
// （识别不出来也不行）→ 409 repository_not_public。没有变化时不写库、不记审计。应答同 Visibility。
func (s *Service) SetPublicListing(ctx context.Context, tx pgx.Tx, in SetPublicListingInput) (*py.OD, error) {
	if _, err := s.repoFor(ctx, tx, in.RepoID, in.Viewer, true, authz.PermAdmin); err != nil {
		return nil, err
	}
	rid, err := uuidArg(in.RepoID, "repo_id")
	if err != nil {
		return nil, err
	}
	before, err := lockVisibility(ctx, tx, rid)
	if err != nil {
		return nil, err
	}
	if in.Public && (before.PlatformPublic == nil || !*before.PlatformPublic) {
		return nil, domain.Conflict("仓库在托管平台上不是公开的，不能对外展示").WithCode(CodeRepoNotPublic)
	}
	after := *before
	after.PublicListing = in.Public
	if err := writeVisibility(ctx, tx, rid, before, &after, in.Actor); err != nil {
		return nil, err
	}
	return after.Dict(), nil
}

// VisibilityTarget：手动重新识别之前先验权限（admin：负责人或平台管理员），带回接入层要的仓库名与平台。
// 只读不锁：问接入层是出站调用、在事务之外做（见 api 包），锁留不住；记答案的 RefreshVisibility 在自己的事务里再锁。
func (s *Service) VisibilityTarget(ctx context.Context, tx pgx.Tx, repoID string, viewer *string) (provider, fullName string, err error) {
	repo, err := s.repoFor(ctx, tx, repoID, viewer, false, authz.PermAdmin)
	if err != nil {
		return "", "", err
	}
	return repo.Provider, repo.FullName, nil
}

// RefreshVisibilityInput：refresh_visibility 的关键字参数。Answer 是刚向接入层问到的答案。
type RefreshVisibilityInput struct {
	RepoID string
	Viewer *string
	Actor  string
	Answer *SourceDirectAnswer
}

// RefreshVisibility：重新识别之后，把答案记到仓库行上（需要 admin 权限：负责人或平台管理员）。识别这一步
// 是出站调用，由接口层在事务之外做（见 api 包）；这里只负责把问到的答案记下来。应答同 Visibility。
func (s *Service) RefreshVisibility(ctx context.Context, tx pgx.Tx, in RefreshVisibilityInput) (*py.OD, error) {
	repo, err := s.repoFor(ctx, tx, in.RepoID, in.Viewer, true, authz.PermAdmin)
	if err != nil {
		return nil, err
	}
	facts, err := RecordSourceDirect(ctx, tx, repo.RepoID, in.Answer, s.clock(), in.Actor)
	if err != nil {
		return nil, err
	}
	return facts.Dict(), nil
}

// RecordSourceDirect：把向接入层问到的一个仓库的答案记到仓库行上，并记下识别的时间。它不判权限：
// 手动重新识别的入口先过 repoFor（负责人或平台管理员，仓库行锁着），刷新循环是后台自己跑的。
//
// 写两段：源码直连的几列（能不能直连取源码）与 ADR-008 的几项（平台上的公开 / 私有、要不要对外展示）。
// 对外展示或识别结果有变化时记一条 repo_visibility_updated（actor：手动重新识别 / 批准接入时是操作的人，
// 刷新循环是 system）。返回记下之后的事实。
func RecordSourceDirect(ctx context.Context, tx pgx.Tx, repoID control.UUID, answer *SourceDirectAnswer,
	at time.Time, actor string) (*VisibilityFacts, error) {
	return recordSourceDirect(ctx, tx, repoID, answer, at, actor, false)
}

// NoteApproval：批准接入时把接口层在事务之外问到的识别结果记下来（ADR-008 D5）。平台上是公开的仓库，批准接入的
// 那一刻起对外展示（openIfPublic）；识别不到（answer 为 nil：接入层连不上、平台限流或故障）时只把「平台上是不是
// 公开」记成不知道——对外展示的条件不成立，所以不对外展示，负责人「对外展示」的设置不动（新批准的仓库本来就是关着的）
// ——源码直连那几列是上一次问到的，也不动，等刷新循环再问。批准本身不受识别结果影响：调用方只在批准成功之后调它。
func (s *Service) NoteApproval(ctx context.Context, tx pgx.Tx, repoID string, answer *SourceDirectAnswer, actor string) error {
	rid, err := uuidArg(repoID, "repo_id")
	if err != nil {
		return err
	}
	if answer != nil {
		_, err := recordSourceDirect(ctx, tx, rid, answer, s.clock(), actor, true)
		return err
	}
	before, err := lockVisibility(ctx, tx, rid)
	if err != nil {
		return err
	}
	after := *before
	after.PlatformPublic = nil
	return writeVisibility(ctx, tx, rid, before, &after, actor)
}

func recordSourceDirect(ctx context.Context, tx pgx.Tx, repoID control.UUID, answer *SourceDirectAnswer,
	at time.Time, actor string, openIfPublic bool) (*VisibilityFacts, error) {
	// 先锁住、读出「之前是什么」，再写：判断「这个仓库从没识别过」要在写识别时间之前看
	before, err := lockVisibility(ctx, tx, repoID)
	if err != nil {
		return nil, err
	}
	err = run(ctx, tx, sourceRefreshSave, map[string]any{
		"repo_id":        repoID,
		"visibility":     pgtype.Text{String: answer.Visibility, Valid: answer.Visibility != ""},
		"checked_at":     at,
		"supported":      answer.Supported,
		"method":         answer.Method,
		"archive_prefix": answer.ArchiveURLPrefix,
		"git_url":        answer.GitURL,
	})
	if err != nil {
		return nil, err
	}
	after := *before
	after.CheckedAt = &at
	// 识别不出来（空串）= 不知道平台上是不是公开：记为空，对外展示的设置不动（这段时间对外展示的条件不成立，
	// 照旧不对外展示；下一次识别成公开就自动恢复）。明确是私有的，对外展示随之关闭——展示的范围不能超过平台上的范围
	after.PlatformPublic = nil
	if answer.Visibility != "" {
		public := answer.Visibility == "public"
		after.PlatformPublic = &public
	}
	if after.PlatformPublic != nil && !*after.PlatformPublic {
		after.PublicListing = false
	}
	// 公开的仓库默认对外展示：批准接入那一刻（openIfPublic）一定打开；此外只在「从没识别过」变成公开时打开
	// （批准时接入层没答上来的，靠这个补上）。之后负责人关掉的就是关掉的：再识别成公开不替他打开——
	// 关掉的标记一直在仓库行上，识别结果在公开与不知道之间来回变化时它不变。
	if after.PlatformPublic != nil && *after.PlatformPublic && (openIfPublic || neverIdentified(before)) {
		after.PublicListing = true
	}
	if err := writeVisibility(ctx, tx, repoID, before, &after, actor); err != nil {
		return nil, err
	}
	return &after, nil
}

// neverIdentified：这个仓库还从来没有识别过——平台上是不是公开不知道，也没问过（没有识别时间）。批准接入时
// 接入层没答上来的仓库就是这一种：之后第一次识别成公开，对外展示补上。
func neverIdentified(facts *VisibilityFacts) bool {
	return facts.PlatformPublic == nil && facts.CheckedAt == nil
}

// lockVisibility：锁住仓库行并读出现在的「平台上是不是公开、要不要对外展示、上次识别的时间」。
func lockVisibility(ctx context.Context, tx pgx.Tx, repoID control.UUID) (*VisibilityFacts, error) {
	values, err := lockListing.Args(map[string]any{"repo_id": repoID})
	if err != nil {
		return nil, err
	}
	var (
		public  pgtype.Bool
		listing bool
		checked pgtype.Timestamptz
	)
	if err := tx.QueryRow(ctx, lockListing.SQL, values...).Scan(&public, &listing, &checked); err != nil {
		return nil, err
	}
	facts := &VisibilityFacts{RepoID: repoID.String(), PublicListing: listing}
	if public.Valid {
		v := public.Bool
		facts.PlatformPublic = &v
	}
	if checked.Valid {
		t := checked.Time
		facts.CheckedAt = &t
	}
	return facts, nil
}

// writeVisibility：把 after 写进仓库行；与 before 完全相同时什么都不做。有变化时记审计。
// after.PlatformPublic 与 before 相同时只改 public_listing（刷新循环每 24 小时问一次，多数时候识别结果没变）。
func writeVisibility(ctx context.Context, tx pgx.Tx, repoID control.UUID, before, after *VisibilityFacts,
	actor string) error {
	platformChanged := !samePlatformPublic(before.PlatformPublic, after.PlatformPublic)
	if !platformChanged && before.PublicListing == after.PublicListing {
		return nil
	}
	var stmt *control.Stmt
	args := map[string]any{"repo_id": repoID}
	if platformChanged {
		stmt = setPlatformPublic
		args["platform_public"] = boolValue(after.PlatformPublic)
	} else {
		stmt = setPublicListing
		args["public_listing"] = after.PublicListing
	}
	if err := run(ctx, tx, stmt, args); err != nil {
		return err
	}
	// 识别结果变了、对外展示同时要打开的（从没识别过 → 公开）：上面那条只在平台明确是私有时才动对外展示，
	// 这里要的「打开」得再写一次
	if platformChanged && after.PublicListing && !before.PublicListing {
		if err := run(ctx, tx, setPublicListing, map[string]any{"repo_id": repoID, "public_listing": true}); err != nil {
			return err
		}
	}
	_, err := audit.RecordSystem(ctx, tx, audit.Entry{
		Type: audit.RepoVisibilityUpdated, Actor: actor,
		Payload: py.NewOD(
			"repo_id", after.RepoID,
			"public_listing", after.PublicListing, "previous_public_listing", before.PublicListing,
			"platform_public", boolValue(after.PlatformPublic),
			"previous_platform_public", boolValue(before.PlatformPublic),
		),
	})
	return err
}

// PubliclyVisible：匿名访客能不能看这个仓库——它此刻是不是对外展示（不要求登录）。仓库不存在也是 false：调用方
// 回「不对外展示」的 404，与不存在时一字不差。
func PubliclyVisible(ctx context.Context, tx pgx.Tx, repoID control.UUID) (bool, error) {
	values, err := publicRepoVisible.Args(map[string]any{"repo_id": repoID})
	if err != nil {
		return false, err
	}
	var ok bool
	err = tx.QueryRow(ctx, publicRepoVisible.SQL, values...).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return ok, nil
}

var publicRepoVisible = control.MustCompile(
	"SELECT " + PubliclyListed("") + " FROM repositories WHERE repo_id = CAST(:repo_id AS uuid)")

// ─────────────────────────────────────────────────────────────
// 公开仓库目录（匿名只读，ADR-008 D6）
// ─────────────────────────────────────────────────────────────

var (
	// 对外展示的仓库一页，按仓库名升序。最近一次构建的状态、结论、时间与构建次数不在这一条里：它们由功能包登记的
	// 读取入口给出（Service.ListPublicRepos），内核的表里没有构建。
	publicRepoPage = control.MustCompile(`
    SELECT r.repo_id, r.provider, r.full_name
    FROM repositories r
    WHERE ` + PubliclyListed("r") + `
    ORDER BY r.full_name, r.repo_id LIMIT :limit OFFSET :offset`)

	publicRepoTotal = control.MustCompile(
		"SELECT count(*) FROM repositories r WHERE " + PubliclyListed("r"))
)

// PublicRepo：公开仓库目录的一项。
type PublicRepo struct {
	RepoID            string
	Provider          string
	FullName          string
	LastRunStatus     *string // nil = 这个仓库还没有构建
	LastRunConclusion *string // nil = 还没有构建，或最近一次还没结束
	LastRunCreatedAt  *time.Time
	RunCount          int64
}

// Dict：{repo_id, provider, full_name, last_run_status, last_run_conclusion, last_run_created_at, run_count}。
func (p *PublicRepo) Dict() *py.OD {
	return py.NewOD(
		"repo_id", p.RepoID,
		"provider", p.Provider,
		"full_name", p.FullName,
		"last_run_status", textValue(p.LastRunStatus),
		"last_run_conclusion", textValue(p.LastRunConclusion),
		"last_run_created_at", iso(p.LastRunCreatedAt),
		"run_count", p.RunCount,
	)
}

// ListPublicRepos：对外展示的仓库目录（按仓库名升序），连同总数。不要求登录：调用方不必、也不能带身份。
// 每一项的构建情况（最近一次构建的状态、结论、时间、构建次数）由登记的读取入口给出，按这一页的仓库一次问完；
// 没有功能包登记时这些项都是零值——目录照常列出，只是每个仓库都显示还没有构建。
func (s *Service) ListPublicRepos(ctx context.Context, tx pgx.Tx, limit, offset int) ([]*PublicRepo, int64, error) {
	values, err := publicRepoPage.Args(map[string]any{"limit": limit, "offset": offset})
	if err != nil {
		return nil, 0, err
	}
	rows, err := tx.Query(ctx, publicRepoPage.SQL, values...)
	if err != nil {
		return nil, 0, err
	}
	out := []*PublicRepo{}
	ids := []control.UUID(nil)
	for rows.Next() {
		var (
			one    PublicRepo
			repoID control.UUID
		)
		if err := rows.Scan(&repoID, &one.Provider, &one.FullName); err != nil {
			rows.Close()
			return nil, 0, err
		}
		one.RepoID = repoID.String()
		out, ids = append(out, &one), append(ids, repoID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, 0, err
	}
	rows.Close()
	total, err := queryCount(ctx, tx, publicRepoTotal, nil)
	if err != nil {
		return nil, 0, err
	}
	if reader := s.runFactsReader(); reader != nil && len(ids) > 0 {
		byRepo, err := reader.OfRepos(ctx, tx, ids)
		if err != nil {
			return nil, 0, err
		}
		for i, id := range ids {
			if facts, ok := byRepo[id]; ok {
				out[i].LastRunStatus, out[i].LastRunConclusion = facts.LastRunStatus, facts.LastRunConclusion
				out[i].LastRunCreatedAt, out[i].RunCount = facts.LastRunCreatedAt, facts.RunCount
			}
		}
	}
	return out, total, nil
}
