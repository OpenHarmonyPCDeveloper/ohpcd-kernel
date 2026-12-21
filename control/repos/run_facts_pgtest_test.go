package repos

// 构建情况的读取入口（run_facts.go）：内核不读构建的表，经功能包登记的入口来问。这里用一个假的入口核对内核这一侧——
// 没有登记时怎么回答、问了哪些仓库、答案怎么放进公开仓库目录与接入进度、一次构建属不属于对外展示的仓库。
// 真的入口（读 CI 的表）的用例在 runs 包。

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// fakeRunFacts：假的读取入口。byRepo 是各仓库的构建情况，repoOfRun 是各次构建属于哪个仓库；asked 记下 OfRepos
// 每次被问到的仓库个数；fail 不为空时 OfRepos 交回这个错误。
type fakeRunFacts struct {
	byRepo    map[control.UUID]RepoRunFacts
	repoOfRun map[control.UUID]control.UUID
	asked     []int
	fail      error
}

func (f *fakeRunFacts) OfRepos(ctx context.Context, tx pgx.Tx, repoIDs []control.UUID) (map[control.UUID]RepoRunFacts, error) {
	f.asked = append(f.asked, len(repoIDs))
	if f.fail != nil {
		return nil, f.fail
	}
	out := make(map[control.UUID]RepoRunFacts, len(repoIDs))
	for _, id := range repoIDs {
		if facts, ok := f.byRepo[id]; ok {
			out[id] = facts
		}
	}
	return out, nil
}

func (f *fakeRunFacts) RepoOfRun(ctx context.Context, tx pgx.Tx, runID control.UUID) (control.UUID, error) {
	repoID, ok := f.repoOfRun[runID]
	if !ok {
		return control.UUID{}, pgx.ErrNoRows
	}
	return repoID, nil
}

// factPage：公开仓库目录的一页。
type factPage struct {
	items []*PublicRepo
	total int64
}

// TestRunFacts_ReaderIsRegistered：构建情况的读取入口——
//   - 没有功能包登记时：接入进度里的工作流个数与构建次数是零，任何一次构建对匿名访客都不存在；
//   - 登记要带功能包的名字与入口；只能有一份，别的功能包不能再登记；同一个功能包再登记时换成新的；
//   - 登记之后：公开仓库目录按这一页的仓库一次问完，答案放进每一项；接入进度里的两个个数取自入口；
//     一次构建在对外展示的仓库里才可见，别的（不在对外展示的仓库里、不存在、编号写法不对）都是 404，文案相同；
//   - 入口出错时错误原样交回。
func TestRunFacts_ReaderIsRegistered(t *testing.T) {
	e := newPGEnv(t)
	rid := e.pgConnect("alice", "org/listed")
	// 第一次识别成公开：公开的仓库默认对外展示
	e.pgRefresh(rid, "public", nil)
	hiddenID := e.pgRegister("org/hidden").RepoID
	repoID := mustUUID(e, rid)
	svc := e.svc

	// requireRun：以当前的服务判断一次构建对匿名访客可见不可见，只交回错误。
	requireRun := func(runID string) error {
		_, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (struct{}, error) {
			return struct{}{}, svc.RequirePublicRun(ctx, tx, runID)
		})
		return err
	}
	// setup：以 alice 的身份读接入进度。
	setup := func() (*py.OD, error) {
		return pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
			return svc.Setup(ctx, tx, rid, viewer("alice"))
		})
	}
	// list：公开仓库目录的第一页。
	list := func() (factPage, error) {
		return pgCall(e, func(ctx context.Context, tx pgx.Tx) (factPage, error) {
			items, total, err := svc.ListPublicRepos(ctx, tx, 10, 0)
			return factPage{items: items, total: total}, err
		})
	}

	// ── 没有登记 ──
	if got := svc.RunFactsOwner(); got != "" {
		t.Fatalf("没有功能包登记时登记者应为空，实际 %q", got)
	}
	got, err := setup()
	pgOK(e, got, err)
	pgWantFields(e, "没有登记时的接入进度", got, map[string]any{"workflow_count": int64(0), "run_count": int64(0)})
	missing := pgtest.NewID(t)
	pgWantErr(e, requireRun(missing), 404, domain.CodeNotFound)

	// ── 登记的规矩 ──
	fake := &fakeRunFacts{byRepo: map[control.UUID]RepoRunFacts{}, repoOfRun: map[control.UUID]control.UUID{}}
	if err := svc.SetRunFacts("", fake); err == nil {
		t.Fatal("登记时没有给功能包的名字，应当报错")
	}
	if err := svc.SetRunFacts("ci", nil); err == nil {
		t.Fatal("登记时没有给入口，应当报错")
	}
	pgtest.Check(t, svc.SetRunFacts("ci", fake))
	if err := svc.SetRunFacts("ai", fake); err == nil {
		t.Fatal("构建情况的读取入口只能有一份，别的功能包登记应当报错")
	}
	if got := svc.RunFactsOwner(); got != "ci" {
		t.Fatalf("登记者应为 ci，实际 %q", got)
	}

	// ── 登记之后 ──
	status, conclusion := "completed", "success"
	createdAt := time.Date(2026, 12, 20, 1, 2, 3, 0, time.UTC)
	fake.byRepo[repoID] = RepoRunFacts{
		WorkflowCount: 2, RunCount: 3, LastRunStatus: &status, LastRunConclusion: &conclusion, LastRunCreatedAt: &createdAt,
	}
	// 一次在对外展示的仓库里的构建、一次在别的仓库里的构建、一次谁也不知道的构建
	listedRun, hiddenRun := pgtest.NewID(t), pgtest.NewID(t)
	fake.repoOfRun[mustUUID(e, listedRun)], fake.repoOfRun[mustUUID(e, hiddenRun)] = repoID, mustUUID(e, hiddenID)

	page, err := list()
	pgOK(e, page, err)
	// 目录里只有对外展示的那一个；没有登记构建情况的仓库（org/hidden）不在这一页里，也没有被问到
	if page.total != 1 || len(page.items) != 1 || page.items[0].RepoID != rid {
		t.Fatalf("公开仓库目录应当只有 org/listed：%+v / %d", page.items, page.total)
	}
	one := page.items[0]
	if one.RunCount != 3 || one.LastRunStatus == nil || *one.LastRunStatus != "completed" ||
		one.LastRunConclusion == nil || *one.LastRunConclusion != "success" ||
		one.LastRunCreatedAt == nil || !one.LastRunCreatedAt.Equal(createdAt) {
		t.Fatalf("目录里构建的那几项应取自登记的入口：%+v", one)
	}
	if len(fake.asked) != 1 || fake.asked[0] != 1 {
		t.Fatalf("目录应当按这一页的仓库问一次（1 个仓库），实际 %v", fake.asked)
	}
	got, err = setup()
	pgOK(e, got, err)
	pgWantFields(e, "登记之后的接入进度", got, map[string]any{"workflow_count": int64(2), "run_count": int64(3)})
	// 可见范围：构建属于哪个仓库由入口回答，仓库对外展示才可见
	pgtest.Check(t, requireRun(listedRun))
	pgWantErr(e, requireRun(hiddenRun), 404, domain.CodeNotFound)
	pgWantErr(e, requireRun(missing), 404, domain.CodeNotFound)
	pgWantErr(e, requireRun("not-a-uuid"), 404, domain.CodeNotFound)

	// ── 同一个功能包再登记一次：换成新的入口 ──
	fresh := &fakeRunFacts{byRepo: map[control.UUID]RepoRunFacts{}, repoOfRun: map[control.UUID]control.UUID{}}
	pgtest.Check(t, svc.SetRunFacts("ci", fresh))
	// 新的入口里这次构建不存在
	pgWantErr(e, requireRun(listedRun), 404, domain.CodeNotFound)

	// ── 入口出错 ──
	boom := errors.New("读取入口出了错")
	fresh.fail = boom
	if _, err := setup(); !errors.Is(err, boom) {
		t.Fatalf("入口出错时接入进度应当交回这个错误，实际 %v", err)
	}
	if _, err := list(); !errors.Is(err, boom) {
		t.Fatalf("入口出错时公开仓库目录应当交回这个错误，实际 %v", err)
	}
}
