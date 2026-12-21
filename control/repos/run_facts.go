// 仓库这一块要用、数据却在功能包的表里的那几项事实：一个仓库有过多少次构建、多少个工作流、最近一次构建怎么样，
// 一次构建属于哪个仓库（设计文档 docs/server-split.md 第 6.8 节）。
//
// 内核的表里没有构建：构建的记录由 CI 功能包带来，内核不读它的表。功能包登记一个读取的入口（Service.SetRunFacts），
// 内核的公开仓库目录、匿名只读的构建页面的可见范围、仓库的接入进度都从这里取。没有功能包登记时，构建的个数是零，
// 任何一次构建都当作不存在：只装内核时这几处接口照常工作，只是没有构建可列。
//
// 入口的两个方法都拿着调用方的事务（tx）：读到的构建情况与调用方在同一个事务里读到的仓库是同一时刻的。

package repos

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// RepoRunFacts：一个仓库的构建情况。
type RepoRunFacts struct {
	WorkflowCount     int64      // 工作流个数（按工作流路径去重）
	RunCount          int64      // 构建次数
	LastRunStatus     *string    // 最近一次构建的状态；nil = 还没有构建
	LastRunConclusion *string    // 最近一次构建的结论；nil = 还没有构建，或最近一次还没结束
	LastRunCreatedAt  *time.Time // 最近一次构建的创建时间；nil = 还没有构建
}

// RunFacts：构建情况的读取入口，由功能包登记（Service.SetRunFacts）。
type RunFacts interface {
	// OfRepos：一批仓库的构建情况，按仓库编号；一次构建都没有的仓库不在返回的表里。列表为空时不查库。
	OfRepos(ctx context.Context, tx pgx.Tx, repoIDs []control.UUID) (map[control.UUID]RepoRunFacts, error)
	// RepoOfRun：一次构建属于哪个仓库；构建不存在时返回 pgx.ErrNoRows。
	RepoOfRun(ctx context.Context, tx pgx.Tx, runID control.UUID) (control.UUID, error)
}

// SetRunFacts：登记构建情况的读取入口。装配时由功能包的登记调用（app.register）；构建的记录只有一处，
// 已经有别的功能包登记过时返回错误。同一个功能包再登记一次时换成新的入口。
func (s *Service) SetRunFacts(owner string, facts RunFacts) error {
	if owner == "" {
		return errors.New("repos: 登记构建情况的读取入口时没有给功能包的名字")
	}
	if facts == nil {
		return fmt.Errorf("repos: 功能包 %s 登记构建情况的读取入口时没有给入口", owner)
	}
	if s.runFactsBy != "" && s.runFactsBy != owner {
		return fmt.Errorf("repos: 构建情况的读取入口已经由功能包 %s 登记，功能包 %s 不能再登记", s.runFactsBy, owner)
	}
	s.runFactsBy, s.runFacts = owner, facts
	return nil
}

// RunFactsOwner：登记了构建情况的读取入口的功能包；没有功能包登记时返回空串。
func (s *Service) RunFactsOwner() string {
	if s == nil {
		return ""
	}
	return s.runFactsBy
}

// runFactsReader：登记了的读取入口；没有登记时为 nil。
func (s *Service) runFactsReader() RunFacts {
	if s == nil {
		return nil
	}
	return s.runFacts
}

// runFactsOf：一个仓库的构建情况。没有功能包登记、或这个仓库一次构建都没有时各项是零值。
func (s *Service) runFactsOf(ctx context.Context, tx pgx.Tx, repoID control.UUID) (RepoRunFacts, error) {
	reader := s.runFactsReader()
	if reader == nil {
		return RepoRunFacts{}, nil
	}
	byRepo, err := reader.OfRepos(ctx, tx, []control.UUID{repoID})
	if err != nil {
		return RepoRunFacts{}, err
	}
	return byRepo[repoID], nil
}

// runNotFound：一次构建对匿名访客不存在——不在对外展示的仓库里，或者根本没有这次构建。文案与登录用户看不到时
// 一字不差；写法不对的编号也按不存在回答，匿名访客的请求不透露任何校验细节。
func runNotFound(runID string) error {
	return domain.NotFound("run not found: " + runID)
}

// RequirePublicRun：一次构建是不是在对外展示的仓库里（匿名只读接口用）。不是、或构建不存在 → 404。
// 构建属于哪个仓库由登记的读取入口回答（RunFacts.RepoOfRun）；没有功能包登记时任何一次构建都当作不存在。
func (s *Service) RequirePublicRun(ctx context.Context, tx pgx.Tx, runID string) error {
	rid, err := control.ParseUUID(runID)
	if err != nil {
		return runNotFound(runID)
	}
	reader := s.runFactsReader()
	if reader == nil {
		return runNotFound(runID)
	}
	repoID, err := reader.RepoOfRun(ctx, tx, rid)
	if errors.Is(err, pgx.ErrNoRows) {
		return runNotFound(runID)
	}
	if err != nil {
		return err
	}
	ok, err := PubliclyVisible(ctx, tx, repoID)
	if err != nil {
		return err
	}
	if !ok {
		return runNotFound(runID)
	}
	return nil
}
