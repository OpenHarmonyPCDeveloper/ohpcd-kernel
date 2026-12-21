package credential

// 仓库密钥、环境密钥的签发与任务范围（设计文档 docs/server-split.md 第 6.5 节）。
//
// 这两种密钥只经工作流里的 `secrets.<名字>` 使用，只发给「构建编排为某个作业排出的任务」。一个任务是不是这样的任务，
// 要看功能包自己的表，内核不知道。所以内核只定下判定的接口（ScopedSecretJudge），由功能包登记；没有功能包登记时，
// 内核一律不签发这两类密钥：记一条 credential.missing（原因 ScopedSecretNoJudge），与签不出时相同。
//
// 标签的写法由内核核对（domain.ParseRepoSecretLabel、ParseEnvSecretLabel）：以 repo: / env: 开头却不是这个写法、或里面的
// 编号不是 UUID 的标签，同样一个字都不给。别的任务即使在 credentials_scope 里写了这种标签（提交任务的接口收得到），
// 签发时也当它不存在（见 IssueForClaim）。

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// 密钥类别的两个取值：仓库密钥（标签 repo:<仓库 id>:<名字>）、环境密钥（标签 env:<环境 id>:<名字>）。
const (
	ScopedSecretRepo = "repo"
	ScopedSecretEnv  = "env"
)

// ScopedSecretNoJudge：没有功能包登记判定时的原因。
const ScopedSecretNoJudge = "没有登记任务范围的判定"

// ScopedSecretTask：判定要看的情况——被认领的任务。Repo 是任务所在的仓库，任务没有仓库时 Valid 为假；Type 是任务的类型
// （载荷的 type），没有时为 nil。
type ScopedSecretTask struct {
	ID   control.UUID
	Repo control.UUID
	Type *string
}

// ScopedSecretJudge：仓库密钥、环境密钥该不该发给一个任务的判定，由功能包登记（SetScopedSecretJudge）。kind 是密钥的类别
// （ScopedSecretRepo、ScopedSecretEnv），id 是标签里的仓库 / 环境编号（规范的 UUID 串），name 是密钥的名字。不该发时返回
// 原因（写进 credential.missing 的 reason），该发返回空串。与签发同一件事务（tx）；返回错误时这一次签发按失败处理。
type ScopedSecretJudge func(ctx context.Context, tx pgx.Tx, task ScopedSecretTask, kind, id, name string) (reason string, err error)

// SetScopedSecretJudge：登记任务范围的判定。装配时由功能包的登记调用（app.register）；这两类密钥的判定只能有一份，
// 已经有别的功能包登记过时返回错误。同一个功能包再登记一次时换成新的判定。
func (s *Service) SetScopedSecretJudge(owner string, judge ScopedSecretJudge) error {
	if owner == "" {
		return errors.New("credential: 登记任务范围的判定时没有给功能包的名字")
	}
	if judge == nil {
		return fmt.Errorf("credential: 功能包 %s 登记任务范围的判定时没有给判定的函数", owner)
	}
	if s.scopedSecretJudgeBy != "" && s.scopedSecretJudgeBy != owner {
		return fmt.Errorf("credential: 任务范围的判定已经由功能包 %s 登记，功能包 %s 不能再登记", s.scopedSecretJudgeBy, owner)
	}
	s.scopedSecretJudgeBy, s.scopedSecretJudge = owner, judge
	return nil
}

// ScopedSecretJudgeOwner：登记了任务范围的判定的功能包；没有功能包登记时返回空串。
func (s *Service) ScopedSecretJudgeOwner() string {
	if s == nil {
		return ""
	}
	return s.scopedSecretJudgeBy
}

// scopedSecretProblem：仓库密钥 / 环境密钥的标签不该发给这个任务时返回原因，该发返回空串；不归这道闸管的普通标签返回空串。
//
// 先核对标签的写法，再交给功能包登记的判定（见本文件开头的说明）。标签里的编号按 UUID 读进来，交给判定的是规范的写法
// （小写、带连字符）。
func (s *Service) scopedSecretProblem(ctx context.Context, tx pgx.Tx, task ScopedSecretTask, lbl string) (string, error) {
	var kind, malformed string
	var parse func(string) (string, string, bool)
	if strings.HasPrefix(lbl, domain.EnvSecretPrefix) {
		kind, malformed, parse = ScopedSecretEnv, "标签不是环境密钥的写法", domain.ParseEnvSecretLabel
	} else if strings.HasPrefix(lbl, domain.RepoSecretPrefix) {
		kind, malformed, parse = ScopedSecretRepo, "标签不是仓库密钥的写法", domain.ParseRepoSecretLabel
	} else {
		return "", nil
	}
	rawID, name, ok := parse(lbl)
	// 以 repo: / env: 开头却不是这个写法的标签，同样一个字都不给
	if !ok {
		return malformed, nil
	}
	id, err := control.ParseUUID(rawID)
	if err != nil {
		return malformed, nil
	}
	judge := s.scopedSecretJudgeFunc()
	if judge == nil {
		return ScopedSecretNoJudge, nil
	}
	return judge(ctx, tx, task, kind, id.String(), name)
}

// scopedSecretJudgeFunc：登记了的判定；没有登记时为 nil。
func (s *Service) scopedSecretJudgeFunc() ScopedSecretJudge {
	if s == nil {
		return nil
	}
	return s.scopedSecretJudge
}
