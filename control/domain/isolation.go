package domain

import (
	"fmt"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 隔离级别（ADR-004）。
//
// 三级（名字说实话）：
//
//	strong    内核强制的边界（命名空间 + cgroup + 出站网络限制）——可承接任意来源的任务
//	workspace 干净状态、无内核边界（一次性目录 + Tool Runner 白名单）——只承接受信任任务
//	degraded  host-backend 降级隔离（鸿蒙 PC / macOS）——只承接低风险任务
//
// 匹配规则（lease 认领 SQL 是同一规则的执行点，两边必须一致）：
// strong 工位可领一切；workspace 工位可领 workspace / degraded 任务；degraded 工位只能领 degraded 任务。

const (
	IsolationStrong    = "strong"
	IsolationWorkspace = "workspace"
	IsolationDegraded  = "degraded"
)

var isolationLevels = map[string]bool{IsolationStrong: true, IsolationWorkspace: true, IsolationDegraded: true}

// Satisfies：工位的隔离级别能否承接任务要求的隔离级别。未知取值返回 *py.ValueError（不静默放行），报错文字是
// "unknown isolation level: 'x' is not a valid IsolationLevel"。
func Satisfies(workerLevel, requirement string) (bool, error) {
	if !isolationLevels[workerLevel] {
		return false, unknownIsolation(workerLevel)
	}
	if !isolationLevels[requirement] {
		return false, unknownIsolation(requirement)
	}
	switch workerLevel {
	case IsolationStrong:
		return true, nil
	case IsolationWorkspace:
		return requirement != IsolationStrong, nil
	}
	return requirement == IsolationDegraded, nil
}

func unknownIsolation(level string) error {
	return &py.ValueError{Msg: fmt.Sprintf("unknown isolation level: %s is not a valid IsolationLevel", py.ReprStr(level))}
}

// 降级任务派给谁。
//
// 隔离要求不是 strong 的任务（下面叫降级任务）没有内核级的边界：作业与 Runner 是同一个系统用户，能读写工位上的文件。
// 所以属于某个仓库的降级任务只派给两类工位，别的工位一台也领不到：
//
//   - 仓库负责人自己登记的工位：登记人（workers.registered_by）是这个仓库的申请人，或者成员表里角色为 owner 的成员；
//   - 平台运营的公共机器：登记人是平台管理员，并且所在的工位组对全部仓库开放。
//
// 隔离要求是 strong 的任务照旧（只看隔离级别、能力、工位组）；不属于任何仓库的任务（平台内部的任务，只有受信任的
// 来源建得出来）也不在此列。认领语句（lease 包里由 pickTask 派生的两条）是这条规则的执行点，两边必须一致——
// 与上面隔离级别的匹配同一做法，连库用例在两边之间钉住。

// DelegationFacts：判断一台工位能不能接某个仓库的降级任务时要看的几项事实。
type DelegationFacts struct {
	RegisteredBy  string // 登记人（用户名）；空 = 没有登记人
	RepoOwner     bool   // 登记人是不是这个仓库的负责人（申请人，或成员表里角色为 owner 的成员）
	PlatformAdmin bool   // 登记人是不是平台管理员
	OpenGroup     bool   // 工位所在的组是不是对全部仓库开放
}

// TakesDelegated：这台工位在不在这个仓库的降级任务可以派给的两类里。没有登记人的工位哪一类都不在。
func (f DelegationFacts) TakesDelegated() bool {
	if f.RegisteredBy == "" {
		return false
	}
	return f.RepoOwner || (f.PlatformAdmin && f.OpenGroup)
}

// TakesDelegatedTask：认领条件里「这台工位能不能领这条任务」的 Go 表达——只管降级任务派给谁这一项。
// 任务的隔离要求是 strong、或者任务不属于任何仓库时不设限；否则工位要在 TakesDelegated 的两类里。
func TakesDelegatedTask(requirement string, repoBound bool, worker DelegationFacts) bool {
	if requirement == IsolationStrong || !repoBound {
		return true
	}
	return worker.TakesDelegated()
}

// RegistrantOwnsRepo：登记人是不是仓库的负责人。applicant 是仓库的申请人，owners 是成员表里角色为 owner 的成员；
// 用户名一律不分大小写。没有登记人（空串）时恒为假。
func RegistrantOwnsRepo(registrant, applicant string, owners []string) bool {
	if registrant == "" {
		return false
	}
	who := py.Lower(registrant)
	if applicant != "" && py.Lower(applicant) == who {
		return true
	}
	for _, owner := range owners {
		if owner != "" && py.Lower(owner) == who {
			return true
		}
	}
	return false
}

// LoweringBelowStrong：把仓库的最低隔离级别从 from 改成 target，是不是「往下降、且降到了 strong 以下」——
// strong → workspace / degraded，workspace → degraded。只有这种改动要求仓库先有一台能接降级任务的工位；
// 往上收紧（degraded → workspace → strong）永远不受这个前提限制。
func LoweringBelowStrong(from, target string) bool {
	return rank(target) < rank(from) && target != IsolationStrong
}

// rank：隔离级别由强到弱的次序。
func rank(level string) int {
	switch level {
	case IsolationStrong:
		return 2
	case IsolationWorkspace:
		return 1
	}
	return 0
}
