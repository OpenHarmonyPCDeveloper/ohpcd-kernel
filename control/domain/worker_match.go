package domain

import "slices"

// 「一台工位此刻能不能接一条任务」的只读判断。
//
// 用在两处给人看的诊断上：接入进度里核对仓库的最低隔离级别与在线工位对不对得上、运行页说明排队的作业
// 卡在哪一项。规则与 lease 里认领任务的 SELECT（lease/repo.go 的 pickTask）是同一条——这里不改调度，
// 只是把「为什么没有工位来领」算出来；改那边的认领条件时必须同步改这里。
//
// 结论里只有汇总的个数与「哪几项不满足」，不带任何一台工位的身份或隔离级别：工位的隔离级别不出控制面
// （ADR-008 D7），出去的是按它算出来的数。

// WorkerFacts：一台工位与「能不能接一条任务」有关的事实。
type WorkerFacts struct {
	Capabilities   []string // 能力标签
	TaskTypes      []string // 登记的任务类型；空 = 不限
	Isolation      string   // 隔离级别（strong / workspace / degraded）
	Available      bool     // 没有暂停接活
	Running        int      // 正在跑的任务数
	MaxRunning     int      // 同时最多跑几个
	WorkerGroupID  string   // 所在的工位组
	GroupOpen      bool     // 所在的工位组对全部仓库开放
	RepoAuthorized bool     // 这个仓库被授权用这个工位组
	Cleaning       bool     // 清理未完成（协议 1.4）：这样的工位不接任务，等它清理完成

	// 降级任务派给谁要用的三项（规则见 isolation.go 的 TakesDelegated）。
	RegisteredBy      string // 登记人（用户名）；空 = 没有登记人
	OwnerRegistered   bool   // 登记人是这个仓库的负责人（申请人，或成员表里角色为 owner 的成员）
	RegisteredByAdmin bool   // 登记人是平台管理员（所在组对全部仓库开放时，这台工位是平台运营的公共机器）
}

// Delegation：这台工位在「降级任务可以派给的两类工位」里的身份。
func (w WorkerFacts) Delegation() DelegationFacts {
	return DelegationFacts{
		RegisteredBy: w.RegisteredBy, RepoOwner: w.OwnerRegistered,
		PlatformAdmin: w.RegisteredByAdmin, OpenGroup: w.GroupOpen,
	}
}

// TaskNeeds：一条任务对工位的要求。
type TaskNeeds struct {
	Capabilities  []string // 必需的能力（tasks.capabilities_required）
	Type          string   // 任务类型（载荷里的 type）；空 = 不看类型
	Isolation     string   // 隔离要求
	WorkerGroupID string   // runs-on 的 group 指定的工位组；空 = 不指定
	HasRepo       bool     // 任务属于某个仓库（直接提交的任务没有仓库，哪个组都接）
}

// 没有空闲工位时卡住的那几项，顺序固定：工位组 → 隔离级别 → 能力 → 忙。
const (
	// BlockerWorkerGroup：工位所在的组用不上这个仓库，或者任务指定的组不是它；可用的组里一台在线的都没有也是这一项。
	BlockerWorkerGroup = "worker_group"
	// BlockerIsolation：工位的隔离级别接不了这条任务的隔离要求。
	BlockerIsolation = "isolation"
	// BlockerCapability：缺任务要求的能力，或者不接这种类型的任务。
	BlockerCapability = "capability"
	// BlockerBusy：以上各项都满足，但这台工位暂停接活，或者手上的任务已经满了。
	BlockerBusy = "busy"
	// BlockerCombination：每一项分别都有工位满足，但没有一台工位同时满足——换一台工位、合并条件之前，任务排不上。
	BlockerCombination = "combination"
	// BlockerRegistrant：这条任务属于某个仓库、隔离要求不是 strong，而在线的工位里没有一台
	// 是降级任务可以派给的两类——仓库负责人自己登记的，或者平台运营的公共机器。别的工位领不到这个仓库的降级任务。
	BlockerRegistrant = "registrant"
)

// BlockerOrder：BlockerWorkerGroup / BlockerIsolation / BlockerCapability / BlockerBusy 的固定顺序（应答里按它排）。
// 前三项是任务对工位的要求；BlockerRegistrant 不在其中，只在「没有一台在线工位能接降级任务」时另加（见 SummarizeMatch）。
var BlockerOrder = []string{BlockerWorkerGroup, BlockerIsolation, BlockerCapability, BlockerBusy}

// GroupUsable：工位所在的组能不能接这条任务所属的仓库：组对全部仓库开放，或任务没有仓库，
// 或任务的仓库授权给了这个组。任务指定了组时，只有这个组里的工位算数。
func GroupUsable(w WorkerFacts, t TaskNeeds) bool {
	if t.WorkerGroupID != "" && t.WorkerGroupID != w.WorkerGroupID {
		return false
	}
	return w.GroupOpen || !t.HasRepo || w.RepoAuthorized
}

// Capable：工位有没有任务要求的全部能力，接不接这种类型的任务（工位登记的类型为空 = 不限）。
func Capable(w WorkerFacts, t TaskNeeds) bool {
	for _, c := range t.Capabilities {
		if !slices.Contains(w.Capabilities, c) {
			return false
		}
	}
	if t.Type != "" && len(w.TaskTypes) > 0 && !slices.Contains(w.TaskTypes, t.Type) {
		return false
	}
	return true
}

// HasRoom：工位此刻有没有空位：没有暂停接活，不在清理未完成中，手上的任务没有到上限。
func HasRoom(w WorkerFacts) bool {
	return w.Available && !w.Cleaning && w.Running < w.MaxRunning
}

// DelegationGated：这条任务的派发受不受「降级任务派给谁」的限制——属于某个仓库，并且隔离要求不是 strong。
func DelegationGated(t TaskNeeds) bool {
	return t.HasRepo && t.Isolation != IsolationStrong
}

// WorkerBlocks：这台工位接不了这条任务的原因（能接时是空的），按 BlockerOrder 排，降级任务派给谁（registrant）排在最后。
// 隔离级别里有控制面不认识的取值时按接不了算（与 Satisfies 不静默放行同一个态度）。
func WorkerBlocks(w WorkerFacts, t TaskNeeds) []string {
	var out []string
	if !GroupUsable(w, t) {
		out = append(out, BlockerWorkerGroup)
	}
	if ok, err := Satisfies(w.Isolation, t.Isolation); err != nil || !ok {
		out = append(out, BlockerIsolation)
	}
	if !Capable(w, t) {
		out = append(out, BlockerCapability)
	}
	if !HasRoom(w) {
		out = append(out, BlockerBusy)
	}
	// 与认领语句里的闸门（lease 包的 pickDelegation）是同一条规则
	if !TakesDelegatedTask(t.Isolation, t.HasRepo, w.Delegation()) {
		out = append(out, BlockerRegistrant)
	}
	return out
}

// MatchSummary：一组在线工位对一条任务的匹配结果。三个数都是汇总；Blockers 是没有空闲工位时卡住的项
// （Blocker*，按 BlockerOrder 排；有空闲工位时是空的）。
type MatchSummary struct {
	Online   int      // 这组在线工位一共有几台
	Matched  int      // 其中工位组、隔离级别、能力三项都满足的（忙不忙、降级任务派给谁不算）
	Idle     int      // 真能来领的——三项都满足、是降级任务可以派给的工位、此刻又有空位
	Blockers []string // Idle 为 0 时卡在哪几项
}

// SummarizeMatch：这组在线工位里有没有能接这条任务的；没有的话，把原因归成下面几种——
//   - 一台在线的都没有：worker_group；
//   - 某一项（工位组 / 隔离级别 / 能力）没有任何一台工位满足：这一项；
//   - 每一项分别都有工位满足，但没有一台同时满足：combination；
//   - 有工位三项都满足、也接得了这条任务，只是在忙或暂停接活：busy（等它们空出来就会被领走）；
//   - 有工位三项都满足，但没有一台是降级任务可以派给的（任务属于某个仓库且不是 strong）：registrant——
//     在线工位里一台能接降级任务的都没有时，别的项后面也带上它，门户据此给出登记工位的提示。
func SummarizeMatch(workers []WorkerFacts, t TaskNeeds) MatchSummary {
	out := MatchSummary{Online: len(workers)}
	if len(workers) == 0 {
		out.Blockers = []string{BlockerWorkerGroup}
		return out
	}
	// 前三项里，是不是没有一台工位过得去
	allFail := map[string]bool{BlockerWorkerGroup: true, BlockerIsolation: true, BlockerCapability: true}
	eligible := 0        // 在线工位里，降级任务可以派给的有几台
	eligibleMatched := 0 // 其中三项要求也都满足的
	for _, w := range workers {
		blocks := WorkerBlocks(w, t)
		requirementOK := true
		for _, r := range BlockerOrder[:3] {
			if slices.Contains(blocks, r) {
				requirementOK = false
			} else {
				// 这一台过得去这一项：这一项就不是「没有任何一台工位满足」
				allFail[r] = false
			}
		}
		takesDelegated := !slices.Contains(blocks, BlockerRegistrant)
		if takesDelegated {
			eligible++
		}
		switch {
		case len(blocks) == 0:
			out.Idle++
			out.Matched++
		case requirementOK:
			out.Matched++
			if takesDelegated {
				eligibleMatched++
			}
		}
	}
	switch {
	case out.Idle > 0:
	case out.Matched > 0:
		// 有工位三项都满足：接得了这条任务的在忙（等它们空出来），或者一台接得了的都没有（registrant）
		if DelegationGated(t) && eligibleMatched == 0 {
			out.Blockers = []string{BlockerRegistrant}
		} else {
			out.Blockers = []string{BlockerBusy}
		}
	default:
		for _, r := range BlockerOrder[:3] {
			if allFail[r] {
				out.Blockers = append(out.Blockers, r)
			}
		}
		// 三项要求之外，在线工位里一台能接降级任务的都没有：也带上 registrant（两项都成立，就都给）
		if DelegationGated(t) && eligible == 0 {
			out.Blockers = append(out.Blockers, BlockerRegistrant)
		}
		if len(out.Blockers) == 0 {
			out.Blockers = []string{BlockerCombination}
		}
	}
	return out
}
