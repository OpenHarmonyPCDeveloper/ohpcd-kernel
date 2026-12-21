package domain

import (
	"slices"
	"testing"
)

// domain/worker_match：只读的「工位能不能接任务」判断。条件与 lease 里认领任务的 SELECT 是同一条
// （能力子集、任务类型、隔离级别、工位组、有没有空位），这里逐项钉住；隔离级别在 3×3 全组合上与 Satisfies 对齐。

// strongWorker：一台什么都能接的工位（对全部仓库开放的组、不限任务类型、有空位）。
func strongWorker() WorkerFacts {
	return WorkerFacts{
		Capabilities: []string{"linux", "harmonyos"}, TaskTypes: nil, Isolation: IsolationStrong,
		Available: true, Running: 0, MaxRunning: 1, WorkerGroupID: "g1", GroupOpen: true,
	}
}

// ciTask：一条普通的 CI 作业任务：要 linux 能力、类型 ci.actions、强隔离、不指定组、属于某个仓库。
func ciTask() TaskNeeds {
	return TaskNeeds{Capabilities: []string{"linux"}, Type: "ci.actions", Isolation: IsolationStrong, HasRepo: true}
}

func wantBlocks(t *testing.T, name string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s：不满足的项应当是 %v，实际 %v", name, want, got)
	}
}

func TestWorkerMatchClaimableTaskHasNoBlocks(t *testing.T) {
	wantBlocks(t, "什么条件都满足", WorkerBlocks(strongWorker(), ciTask()), nil)
}

func TestWorkerMatchCapabilityIsRequiredAsASubset(t *testing.T) {
	task := ciTask()
	task.Capabilities = []string{"linux", "harmonyos"}
	wantBlocks(t, "工位有能力要求的每一项", WorkerBlocks(strongWorker(), task), nil)
	task.Capabilities = []string{"linux", "edge"}
	wantBlocks(t, "缺一项能力", WorkerBlocks(strongWorker(), task), []string{BlockerCapability})
	// 能力要求为空：工位什么都不声明也能接
	task.Capabilities = nil
	worker := strongWorker()
	worker.Capabilities = nil
	wantBlocks(t, "任务不要求能力", WorkerBlocks(worker, task), nil)
}

func TestWorkerMatchTaskTypeMustBeAccepted(t *testing.T) {
	worker := strongWorker()
	worker.TaskTypes = []string{"ci.actions"}
	wantBlocks(t, "工位接这种类型", WorkerBlocks(worker, ciTask()), nil)
	worker.TaskTypes = []string{"general"}
	wantBlocks(t, "工位不接这种类型", WorkerBlocks(worker, ciTask()), []string{BlockerCapability})
	// 任务没有类型：不看工位登记的类型
	task := ciTask()
	task.Type = ""
	wantBlocks(t, "任务没有类型", WorkerBlocks(worker, task), nil)
}

func TestWorkerMatchIsolationFollowsSatisfies(t *testing.T) {
	// 3×3：与 Satisfies 逐格对齐（也就是与认领 SQL 同一条规则）。任务属于仓库、隔离要求会低于 strong，
	// 所以工位先算成降级任务可以派给的那一类（负责人自己登记的），这里只看隔离级别这一项
	for _, workerLevel := range []string{IsolationStrong, IsolationWorkspace, IsolationDegraded} {
		for _, need := range []string{IsolationStrong, IsolationWorkspace, IsolationDegraded} {
			worker := strongWorker()
			worker.Isolation = workerLevel
			worker.RegisteredBy, worker.OwnerRegistered = "zhang-san", true
			task := ciTask()
			task.Isolation = need
			ok, err := Satisfies(workerLevel, need)
			if err != nil {
				t.Fatalf("Satisfies(%s, %s) 不该出错：%v", workerLevel, need, err)
			}
			want := []string(nil)
			if !ok {
				want = []string{BlockerIsolation}
			}
			wantBlocks(t, "工位 "+workerLevel+" 接要求 "+need+" 的任务", WorkerBlocks(worker, task), want)
		}
	}
	// 控制面不认识的级别：按接不了算，不静默放行
	worker := strongWorker()
	worker.Isolation = "sandbox"
	wantBlocks(t, "不认识的隔离级别", WorkerBlocks(worker, ciTask()), []string{BlockerIsolation})
}

// 降级任务派给谁：属于某个仓库、隔离要求不是 strong 的任务，只有仓库负责人自己登记的工位与平台运营的
// 公共机器接得了；别的工位多出 registrant 一项。strong 任务与没有仓库的任务不看这一项。与认领语句的闸门同一条规则。
func TestWorkerMatchDelegatedTasksGoOnlyToEligibleWorkers(t *testing.T) {
	delegated := func() TaskNeeds {
		task := ciTask()
		task.Isolation = IsolationDegraded
		return task
	}
	owner := strongWorker()
	owner.Isolation = IsolationDegraded
	wantBlocks(t, "没有登记人的工位", WorkerBlocks(owner, delegated()), []string{BlockerRegistrant})

	owner.RegisteredBy, owner.OwnerRegistered = "zhang-san", true
	wantBlocks(t, "负责人自己登记的工位", WorkerBlocks(owner, delegated()), nil)

	public := strongWorker()
	public.Isolation = IsolationDegraded
	public.RegisteredBy, public.RegisteredByAdmin = "ops", true
	wantBlocks(t, "平台管理员登记、组对全部仓库开放：公共机器", WorkerBlocks(public, delegated()), nil)
	public.GroupOpen, public.RepoAuthorized = false, true
	wantBlocks(t, "平台管理员登记、组只给部分仓库用：不是公共机器", WorkerBlocks(public, delegated()), []string{BlockerRegistrant})

	other := strongWorker()
	other.Isolation = IsolationDegraded
	other.RegisteredBy = "wang-wu"
	wantBlocks(t, "别的用户登记的工位", WorkerBlocks(other, delegated()), []string{BlockerRegistrant})

	// 负责人登记、但隔离级别不够：两项都报
	lowOwner := strongWorker()
	lowOwner.Isolation, lowOwner.OwnerRegistered = IsolationDegraded, true
	workspace := delegated()
	workspace.Isolation = IsolationWorkspace
	wantBlocks(t, "负责人登记的降级工位接不了 workspace 任务", WorkerBlocks(lowOwner, workspace),
		[]string{BlockerIsolation, BlockerRegistrant})

	// strong 任务与没有仓库的任务不受限制
	wantBlocks(t, "strong 任务", WorkerBlocks(strongWorker(), ciTask()), nil)
	noRepo := delegated()
	noRepo.HasRepo = false
	wantBlocks(t, "没有仓库的任务", WorkerBlocks(other, noRepo), nil)
}

func TestWorkerMatchWorkerGroup(t *testing.T) {
	task := ciTask()
	task.WorkerGroupID = "g1"
	wantBlocks(t, "指定的组就是工位所在的组", WorkerBlocks(strongWorker(), task), nil)
	task.WorkerGroupID = "g2"
	wantBlocks(t, "任务指定了别的组", WorkerBlocks(strongWorker(), task), []string{BlockerWorkerGroup})

	// 组只给选定的仓库用：仓库授权了才行；任务没有仓库（直接提交的）时哪个组都接
	worker := strongWorker()
	worker.GroupOpen = false
	worker.RepoAuthorized = false
	wantBlocks(t, "组没有授权给这个仓库", WorkerBlocks(worker, ciTask()), []string{BlockerWorkerGroup})
	worker.RepoAuthorized = true
	wantBlocks(t, "组授权给了这个仓库", WorkerBlocks(worker, ciTask()), nil)
	worker.RepoAuthorized = false
	task = ciTask()
	task.HasRepo = false
	wantBlocks(t, "任务没有仓库", WorkerBlocks(worker, task), nil)
}

func TestWorkerMatchRoom(t *testing.T) {
	worker := strongWorker()
	worker.Running = 1
	wantBlocks(t, "手上的任务满了", WorkerBlocks(worker, ciTask()), []string{BlockerBusy})
	worker.Running = 0
	worker.Available = false
	wantBlocks(t, "暂停接活", WorkerBlocks(worker, ciTask()), []string{BlockerBusy})
	worker.Available = true
	worker.Cleaning = true
	wantBlocks(t, "清理未完成（协议 1.4）", WorkerBlocks(worker, ciTask()), []string{BlockerBusy})
}

func TestWorkerMatchBlocksComeInFixedOrder(t *testing.T) {
	worker := WorkerFacts{ // 每一项都不满足
		Capabilities: nil, Isolation: IsolationDegraded, Available: false, Running: 3, MaxRunning: 2,
		WorkerGroupID: "g1", GroupOpen: false, RepoAuthorized: false,
	}
	wantBlocks(t, "四项都不满足", WorkerBlocks(worker, ciTask()),
		[]string{BlockerWorkerGroup, BlockerIsolation, BlockerCapability, BlockerBusy})
}

func TestSummarizeMatch(t *testing.T) {
	lowIsolation := func() WorkerFacts { w := strongWorker(); w.Isolation = IsolationDegraded; return w }
	noCapability := func() WorkerFacts { w := strongWorker(); w.Capabilities = []string{"harmonyos"}; return w }
	// 隔离级别和能力两项都不满足：哪一项都没有工位过得去，两项都要报出来
	neither := lowIsolation()
	neither.Capabilities = nil
	busy := func() WorkerFacts { w := strongWorker(); w.Running = 1; return w }
	cases := []struct {
		name    string
		workers []WorkerFacts
		want    MatchSummary
	}{
		{"一台在线的都没有", nil, MatchSummary{Online: 0, Blockers: []string{BlockerWorkerGroup}}},
		{"有一台有空位的", []WorkerFacts{strongWorker()}, MatchSummary{Online: 1, Matched: 1, Idle: 1}},
		{"满足条件的都在忙", []WorkerFacts{busy(), busy()}, MatchSummary{Online: 2, Matched: 2, Blockers: []string{BlockerBusy}}},
		{"有一台空闲就没事", []WorkerFacts{busy(), strongWorker()}, MatchSummary{Online: 2, Matched: 2, Idle: 1}},
		{"隔离级别都不够", []WorkerFacts{lowIsolation(), lowIsolation()}, MatchSummary{Online: 2, Blockers: []string{BlockerIsolation}}},
		{"隔离级别和能力都不够", []WorkerFacts{neither}, MatchSummary{Online: 1, Blockers: []string{BlockerIsolation, BlockerCapability}}},
		{"各缺一项，没有一台同时满足", []WorkerFacts{noCapability(), lowIsolation()},
			MatchSummary{Online: 2, Blockers: []string{BlockerCombination}}},
	}
	for _, c := range cases {
		got := SummarizeMatch(c.workers, ciTask())
		if got.Online != c.want.Online || got.Matched != c.want.Matched || got.Idle != c.want.Idle || !slices.Equal(got.Blockers, c.want.Blockers) {
			t.Errorf("%s：应当是 %+v，实际 %+v", c.name, c.want, got)
		}
	}
}

// 排队原因里的 registrant：任务属于某个仓库、隔离要求不是 strong 时，三项要求都满足的工位里没有一台
// 是降级任务可以派给的，就报 registrant；有能接的只是在忙，照旧报 busy。Matched 仍只数三项要求。
func TestSummarizeMatchReportsTheRegistrant(t *testing.T) {
	delegated := func() TaskNeeds {
		task := ciTask()
		task.Isolation = IsolationDegraded
		return task
	}
	low := func() WorkerFacts {
		w := strongWorker()
		w.Isolation = IsolationDegraded
		return w
	}
	owner := low()
	owner.RegisteredBy, owner.OwnerRegistered = "zhang-san", true
	busyOwner := owner
	busyOwner.Running = 1
	publicBusy := low()
	publicBusy.RegisteredBy, publicBusy.RegisteredByAdmin, publicBusy.Running = "ops", true, 1
	for _, c := range []struct {
		name    string
		task    TaskNeeds
		workers []WorkerFacts
		want    MatchSummary
	}{
		{"三项都满足、但没有一台接得了降级任务", delegated(), []WorkerFacts{low(), low()},
			MatchSummary{Online: 2, Matched: 2, Blockers: []string{BlockerRegistrant}}},
		{"负责人登记的工位有空位", delegated(), []WorkerFacts{low(), owner}, MatchSummary{Online: 2, Matched: 2, Idle: 1}},
		{"能接降级任务的在忙", delegated(), []WorkerFacts{busyOwner, publicBusy},
			MatchSummary{Online: 2, Matched: 2, Blockers: []string{BlockerBusy}}},
		{"一台能接的在忙、别的接不了", delegated(), []WorkerFacts{busyOwner, low()},
			MatchSummary{Online: 2, Matched: 2, Blockers: []string{BlockerBusy}}},
		{"清理未完成的工位不算有空位", delegated(), []WorkerFacts{busyOwner},
			MatchSummary{Online: 1, Matched: 1, Blockers: []string{BlockerBusy}}},
		{"隔离级别不够，但是负责人登记的：只报隔离级别", workspaceTask(), []WorkerFacts{owner},
			MatchSummary{Online: 1, Blockers: []string{BlockerIsolation}}},
		{"隔离级别不够，也不是降级任务可以派给的：两项都报", workspaceTask(), []WorkerFacts{low()},
			MatchSummary{Online: 1, Blockers: []string{BlockerIsolation, BlockerRegistrant}}},
		{"strong 任务不看登记人", ciTask(), []WorkerFacts{strongWorker()}, MatchSummary{Online: 1, Matched: 1, Idle: 1}},
		{"没有仓库的降级任务不看登记人", noRepoDelegatedTask(), []WorkerFacts{low()},
			MatchSummary{Online: 1, Matched: 1, Idle: 1}},
	} {
		got := SummarizeMatch(c.workers, c.task)
		if got.Online != c.want.Online || got.Matched != c.want.Matched || got.Idle != c.want.Idle || !slices.Equal(got.Blockers, c.want.Blockers) {
			t.Errorf("%s：应当是 %+v，实际 %+v", c.name, c.want, got)
		}
	}
}

func workspaceTask() TaskNeeds {
	task := ciTask()
	task.Isolation = IsolationWorkspace
	return task
}

func noRepoDelegatedTask() TaskNeeds {
	task := ciTask()
	task.Isolation = IsolationDegraded
	task.HasRepo = false
	return task
}
