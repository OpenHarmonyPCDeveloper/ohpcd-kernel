package scheduler

// 看板里功能包登记的任务状态（domain.FeatureStatuses）的不连库用例。

import (
	"slices"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
)

// 登记内核的样例功能包（一个停下等待的状态、一个可以续做的）之后：按登记的先后；都不是在工位手上的状态，也不是终态；
// 不与内核的十个重复。看板只在库里有功能包登记的状态的任务时才把登记的状态补进任务分布（/v1/stats 是
// Python 版也有的接口，没有这种任务时应答要与 Python 版相同，金样用例比的就是那一份），所以 taskStatuses 本身不动。
func TestFeatureTaskStatusesForDashboard(t *testing.T) {
	if err := domain.RegisterStatuses(pgtest.SampleOwner, pgtest.SampleStatuses()); err != nil {
		t.Fatalf("登记样例功能包的任务状态失败：%v", err)
	}
	got := domain.StatusesOf(pgtest.SampleOwner)
	want := []string{pgtest.SampleParked, pgtest.SampleClaimable}
	if !slices.Equal(got, want) {
		t.Fatalf("看板要补的功能包状态不对：%v，应为 %v", got, want)
	}
	if !domain.IsParked(got[0]) || domain.IsLeased(got[0]) || domain.IsTerminal(got[0]) || slices.Contains(taskStatuses, got[0]) {
		t.Errorf("%s 应是交还了工位的状态，且不在内核的声明序里：Parked=%v Leased=%v Terminal=%v inKernel=%v",
			got[0], domain.IsParked(got[0]), domain.IsLeased(got[0]), domain.IsTerminal(got[0]), slices.Contains(taskStatuses, got[0]))
	}
	if !domain.IsClaimable(got[1]) || slices.Contains(taskStatuses, got[1]) {
		t.Errorf("%s 应是可以续做的状态，且不在内核的声明序里", got[1])
	}
	if len(taskStatuses) != 10 {
		t.Errorf("按 Python 声明序补零的列表应有十项（金样用例比的也是它）：%v", taskStatuses)
	}
	for _, status := range domain.ParkedStatuses() {
		if !slices.Contains(domain.FeatureStatuses(), status) {
			t.Errorf("交还了工位的状态 %s 没有登记给任何功能包", status)
		}
	}
}
