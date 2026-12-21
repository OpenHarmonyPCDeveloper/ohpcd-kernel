package domain

import (
	"slices"
	"strings"
	"testing"
)

// 内核自己的状态：10 个取值，类别如下；功能包登记之前没有停下等待的状态。
func TestKernelStatusClasses(t *testing.T) {
	for status, want := range map[string]StatusClass{
		StatusQueued: ClassClaimable, StatusClaimed: ClassLeased, StatusRunning: ClassLeased,
		StatusVerifying: ClassLeased, StatusWaitingHuman: ClassLeased,
		StatusCompleted: ClassTerminal, StatusDeadLetter: ClassTerminal,
	} {
		if got := classOf(t, status); got != want {
			t.Errorf("%s 的类别是 %s，应为 %s", status, got, want)
		}
	}
	// 预留的常驻会话挂起不属于任何一类
	for _, fn := range []func(string) bool{IsTerminal, IsLeased, IsParked, IsClaimable} {
		if fn(StatusSuspendedSession) {
			t.Errorf("%s 不该属于任何一类", StatusSuspendedSession)
		}
	}
	if got := ClaimableStatuses(); !slices.Equal(got, []string{StatusQueued}) {
		t.Errorf("可认领的状态 = %v，应只有 queued", got)
	}
	if got := ParkedStatuses(); len(got) != 0 {
		t.Errorf("停下等待的状态 = %v，应为空", got)
	}
	if StatusOwner(StatusQueued) != "" {
		t.Error("内核自己的状态不该归任何功能包")
	}
}

func classOf(t *testing.T, status string) StatusClass {
	t.Helper()
	switch {
	case IsTerminal(status):
		return ClassTerminal
	case IsLeased(status):
		return ClassLeased
	case IsParked(status):
		return ClassParked
	case IsClaimable(status):
		return ClassClaimable
	}
	return ""
}

// 功能包登记的状态进入各自的类别；重复登记（归属与类别都相同）不算错，登记的先后次序保留。
func TestRegisterStatuses(t *testing.T) {
	ai := []StatusDecl{
		{Value: "waiting_children", Class: ClassParked},
		{Value: "waiting_answer", Class: ClassParked},
		{Value: "ready_to_resume", Class: ClassClaimable},
	}
	if err := RegisterStatuses("ai", ai); err != nil {
		t.Fatalf("登记失败：%v", err)
	}
	if err := RegisterStatuses("ai", ai); err != nil {
		t.Fatalf("重复登记不该报错：%v", err)
	}
	if err := RegisterStatuses("ci", []StatusDecl{{Value: "ci_parked", Class: ClassParked}}); err != nil {
		t.Fatalf("登记失败：%v", err)
	}
	defer unregisterStatuses("ai", "ci")

	if !IsParked("waiting_children") || !IsClaimable("ready_to_resume") || IsLeased("waiting_children") {
		t.Error("登记的类别不对")
	}
	if got, want := StatusesOf("ai"), []string{"waiting_children", "waiting_answer", "ready_to_resume"}; !slices.Equal(got, want) {
		t.Errorf("ai 登记的状态 = %v，应为 %v", got, want)
	}
	if got := ClaimableStatuses(); !slices.Equal(got, []string{"queued", "ready_to_resume"}) {
		t.Errorf("可认领的状态 = %v", got)
	}
	if !slices.Contains(ParkedStatuses(), "ci_parked") || !slices.Contains(ParkedStatuses(), "waiting_answer") {
		t.Errorf("停下等待的状态 = %v", ParkedStatuses())
	}
	if StatusOwner("ready_to_resume") != "ai" || StatusOwner("ci_parked") != "ci" {
		t.Error("状态的归属不对")
	}
	if got := FeatureStatuses(); !slices.Equal(got, []string{"waiting_children", "waiting_answer", "ready_to_resume", "ci_parked"}) {
		t.Errorf("功能包登记的状态 = %v", got)
	}
}

// 登记不合规时报错，并且一个状态也不登记：取值不是小写标识符、类别不存在、与已有的状态重名、换归属、换类别。
func TestRegisterStatusesRejects(t *testing.T) {
	if err := RegisterStatuses("ai", []StatusDecl{{Value: "waiting_children", Class: ClassParked}}); err != nil {
		t.Fatalf("登记失败：%v", err)
	}
	defer unregisterStatuses("ai")

	cases := []struct {
		name   string
		owner  string
		status []StatusDecl
		want   string
	}{
		{"没有名字", "", []StatusDecl{{Value: "x_parked", Class: ClassParked}}, "没有名字"},
		{"取值带大写", "ci", []StatusDecl{{Value: "Parked", Class: ClassParked}}, "不是小写标识符"},
		{"取值带横线", "ci", []StatusDecl{{Value: "a-b", Class: ClassParked}}, "不是小写标识符"},
		{"类别不存在", "ci", []StatusDecl{{Value: "x_parked", Class: "other"}}, "类别不对"},
		{"与已有的重名", "ci", []StatusDecl{{Value: "queued", Class: ClassClaimable}}, "已经登记给"},
		{"换归属", "ci", []StatusDecl{{Value: "waiting_children", Class: ClassParked}}, "已经登记给 ai"},
		{"换类别", "ai", []StatusDecl{{Value: "waiting_children", Class: ClassClaimable}}, "已经登记为 parked"},
		// 一批里有一个不合规，前面合规的那个也不登记
		{"一批里有一个不合规", "ci", []StatusDecl{
			{Value: "ci_parked", Class: ClassParked}, {Value: "bad", Class: "other"}}, "类别不对"},
	}
	for _, c := range cases {
		err := RegisterStatuses(c.owner, c.status)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s：错误 = %v，应包含 %q", c.name, err, c.want)
		}
	}
	if IsParked("x_parked") || IsParked("ci_parked") || IsClaimable("Parked") {
		t.Error("不合规的登记不该留下任何状态")
	}
}

func unregisterStatuses(owners ...string) {
	statusMu.Lock()
	defer statusMu.Unlock()
	kept := featureStatuses[:0]
	for _, status := range featureStatuses {
		if !slices.Contains(owners, statusOwnerOf[status]) {
			kept = append(kept, status)
			continue
		}
		delete(statusClass, status)
		delete(statusOwnerOf, status)
	}
	featureStatuses = kept
}
