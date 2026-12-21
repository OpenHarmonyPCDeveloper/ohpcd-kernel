package domain

import "testing"

// 状态机：每条合法流转、每类非法流转、租约过期可达性。

func mustTransition(t *testing.T, from, event string) string {
	t.Helper()
	next, err := Transition(from, event)
	if err != nil {
		t.Fatalf("transition(%s, %s): %v", from, event, err)
	}
	return next
}

func TestHappyPathBatchFullChain(t *testing.T) {
	s := StatusQueued
	for _, step := range []struct{ event, want string }{
		{EventClaim, StatusClaimed},
		{EventStart, StatusRunning},
		{EventReportResult, StatusVerifying},
		{EventVerifyPass, StatusCompleted},
	} {
		if s = mustTransition(t, s, step.event); s != step.want {
			t.Fatalf("after %s: %s, want %s", step.event, s, step.want)
		}
	}
	if !IsTerminal(s) {
		t.Fatalf("%s is not terminal", s)
	}
}

func TestVerificationFailureGoesToFailedNotCompleted(t *testing.T) {
	// 执行方自称成功但验收不过 → failed。这是「不能自证成功」的状态机保证。
	s := mustTransition(t, StatusRunning, EventReportResult)
	if s = mustTransition(t, s, EventVerifyFail); s != StatusFailed {
		t.Fatalf("s = %s", s)
	}
	if StatusCompleted == s {
		t.Fatal("verification failure must not complete")
	}
}

func TestNoDirectPathRunningToCompleted(t *testing.T) {
	// 不存在绕过验收的路径。
	if CanTransition(StatusRunning, EventVerifyPass) {
		t.Fatal("running --verify_pass--> must be illegal")
	}
	if _, err := Transition(StatusRunning, EventVerifyPass); err == nil {
		t.Fatal("expected TransitionError")
	} else if te, ok := err.(*TransitionError); !ok {
		t.Fatalf("err type = %T", err)
	} else if te.Error() != "illegal transition: running --verify_pass--> ?" {
		t.Fatalf("err = %q", te.Error())
	}
}

func TestApproval(t *testing.T) {
	// 批准回到 running；拒绝去 failed；waiting_human 状态下不能上报结果——被拦截的动作没执行，无从上报。
	s := mustTransition(t, StatusRunning, EventAskApproval)
	if s != StatusWaitingHuman {
		t.Fatalf("s = %s", s)
	}
	if s = mustTransition(t, s, EventApprove); s != StatusRunning {
		t.Fatalf("approve → %s", s)
	}
	s = mustTransition(t, StatusRunning, EventAskApproval)
	if s = mustTransition(t, s, EventReject); s != StatusFailed {
		t.Fatalf("reject → %s", s)
	}
	if _, err := Transition(StatusWaitingHuman, EventReportResult); err == nil {
		t.Fatal("waiting_human --report_result--> must be illegal")
	}
}

func TestFailFromLeased(t *testing.T) {
	for _, src := range []string{StatusRunning, StatusClaimed} {
		if got := mustTransition(t, src, EventFail); got != StatusFailed {
			t.Errorf("%s --fail--> %s", src, got)
		}
	}
}

func TestFailedIsTransient(t *testing.T) {
	// failed 不是终态，必须立刻被 REQUEUE 或 EXHAUST 带走。
	if IsTerminal(StatusFailed) {
		t.Fatal("failed must not be terminal")
	}
	if got := mustTransition(t, StatusFailed, EventRequeue); got != StatusQueued {
		t.Fatalf("failed --requeue--> %s", got)
	}
	if got := mustTransition(t, StatusFailed, EventExhaust); got != StatusDeadLetter {
		t.Fatalf("failed --exhaust--> %s", got)
	}
}

func TestFailedCannotBeClaimedDirectly(t *testing.T) {
	// 失败的任务不能被直接认领——必须先经过 REQUEUE 回到 queued。
	if _, err := Transition(StatusFailed, EventClaim); err == nil {
		t.Fatal("failed --claim--> must be illegal")
	}
}

func TestLeaseCanExpireFromEveryLeasedState(t *testing.T) {
	// 任何持有租约的状态都可能租约过期——包括 verifying 和 waiting_human。
	want := map[string]bool{StatusClaimed: true, StatusRunning: true, StatusVerifying: true, StatusWaitingHuman: true}
	leased := StatusesOfClass(ClassLeased)
	if len(leased) != len(want) {
		t.Fatalf("持有租约的状态 = %v", leased)
	}
	for _, status := range leased {
		if got := mustTransition(t, status, EventLeaseExpire); got != StatusLeaseExpired {
			t.Errorf("%s --lease_expire--> %s", status, got)
		}
	}
}

func TestLeaseExpiryFromQueuedIsIllegal(t *testing.T) {
	// queued 没有租约，谈不上过期。
	if CanTransition(StatusQueued, EventLeaseExpire) {
		t.Fatal("queued --lease_expire--> must be illegal")
	}
	if _, err := Transition(StatusQueued, EventLeaseExpire); err == nil {
		t.Fatal("expected TransitionError")
	}
}

func TestLeaseExpiredCannotReportResult(t *testing.T) {
	// 被回收的旧主不能上报结果——必须先 REQUEUE。
	if _, err := Transition(StatusLeaseExpired, EventReportResult); err == nil {
		t.Fatal("lease_expired --report_result--> must be illegal")
	}
}

func TestTerminalStatesHaveNoExit(t *testing.T) {
	// 终态没有任何出边——对所有事件都报错。
	events := []string{EventClaim, EventStart, EventReportResult, EventVerifyPass, EventVerifyFail, EventFail,
		EventLeaseExpire, EventRequeue, EventExhaust, EventAskApproval, EventApprove, EventReject, EventSuspend, EventResume}
	for _, terminal := range StatusesOfClass(ClassTerminal) {
		for _, event := range events {
			if CanTransition(terminal, event) {
				t.Errorf("%s --%s--> must be illegal", terminal, event)
			}
			if _, err := Transition(terminal, event); err == nil {
				t.Errorf("%s --%s--> must raise", terminal, event)
			}
		}
	}
}

func TestReservedResidentPath(t *testing.T) {
	// 常驻会话路径是预留的：状态机里有这条流转，接口层不开放入口。
	s := mustTransition(t, StatusRunning, EventSuspend)
	if s != StatusSuspendedSession {
		t.Fatalf("s = %s", s)
	}
	if got := mustTransition(t, s, EventResume); got != StatusRunning {
		t.Fatalf("resume → %s", got)
	}
	// 挂起的会话不持有租约——它不在任何工位上跑。
	if IsLeased(StatusSuspendedSession) {
		t.Fatal("suspended_session must not be leased")
	}
}
