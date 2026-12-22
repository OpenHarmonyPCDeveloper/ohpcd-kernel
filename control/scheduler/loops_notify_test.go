package scheduler

// 周期循环的提交后的通知：一轮里内核自己改了状态的任务（租约过期、强制取消、验收超时终结），在这一轮的事务
// 提交以后逐个交给 OnTaskChange；这一轮没有改、或这一轮没有提交时什么都不交。全桩，不连库；连库的用例在
// loops_notify_pg_test.go。

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// notifyTestTask：用例里的任务编号，末尾的数字决定先后。
func notifyTestTask(n int) string {
	return fmt.Sprintf("00000000-0000-4000-8000-%012d", n)
}

// notifyProbe：记下周期循环交来的任务改动与读过的租户；committed 标出这一轮的事务有没有提交。
type notifyProbe struct {
	told        []domain.TaskChange
	tenantReads []string
	committed   bool
	tenantErr   error
}

// install：把探针接到循环上——事务入口在提交之后立标记，读租户经过探针。
func (p *notifyProbe) install(l *Loops) {
	l.deps.inTx = func(_ context.Context, fn func(pgx.Tx) error) error {
		err := fn(nil)
		p.committed = err == nil
		return err
	}
	l.deps.taskTenant = func(_ context.Context, _ pgx.Tx, taskID string) (string, error) {
		p.tenantReads = append(p.tenantReads, taskID)
		if p.tenantErr != nil {
			return "", p.tenantErr
		}
		return cancelTestTenant, nil
	}
	l.OnTaskChange = func(_ context.Context, change domain.TaskChange) {
		if !p.committed {
			p.told = append(p.told, domain.TaskChange{TaskID: "事务没有提交就交了：" + change.TaskID})
			return
		}
		p.told = append(p.told, change)
	}
}

// lines：任务改动写成一行一条，便于比较（任务编号 种类 操作人 结论）。
func lines(changes []domain.TaskChange) []string {
	out := make([]string, 0, len(changes))
	for _, c := range changes {
		conclusion := "-"
		if c.Conclusion != nil {
			conclusion = *c.Conclusion
		}
		out = append(out, c.TaskID+" "+string(c.Kind)+" "+c.Actor+" "+conclusion)
	}
	return out
}

// verifyStubs：验收时限这一步也换成桩——超时的任务由 timedOut 给出，终结后的状态与是否按取消终结由 terminator 给出。
func verifyStubs(l *Loops, timedOut []string, terminator func(taskID string) (final string, cancelled bool)) {
	l.VerifyTimeoutSeconds = 60
	l.deps.stampVerifying = func(context.Context, pgx.Tx) error { return nil }
	l.deps.verifyingTimedOut = func(context.Context, pgx.Tx, int) ([]stuckVerification, error) {
		out := make([]stuckVerification, 0, len(timedOut))
		for _, id := range timedOut {
			out = append(out, stuckVerification{TaskID: id, LeaseOwner: cancelTestWorker, FencingToken: 1})
		}
		return out, nil
	}
	l.deps.verifyingLeaseOf = func(_ context.Context, _ pgx.Tx, taskID string) (stuckVerification, bool, error) {
		return stuckVerification{TaskID: taskID, LeaseOwner: cancelTestWorker, FencingToken: 1}, true, nil
	}
	l.deps.terminateVerifying = func(_ context.Context, _ pgx.Tx, f lease.Fenced, _ string) (string, bool, error) {
		final, cancelled := terminator(f.TaskID)
		return final, cancelled, nil
	}
}

// 一轮里三种改动都交上去，先后是：回收的（按回收的先后）、过了宽限期强制取消的、验收超时终结的（按任务编号）。
// 每一条都带任务所属的租户、操作人与结论；同是租约过期，重新排队的没有结论，进死信的结论是任务的状态，
// 被请求取消后失联的按取消交。
func TestLoopTellsTheFeaturesAboutEveryTaskItChangedAfterTheRoundCommits(t *testing.T) {
	const (
		requeued         = 1
		deadLettered     = 2
		lostAfterCancel  = 3
		forcedByGrace    = 4
		endedAsFailed    = 5
		endedAsCancelled = 6
	)
	p := &cancelLoopProbe{
		reaped: []lease.Reaped{{TaskID: notifyTestTask(requeued)}, {TaskID: notifyTestTask(deadLettered)},
			{TaskID: notifyTestTask(lostAfterCancel)}},
		found: []lease.OverdueCancel{{TaskID: notifyTestTask(forcedByGrace)}},
	}
	l := p.loops(600)
	l.deps.requeueAfterExpiry = func(_ context.Context, _ pgx.Tx, taskID string) (string, error) {
		if taskID == notifyTestTask(requeued) {
			return domain.StatusQueued, nil
		}
		return domain.StatusDeadLetter, nil
	}
	l.deps.cancelReason = func(_ context.Context, _ pgx.Tx, taskID string) (*string, error) {
		if taskID == notifyTestTask(lostAfterCancel) {
			return py.Strp("run_cancelled"), nil
		}
		return nil, nil
	}
	verifyStubs(l, []string{notifyTestTask(endedAsCancelled), notifyTestTask(endedAsFailed)}, func(taskID string) (string, bool) {
		return domain.StatusDeadLetter, taskID == notifyTestTask(endedAsCancelled)
	})
	probe := &notifyProbe{}
	probe.install(l)

	if _, err := l.Tick(context.Background(), false); err != nil {
		t.Fatalf("tick：%v", err)
	}
	want := []string{
		notifyTestTask(requeued) + " lease_expired reaper -",
		notifyTestTask(deadLettered) + " lease_expired reaper dead_letter",
		notifyTestTask(lostAfterCancel) + " cancelled reaper cancelled",
		notifyTestTask(forcedByGrace) + " cancelled control cancelled",
		notifyTestTask(endedAsFailed) + " failed control dead_letter",
		notifyTestTask(endedAsCancelled) + " cancelled control cancelled",
	}
	if got := lines(probe.told); !slices.Equal(got, want) {
		t.Errorf("交上去的任务改动是\n%s\n期望\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, c := range probe.told {
		if c.TenantID != cancelTestTenant || !c.At.Equal(cancelTestNow) {
			t.Errorf("%s 的租户是 %q、时间是 %s，期望 %q、%s", c.TaskID, c.TenantID, c.At, cancelTestTenant, cancelTestNow)
		}
	}
	// 每个改了状态的任务读一次租户
	wantReads := []string{notifyTestTask(requeued), notifyTestTask(deadLettered), notifyTestTask(lostAfterCancel),
		notifyTestTask(forcedByGrace), notifyTestTask(endedAsFailed), notifyTestTask(endedAsCancelled)}
	if !slices.Equal(probe.tenantReads, wantReads) {
		t.Errorf("读租户的任务是 %v，期望 %v", probe.tenantReads, wantReads)
	}
}

// 这一行里没有改任何任务：不交任何东西，也不读租户。
func TestLoopTellsTheFeaturesNothingWhenNoTaskChanged(t *testing.T) {
	l := (&cancelLoopProbe{}).loops(600)
	probe := &notifyProbe{}
	probe.install(l)
	if _, err := l.Tick(context.Background(), false); err != nil {
		t.Fatalf("tick：%v", err)
	}
	if len(probe.told) != 0 || len(probe.tenantReads) != 0 {
		t.Errorf("没有任务改了状态却交了 %v、读了租户 %v", probe.told, probe.tenantReads)
	}
}

// 这一轮的事务没有提交（后面的步骤出了错）：这一轮里的改动都已回滚，什么都不交。
func TestLoopTellsTheFeaturesNothingWhenTheRoundFails(t *testing.T) {
	p := &cancelLoopProbe{reaped: []lease.Reaped{{TaskID: notifyTestTask(1)}}, found: []lease.OverdueCancel{{TaskID: notifyTestTask(2)}}}
	p.anchorFails = true
	l := p.loops(600)
	verifyStubs(l, []string{notifyTestTask(3)}, func(string) (string, bool) { return domain.StatusDeadLetter, false })
	probe := &notifyProbe{}
	probe.install(l)
	if _, err := l.Tick(context.Background(), true); err == nil {
		t.Fatal("这一轮应当在打锚那一步失败")
	}
	if probe.committed || len(probe.told) != 0 {
		t.Errorf("这一轮没有提交却标记成已提交=%v、交了 %v", probe.committed, probe.told)
	}
}

// 读不到任务的租户时这一轮按失败处理：改动回滚，什么都不交。
func TestLoopFailsTheRoundWhenItCannotReadTheTenantOfAChangedTask(t *testing.T) {
	l := (&cancelLoopProbe{reaped: []lease.Reaped{{TaskID: notifyTestTask(1)}}}).loops(600)
	probe := &notifyProbe{tenantErr: errors.New("读租户故意失败")}
	probe.install(l)
	if _, err := l.Tick(context.Background(), false); err == nil {
		t.Fatal("读不到租户时这一轮应当失败")
	}
	if probe.committed || len(probe.told) != 0 {
		t.Errorf("这一轮没有提交却标记成已提交=%v、交了 %v", probe.committed, probe.told)
	}
}

// 没有登记 OnTaskChange 的循环（对着金样重放的单测、没有接通知的装配）：不为通知读租户。
func TestLoopWithoutOnTaskChangeReadsNoTenant(t *testing.T) {
	l := (&cancelLoopProbe{reaped: []lease.Reaped{{TaskID: notifyTestTask(1)}}}).loops(600)
	l.deps.taskTenant = func(context.Context, pgx.Tx, string) (string, error) {
		t.Error("没有登记提交后的通知却去读了任务的租户")
		return "", errors.New("不应读租户")
	}
	if _, err := l.Tick(context.Background(), false); err != nil {
		t.Fatalf("tick：%v", err)
	}
}
