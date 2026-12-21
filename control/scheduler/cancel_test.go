package scheduler

// 「取消 = 请求取消」在调度器这一层的单测，另有两条回收审计口径的用例。
// 全部不连库：lease / 审计 / 凭证 / 审批都换成桩。

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	cancelTestTask   = "3f2a9c4e-5b1d-4e6f-8a7b-9c0d1e2f3a4b"
	cancelTestWorker = "0b1c2d3e-4f50-4a6b-8c7d-8e9f0a1b2c3d"
	// 租户列要解析成 UUID，所以用例里的租户给的是 UUID
	cancelTestTenant = "11111111-2222-4333-8444-555555555555"
)

var cancelTestNow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

// cancelTestRow：running 任务的行，缺的列是 NULL。
func cancelTestRow() *py.OD {
	od := py.NewOD(
		"task_id", cancelTestTask,
		"tenant_id", cancelTestTenant,
		"mode", "ci",
		"priority", int64(0),
		"status", domain.StatusRunning,
		"type", "ci.actions",
		"capabilities_required", []any{},
		"isolation_requirement", "strong",
		"credentials_scope", []any{},
		"attempts", int64(0),
		"infra_failures", int64(0),
		"max_attempts", int64(1),
		"created_at", cancelTestNow,
		"started_at", cancelTestNow,
		"lease_owner", cancelTestWorker,
		"fencing_token", int64(3),
		"lease_expires_at", cancelTestNow.Add(300*time.Second),
	)
	od.Set("cancel_requested_at", nil)
	od.Set("cancel_reason", nil)
	return od
}

// cancelTestDict：扫一行任务、按接口应答的形状转成有序对象。
func cancelTestDict(t *testing.T, od *py.OD) *py.OD {
	t.Helper()
	task, err := scanTask(scTaskRow(od), false)
	if err != nil {
		t.Fatalf("扫任务行：%v", err)
	}
	return task.Custom()
}

func cancelTestRequest(t *testing.T, out *py.OD) *CancelRequest {
	t.Helper()
	got, _ := out.Get("cancel_request")
	if got == nil {
		return nil
	}
	request, ok := got.(*CancelRequest)
	if !ok {
		t.Fatalf("cancel_request 是 %s，期望 *CancelRequest", scTypeName(got))
	}
	return request
}

// 没被请求取消的任务：cancel_request 是 null。
func TestCancelRequestFieldsARunningTaskHasNoRequest(t *testing.T) {
	out := cancelTestDict(t, cancelTestRow())
	if request := cancelTestRequest(t, out); request != nil {
		t.Fatalf("没被请求取消的任务带出了 %+v", *request)
	}
	text, err := py.Dumps(out)
	if err != nil {
		t.Fatal(err)
	}
	if want := `"error":null,"cancel_request":null,`; !strings.Contains(text, want) {
		t.Errorf("应答里没有 %s：%s", want, text)
	}
}

// 被请求取消、任务还在工位手上：给出原因与请求时间，状态不变。
func TestCancelRequestFieldsARequestedCancelCarriesReasonAndTime(t *testing.T) {
	row := cancelTestRow()
	row.Set("cancel_requested_at", cancelTestNow)
	row.Set("cancel_reason", "run_cancelled")
	out := cancelTestDict(t, row)
	request := cancelTestRequest(t, out)
	if request == nil {
		t.Fatal("被请求取消的任务没有带出 cancel_request")
	}
	wantAt := ISO(&cancelTestNow)
	if request.Reason == nil || *request.Reason != "run_cancelled" || request.RequestedAt == nil || *request.RequestedAt != *wantAt {
		t.Fatalf("cancel_request 是 %+v，期望 reason=run_cancelled requested_at=%s", *request, *wantAt)
	}
	// 状态不变：任务还在工位手上
	if status, _ := out.Get("status"); status != domain.StatusRunning {
		t.Errorf("状态是 %v，期望 %s", status, domain.StatusRunning)
	}
	text, err := py.Dumps(out)
	if err != nil {
		t.Fatal(err)
	}
	want := `"cancel_request":{"reason":"run_cancelled","requested_at":"2026-12-07T12:00:00Z"}`
	if !strings.Contains(text, want) {
		t.Errorf("应答里的 cancel_request 不对，期望 %s：%s", want, text)
	}
}

// 任务终结之后不再带出取消请求（工位交回作业结果后 cancel_request 变回 null）。
func TestCancelRequestFieldsAFinishedTaskNoLongerCarriesTheRequest(t *testing.T) {
	for _, status := range []string{domain.StatusCompleted, domain.StatusDeadLetter, domain.StatusQueued, domain.StatusLeaseExpired} {
		row := cancelTestRow()
		row.Set("status", status)
		row.Set("cancel_requested_at", cancelTestNow)
		row.Set("cancel_reason", "run_cancelled")
		if request := cancelTestRequest(t, cancelTestDict(t, row)); request != nil {
			t.Errorf("%s 的任务带出了 %+v", status, *request)
		}
	}
	// 工位手上的四种状态都算「还没结束」
	for _, status := range []string{domain.StatusClaimed, domain.StatusRunning, domain.StatusVerifying, domain.StatusWaitingHuman} {
		row := cancelTestRow()
		row.Set("status", status)
		row.Set("cancel_requested_at", cancelTestNow)
		row.Set("cancel_reason", "run_cancelled")
		if request := cancelTestRequest(t, cancelTestDict(t, row)); request == nil {
			t.Errorf("%s 的任务没有带出 cancel_request", status)
		}
	}
	// 只记了时间、原因缺失：原因给出 null
	row := cancelTestRow()
	row.Set("cancel_requested_at", cancelTestNow)
	request := cancelTestRequest(t, cancelTestDict(t, row))
	if request == nil || request.Reason != nil || request.RequestedAt == nil {
		t.Errorf("没有原因的取消请求是 %+v，期望 reason=null", request)
	}
}

// cancelEntryProbe：scheduler.cancel 经手的几个模块的桩，记下调用。
type cancelEntryProbe struct {
	events    []audit.Entry
	revoked   []string
	approvals []string
	cancels   []string // lease.cancel 收到的 (task_id, reason)
}

func (p *cancelEntryProbe) service(final string) *Service {
	reason := func(reason string) string { return reason }
	return &Service{
		CancelApprovals: func(_ context.Context, _ pgx.Tx, taskID string) ([]string, error) {
			p.approvals = append(p.approvals, taskID)
			return nil, nil
		},
		deps: serviceDeps{
			leaseCancel: func(_ context.Context, _ pgx.Tx, taskID, why string) (string, error) {
				p.cancels = append(p.cancels, taskID+" "+reason(why))
				return final, nil
			},
			revokeForTask: func(_ context.Context, _ pgx.Tx, taskID, why string) (int, error) {
				p.revoked = append(p.revoked, why)
				return 0, nil
			},
			recordTask: func(_ context.Context, _ pgx.Tx, taskID string, e audit.Entry) (*audit.Event, error) {
				p.events = append(p.events, e)
				return &audit.Event{}, nil
			},
			getTask: func(_ context.Context, _ pgx.Tx, taskID string) (*Task, error) {
				return &Task{TaskID: taskID}, nil
			},
		},
	}
}

// 工位手上的任务被取消：只记一条 task.cancel_requested；凭证留给收尾步骤用，审批请求等任务终结时再作废。
func TestCancelEntriesRequestingACancelOnABusyTaskLeasesItAlone(t *testing.T) {
	p := &cancelEntryProbe{}
	got, err := p.service(lease.CancelRequested).Cancel(context.Background(), nil, cancelTestTask, "admin:root", "by_user")
	if err != nil {
		t.Fatalf("cancel：%v", err)
	}
	if got == nil || got.TaskID != cancelTestTask {
		t.Fatalf("cancel 回的任务是 %+v", got)
	}
	if len(p.events) != 1 || p.events[0].Type != audit.TaskCancelRequested {
		t.Fatalf("审计事件是 %+v，期望只有一条 %s", p.events, audit.TaskCancelRequested)
	}
	if actor := p.events[0].Actor; actor != "admin:root" {
		t.Errorf("审计的操作人是 %q，期望 admin:root", actor)
	}
	if reason := dictGet(p.events[0].Payload, "reason"); reason != "by_user" {
		t.Errorf("审计载荷里的 reason 是 %v，期望 by_user", reason)
	}
	if len(p.revoked) != 0 || len(p.approvals) != 0 {
		t.Errorf("凭证被吊销 %v 次、审批被作废 %v 次，期望都是 0", p.revoked, p.approvals)
	}
	if !slices.Equal(p.cancels, []string{cancelTestTask + " by_user"}) {
		t.Errorf("lease.cancel 收到 %v", p.cancels)
	}
}

// 重复取消一个已在等收尾的任务：原样返回任务，不再记 task.cancel_requested。
func TestCancelEntriesARepeatedCancelRequestAddsNoSecondAuditEntry(t *testing.T) {
	p := &cancelEntryProbe{}
	got, err := p.service(lease.CancelAlreadyRequested).Cancel(context.Background(), nil, cancelTestTask, "admin:other", "by_user")
	if err != nil {
		t.Fatalf("cancel：%v", err)
	}
	if got == nil || got.TaskID != cancelTestTask {
		t.Fatalf("cancel 回的任务是 %+v", got)
	}
	if len(p.events) != 0 || len(p.revoked) != 0 || len(p.approvals) != 0 {
		t.Errorf("重复请求记了 %+v 条审计、吊销 %v、作废审批 %v，期望都没有", p.events, p.revoked, p.approvals)
	}
}

// 没人认领的任务取消：照旧直接终结——作废审批、吊销凭证、记 task.cancelled。
func TestCancelEntriesCancellingAQueuedTaskStillEndsIt(t *testing.T) {
	p := &cancelEntryProbe{}
	if _, err := p.service(domain.StatusDeadLetter).Cancel(context.Background(), nil, cancelTestTask, "admin:root", "by_user"); err != nil {
		t.Fatalf("cancel：%v", err)
	}
	if len(p.events) != 1 || p.events[0].Type != audit.TaskCancelled {
		t.Fatalf("审计事件是 %+v，期望只有一条 %s", p.events, audit.TaskCancelled)
	}
	if payload := p.events[0].Payload; dictGet(payload, "reason") != "by_user" || dictGet(payload, "final_status") != domain.StatusDeadLetter {
		t.Errorf("task.cancelled 的载荷是 %v", payload)
	}
	if !slices.Equal(p.revoked, []string{"cancelled"}) || !slices.Equal(p.approvals, []string{cancelTestTask}) {
		t.Errorf("吊销凭证 %v、作废审批 %v", p.revoked, p.approvals)
	}
}

// 走到「直接终结」那一步时审批服务没接线：报错，不吞掉。
func TestCancelEntriesAnUnwiredApprovalServiceIsAnError(t *testing.T) {
	p := &cancelEntryProbe{}
	svc := p.service(domain.StatusDeadLetter)
	svc.CancelApprovals = nil
	if _, err := svc.Cancel(context.Background(), nil, cancelTestTask, "admin:root", "by_user"); err == nil {
		t.Fatal("审批服务没接线却没有报错")
	}
}

// ─────────────────────────────────────────────────────────────
// 周期循环：宽限期兜底与回收审计口径
// ─────────────────────────────────────────────────────────────

// cancelLoopProbe：全桩的循环，记下每一步收到的参数。
type cancelLoopProbe struct {
	olderThan   time.Time
	found       []lease.OverdueCancel
	forced      []string // (task_id, reason)
	reaped      []lease.Reaped
	requeueTo   string
	cancelWhy   *string // lease.cancel_reason 的回值
	events      []audit.Entry
	revoked     []string
	approvals   []string
	anchors     int
	anchorFails bool
}

func (p *cancelLoopProbe) loops(grace int) *Loops {
	return &Loops{
		ReapInterval:        time.Second,
		AnchorInterval:      time.Hour,
		CancelGraceSeconds:  grace,
		JobLogRetentionDays: 0,
		Now:                 func() time.Time { return cancelTestNow },
		Monotonic:           func() float64 { return 100 },
		CancelApprovals: func(_ context.Context, _ pgx.Tx, taskID string) ([]string, error) {
			p.approvals = append(p.approvals, taskID)
			return nil, nil
		},
		deps: loopsDeps{
			inTx:        func(_ context.Context, fn func(pgx.Tx) error) error { return fn(nil) },
			systemRenew: func(context.Context, pgx.Tx) (int, error) { return 0, nil },
			reapExpired: func(context.Context, pgx.Tx) ([]lease.Reaped, error) { return p.reaped, nil },
			requeueAfterExpiry: func(_ context.Context, _ pgx.Tx, taskID string) (string, error) {
				return p.requeueTo, nil
			},
			cancelReason: func(context.Context, pgx.Tx, string) (*string, error) { return p.cancelWhy, nil },
			cancelOverdue: func(_ context.Context, _ pgx.Tx, olderThan time.Time) ([]lease.OverdueCancel, error) {
				p.olderThan = olderThan
				return p.found, nil
			},
			forceCancel: func(_ context.Context, _ pgx.Tx, taskID, reason string) (string, error) {
				p.forced = append(p.forced, taskID+" "+reason)
				return domain.StatusDeadLetter, nil
			},
			revokeForTask: func(_ context.Context, _ pgx.Tx, taskID, why string) (int, error) {
				p.revoked = append(p.revoked, why)
				return 0, nil
			},
			recordTask: func(_ context.Context, _ pgx.Tx, taskID string, e audit.Entry) (*audit.Event, error) {
				p.events = append(p.events, e)
				return &audit.Event{}, nil
			},
			createAnchor: func(context.Context, pgx.Tx, time.Time) (*audit.AnchorResult, error) {
				p.anchors++
				if p.anchorFails {
					return nil, errors.New("打锚故意失败")
				}
				return nil, nil
			},
		},
	}
}

// 请求取消后过了宽限期还在工位手上的任务：直接收回——作废审批、吊销凭证、记一条 forced 的 task.cancelled。
func TestLoopForcesOverdueCancelsATaskStillRunningAfterTheGracePeriodIsTakenBack(t *testing.T) {
	p := &cancelLoopProbe{found: []lease.OverdueCancel{{TaskID: cancelTestTask, Reason: py.Strp("run_cancelled")}}}
	out, err := p.loops(600).Tick(context.Background(), false)
	if err != nil {
		t.Fatalf("tick：%v", err)
	}
	if out.ForcedCancelled != 1 {
		t.Errorf("forced_cancelled 是 %d，期望 1", out.ForcedCancelled)
	}
	// 扫的是「请求取消已超过宽限期」的任务；宽限期取自配置（缺省 600 秒）
	if waited := cancelTestNow.Sub(p.olderThan); waited != 600*time.Second {
		t.Errorf("宽限期是 %s，期望 600 秒", waited)
	}
	if !slices.Equal(p.forced, []string{cancelTestTask + " run_cancelled"}) {
		t.Errorf("强制收回 %v", p.forced)
	}
	if len(p.events) != 1 || p.events[0].Type != audit.TaskCancelled {
		t.Fatalf("审计事件是 %+v，期望只有一条 %s", p.events, audit.TaskCancelled)
	}
	payload := p.events[0].Payload
	if dictGet(payload, "forced") != true || dictGet(payload, "reason") != "run_cancelled" || dictGet(payload, "final_status") != domain.StatusDeadLetter {
		t.Errorf("task.cancelled 的载荷是 %v", payload)
	}
	if actor := p.events[0].Actor; actor != "control" {
		t.Errorf("审计的操作人是 %q，期望 control", actor)
	}
	if !slices.Equal(p.approvals, []string{cancelTestTask}) || !slices.Equal(p.revoked, []string{"cancelled"}) {
		t.Errorf("作废审批 %v、吊销凭证 %v", p.approvals, p.revoked)
	}
	stats, _ := out.Dict().Get("forced_cancelled")
	if stats != int64(1) {
		t.Errorf("统计里的 forced_cancelled 是 %v，期望 1", stats)
	}
}

// 工位在宽限期内收了尾：扫不到要强制收回的任务，什么都不做。
func TestLoopForcesOverdueCancelsNothingIsForcedWhenTheWorkerFinishedInTime(t *testing.T) {
	p := &cancelLoopProbe{}
	out, err := p.loops(600).Tick(context.Background(), false)
	if err != nil {
		t.Fatalf("tick：%v", err)
	}
	if out.ForcedCancelled != 0 || len(p.forced) != 0 {
		t.Errorf("forced_cancelled 是 %d、强制收回 %v，期望 0 / 空", out.ForcedCancelled, p.forced)
	}
	if len(p.events) != 0 || len(p.approvals) != 0 || len(p.revoked) != 0 {
		t.Errorf("没有超时的取消请求却记了 %+v、作废审批 %v、吊销凭证 %v", p.events, p.approvals, p.revoked)
	}
}

// 宽限期取自配置；没写原因的任务收回时原因记 cancelled。
func TestLoopForcesOverdueCancelsTheGracePeriodIsConfigurable(t *testing.T) {
	p := &cancelLoopProbe{found: []lease.OverdueCancel{{TaskID: cancelTestTask}}}
	if _, err := p.loops(120).Tick(context.Background(), false); err != nil {
		t.Fatalf("tick：%v", err)
	}
	if waited := cancelTestNow.Sub(p.olderThan); waited != 120*time.Second {
		t.Errorf("宽限期是 %s，期望 120 秒", waited)
	}
	if !slices.Equal(p.forced, []string{cancelTestTask + " cancelled"}) {
		t.Errorf("强制收回 %v，期望原因记 cancelled", p.forced)
	}
	// 空串的原因同样按 cancelled 记
	p = &cancelLoopProbe{found: []lease.OverdueCancel{{TaskID: cancelTestTask, Reason: py.Strp("")}}}
	if _, err := p.loops(120).Tick(context.Background(), false); err != nil {
		t.Fatalf("tick：%v", err)
	}
	if !slices.Equal(p.forced, []string{cancelTestTask + " cancelled"}) {
		t.Errorf("强制收回 %v，期望原因记 cancelled", p.forced)
	}
}

// 扫到的任务在收回之前已经自己结束了（工位刚交回结果）：不再记账。
func TestLoopForcesOverdueCancelsATaskThatFinishedOnItsOwnIsNotRecorded(t *testing.T) {
	p := &cancelLoopProbe{found: []lease.OverdueCancel{{TaskID: cancelTestTask}}}
	l := p.loops(600)
	l.deps.forceCancel = func(_ context.Context, _ pgx.Tx, taskID, reason string) (string, error) {
		return domain.StatusCompleted, nil
	}
	out, err := l.Tick(context.Background(), false)
	if err != nil {
		t.Fatalf("tick：%v", err)
	}
	if out.ForcedCancelled != 0 || len(p.events) != 0 || len(p.approvals) != 0 || len(p.revoked) != 0 {
		t.Errorf("已结束的任务被记成 forced=%d、审计 %+v、审批 %v、凭证 %v", out.ForcedCancelled, p.events, p.approvals, p.revoked)
	}
}

// 已被请求取消的任务失联后：不重派、按取消终结——审计记 task.cancelled（带原因），审批一并作废。
func TestLoopReapRecordsACancelForATaskThatWasAskedToCancel(t *testing.T) {
	p := &cancelLoopProbe{reaped: []lease.Reaped{{TaskID: cancelTestTask, OldOwner: cancelTestWorker}},
		requeueTo: domain.StatusDeadLetter, cancelWhy: py.Strp("run_cancelled")}
	out, err := p.loops(600).Tick(context.Background(), false)
	if err != nil {
		t.Fatalf("tick：%v", err)
	}
	if out.Reaped != 1 || out.DeadLettered != 1 || out.Requeued != 0 || out.ForcedCancelled != 0 {
		t.Errorf("统计不对：%+v", out)
	}
	// 失联的那一条照记（task.lease_expired），收尾的那一条按取消记
	if len(p.events) != 2 || p.events[0].Type != audit.TaskLeaseExpired || p.events[1].Type != audit.TaskCancelled {
		t.Fatalf("审计事件是 %+v，期望 task.lease_expired 之后一条 %s", p.events, audit.TaskCancelled)
	}
	payload := p.events[1].Payload
	if dictGet(payload, "reason") != "run_cancelled" || dictGet(payload, "final_status") != domain.StatusDeadLetter {
		t.Errorf("task.cancelled 的载荷是 %v", payload)
	}
	if actor := p.events[1].Actor; actor != "reaper" {
		t.Errorf("审计的操作人是 %q，期望 reaper", actor)
	}
	if !slices.Equal(p.approvals, []string{cancelTestTask}) || !slices.Equal(p.revoked, []string{"lease_expired"}) {
		t.Errorf("作废审批 %v、吊销凭证 %v", p.approvals, p.revoked)
	}
}

// 没被请求取消的任务失联：照旧记 task.dead_letter / task.requeued，不动审批。
func TestLoopReapStillRecordsDeadLetterForAnOrdinaryLostTask(t *testing.T) {
	for _, c := range []struct {
		final    string
		event    string
		requeued int64
	}{
		{domain.StatusDeadLetter, audit.TaskDeadLetter, 0},
		{domain.StatusQueued, audit.TaskRequeued, 1},
	} {
		p := &cancelLoopProbe{reaped: []lease.Reaped{{TaskID: cancelTestTask}}, requeueTo: c.final}
		out, err := p.loops(600).Tick(context.Background(), false)
		if err != nil {
			t.Fatalf("tick（%s）：%v", c.final, err)
		}
		if out.Requeued != c.requeued {
			t.Errorf("%s：requeued 是 %d，期望 %d", c.final, out.Requeued, c.requeued)
		}
		if len(p.events) != 2 || p.events[0].Type != audit.TaskLeaseExpired || p.events[1].Type != c.event {
			t.Fatalf("%s：审计事件是 %+v，期望 task.lease_expired 之后一条 %s", c.final, p.events, c.event)
		}
		if payload := p.events[1].Payload; dictGet(payload, "reason") != nil || dictGet(payload, "final_status") != c.final {
			t.Errorf("%s：审计载荷是 %v", c.final, payload)
		}
		if len(p.approvals) != 0 || !slices.Equal(p.revoked, []string{"lease_expired"}) {
			t.Errorf("%s：作废审批 %v、吊销凭证 %v", c.final, p.approvals, p.revoked)
		}
	}
}
