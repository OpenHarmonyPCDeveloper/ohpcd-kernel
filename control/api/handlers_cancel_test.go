package api

// 工位侧两条接口在「取消 = 请求取消」下的单测。
// 经手的函数全换成只记账的桩（runner_stubs.go），不连库。

import (
	"context"
	"slices"
	"testing"
	"time"

	"math/big"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	cancelAPITask   = "3f2" + "a9c4e-5b1d-4e6f-8" + "a7b-9c0d1e2f3a4b"
	cancelAPIWorker = "0b1" + "c2d3e-4f50-4a6b-8" + "c7d-8e9f0a1b2c3d"
)

var cancelAPINow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func cancelAPIRequest(body *py.OD) *Request {
	return &Request{
		Body: body,
		Path: map[string]string{"task_id": cancelAPITask},
		Auth: Identity{
			Worker:  &credential.WorkerIdentity{WorkerID: cancelAPIWorker, TenantID: "t", JTI: "jti"},
			Fencing: big.NewInt(3),
		},
	}
}

func cancelAPIData(t *testing.T, got any, err error) *py.OD {
	t.Helper()
	if err != nil {
		t.Fatalf("接口报错：%v", err)
	}
	od, ok := got.(*py.OD)
	if !ok {
		t.Fatalf("应答是 %T，期望对象", got)
	}
	return od
}

// cancelAPITaskRow：桩的 get 回的任务行。
func cancelAPITaskRow(status string, requested bool) *scheduler.Task {
	task := &scheduler.Task{Status: status, MaxAttempts: 1, Attempts: 0}
	if requested {
		at := "t"
		task.CancelRequest = &scheduler.CancelRequest{Reason: py.Strp("run_cancelled"), RequestedAt: &at}
	}
	return task
}

// ─────────────────────────────────────────────────────────────
// 心跳
// ─────────────────────────────────────────────────────────────

// 这条任务已被请求取消：心跳应答的 task_status 回 cancel_requested；租日照常续。
func TestHeartbeatACancelledTaskIsAnnouncedToTheWorker(t *testing.T) {
	var renewed []string
	h := &Handlers{runner: &runnerStubs{
		tx: func(_ context.Context, fn func(pgx.Tx) error) error { return fn(nil) },
		get: func(_ context.Context, _ pgx.Tx, taskID string) (*scheduler.Task, error) {
			return cancelAPITaskRow(domain.StatusRunning, true), nil
		},
		renew: func(_ context.Context, _ pgx.Tx, f lease.Fenced) (time.Time, error) {
			renewed = append(renewed, f.TaskID)
			return cancelAPINow, nil
		},
		heartbeatWorker: func(context.Context, pgx.Tx, string, bool) error { return nil },
	}}
	body := py.NewOD("task_id", cancelAPITask, "fencing_token", int64(3))
	got, err := h.heartbeat(context.Background(), cancelAPIRequest(body))
	data := cancelAPIData(t, got, err)
	if got, _ := data.Get("task_status"); got != lease.CancelRequested {
		t.Errorf("task_status 是 %v，期望 %s", got, lease.CancelRequested)
	}
	if got, _ := data.Get("renewed"); got != true {
		t.Errorf("renewed 是 %v，期望 true", got)
	}
	if !slices.Equal(renewed, []string{cancelAPITask}) {
		t.Errorf("续租的任务是 %v，期望 %s", renewed, cancelAPITask)
	}
}

// 没被请求取消的任务：task_status 回它自己的状态。
func TestHeartbeatAnOrdinaryTaskReportsItsOwnStatus(t *testing.T) {
	h := &Handlers{runner: &runnerStubs{
		tx: func(_ context.Context, fn func(pgx.Tx) error) error { return fn(nil) },
		get: func(_ context.Context, _ pgx.Tx, taskID string) (*scheduler.Task, error) {
			return cancelAPITaskRow(domain.StatusWaitingHuman, false), nil
		},
		renew:           func(context.Context, pgx.Tx, lease.Fenced) (time.Time, error) { return cancelAPINow, nil },
		heartbeatWorker: func(context.Context, pgx.Tx, string, bool) error { return nil },
	}}
	body := py.NewOD("task_id", cancelAPITask, "fencing_token", int64(3))
	got, err := h.heartbeat(context.Background(), cancelAPIRequest(body))
	data := cancelAPIData(t, got, err)
	if got, _ := data.Get("task_status"); got != domain.StatusWaitingHuman {
		t.Errorf("task_status 是 %v，期望 %s", got, domain.StatusWaitingHuman)
	}
}

// ─────────────────────────────────────────────────────────────
// 失败上报
// ─────────────────────────────────────────────────────────────

type cancelFailProbe struct {
	events    []audit.Entry
	finished  []lease.Fenced
	finishedW []string
	failed    []lease.Failure
	revoked   []string
	approvals []string
	settled   []string
	cancels   []string // lease.cancel 收到的 (task_id, reason)
}

// cancelFailHandlers：/fail 经手的函数全换成桩；failFinal 是失败处置（lease.mark_failed）的回值。
func cancelFailHandlers(p *cancelFailProbe, reads []*scheduler.Task, failFinal string) *Handlers {
	next := 0
	return &Handlers{runner: &runnerStubs{
		tx: func(_ context.Context, fn func(pgx.Tx) error) error { return fn(nil) },
		get: func(_ context.Context, _ pgx.Tx, taskID string) (*scheduler.Task, error) {
			task := reads[len(reads)-1]
			if next < len(reads) {
				task = reads[next]
				next++
			}
			return task, nil
		},
		finishCancelled: func(_ context.Context, _ pgx.Tx, f lease.Fenced, errorText string) error {
			p.finished = append(p.finished, f)
			p.finishedW = append(p.finishedW, errorText)
			return nil
		},
		markFailed: func(_ context.Context, _ pgx.Tx, in lease.Failure) (string, error) {
			p.failed = append(p.failed, in)
			return failFinal, nil
		},
		cancel: func(_ context.Context, _ pgx.Tx, taskID, reason string, _ bool) (string, error) {
			p.cancels = append(p.cancels, taskID+" "+reason)
			return domain.StatusDeadLetter, nil
		},
		approvals: func(_ context.Context, _ pgx.Tx, taskID string) ([]string, error) {
			p.approvals = append(p.approvals, taskID)
			return nil, nil
		},
		revoke: func(_ context.Context, _ pgx.Tx, _ string, reason string) (int, error) {
			p.revoked = append(p.revoked, reason)
			return 0, nil
		},
		audit: func(_ context.Context, _ pgx.Tx, _ string, e audit.Entry) (*audit.Event, error) {
			p.events = append(p.events, e)
			return nil, nil
		},
		settle: func(_ context.Context, _ pgx.Tx, change TaskChange) error {
			p.settled = append(p.settled, change.TaskID)
			return nil
		},
	}}
}

func cancelFailSend(t *testing.T, h *Handlers) *py.OD {
	t.Helper()
	body := py.NewOD("error", "操作已被取消", "is_infra_error", false)
	got, err := h.reportFailure(context.Background(), cancelAPIRequest(body))
	return cancelAPIData(t, got, err)
}

func cancelFailEventTypes(p *cancelFailProbe) []string {
	var out []string
	for _, e := range p.events {
		out = append(out, e.Type)
	}
	return out
}

// 工位收尾之后的那次上报：不走失败处置（不重试、不计次），按取消终结，原因取请求取消时给的那个。
func TestReportFailureTheReportThatEndsACancelledTask(t *testing.T) {
	p := &cancelFailProbe{}
	h := cancelFailHandlers(p, []*scheduler.Task{cancelAPITaskRow(domain.StatusRunning, true)}, domain.StatusDeadLetter)
	data := cancelFailSend(t, h)
	if got, _ := data.Get("status"); got != domain.StatusDeadLetter {
		t.Errorf("status 是 %v，期望 dead_letter", got)
	}
	if len(p.failed) != 0 {
		t.Errorf("走了失败处置 %d 次，期望 0 次", len(p.failed))
	}
	if len(p.finished) != 1 || p.finishedW[0] != "run_cancelled" {
		t.Fatalf("按取消终结 %d 次、原因 %v，期望 1 次、原因 run_cancelled", len(p.finished), p.finishedW)
	}
	// 带着工位自己的身份与 fencing
	if f := p.finished[0]; f.TaskID != cancelAPITask || f.WorkerID != cancelAPIWorker || f.FencingToken != 3 {
		t.Errorf("finish_cancelled 收到 %+v", f)
	}
	if !slices.Equal(cancelFailEventTypes(p), []string{audit.TaskCancelled}) {
		t.Errorf("审计事件是 %v，期望只有 task.cancelled", cancelFailEventTypes(p))
	}
	if actor := p.events[0].Actor; actor != "worker:"+cancelAPIWorker {
		t.Errorf("审计的操作人是 %q", actor)
	}
	if payload := p.events[0].Payload; cancelPayloadText(payload, "error") != "操作已被取消" || cancelPayloadText(payload, "final") != domain.StatusDeadLetter {
		t.Errorf("审计载荷是 %v", payload)
	}
	if !slices.Equal(p.approvals, []string{cancelAPITask}) { // 等着人审的请求一并作废
		t.Errorf("作废审批 %v，期望 [%s]", p.approvals, cancelAPITask)
	}
	if !slices.Equal(p.revoked, []string{"failed"}) {
		t.Errorf("吊销凭证的原因 %v", p.revoked)
	}
	if !slices.Equal(p.settled, []string{cancelAPITask}) { // 就地推进 run
		t.Errorf("推进 run %v", p.settled)
	}
}

// 没被请求取消的任务：失败处置照旧。
func TestReportFailureAnOrdinaryFailureIsUnchanged(t *testing.T) {
	p := &cancelFailProbe{}
	h := cancelFailHandlers(p, []*scheduler.Task{cancelAPITaskRow(domain.StatusRunning, false)}, domain.StatusQueued)
	data := cancelFailSend(t, h)
	if got, _ := data.Get("status"); got != domain.StatusQueued {
		t.Errorf("status 是 %v，期望 queued", got)
	}
	if len(p.finished) != 0 || len(p.failed) != 1 {
		t.Fatalf("按取消终结 %d 次、失败处置 %d 次，期望 0 / 1", len(p.finished), len(p.failed))
	}
	if in := p.failed[0]; in.Error != "操作已被取消" || in.IsInfraError || in.MaxAttempts != 1 || in.Attempts != 0 || in.DeadlineAt != nil {
		t.Errorf("失败处置收到 %+v", in)
	}
	if !slices.Equal(cancelFailEventTypes(p), []string{audit.TaskFailed}) {
		t.Errorf("审计事件是 %v，期望只有 task.failed", cancelFailEventTypes(p))
	}
	if payload := p.events[0].Payload; cancelPayloadText(payload, "final") != domain.StatusQueued {
		t.Errorf("审计载荷是 %v", payload)
	}
	if len(p.approvals) != 0 {
		t.Errorf("作废审批 %v，期望没有", p.approvals)
	}
}

// 读到任务时还没人请求取消，失败处置把它重排回队列——而请求恰好落在这两步之间：不回队列，按取消终结。
func TestReportFailureACancelRequestThatLandsMidwayDoesNotRequeue(t *testing.T) {
	p := &cancelFailProbe{}
	requested := cancelAPITaskRow(domain.StatusQueued, true)
	h := cancelFailHandlers(p, []*scheduler.Task{cancelAPITaskRow(domain.StatusRunning, false), requested}, domain.StatusQueued)
	data := cancelFailSend(t, h)
	if got, _ := data.Get("status"); got != domain.StatusDeadLetter {
		t.Errorf("status 是 %v，期望 dead_letter", got)
	}
	if !slices.Equal(p.cancels, []string{cancelAPITask + " run_cancelled"}) {
		t.Errorf("lease.cancel 收到 %v，期望按 run_cancelled 终结", p.cancels)
	}
	if !slices.Equal(cancelFailEventTypes(p), []string{audit.TaskCancelled}) {
		t.Errorf("审计事件是 %v，期望只有 task.cancelled", cancelFailEventTypes(p))
	}
	if len(p.finished) != 0 || len(p.failed) != 1 {
		t.Errorf("按取消终结 %d 次、失败处置 %d 次，期望 0 / 1", len(p.finished), len(p.failed))
	}
	if !slices.Equal(p.approvals, []string{cancelAPITask}) {
		t.Errorf("作废审批 %v，期望 [%s]", p.approvals, cancelAPITask)
	}
}

// 原因缺失的取消请求：按 cancelled 结案。
func TestReportFailureACancelRequestWithoutAReasonEndsAsCancelled(t *testing.T) {
	p := &cancelFailProbe{}
	task := &scheduler.Task{Status: domain.StatusRunning, MaxAttempts: 1, CancelRequest: &scheduler.CancelRequest{}}
	h := cancelFailHandlers(p, []*scheduler.Task{task}, domain.StatusDeadLetter)
	cancelFailSend(t, h)
	if len(p.finishedW) != 1 || p.finishedW[0] != "cancelled" {
		t.Errorf("按取消终结的原因是 %v，期望 cancelled", p.finishedW)
	}
}

// cancelPayloadText：审计载荷（JSON 形状的对象）里的一列文本；没有就是空串。
func cancelPayloadText(payload any, key string) string {
	od, ok := payload.(*py.OD)
	if !ok {
		return ""
	}
	v, _ := od.Get(key)
	text, _ := v.(string)
	return text
}
