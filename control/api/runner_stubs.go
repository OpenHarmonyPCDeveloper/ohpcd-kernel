package api

// 工位侧两条接口（心跳 / 失败上报）的测试口子：经手的函数换成只记账的桩，每一项 nil = 真函数。
//
// 例外是 taskCredential（任务级凭据的签发与换新，协议 1.3）：不连库的单测里工位身份没有协议版本、调用方也不会要凭据，
// 但口子在场而没接这一项时直接回「没有凭据」，不去连库。

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/registry"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
)

type runnerStubs struct {
	tx              func(ctx context.Context, fn func(pgx.Tx) error) error
	get             func(ctx context.Context, tx pgx.Tx, taskID string) (*scheduler.Task, error)
	renew           func(ctx context.Context, tx pgx.Tx, f lease.Fenced) (time.Time, error)
	heartbeatWorker func(ctx context.Context, tx pgx.Tx, workerID string, available bool) error
	finishCancelled func(ctx context.Context, tx pgx.Tx, f lease.Fenced, errorText string) error
	markFailed      func(ctx context.Context, tx pgx.Tx, in lease.Failure) (string, error)
	cancel          func(ctx context.Context, tx pgx.Tx, taskID, reason string, force bool) (string, error)
	approvals       func(ctx context.Context, tx pgx.Tx, taskID string) ([]string, error)
	revoke          func(ctx context.Context, tx pgx.Tx, taskID, reason string) (int, error)
	audit           func(ctx context.Context, tx pgx.Tx, taskID string, e audit.Entry) (*audit.Event, error)
	settle          func(ctx context.Context, tx pgx.Tx, change TaskChange) error
	// taskCredential：签发（renew = false）或按需换新（renew = true）一枚任务级凭据；不需要换新时回 (nil, nil)。
	taskCredential func(ctx context.Context, tx pgx.Tx, taskID, workerID string, fencing int64, renew bool) (*credential.TaskCredential, error)
	// runtime：按心跳（或认领请求）带来的 Runner 版本号与「清理未完成」状态更新工位（协议 1.4）；两项都是 nil 时不查库。
	runtime func(ctx context.Context, tx pgx.Tx, workerID string, runnerVersion *string, cleaning *bool) error
}

func (h *Handlers) runnerTx(ctx context.Context, fn func(pgx.Tx) error) error {
	if h.runner != nil && h.runner.tx != nil {
		return h.runner.tx(ctx, fn)
	}
	return h.Tx(ctx, fn)
}

func (h *Handlers) runnerGet(ctx context.Context, tx pgx.Tx, taskID string) (*scheduler.Task, error) {
	if h.runner != nil && h.runner.get != nil {
		return h.runner.get(ctx, tx, taskID)
	}
	return h.Svc.Scheduler.Get(ctx, tx, taskID)
}

func (h *Handlers) runnerRenew(ctx context.Context, tx pgx.Tx, f lease.Fenced) (time.Time, error) {
	if h.runner != nil && h.runner.renew != nil {
		return h.runner.renew(ctx, tx, f)
	}
	return lease.Renew(ctx, tx, f)
}

func (h *Handlers) runnerHeartbeatWorker(ctx context.Context, tx pgx.Tx, workerID string, available bool) error {
	if h.runner != nil && h.runner.heartbeatWorker != nil {
		return h.runner.heartbeatWorker(ctx, tx, workerID, available)
	}
	return lease.HeartbeatWorker(ctx, tx, workerID, available)
}

// runnerSetRuntime：协议 1.4 的两项（Runner 版本号、清理未完成）落库。两项都是 nil 时不去连库。
func (h *Handlers) runnerSetRuntime(ctx context.Context, tx pgx.Tx, workerID string, runnerVersion *string, cleaning *bool) error {
	if runnerVersion == nil && cleaning == nil {
		return nil
	}
	if h.runner != nil && h.runner.runtime != nil {
		return h.runner.runtime(ctx, tx, workerID, runnerVersion, cleaning)
	}
	return registry.SetWorkerRuntime(ctx, tx, workerID, runnerVersion, cleaning)
}

func (h *Handlers) runnerFinishCancelled(ctx context.Context, tx pgx.Tx, f lease.Fenced, errorText string) error {
	if h.runner != nil && h.runner.finishCancelled != nil {
		return h.runner.finishCancelled(ctx, tx, f, errorText)
	}
	return lease.FinishCancelled(ctx, tx, f, errorText)
}

func (h *Handlers) runnerMarkFailed(ctx context.Context, tx pgx.Tx, in lease.Failure) (string, error) {
	if h.runner != nil && h.runner.markFailed != nil {
		return h.runner.markFailed(ctx, tx, in)
	}
	return lease.MarkFailed(ctx, tx, in)
}

func (h *Handlers) runnerCancel(ctx context.Context, tx pgx.Tx, taskID, reason string, force bool) (string, error) {
	if h.runner != nil && h.runner.cancel != nil {
		return h.runner.cancel(ctx, tx, taskID, reason, force)
	}
	return lease.Cancel(ctx, tx, taskID, reason, force)
}

func (h *Handlers) runnerApprovals(ctx context.Context, tx pgx.Tx, taskID string) ([]string, error) {
	if h.runner != nil && h.runner.approvals != nil {
		return h.runner.approvals(ctx, tx, taskID)
	}
	return h.Svc.Approval.CancelForTask(ctx, tx, taskID)
}

func (h *Handlers) runnerRevoke(ctx context.Context, tx pgx.Tx, taskID, reason string) (int, error) {
	if h.runner != nil && h.runner.revoke != nil {
		return h.runner.revoke(ctx, tx, taskID, reason)
	}
	return h.Svc.Credentials.RevokeForTask(ctx, tx, taskID, reason)
}

func (h *Handlers) runnerAudit(ctx context.Context, tx pgx.Tx, taskID string, e audit.Entry) (*audit.Event, error) {
	if h.runner != nil && h.runner.audit != nil {
		return h.runner.audit(ctx, tx, taskID, e)
	}
	return audit.RecordTask(ctx, tx, taskID, e)
}

// runnerSettle：任务被工位终结（失败进死信、按取消终结）之后，各功能包登记的同步处理（见 feature.go）。
func (h *Handlers) runnerSettle(ctx context.Context, tx pgx.Tx, change TaskChange) error {
	if h.runner != nil && h.runner.settle != nil {
		return h.runner.settle(ctx, tx, change)
	}
	h.syncFeatures(ctx, tx, change)
	return nil
}

// runnerTaskCredential：签发 / 换新任务级凭据（Runner 协议 1.3）。wanted 为假（总开关关闭、旧版工位）时不签发。
func (h *Handlers) runnerTaskCredential(ctx context.Context, tx pgx.Tx, taskID, workerID string, fencing int64, wanted bool) (
	*credential.TaskCredential, error) {
	if !wanted {
		return nil, nil
	}
	if h.runner != nil {
		if h.runner.taskCredential != nil {
			return h.runner.taskCredential(ctx, tx, taskID, workerID, fencing, false)
		}
		return nil, nil
	}
	return h.Svc.Credentials.IssueTaskCredential(ctx, tx, taskID, workerID, fencing, credential.IssuedForClaim)
}

// runnerRenewTaskCredential：带任务的心跳里换新任务级凭据（Runner 协议 1.3）——剩余有效期不足三分之一、或者这个任务
// 还没有有效的凭据时签一枚新的，否则回 (nil, nil)。wanted 为假时不做任何事。
func (h *Handlers) runnerRenewTaskCredential(ctx context.Context, tx pgx.Tx, taskID, workerID string, fencing int64, wanted bool) (
	*credential.TaskCredential, error) {
	if !wanted {
		return nil, nil
	}
	if h.runner != nil {
		if h.runner.taskCredential != nil {
			return h.runner.taskCredential(ctx, tx, taskID, workerID, fencing, true)
		}
		return nil, nil
	}
	return h.Svc.Credentials.RenewTaskCredential(ctx, tx, taskID, workerID, fencing)
}
