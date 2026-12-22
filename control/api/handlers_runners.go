package api

// 工位侧协议端点：注册 / 续期 / 认领 / 心跳 / 开始 / 进度 / 产物 / 作业日志 / 结果 / 失败 / 申请审批，以及模型 key
// （AI 登记的那一条）。
//
// 鉴权：注册用一次性 join ticket；认领、心跳、续期只认工位令牌（require_worker）。任务级接口（路由上标了 taskLevel：
// 开始、进度、产物、作业日志、结果、失败、申请审批，以及 CI、AI 登记的取源码包、换限时下载地址、模型 key、委派、
// 提问、交还、续做取产物）在协议 1.3 里
// 带按任务的短期凭据（同一个 Authorization 头；见 task_credential_auth.go）：登记为 1.3 的工位用工位令牌调这些接口
// 会被拒（401 worker_token_not_allowed），旧版工位与总开关关闭时照旧用工位令牌。
// 任务级写操作一律带 fencing_token（头 X-Ohpcd-Fencing-Token）：旧主的回写在这里被拒（409 fencing_conflict），
// 工位应丢弃本地状态重新认领。带任务级凭据时，凭据里的任务与栅栏代数必须与路径、请求头一致。
// 凭证：认领时在同一事务里颁发短期 scoped token（grants）与任务级凭据（task_credential，协议 1.3）；任务离开本工位
// （结果上报 / 失败 / 取消 / 交还）即撤销。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"path/filepath"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/approval"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/registry"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/storage"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// renewBeforeSec：令牌到期前多久该续期（秒）。
func renewBeforeSec() int64 { return int64(credential.WorkerTokenRenewBefore / time.Second) }

// leaseTTLSec：租约时长（lease.LeaseTTL）换算成整秒。
func leaseTTLSec() int64 { return int64(lease.LeaseTTL / time.Second) }

// FencingOf：路径里的 task_id + 工位身份 + X-Ohpcd-Fencing-Token 头（头里的整数已由身份依赖解析好）。
//
// 头里的整数超出 int64 时，换 int64 就报错（应答 500）。
func FencingOf(req *Request) (lease.Fenced, error) {
	if req.Auth.Fencing == nil {
		panic(ErrWiring("身份依赖（fencing token）"))
	}
	token, err := py.Int(json.Number(req.Auth.Fencing.String()))
	if err != nil {
		return lease.Fenced{}, err
	}
	return lease.Fenced{TaskID: req.Path["task_id"], WorkerID: WorkerOf(req).WorkerID, FencingToken: token}, nil
}

// register_runner：注册 / 重新注册工位。响应里的 worker_token 只在这里出现一次。
func (h *Handlers) registerRunner(ctx context.Context, req *Request) (any, error) {
	body := req.Body
	// protocol_version（协议 1.1）：入参模型里没有这个键，校验后的请求体里也就没有——从校验之前的
	// 请求体里取（没给是 nil，按 1.0）。
	protocol := BodyGet(body, "protocol_version")
	if req.Raw != nil {
		protocol, _ = req.Raw.Get("protocol_version")
	}
	var registered *registry.RegisteredWorker
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		registered, err = h.Svc.Registry.RegisterWorker(ctx, tx, registry.RegisterInput{
			TicketSecret:       BodyGet(body, "ticket_secret"),
			Hostname:           BodyGet(body, "hostname"),
			OS:                 BodyGet(body, "os"),
			Capabilities:       BodyGet(body, "capabilities"),
			MaxConcurrentTasks: BodyGet(body, "max_concurrent_tasks"),
			Version:            BodyGet(body, "version"),
			IsolationLevel:     BodyGet(body, "isolation_level"),
			TaskTypes:          BodyGet(body, "task_types"),
			ProtocolVersion:    protocol,
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	expiresAt := registered.ExpiresAt
	return py.NewOD(
		"worker_id", registered.WorkerID,
		"tenant_id", registered.TenantID,
		"worker_token", registered.WorkerToken,
		"expires_at", scheduler.ISO(&expiresAt),
		"heartbeat_interval_sec", int64(registered.HeartbeatIntervalSec),
		"renew_before_sec", renewBeforeSec(),
	), nil
}

// renew_runner_token：工位令牌续期（PROTOCOL §3.12）——持仍有效的令牌换一把新的，不需要票据。
// 响应形状与 register 相同（少 heartbeat_interval_sec），新令牌只在这里出现一次。
func (h *Handlers) renewRunnerToken(ctx context.Context, req *Request) (any, error) {
	identity := WorkerOf(req)
	var issued *credential.IssuedToken
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		issued, err = h.Svc.Credentials.RenewWorkerToken(ctx, tx, *identity)
		return err
	})
	if err != nil {
		return nil, err
	}
	expiresAt := issued.ExpiresAt
	return py.NewOD(
		"worker_id", identity.WorkerID,
		"tenant_id", identity.TenantID,
		"worker_token", issued.Token,
		"expires_at", scheduler.ISO(&expiresAt),
		"renew_before_sec", renewBeforeSec(),
	), nil
}

// claimFallback：长轮询等待期间隔多久再看一眼库。任务也可能由别的进程入库（多实例部署）、或者到期才重新可领，
// 那时进程内的唤醒信号收不到，所以还是隔一会儿再看一眼。
var claimFallback = time.Second

// runnerRuntimeOf：协议 1.4 的两项——Runner 的版本号（runner_version）与「清理未完成」（cleaning）——从校验之前的
// 请求体里取。请求体模型里没有这两个键，校验后的请求体里也就没有它们（同 register 的 protocol_version）。
//
//   - runner_version：带了就得照登记时对 version 的要求（非空、无首尾空白、无控制字符、不超过 64 个字符），否则 422；
//     没给（或给了 null）是 nil，版本号不动。
//   - cleaning：带了就得是布尔值，否则 422。
//   - workerLevel 为真（不带任务的工位级心跳、认领请求）：带了其中任何一项而没带 cleaning 时，cleaning 按 false 算。
//     Runner 只在清理未完成时才带 cleaning: true，清干净之后的那一次心跳里不再有这个键，控制面要据此把状态清掉；
//     带任务的心跳里没有这一项，不带就不动。
//
// 两项都没带时回的两个都是 nil，调用方据此不去连库（旧 Runner 的心跳不带这两项）。
func runnerRuntimeOf(raw *py.OD, workerLevel bool) (*string, *bool, error) {
	var version *string
	var cleaning *bool
	if raw != nil {
		if v, _ := raw.Get("runner_version"); v != nil {
			text, err := registry.VersionArg(v, "runner_version")
			if err != nil {
				return nil, nil, err
			}
			version = &text
		}
		if v, _ := raw.Get("cleaning"); v != nil {
			flag, ok := v.(bool)
			if !ok {
				return nil, nil, domain.Validation("cleaning 必须是布尔值")
			}
			cleaning = &flag
		}
	}
	if version == nil && cleaning == nil {
		return nil, nil, nil
	}
	if cleaning == nil && workerLevel {
		cleared := false
		cleaning = &cleared
	}
	return version, cleaning, nil
}

// emptyClaim：没有可领的任务时的应答。wait 为 true 时多一个 claim_wait_ms——这次实际采用的上限（毫秒）。
func emptyClaim(waitMS int64, wait bool) *py.OD {
	if !wait {
		return py.NewOD("task", nil, "lease", nil, "grants", []any{})
	}
	return py.NewOD("task", nil, "lease", nil, "grants", []any{}, "claim_wait_ms", waitMS)
}

// cleaningClaim：工位处于「清理未完成」（协议 1.4）时的认领应答——没有任务，多一个 cleaning: true，
// 不进入长轮询。Runner 自己在清理未完成时不认领，这里是控制面的一道拦截。
func cleaningClaim() *py.OD {
	return py.NewOD("task", nil, "lease", nil, "grants", []any{}, "cleaning", true)
}

// claim：认领一个任务。无任务可领时 data.task 为 null；满载 429。
// 响应里的 grants 是短期 scoped token，明文密钥永远不在这里出现。
//
// 长轮询（PROTOCOL §3.2）：请求带 wait_ms 时，没有可领的任务不立刻回空，最多等这么久（不超过配置的
// claim_wait_max_ms）——期间有任务入库就再认领一次。等满了还没有才回空，并在应答里带上 claim_wait_ms
// （这次实际采用的上限），工位据此决定紧接着再来还是按轮询间隔来。不带 wait_ms（或为 0）时立刻回空、不带
// claim_wait_ms。配置把长轮询关掉（claim_wait_max_ms = 0）时也是立刻回空，claim_wait_ms 回 0。
// 等待期间不占数据库连接；工位断开连接时提前结束。
//
// 协议 1.4：请求体里带了 runner_version / cleaning 时先照它们更新工位（PROTOCOL §3.4 规定这两项只在工位级心跳里带，
// 认领请求带了也认），再认领。工位处于清理未完成时不等待，立刻回空并带 cleaning: true。
func (h *Handlers) claim(ctx context.Context, req *Request) (any, error) {
	identity := WorkerOf(req)
	bodyWaitMS, err := intArg(BodyGet(req.Body, "wait_ms"))
	if err != nil {
		return nil, err
	}
	if version, cleaning, err := runnerRuntimeOf(req.Raw, true); err != nil {
		return nil, err
	} else if version != nil || cleaning != nil {
		if err := h.runnerTx(ctx, func(tx pgx.Tx) error {
			return h.runnerSetRuntime(ctx, tx, identity.WorkerID, version, cleaning)
		}); err != nil {
			return nil, err
		}
	}
	waitMS := min(bodyWaitMS, int64(h.Svc.Settings.ClaimWaitMaxMS))
	deadline := time.Now().Add(time.Duration(waitMS) * time.Millisecond)
	for {
		out, err := h.tryClaim(ctx, *identity)
		if err != nil || out != nil {
			if err == nil {
				// 同一次入库可能有多个任务（一个工作流的几个作业是一起入库的）：领到一个之后再叫一回，
				// 让其余在等的工位也立刻再看一眼，不必等到下一回兜底轮询
				if task, _ := out.Get("task"); task != nil {
					control.NotifyTaskEnqueued()
				}
			}
			return out, err
		}
		if bodyWaitMS <= 0 {
			return emptyClaim(0, false), nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 || ctx.Err() != nil {
			return emptyClaim(waitMS, true), nil
		}
		timer := time.NewTimer(min(remaining, claimFallback))
		select {
		case <-ctx.Done(): // 工位断开了连接
			timer.Stop()
			return emptyClaim(waitMS, true), nil
		case <-control.TaskEnqueued():
		case <-timer.C:
		}
	}
}

// tryClaim：认领一次（测试可以换）。
func (h *Handlers) tryClaim(ctx context.Context, identity credential.WorkerIdentity) (*py.OD, error) {
	if h.claimOnce != nil {
		return h.claimOnce(ctx, identity)
	}
	return h.claimOnceReal(ctx, identity)
}

// claimOnceReal：认领一次——领到了返回成功应答，没有可领的返回 (nil, nil)；工位满载 429。
//
// 认领之后、提交之前，各功能包登记的补充往应答里加自己的项、记自己的审计事件（见 feature.go）：应答的格式不变，
// 内核自己不知道这些项（协议 1.1 的 task.tree、task.protocol、resume 由 AI 功能包在这里给出）。不在任何功能包里的
// 任务（普通 CI 任务）的应答里没有这些项。
//
// 隔离要求不是 strong 的仓库任务只派给两类工位——登记人是这个仓库负责人的，或者平台运营的公共机器
// （见 lease/delegation.go）；认领时带上平台管理员名单，公共机器按它来认。
//
// 协议 1.4（两个应答键都是有了才带）：工位处于「清理未完成」时不认领、也不进入长轮询，应答没有任务、
// 带 cleaning: true；认领到任务时带 runner_version——工位现在登记的 Runner 版本号（登记时写入的，或心跳里带来的）。
func (h *Handlers) claimOnceReal(ctx context.Context, identity credential.WorkerIdentity) (*py.OD, error) {
	var out *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		opts := lease.ClaimOptions{}
		if h.Svc != nil && h.Svc.Settings != nil {
			opts.PlatformAdmins = h.Svc.Settings.AdminSet()
		}
		claimed, runtime, err := lease.ClaimWithState(ctx, tx, identity.TenantID, identity.WorkerID, opts)
		if err != nil {
			return err
		}
		if claimed == nil {
			if runtime != nil && runtime.Cleaning {
				out = cleaningClaim()
			}
			return nil
		}
		task, err := h.Svc.Scheduler.Get(ctx, tx, claimed.TaskID)
		if err != nil {
			return err
		}
		grants, err := h.Svc.Credentials.IssueForClaim(ctx, tx, claimed.TaskID, identity.WorkerID, identity.TenantID,
			StrList(task.CredentialsScope), lease.LeaseTTL)
		if err != nil {
			return err
		}
		taskDict := py.NewOD(
			"task_id", claimed.TaskID,
			"mode", task.Mode,
			"priority", task.Priority,
			"type", task.Type,
			"capabilities_required", task.CapabilitiesRequired,
			"payload", task.Payload,
			"credentials_scope", task.CredentialsScope,
			"deadline_at", task.DeadlineAt,
			"isolation_requirement", task.IsolationRequirement,
		)
		// 功能包的补充：task 里加的项按登记的先后接在后面
		supplements, err := h.claimSupplements(ctx, tx, claimed, task, &identity)
		if err != nil {
			return err
		}
		for _, supplement := range supplements {
			setFields(taskDict, supplement.Task)
		}
		if _, err = audit.RecordTask(ctx, tx, claimed.TaskID, audit.Entry{
			Type:    audit.TaskClaimed,
			Actor:   "worker:" + identity.WorkerID,
			Payload: py.NewOD("fencing_token", claimed.FencingToken),
		}); err != nil {
			return err
		}
		for _, supplement := range supplements {
			for _, entry := range supplement.Audit {
				if _, err = audit.RecordTask(ctx, tx, claimed.TaskID, entry); err != nil {
					return err
				}
			}
		}
		grantList := make([]any, len(grants))
		for i, g := range grants {
			expiresAt := g.ExpiresAt
			grantList[i] = py.NewOD("label", g.Label, "grant_id", g.GrantID, "token", g.Token, "expires_at", scheduler.ISO(&expiresAt))
		}
		leaseExpiresAt := claimed.LeaseExpiresAt
		out = py.NewOD(
			"task", taskDict,
			"lease", py.NewOD(
				"fencing_token", claimed.FencingToken,
				"lease_expires_at", scheduler.ISO(&leaseExpiresAt),
				"lease_ttl_sec", leaseTTLSec(),
			),
			"grants", grantList,
		)
		// 功能包加进应答顶层的项接在 grants 之后（协议 1.2 约定 source 是应答的最后一项，它还在后面）
		for _, supplement := range supplements {
			setFields(out, supplement.Response)
		}
		// 协议 1.3：登记为 1.3 的工位认领时得到任务级凭据（总开关关闭时不下发，应答里没有这个键）。
		// 明文只在这里出现这一次，库里只存摘要；它的到期时间按任务的截止时间与配置的上限取早者。
		if c, err := h.runnerTaskCredential(ctx, tx, claimed.TaskID, identity.WorkerID, claimed.FencingToken,
			h.taskCredentialFor(identity)); err != nil {
			return err
		} else if c != nil {
			expiresAt := c.ExpiresAt
			out.Set("task_credential", taskCredentialDict(c.Token, &expiresAt))
		}
		// 协议 1.4：工位的 Runner 版本号（登记时写的，或心跳里带来的）；没有记过的不带这个键。
		// 协议 1.2 约定 source 是应答的最后一项，所以功能包加在应答末尾的项（如 source）排在它之后
		if runtime != nil && runtime.Version != "" {
			out.Set("runner_version", runtime.Version)
		}
		for _, supplement := range supplements {
			setFields(out, supplement.Tail)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// taskCredentialFor：这台工位认领任务时要不要发任务级凭据——总开关打开、且工位登记的协议次版本不低于 13。
// （不连库的单测里 handlers 没有 svc：当作不发。）
func (h *Handlers) taskCredentialFor(identity credential.WorkerIdentity) bool {
	return h.Svc != nil && h.Svc.Settings != nil && h.Svc.Settings.TaskCredentialEnforce &&
		identity.ProtocolMinor >= domain.ProtocolMin13
}

// taskCredentialDict：应答里的 task_credential——{"token": 凭据明文, "expires_at": RFC 3339 到期时间}。
func taskCredentialDict(token string, expiresAt *time.Time) *py.OD {
	return py.NewOD("token", token, "expires_at", scheduler.ISO(expiresAt))
}

// heartbeat：工位级心跳 + 可选的任务续租。带任务时响应附 task_status（Runner 靠它区分「还在等审批」与「已批准」）。
//
// 这条任务已被请求取消时 task_status 回 cancel_requested（租约仍然有效）：工位据此终止正在运行的步骤、
// 执行完收尾步骤再上报（PROTOCOL §3.4）。
//
// 协议 1.3：带任务的心跳里，任务级凭据剩余有效期不足三分之一时换一枚新的，随应答下发（task_credential）；
// 旧的在它自己的到期时间之前仍然可用。不需要换时没有这个键。
//
// 协议 1.4：不带任务的工位级心跳里带了 runner_version / cleaning 时，照它们更新工位的版本号与「清理未完成」状态
// （见 runnerRuntimeOf）。应答的形状不变。
func (h *Handlers) heartbeat(ctx context.Context, req *Request) (any, error) {
	identity := WorkerOf(req)
	body := req.Body
	taskID := py.Str(BodyGet(body, "task_id"))
	workerLevel := !py.Truthy(BodyGet(body, "task_id"))
	runnerVersion, cleaning, err := runnerRuntimeOf(req.Raw, workerLevel)
	if err != nil {
		return nil, err
	}
	var (
		expiresAt *time.Time
		renewed   bool
		status    any // None 或任务状态
		taskCred  *credential.TaskCredential
	)
	err = h.runnerTx(ctx, func(tx pgx.Tx) error {
		if !workerLevel && BodyGet(body, "fencing_token") != nil {
			token, err := intArg(BodyGet(body, "fencing_token"))
			if err != nil {
				return err
			}
			at, err := h.runnerRenew(ctx, tx, lease.Fenced{TaskID: taskID, WorkerID: identity.WorkerID, FencingToken: token})
			if err != nil {
				return err
			}
			expiresAt, renewed = &at, true
			task, err := h.runnerGet(ctx, tx, taskID)
			if err != nil {
				return err
			}
			status = task.Status
			if task.CancelRequest != nil {
				status = lease.CancelRequested
			}
			// 任务级凭据换新（只有登记为 1.3 的工位、总开关打开时）
			if taskCred, err = h.runnerRenewTaskCredential(ctx, tx, taskID, identity.WorkerID, token,
				h.taskCredentialFor(*identity)); err != nil {
				return err
			}
		}
		if err := h.runnerHeartbeatWorker(ctx, tx, identity.WorkerID, py.Truthy(BodyGet(body, "available"))); err != nil {
			return err
		}
		return h.runnerSetRuntime(ctx, tx, identity.WorkerID, runnerVersion, cleaning)
	})
	if err != nil {
		return nil, err
	}
	out := py.NewOD("lease_expires_at", scheduler.ISO(expiresAt), "renewed", renewed, "task_status", status)
	if taskCred != nil {
		out.Set("task_credential", taskCredentialDict(taskCred.Token, &taskCred.ExpiresAt))
	}
	return out, nil
}

// start_task：工位开始执行（claimed → running）。claimed 离开工位的唯一入口；started_at 在这里落库，审计 task.started。
// 任务归某个功能包管的（CI 的作业），功能包在开始执行之后的补充里记自己的事（见 feature.go 的 StartedFunc）。
func (h *Handlers) startTask(ctx context.Context, req *Request) (any, error) {
	f, err := FencingOf(req)
	if err != nil {
		return nil, err
	}
	err = h.Tx(ctx, func(tx pgx.Tx) error {
		if err := lease.MarkRunning(ctx, tx, f); err != nil {
			return err
		}
		if err := h.startedFeatures(ctx, tx, f); err != nil {
			return err
		}
		_, err := audit.RecordTask(ctx, tx, f.TaskID, audit.Entry{
			Type: audit.TaskStarted, Actor: "worker:" + f.WorkerID, Payload: py.NewOD("fencing_token", f.FencingToken),
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return py.NewOD("status", "running"), nil
}

// report：进度 / 检查点上报。带 checkpoint_ref 记 task.checkpoint，否则记 task.progress。
func (h *Handlers) report(ctx context.Context, req *Request) (any, error) {
	f, err := FencingOf(req)
	if err != nil {
		return nil, err
	}
	progress := BodyGet(req.Body, "progress")
	// 可空的字符串字段：原值是字符串或 nil，审计载荷里放原值——放 *string 会被载荷规范化拒绝
	checkpoint := BodyGet(req.Body, "checkpoint_ref")
	err = h.Tx(ctx, func(tx pgx.Tx) error {
		if err := lease.ReportProgress(ctx, tx, f, asMap(progress), TextPtr(checkpoint)); err != nil {
			return err
		}
		eventType := audit.TaskProgress
		if py.Truthy(checkpoint) {
			eventType = audit.TaskCheckpoint
		}
		_, err := audit.RecordTask(ctx, tx, f.TaskID, audit.Entry{
			Type: eventType, Actor: "worker:" + f.WorkerID,
			Payload: py.NewOD("progress", progress, "checkpoint_ref", checkpoint),
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return py.NewOD("accepted", true), nil
}

// artifactSession：上传产物那条接口读请求体之前的核对用的会话（同 tx；测试可以换）。
func (h *Handlers) artifactSession(ctx context.Context, fn func(pgx.Tx) error) error {
	if h.artifactTx != nil {
		return h.artifactTx(ctx, fn)
	}
	return h.Tx(ctx, fn)
}

// artifactCheck：读请求体之前核对任务还在这个工位手上（测试可以换）。
func (h *Handlers) artifactCheck(ctx context.Context, tx pgx.Tx, f lease.Fenced) error {
	if h.artifactHeld != nil {
		return h.artifactHeld(ctx, tx, f)
	}
	return lease.CheckHeld(ctx, tx, f)
}

// upload_artifact：上传产物（原始字节体，可选 X-Ohpcd-Sha256 声明摘要）。
//
// 先确认调用方仍持有租约，再落盘：旧主的僵尸写入不得覆盖磁盘上的产物（数据库受 fencing 保护，磁盘不受——
// 验收器读的正是磁盘）。落盘后带上新的引用再报一次进度。两次进度上报各是一个会话。
//
// 先核对、再读请求体（安全加固）：几种错误同时成立时以排在前面的为准：
//  1. 身份：工位令牌无效 → 401（身份依赖，请求体不读）；
//  2. 任务归属、栅栏令牌、租约：读请求体之前只读核对一次（lease.CheckHeld），任务不在这个工位手上、栅栏令牌不对、
//     租约已被收回，都是 409 fencing_conflict（与写进度被拒时的应答逐字相同——这三种情形是同一个错误，这里没有拆开）；
//  3. 大小：申报的 Content-Length 超过上限 → 413，不读；读的过程中超过上限 → 413（上限是产物上限 64 MiB 加
//     1 MiB 余量，见 bodylimit.go）。落盘时仍按产物上限校验，超了照旧是 413。
func (h *Handlers) uploadArtifact(ctx context.Context, req *Request) (any, error) {
	taskID := req.Path["task_id"]
	f, err := FencingOf(req)
	if err != nil {
		return nil, err
	}
	err = h.artifactSession(ctx, func(tx pgx.Tx) error {
		return h.artifactCheck(ctx, tx, f)
	})
	if err != nil {
		return nil, err
	}
	gate := req.bodyGate
	if err = req.admitBody(); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(req.HTTP.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, gate.tooLarge()
		}
		panic(http.ErrAbortHandler)
	}
	if len(data) == 0 {
		return nil, domain.Validation("产物为空")
	}
	// 两次进度上报走 session / reportProgress（不连库的测试可以换掉；缺省就是开会话、lease.ReportProgress）
	err = h.Session(ctx, func(tx pgx.Tx) error {
		return h.ReportProgress(ctx, tx, f, map[string]any{"artifact": "uploading", "bytes": len(data)}, nil)
	})
	if err != nil {
		return nil, err
	}
	store, err := storage.NewArtifactStore(h.Svc.ArtifactDir)
	if err != nil {
		return nil, StorageUnavailable(err, taskID)
	}
	var declared *string
	if raw, present := req.Headers.Get("x-ohpcd-sha256"); present {
		declared = &raw
	}
	stored, err := store.Put(taskID, data, declared)
	if err != nil {
		var de *domain.Error
		if errors.As(err, &de) {
			return nil, de
		}
		return nil, StorageUnavailable(err, taskID)
	}
	err = h.Session(ctx, func(tx pgx.Tx) error {
		return h.ReportProgress(ctx, tx, f, map[string]any{"artifact": stored.Ref, "bytes": stored.Size}, nil)
	})
	if err != nil {
		return nil, err
	}
	return py.NewOD("result_ref", stored.Ref, "sha256", stored.SHA256, "bytes", stored.Size), nil
}

// contentLength：请求头 Content-Length 的声明值；没有、或不是非负整数 → nil（声明不可信，
// 不按它读，边读边计数）。调用方拿到 nil 就不能信这个头，要边读边计数。
func contentLength(value *string) *big.Int {
	if value == nil {
		return nil
	}
	// int(value.strip())：写法不合法是 ValueError → None
	n, err := py.IntBigFromString(py.Strip(*value))
	if err != nil || n.Sign() < 0 {
		return nil
	}
	return n
}

// jobLogTooLarge：JobLogTooLarge——上传接口在读请求体之前判掉的那一种 413（details 带上限）。
func jobLogTooLarge(message string, limit int64) error {
	return domain.NewError(413, storage.CodeLogTooLarge, message).WithDetailsOD("limit", limit)
}

// incompleteLog：请求体没有传完：先丢掉写到一半的临时文件，再给出错误。
func incompleteLog(writer *storage.JobLogWriter) error {
	writer.Abort()
	return domain.NewError(400, "log_incomplete", "日志没有传完：请求体中途断开")
}

// jobLogFailure：写日志过程中的一个错误——业务错误（超限 / 摘要不符 / 为空）原样往外传；别的是 OSError，
// 与产物上传同口径：磁盘满 / 目录只读 / 权限是基础设施故障，给工位结构化的 503。
func jobLogFailure(err error, taskID string) error {
	if de, ok := domain.AsError(err); ok {
		return de
	}
	return StorageError("日志存储不可用：", err, taskID)
}

// upload_job_log：上传作业日志：原始字节体（Content-Type 应为 application/x-ndjson），可选 X-Ohpcd-Sha256 声明摘要。
//
// 前置检查与产物上传相同：工位令牌 + fencing 头，先做一次带 fencing 的进度上报确认调用方仍持有租约（所以日志
// 必须在 /result 之前传完）。与产物不同，请求体是边读边落盘的，不先整个读进内存：
//   - Content-Length 已经超过上限（OHPCD_CONTROL_JOB_LOG_MAX_BYTES）→ 413 log_too_large，不读请求体；
//   - 没有 Content-Length、或声明值不可信 → 边读边计数，超过上限就停止读取、删掉临时文件，同样 413；
//   - X-Ohpcd-Sha256 与实际字节不符 → 422 log_sha256_mismatch（已有的 job.log 不动）；
//   - 请求体没传完连接就断 → 400 log_incomplete，半截日志不落盘；
//   - 空请求体 → 422；存储故障 → 503 storage_error。
//
// 落在 <artifact_dir>/<task_id 前 2 位>/<task_id>/job.log（与 artifact.bin 同目录）；同一任务重复上传覆盖。
// 成功返回 {bytes, sha256}。前后两次进度上报各是一个会话。
func (h *Handlers) uploadJobLog(ctx context.Context, req *Request) (any, error) {
	taskID := req.Path["task_id"]
	f, err := FencingOf(req)
	if err != nil {
		return nil, err
	}
	store, err := storage.NewArtifactStoreWithLimits(h.Svc.ArtifactDir, storage.DefaultMaxBytes,
		int64(h.Svc.Settings.JobLogMaxBytes))
	if err != nil {
		// 构造函数不连盘：根目录解析不了是环境问题，不按存储故障处理
		return nil, err
	}
	writer, err := store.JobLogWriter(taskID) // task_id 不是 UUID → 422
	if err != nil {
		return nil, err
	}
	// 下面两项都在读请求体之前判掉
	var declared *string
	if raw, present := req.Headers.Get("x-ohpcd-sha256"); present {
		declared = &raw
	}
	if _, err = storage.DeclaredDigest(declared); err != nil {
		return nil, err
	}
	var contentLengthHeader *string
	if raw, present := req.Headers.Get("content-length"); present {
		contentLengthHeader = &raw
	}
	length := contentLength(contentLengthHeader)
	if length != nil && length.Cmp(big.NewInt(store.JobLogMaxBytes)) > 0 {
		return nil, jobLogTooLarge(
			fmt.Sprintf("作业日志 %s 字节超过上限 %d", length.String(), store.JobLogMaxBytes), store.JobLogMaxBytes)
	}
	progress := map[string]any{"log": "uploading"}
	if length != nil {
		progress["bytes"] = length.Int64()
	}
	err = h.Session(ctx, func(tx pgx.Tx) error {
		return h.ReportProgress(ctx, tx, f, progress, nil)
	})
	if err != nil {
		return nil, err
	}
	// 读请求体之前套上这条路由的读取上限（JobLogMaxBytes 加 1 MiB 余量）：没带 Content-Length 时靠边写边计数拦，
	// 这一层是兜底——真要它出场，说明上面的计数没拦住，同样回 413 而不是「日志没有传完」
	if err := req.admitBody(); err != nil {
		writer.Abort()
		return nil, err
	}
	// 边读边落盘。读请求体出错（对端没传完就断开）时 net/http 的 Read 报错——半截日志不能当成传完了
	buf := make([]byte, storage.JobLogReadChunk)
	for {
		n, readErr := req.HTTP.Body.Read(buf)
		if n > 0 {
			if err = writer.Write(buf[:n]); err != nil {
				closeRequestBody(req)
				return nil, jobLogFailure(err, taskID)
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(readErr, &tooLarge) {
				closeRequestBody(req)
				return nil, jobLogTooLarge(fmt.Sprintf("作业日志超过上限 %d", store.JobLogMaxBytes), store.JobLogMaxBytes)
			}
			closeRequestBody(req)
			return nil, incompleteLog(writer)
		}
	}
	if length != nil && writer.Size() < length.Int64() {
		return nil, incompleteLog(writer) // 声明的字节数没有传完
	}
	stored, err := writer.Finish(declared)
	if err != nil {
		return nil, jobLogFailure(err, taskID)
	}
	rel, err := filepath.Rel(store.Root, writer.Path())
	if err != nil {
		// writer.path.relative_to(store.root) 的 ValueError
		return nil, &py.InternalError{Kind: "ValueError",
			Msg: writer.Path() + " is not in the subpath of " + store.Root}
	}
	err = h.Session(ctx, func(tx pgx.Tx) error {
		return h.ReportProgress(ctx, tx, f, map[string]any{
			"log": filepath.ToSlash(rel), "bytes": stored.Size, "sha256": stored.SHA256,
		}, nil)
	})
	if err != nil {
		return nil, err
	}
	return py.NewOD("bytes", stored.Size, "sha256", stored.SHA256), nil
}

// report_result：工位上报结果 → verifying。这是自报摘要，是否 completed 由独立验收器决定。
//
// 上报结果的接管（见 feature.go）：有的任务归功能包管——协议 1.1 里任务还有未结束的委派时，/result 的意思是
// 「交回、等子任务的结果」，由 AI 功能包接下：不进验收，应答的 status 是接下的功能包给出的状态。没有人接下时
// 照常上报：任务转 verifying，应答的 status 是 verifying。
func (h *Handlers) reportResult(ctx context.Context, req *Request) (any, error) {
	f, err := FencingOf(req)
	if err != nil {
		return nil, err
	}
	body := req.Body
	resultRef := BodyGet(body, "result_ref") // 字符串或 nil（Python 的 None）；租约那边要 *string，审计载荷里放原值
	// 协议 1.2：source——源码实际上是怎么取的。请求体模型里没有这个键，所以现有字段的校验（进处理器之前那一步）
	// 照旧先做完，这里才从校验之前的请求体里取它、按协议 1.2 的取值范围校验。
	source, err := resultSource(req.Raw)
	if err != nil {
		return nil, err
	}
	var (
		past    TaskChange
		takenBy string // 接下这次上报的功能包给出的应答里的 status；没有人接下时是空串
	)
	err = h.Tx(ctx, func(tx pgx.Tx) error {
		status, err := h.resultTakenOver(ctx, tx, ResultReport{
			Fenced: f, ResultRef: resultRef, ResultSummary: BodyGet(body, "result_summary"), Cost: BodyGet(body, "cost"),
		})
		if err != nil {
			return err
		}
		actor := "worker:" + f.WorkerID
		if takenBy = status; takenBy != "" {
			// 任务交还了工位、停下等待：只做同步处理与通知
			if past, err = changeFor(ctx, tx, f.TaskID, ChangeWaiting, actor); err != nil {
				return err
			}
			h.syncFeatures(ctx, tx, past)
			return nil
		}
		if err := lease.MarkVerifyingRef(ctx, tx, f, TextPtr(resultRef)); err != nil {
			return err
		}
		if err := h.Svc.Scheduler.RecordResult(ctx, tx, f.TaskID, BodyGet(body, "result_summary"), BodyGet(body, "cost")); err != nil {
			return err
		}
		if _, err := h.Svc.Credentials.RevokeForTask(ctx, tx, f.TaskID, "result_reported"); err != nil {
			return err
		}
		resultPayload := py.NewOD("result_ref", resultRef)
		if source != nil {
			// 源码怎么取的随结果一起记进审计：据此统计直连与转发各多少（见 README）
			resultPayload.Set("source", source)
		}
		if _, err = audit.RecordTask(ctx, tx, f.TaskID, audit.Entry{
			Type: audit.TaskResultReported, Actor: actor, Payload: resultPayload,
		}); err != nil {
			return err
		}
		// 转验收的这一次上报不做同步处理、也不发通知：任务还没有结论。等验收的评估与状态的写入完成，
		// 验收下结论的接口在提交之后通知（submitVerification）
		return nil
	})
	if err != nil {
		return nil, err
	}
	if past.TaskID != "" {
		h.notifyFeatures(ctx, past)
	}
	if takenBy != "" {
		return py.NewOD("status", takenBy), nil
	}
	return py.NewOD("status", "verifying"), nil
}

// cancelPending：还在工位手上的四种状态——请求取消对它们只是「记下请求」，等工位收尾上报。
var cancelPending = []string{domain.StatusClaimed, domain.StatusRunning, domain.StatusVerifying, domain.StatusWaitingHuman}

// cancelReasonText：cancel_request.reason or "cancelled"。
func cancelReasonText(reason *string) string {
	if reason == nil || *reason == "" {
		return "cancelled"
	}
	return *reason
}

// report_failure：工位上报失败——按退避重排或进死信（基础设施错误不计次，ADR-001）；进了死信就地推进它所属的 run。
//
// 这条任务已被请求取消时，这次上报是工位执行完收尾步骤之后的收场：按取消终结（dead_letter、
// error = 请求取消时给的原因），不重试、不计次，审计记 task.cancelled。
func (h *Handlers) reportFailure(ctx context.Context, req *Request) (any, error) {
	f, err := FencingOf(req)
	if err != nil {
		return nil, err
	}
	body := req.Body
	var (
		final string
		past  TaskChange
	)
	err = h.runnerTx(ctx, func(tx pgx.Tx) error {
		task, err := h.runnerGet(ctx, tx, f.TaskID)
		if err != nil {
			return err
		}
		if cancel := task.CancelRequest; cancel != nil && slices.Contains(cancelPending, task.Status) {
			if err = h.runnerFinishCancelled(ctx, tx, f, cancelReasonText(cancel.Reason)); err != nil {
				return err
			}
			final = domain.StatusDeadLetter
		} else {
			deadline, err := parseDT(task.DeadlineAt)
			if err != nil {
				return err
			}
			final, err = h.runnerMarkFailed(ctx, tx, lease.Failure{
				Fenced:       f,
				Error:        py.Str(BodyGet(body, "error")),
				IsInfraError: py.Truthy(BodyGet(body, "is_infra_error")),
				MaxAttempts:  int(task.MaxAttempts),
				DeadlineAt:   deadline,
				Attempts:     int(task.Attempts),
			})
			if err != nil {
				return err
			}
			// 请求取消恰好落在上面读任务与这次更新之间：任务被重排回了队列。此刻任务行还在本事务手里，
			// 再读一次就是定论——带着取消请求的任务不回队列，直接按取消终结
			if task, err = h.runnerGet(ctx, tx, f.TaskID); err != nil {
				return err
			}
			if final == domain.StatusQueued && task.CancelRequest != nil {
				if final, err = h.runnerCancel(ctx, tx, f.TaskID, cancelReasonText(task.CancelRequest.Reason), false); err != nil {
					return err
				}
			}
		}
		cancelled := final == domain.StatusDeadLetter && task.CancelRequest != nil
		if cancelled {
			if _, err = h.runnerApprovals(ctx, tx, f.TaskID); err != nil {
				return err
			}
		}
		if _, err = h.runnerRevoke(ctx, tx, f.TaskID, "failed"); err != nil {
			return err
		}
		eventType := audit.TaskFailed
		if cancelled {
			eventType = audit.TaskCancelled
		}
		if _, err = h.runnerAudit(ctx, tx, f.TaskID, audit.Entry{
			Type: eventType, Actor: "worker:" + f.WorkerID,
			Payload: py.NewOD("error", py.Trunc(py.Str(BodyGet(body, "error")), 500),
				"is_infra_error", py.Truthy(BodyGet(body, "is_infra_error")), "final", final),
		}); err != nil {
			return err
		}
		past = changeOf(f.TaskID, task.TenantID, ChangeFailed, "worker:"+f.WorkerID, nil)
		if cancelled {
			past.Kind = ChangeCancelled
		}
		return h.runnerSettle(ctx, tx, past)
	})
	if err != nil {
		return nil, err
	}
	// 任务树里的子任务失败（或用完重试进了死信）：父任务等的结果可能已经齐了——通知各个功能包（见 feature.go）
	h.notifyFeatures(ctx, past)
	return py.NewOD("status", final), nil
}

// ask_approval：工位申请人工审批（running → waiting_human）。疑似注入的请求会被自动拒绝。
func (h *Handlers) askApproval(ctx context.Context, req *Request) (any, error) {
	if req.Auth.Fencing == nil {
		panic(ErrWiring("身份依赖（fencing token）"))
	}
	identity := WorkerOf(req)
	body := req.Body
	var item *approval.ApprovalRequest
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		// 审批服务自己校验 fencing_token，所以把头里的整数按原样交给它
		item, err = h.Svc.Approval.Request(ctx, tx, approval.RequestInput{
			TaskID:       req.Path["task_id"],
			WorkerID:     identity.WorkerID,
			FencingToken: json.Number(req.Auth.Fencing.String()),
			Action:       BodyGet(body, "action"),
			Target:       BodyGet(body, "target"),
			Reason:       BodyGet(body, "reason"),
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return item.Dict(), nil
}
