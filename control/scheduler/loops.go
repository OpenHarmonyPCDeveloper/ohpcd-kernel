package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/storage"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 周期循环：回收重派、代续租、打锚、清理过期的作业日志。功能包登记的周期工作（feature_work.go）排在每一轮
// 内核自己的步骤之后（各在一个保存点里），或者跟在这一轮的事务之后，或者自己另起循环。
//
// 测试自己调 Tick()，所以这里不依赖任何「到了时间自然发生」的行为。
//
// 顺序不能反：先代续租，再回收——verifying / waiting_human 的任务不再由工位续租（ADR-002），先续才能保证它们
// 不被 reaper 误回收。

// Loops：周期循环的依赖。
type Loops struct {
	// Pool：控制面库。tick 每轮开一个事务。
	Pool *pgxpool.Pool

	// ReapInterval / AnchorInterval：settings.reaper_interval_seconds / anchor_interval_seconds。
	ReapInterval   time.Duration
	AnchorInterval time.Duration

	// ArtifactDir / JobLogRetentionDays：settings.artifact_dir / job_log_retention_days——作业日志过了保留期就删。
	// 保留期 0 = 不清理。
	ArtifactDir         string
	JobLogRetentionDays int

	// VerifyTimeoutSeconds / VerifyMaxErrors：settings.verify_timeout_seconds / verify_max_errors。
	// 任务进入验收中之后超过时限、或验收器连续出错达到上限，每轮把它显式终结为失败（不重试）。0 = 该项不设限。
	VerifyTimeoutSeconds int
	VerifyMaxErrors      int

	// ArtifactRetentionDays：settings.artifact_retention_days——任务终结之后产物保留多少天，
	// 到期由清理循环删除（每轮删除的数量有上限），之后下载回 410 artifact_expired。0 = 不清理。
	ArtifactRetentionDays int

	// CredentialRetentionDays：settings.task_credential_retention_days——按任务的短期凭据（task_credentials）里已经
	// 用不上的记录保留多少天：已吊销的、或到期超过这么多天的，由清理循环删除（每轮有上限）；删了多少行在同一
	// 个事务里记进系统链（task_credentials.pruned）。0 = 不清理。
	CredentialRetentionDays int
	// TaskCredentialEnforce：settings.task_credential_enforce——任务级凭据的总开关。关着时控制面不再下发任务级凭据，
	// 这张表也原样留着、不清理（见 credentialRetentionEnabled）。
	TaskCredentialEnforce bool

	// CancelGraceSeconds：settings.cancel_grace_seconds——请求取消的宽限期。任务被请求取消后过了这么久仍在工位
	// 手上，每轮直接收回它。最少 30 秒（Validate 里再核一次）。
	CancelGraceSeconds int

	// WallClock：time.time()（算日志保留期的截止时刻）。nil → 当前时间（epoch 秒）。
	WallClock func() float64

	// Now：应用时钟（打锚用）。nil → time.Now。
	Now func() time.Time

	// Monotonic：time.monotonic()——打锚间隔按它计。nil → 进程启动以来的秒数。
	Monotonic func() float64

	// Credentials：回收后吊销任务名下的 grant（credential.revoke_for_task）。nil → 零值服务。
	Credentials *credential.Service

	// TickHooks：功能包登记的周期工作——随巡检、在同一件事务里做，按登记的先后，排在内核自己的步骤之后。
	// 每个钩子包在各自的保存点里：出错只回滚到保存点、记日志，这一轮里其余的步骤照常提交（设计文档 6.2）。
	// 每一轮的情形记进健康状态（见 tick_health.go），管理员经状态接口读。
	TickHooks []TickHook

	// TickHealthRounds：settings.tick_health_rounds——一项随巡检做的周期工作连续没有完全成功的轮数到了这个数，就达到了
	// 显示的门槛。0 = 缺省值（DefaultTickHealthRounds）。
	TickHealthRounds int

	// AfterTickHooks：功能包登记的周期工作——巡检之后、自己开事务做，按登记的先后。每一轮巡检的事务提交之后
	// 逐个做，各开一个事务；一个出错只记日志，不影响后面的。任务树的收口属于这一种：它先锁任务树再锁任务行，
	// 与 Tick 里先锁任务行的次序相反，放进同一个事务会与别的请求互相等锁。
	AfterTickHooks []AfterTickHook

	// FeatureLoops：功能包登记的周期工作——自己的循环。RunFeatureLoops 给每一个起一个协程，ctx 取消后一并收回。
	FeatureLoops []FeatureLoop

	// CancelApprovals：任务按取消终结时作废它名下还没人审的审批请求（approval.cancel_for_task）——被请求取消后
	// 失联被收回的、过了宽限期被强制收回的。这一步是无条件的，所以没接线就走到这里属于接线错误——直接报错。
	CancelApprovals func(ctx context.Context, tx pgx.Tx, taskID string) ([]string, error)

	// OnTickError：常驻循环里一轮失败的回调。nil → slog.Error。
	OnTickError func(error)

	// OnTaskChange：一轮巡检的事务提交之后，把这一轮里内核自己改了状态的任务逐个交给它——租约过期被收回的、
	// 过了宽限期被强制取消的、验收超时或验收器连续出错被终结的。这一轮没有这样的任务、或这一轮的事务没有提交时
	// 不调用。装配时接到功能包的提交后的通知上（api.Services.NotifyTaskChange）。nil → 不通知，也不为此读任务
	// 所属的租户。
	OnTaskChange func(ctx context.Context, change domain.TaskChange)

	// deps：Tick 经手的别的模块的函数（见 loopsDeps）。零值 = 全是真函数；只有同包的单测换它。
	deps loopsDeps

	mu                 sync.Mutex
	lastAnchor         *float64
	lastJobLogPrune    *float64
	lastRetentionPrune *float64

	// healthMu 保护 health（各项随巡检做的周期工作从上一次完全成功以后算起的几个数，键是周期工作的名字，
	// 见 tick_health.go）：Tick 在一轮结束时写，TickHealth 在接口层读。
	healthMu sync.Mutex
	health   map[string]*hookHealthState
}

// loopsDeps：Tick 经手的别的模块的函数与事务入口，测试可以直接换成桩。每一项 nil = 真函数。
// 单测对着金样重放一轮的调用序与实参时换成记调用的桩；库测试与生产都用零值。
type loopsDeps struct {
	inTx func(ctx context.Context, fn func(pgx.Tx) error) error
	// 保存点：随巡检做的周期工作各包在一个里（真函数是 control.InSavepoint）。对着金样重放时换成直接执行——
	// 金样记的是拆分前的调用序，钩子外面没有保存点。
	savepoint          func(ctx context.Context, tx pgx.Tx, fn func(tx pgx.Tx) error) error
	systemRenew        func(ctx context.Context, tx pgx.Tx) (int, error)
	reapExpired        func(ctx context.Context, tx pgx.Tx) ([]lease.Reaped, error)
	requeueAfterExpiry func(ctx context.Context, tx pgx.Tx, taskID string) (string, error)
	cancelReason       func(ctx context.Context, tx pgx.Tx, taskID string) (*string, error)
	cancelOverdue      func(ctx context.Context, tx pgx.Tx, olderThan time.Time) ([]lease.OverdueCancel, error)
	forceCancel        func(ctx context.Context, tx pgx.Tx, taskID, reason string) (string, error)
	cancelApprovals    func(ctx context.Context, tx pgx.Tx, taskID string) ([]string, error)
	revokeForTask      func(ctx context.Context, tx pgx.Tx, taskID, reason string) (int, error)
	recordTask         func(ctx context.Context, tx pgx.Tx, taskID string, e audit.Entry) (*audit.Event, error)
	createAnchor       func(ctx context.Context, tx pgx.Tx, at time.Time) (*audit.AnchorResult, error)
	pruneJobLogs       func(artifactDir string, before float64) (deleted, failed int, err error)
	wallClock          func() float64
	// 提交后的通知要带任务所属的租户：登记了 OnTaskChange 时，内核每改一个任务的状态就读一次。
	taskTenant func(ctx context.Context, tx pgx.Tx, taskID string) (string, error)

	// 验收时限。两项都为 0 时下面这些一个都不会被调到。
	stampVerifying     func(ctx context.Context, tx pgx.Tx) error
	verifyingTimedOut  func(ctx context.Context, tx pgx.Tx, timeoutSeconds int) ([]stuckVerification, error)
	verifyingErroneous func(ctx context.Context, tx pgx.Tx, maxErrors int) ([]stuckVerification, error)
	verifyingLeaseOf   func(ctx context.Context, tx pgx.Tx, taskID string) (stuckVerification, bool, error)
	terminateVerifying func(ctx context.Context, tx pgx.Tx, f lease.Fenced, errorText string) (final string, cancelled bool, err error)

	// 清理（产物与任务级凭据）：与验收时限不同，这几项在 Tick 的事务之外、另开短事务。
	expiredArtifacts     func(ctx context.Context, pool *pgxpool.Pool, retentionDays, limit int) ([]expiredArtifact, error)
	removeArtifact       func(artifactDir, ref string) (bytes int64, err error)
	markArtifactExpired  func(ctx context.Context, pool *pgxpool.Pool, taskID string) error
	pruneTaskCredentials func(ctx context.Context, pool *pgxpool.Pool, retentionDays, limit int) (deleted int64, err error)
	// 任务级凭据清理的两步——删除、记审计事件——各自换成桩：不连库也能核「删了多少、记了什么、没删就不记」。
	pruneCredentialRows func(ctx context.Context, tx pgx.Tx, retentionDays, limit int) (deleted int64, cutoff time.Time, err error)
	recordSystem        func(ctx context.Context, tx pgx.Tx, e audit.Entry) (*audit.Event, error)
}

// 十四个取用口：桩在就用桩，不在用真函数。

func (l *Loops) inTx(ctx context.Context, fn func(pgx.Tx) error) error {
	if l.deps.inTx != nil {
		return l.deps.inTx(ctx, fn)
	}
	return control.InTx(ctx, l.Pool, fn)
}

func (l *Loops) savepoint(ctx context.Context, tx pgx.Tx, fn func(pgx.Tx) error) error {
	if l.deps.savepoint != nil {
		return l.deps.savepoint(ctx, tx, fn)
	}
	return control.InSavepoint(ctx, tx, fn)
}

func (l *Loops) systemRenew(ctx context.Context, tx pgx.Tx) (int, error) {
	if l.deps.systemRenew != nil {
		return l.deps.systemRenew(ctx, tx)
	}
	return lease.SystemRenew(ctx, tx)
}

func (l *Loops) reapExpired(ctx context.Context, tx pgx.Tx) ([]lease.Reaped, error) {
	if l.deps.reapExpired != nil {
		return l.deps.reapExpired(ctx, tx)
	}
	return lease.ReapExpired(ctx, tx)
}

func (l *Loops) requeueAfterExpiry(ctx context.Context, tx pgx.Tx, taskID string) (string, error) {
	if l.deps.requeueAfterExpiry != nil {
		return l.deps.requeueAfterExpiry(ctx, tx, taskID)
	}
	return lease.RequeueAfterExpiry(ctx, tx, taskID)
}

// cancelReason：lease.cancel_reason——任务被请求取消时给的原因；没被请求取消 → nil。
func (l *Loops) cancelReason(ctx context.Context, tx pgx.Tx, taskID string) (*string, error) {
	if l.deps.cancelReason != nil {
		return l.deps.cancelReason(ctx, tx, taskID)
	}
	return lease.CancelReason(ctx, tx, taskID)
}

// cancelOverdue：lease.cancel_overdue——被请求取消已超过宽限期、却还没终结的任务。
func (l *Loops) cancelOverdue(ctx context.Context, tx pgx.Tx, olderThan time.Time) ([]lease.OverdueCancel, error) {
	if l.deps.cancelOverdue != nil {
		return l.deps.cancelOverdue(ctx, tx, olderThan)
	}
	return lease.CancelOverdue(ctx, tx, olderThan)
}

// forceCancel：lease.cancel(force=True)——不等工位收尾，直接收回租约。
func (l *Loops) forceCancel(ctx context.Context, tx pgx.Tx, taskID, reason string) (string, error) {
	if l.deps.forceCancel != nil {
		return l.deps.forceCancel(ctx, tx, taskID, reason)
	}
	return lease.Cancel(ctx, tx, taskID, reason, true)
}

func (l *Loops) cancelApprovals(ctx context.Context, tx pgx.Tx, taskID string) ([]string, error) {
	if l.deps.cancelApprovals != nil {
		return l.deps.cancelApprovals(ctx, tx, taskID)
	}
	if l.CancelApprovals == nil {
		return nil, errors.New("loops: CancelApprovals 未接线（approval.cancel_for_task）")
	}
	return l.CancelApprovals(ctx, tx, taskID)
}

func (l *Loops) revokeForTask(ctx context.Context, tx pgx.Tx, taskID, reason string) (int, error) {
	if l.deps.revokeForTask != nil {
		return l.deps.revokeForTask(ctx, tx, taskID, reason)
	}
	return l.credentials().RevokeForTask(ctx, tx, taskID, reason)
}

func (l *Loops) recordTask(ctx context.Context, tx pgx.Tx, taskID string, e audit.Entry) (*audit.Event, error) {
	if l.deps.recordTask != nil {
		return l.deps.recordTask(ctx, tx, taskID, e)
	}
	return audit.RecordTask(ctx, tx, taskID, e)
}

func (l *Loops) createAnchor(ctx context.Context, tx pgx.Tx, at time.Time) (*audit.AnchorResult, error) {
	if l.deps.createAnchor != nil {
		return l.deps.createAnchor(ctx, tx, at)
	}
	return audit.CreateAnchor(ctx, tx, at)
}

// TickStats：Tick 的返回值——本轮统计（键序同 Python 的字典）。
type TickStats struct {
	Renewed  int64
	Reaped   int64
	Requeued int64
	// DeadLettered：回收后进了 dead_letter 的任务数（含已被请求取消、失联后按取消终结的那些）；
	// 被强制收回的另计在 ForcedCancelled 里。
	DeadLettered    int64
	ForcedCancelled int64
	// Hooks：随巡检做的周期工作在这一轮的结果，按登记的先后；这一轮出错的那个不列。名字就是统计里的键名。
	Hooks    []HookStat
	Anchored bool
	// JobLogs：这一轮没做日志清理（没到时间，或保留期配成 0）是 nil；做了就是
	// *storage.PruneJobLogStats——{"deleted": 删掉的文件数, "failed": 删不掉 / 读不到的个数}。
	JobLogs any
}

// Dict：按 Python 字典的键序转成有序对象（金样对照 / 日志用）。随巡检做的周期工作的结果排在强制取消之后、
// 打锚之前，次序同登记的先后。
func (s TickStats) Dict() *py.OD {
	var jobLogs any
	if stats, ok := s.JobLogs.(storage.PruneJobLogStats); ok {
		jobLogs = stats.Dict()
	} else {
		jobLogs = s.JobLogs
	}
	out := py.NewOD(
		"renewed", s.Renewed,
		"reaped", s.Reaped,
		"requeued", s.Requeued,
		"dead_lettered", s.DeadLettered,
		"forced_cancelled", s.ForcedCancelled,
	)
	for _, h := range s.Hooks {
		out.Set(h.Name, h.Value)
	}
	out.Set("anchored", s.Anchored)
	out.Set("job_logs", jobLogs)
	return out
}

// Hook：名字为 name 的周期工作这一轮的结果。没有登记这个钩子、或它这一轮出错时 ok 为假。
func (s TickStats) Hook(name string) (value any, ok bool) {
	for _, h := range s.Hooks {
		if h.Name == name {
			return h.Value, true
		}
	}
	return nil, false
}

// isZero：一项统计都没有。Tick 中途出错时返回的就是这样（TickStats 里有一段切片，不能直接比较）。
func (s TickStats) isZero() bool {
	return s.Renewed == 0 && s.Reaped == 0 && s.Requeued == 0 && s.DeadLettered == 0 && s.ForcedCancelled == 0 &&
		len(s.Hooks) == 0 && !s.Anchored && s.JobLogs == nil
}

var processStart = time.Now()

func (l *Loops) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l *Loops) monotonic() float64 {
	if l.Monotonic != nil {
		return l.Monotonic()
	}
	return time.Since(processStart).Seconds()
}

func (l *Loops) credentials() *credential.Service {
	if l.Credentials != nil {
		return l.Credentials
	}
	return &credential.Service{}
}

// AnchorDue：_anchor_due——到没到打锚时间。到了就记下本次时刻——手动打锚也算一次，之后按间隔重新计时。
//
// 手动打锚传间隔 0：必定「到期」，且同样重置计时。now 为 nil → 取 Monotonic()。
func (l *Loops) AnchorDue(intervalSeconds float64, now *float64) bool {
	at := l.monotonic()
	if now != nil {
		at = *now
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lastAnchor != nil && at-*l.lastAnchor < intervalSeconds {
		return false
	}
	l.lastAnchor = &at
	return true
}

// JobLogPruneIntervalSeconds：JOB_LOG_PRUNE_INTERVAL_SECONDS——作业日志清理的间隔：每小时至多一次
// （保留期以天计，没必要每轮都扫产物目录）。
const JobLogPruneIntervalSeconds = 3600

func (l *Loops) pruneJobLogs(artifactDir string, before float64) (int, int, error) {
	if l.deps.pruneJobLogs != nil {
		return l.deps.pruneJobLogs(artifactDir, before)
	}
	stats := storage.PruneJobLogsAt(artifactDir, before)
	return stats.Deleted, stats.Failed, nil
}

func (l *Loops) wallClock() float64 {
	if l.deps.wallClock != nil {
		return l.deps.wallClock()
	}
	if l.WallClock != nil {
		return l.WallClock()
	}
	return float64(time.Now().UnixNano()) / 1e9
}

// taskTenant：任务所属的租户（见 TaskTenant）。
func (l *Loops) taskTenant(ctx context.Context, tx pgx.Tx, taskID string) (string, error) {
	if l.deps.taskTenant != nil {
		return l.deps.taskTenant(ctx, tx, taskID)
	}
	return TaskTenant(ctx, tx, taskID)
}

// noteChangedTask：Tick 里内核自己改了一个任务的状态之后记下它，等这一轮的事务提交以后交给 OnTaskChange
// （见 Tick）。没有登记 OnTaskChange 时什么都不做。
func (l *Loops) noteChangedTask(ctx context.Context, tx pgx.Tx, changed *[]domain.TaskChange,
	taskID string, kind domain.ChangeKind, actor string, conclusion *string) error {
	if l.OnTaskChange == nil {
		return nil
	}
	tenant, err := l.taskTenant(ctx, tx, taskID)
	if err != nil {
		return err
	}
	*changed = append(*changed, domain.TaskChange{
		TaskID: taskID, TenantID: tenant, Kind: kind, Actor: actor, At: l.now().UTC(), Conclusion: conclusion,
	})
	return nil
}

// JobLogPruneDue：_job_log_prune_due——到没到作业日志清理时间（与 AnchorDue 同一种计时：到了就记下本次时刻）。
// now 为 nil → 取 Monotonic()。
func (l *Loops) JobLogPruneDue(intervalSeconds float64, now *float64) bool {
	at := l.monotonic()
	if now != nil {
		at = *now
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lastJobLogPrune != nil && at-*l.lastJobLogPrune < intervalSeconds {
		return false
	}
	l.lastJobLogPrune = &at
	return true
}

// pruneJobLogsForTick：_prune_job_logs——删掉过了保留期的作业日志（只动 job.log）。失败只记日志并记进统计，
// 不往外抛。
func (l *Loops) pruneJobLogsForTick() storage.PruneJobLogStats {
	before := l.wallClock() - float64(l.JobLogRetentionDays)*86400
	deleted, failed, err := l.pruneJobLogs(l.ArtifactDir, before)
	if err != nil {
		// 清理出问题不能拖垮这一轮
		slog.Error("job log prune failed", "err", err)
		return storage.PruneJobLogStats{Failed: 1}
	}
	return storage.PruneJobLogStats{Deleted: deleted, Failed: failed}
}

// Tick：跑一轮，返回本轮统计。
//
// 整轮一个事务：内核自己的步骤中途出错即回滚，返回零值与错误；功能包登记的周期工作（TickHooks）出错只回滚到
// 它自己的保存点，这一轮照常提交，出错的不计入统计。作业日志清理在事务之外
// （不占着事务做文件 IO）；事务失败时这一轮的统计整体丢弃，也不做清理。
//
// 事务提交之后，这一轮里内核自己改了状态的任务（租约过期、强制取消、验收超时终结）逐个交给 OnTaskChange。
//
// 一轮结束（事务提交了，或者没有提交就出错了）以后，各项随巡检做的周期工作这一轮的情形记进健康状态（tick_health.go）：
// 出错的、部分没做到的分开记；事务没有提交的一轮对每一项都算出错。
func (l *Loops) Tick(ctx context.Context, forceAnchor bool) (TickStats, error) {
	var out TickStats
	// 这一轮里改了状态的任务：登记了 OnTaskChange 才收集（收集要为每个任务读一次所属的租户）
	var changed []domain.TaskChange
	// 随巡检做的周期工作在这一轮各自的情形：事务里收集，提交以后记进健康状态（noteRound）
	outcomes := make([]hookOutcome, 0, len(l.TickHooks))
	err := l.inTx(ctx, func(tx pgx.Tx) error {
		renewed, err := l.systemRenew(ctx, tx)
		if err != nil {
			return err
		}
		out.Renewed = int64(renewed)

		reaped, err := l.reapExpired(ctx, tx)
		if err != nil {
			return err
		}
		for _, r := range reaped {
			// {"old_owner": old_owner or None}
			var oldOwner any
			if r.OldOwner != "" {
				oldOwner = r.OldOwner
			}
			if _, err = l.recordTask(ctx, tx, r.TaskID, audit.Entry{
				Type:    audit.TaskLeaseExpired,
				Actor:   "reaper",
				Payload: py.NewOD("old_owner", oldOwner),
			}); err != nil {
				return err
			}
			final, err := l.requeueAfterExpiry(ctx, tx, r.TaskID)
			if err != nil {
				return err
			}
			// 已被请求取消的任务失联后不重派、直接终结：这是取消，不是进死信
			var reason *string
			if final == domain.StatusDeadLetter {
				if reason, err = l.cancelReason(ctx, tx, r.TaskID); err != nil {
					return err
				}
			}
			// reason 是 nil 或空串都算「不是取消」
			cancelled := reason != nil && *reason != ""
			if cancelled {
				if _, err = l.cancelApprovals(ctx, tx, r.TaskID); err != nil {
					return err
				}
			}
			if _, err = l.revokeForTask(ctx, tx, r.TaskID, "lease_expired"); err != nil {
				return err
			}
			eventType := audit.TaskDeadLetter
			payload := py.NewOD("final_status", final)
			switch {
			case cancelled:
				eventType = audit.TaskCancelled
				payload.Set("reason", *reason)
			case final == domain.StatusQueued:
				eventType = audit.TaskRequeued
			}
			if _, err = l.recordTask(ctx, tx, r.TaskID, audit.Entry{
				Type:    eventType,
				Actor:   "reaper",
				Payload: payload,
			}); err != nil {
				return err
			}
			out.Reaped++
			if final == domain.StatusQueued {
				out.Requeued++
			} else {
				out.DeadLettered++
			}
			// 被请求取消后失联的是取消；其余的是租约过期——重新排队的还没有结论，进了死信的结论是任务的状态
			kind, conclusion := domain.ChangeLeaseExpired, (*string)(nil)
			if cancelled {
				kind, conclusion = domain.ChangeCancelled, py.Strp("cancelled")
			} else if final != domain.StatusQueued {
				conclusion = py.Strp(final)
			}
			if err = l.noteChangedTask(ctx, tx, &changed, r.TaskID, kind, "reaper", conclusion); err != nil {
				return err
			}
		}

		// 被请求取消、过了宽限期还没终结的任务（工位卡住、或没认出取消请求）：不等了，直接收回。
		// 正常情况下工位在宽限期内就执行完收尾步骤并上报，任务早已终结，这里扫不到
		overdue := l.now().Add(-time.Duration(l.CancelGraceSeconds) * time.Second)
		stale, err := l.cancelOverdue(ctx, tx, overdue)
		if err != nil {
			return err
		}
		for _, o := range stale {
			reason := "cancelled" // Python 的 reason or "cancelled"
			if o.Reason != nil && *o.Reason != "" {
				reason = *o.Reason
			}
			final, err := l.forceCancel(ctx, tx, o.TaskID, reason)
			if err != nil {
				return err
			}
			if final != domain.StatusDeadLetter {
				continue
			}
			if _, err = l.cancelApprovals(ctx, tx, o.TaskID); err != nil {
				return err
			}
			if _, err = l.revokeForTask(ctx, tx, o.TaskID, "cancelled"); err != nil {
				return err
			}
			if _, err = l.recordTask(ctx, tx, o.TaskID, audit.Entry{
				Type:  audit.TaskCancelled,
				Actor: "control",
				Payload: py.NewOD("reason", reason, "final_status", final, "forced", true,
					"grace_seconds", l.CancelGraceSeconds),
			}); err != nil {
				return err
			}
			out.ForcedCancelled++
			if err = l.noteChangedTask(ctx, tx, &changed, o.TaskID, domain.ChangeCancelled, "control", py.Strp("cancelled")); err != nil {
				return err
			}
		}

		// 验收超过时限、或验收器连续出错达到上限的任务：显式终结为失败。两项都没有配置时
		// 这一步什么都不做。放在 run 的推进之前——刚终结的任务这一轮就能让 run 跟着收尾。
		ended, err := l.enforceVerifyLimits(ctx, tx)
		if err != nil {
			return err
		}
		for _, e := range ended {
			// 被请求取消的任务按取消终结；其余的终结为失败，结论是任务的状态
			kind, conclusion := domain.ChangeFailed, py.Strp(e.Final)
			if e.Cancelled {
				kind, conclusion = domain.ChangeCancelled, py.Strp("cancelled")
			}
			if err = l.noteChangedTask(ctx, tx, &changed, e.TaskID, kind, "control", conclusion); err != nil {
				return err
			}
		}

		// 功能包登记的周期工作，排在内核自己的步骤之后（回收与强制取消都可能让任务进终态，构建运行的推进要在它们之后）。
		// 每个包在各自的保存点里：出错只回滚到保存点、记日志，这一轮里其余的步骤照常提交。
		// 进程要停了（ctx 已取消）就不再往下做：整轮回滚，错误交给常驻循环
		for _, h := range l.TickHooks {
			value, missing, err := l.tickHook(ctx, tx, h)
			if err != nil {
				if ctx.Err() != nil {
					return err
				}
				slog.Error("control-plane tick hook failed", "hook", h.Name, "err", err)
				outcomes = append(outcomes, hookOutcome{errored: true, class: ErrorClassOf(err)})
				continue
			}
			outcomes = append(outcomes, hookOutcome{missing: missing})
			out.Hooks = append(out.Hooks, HookStat{Name: h.Name, Value: value})
		}

		// 手动打锚传间隔 0：必定「到期」，且同样重置计时
		interval := 0.0
		if !forceAnchor {
			interval = l.AnchorInterval.Seconds()
		}
		if l.AnchorDue(interval, nil) {
			// create_anchor 自己会在系统链记 anchor.created；这里不重复记
			if _, err = l.createAnchor(ctx, tx, l.now()); err != nil {
				return err
			}
			out.Anchored = true
		}
		return nil
	})
	if err != nil {
		// 这一轮的事务没有提交：随巡检做的周期工作都按出错的轮记（进程要停了的那一轮不算）
		if ctx.Err() == nil {
			l.noteRound(nil, err)
		}
		return TickStats{}, err
	}
	l.noteRound(outcomes, nil)
	// 这一轮里内核自己改了状态的任务，提交以后逐个交给功能包：功能包自己开事务处理，出错只记日志。
	// 事务没有提交时上面的改动都已回滚，什么都不通知
	for _, change := range changed {
		l.OnTaskChange(ctx, change)
	}
	// 作业日志过了保留期就删：保留期 0 = 不清理；放在数据库会话之外，不占着事务做文件 IO
	if l.JobLogRetentionDays > 0 && l.JobLogPruneDue(JobLogPruneIntervalSeconds, nil) {
		out.JobLogs = l.pruneJobLogsForTick()
	}
	// 产物与按任务的短期凭据过了保留期就删：与作业日志清理同一种节拍，同样在事务之外
	if l.ArtifactRetentionDays > 0 || l.credentialRetentionEnabled() {
		if l.retentionPruneDue(RetentionPruneIntervalSeconds, nil) {
			l.pruneRetentions(ctx)
		}
	}
	return out, nil
}

// credentialRetentionEnabled：清不清任务级凭据的记录——保留期不是 0，并且任务级凭据的总开关打开
// （settings.task_credential_enforce）。总开关关着时控制面不再下发任务级凭据，这张表也原样留着。
// 周期循环没开（settings.loops_enabled）时根本没有这一段：那是不清理任何东西。
func (l *Loops) credentialRetentionEnabled() bool {
	return l.CredentialRetentionDays > 0 && l.TaskCredentialEnforce
}

// ─────────────────────────────────────────────────────────────
// 验收时限
// ─────────────────────────────────────────────────────────────

// 审计里验收器自己出错时记的事件类型与载荷键（verifier.recordError）。
const (
	verificationFailedEvent = "verification.failed"
	verifierErrorReasonKey  = "reason"
)

// 终结原因：写进 tasks.error 的话与审计里的代号。
const (
	// VerifyTimeoutText：验收超过时限。
	VerifyTimeoutText = "验收超时"
	// VerifierErrorsText：验收器连续出错达到上限。
	VerifierErrorsText   = "验收器连续出错"
	verifyTimeoutReason  = "verify_timeout"
	verifierErrorsReason = "verifier_errors"
)

// stuckVerification：一条该被终结的验收中任务——租约的主人与令牌取自查询时的任务行，终结时再核一次。
type stuckVerification struct {
	TaskID       string
	LeaseOwner   string
	FencingToken int64
}

// stampUnstampedVerifying：还没有「进入验收中」时间的验收中任务补记为现在；
// 不补的话它们永远不会被判定超时。
var stampUnstampedVerifying = control.MustCompile(
	"UPDATE tasks SET verifying_since = now() WHERE status = 'verifying' AND verifying_since IS NULL")

// verifyingTimedOutStmt：验收超过时限的任务，等得最久的在前。时限在数据库里算（与 verifying_since 同一个时钟）。
var verifyingTimedOutStmt = control.MustCompile(`
    SELECT task_id, lease_owner, fencing_token
    FROM tasks
    WHERE status = 'verifying' AND lease_owner IS NOT NULL
      AND verifying_since < now() - :timeout_seconds * interval '1 second'
    ORDER BY verifying_since, created_at, task_id
    LIMIT :limit`)

// verifyingErroneousStmt：这一轮进入验收中以来，验收器自己出错的次数达到上限的任务。出错的次数就是任务链上
// 带原因键的 verification.failed 事件数（verifier.recordError 每出一次错记一条）；验收不过的 verdict 事件
// 不带这个键，不算。
var verifyingErroneousStmt = control.MustCompile(`
    SELECT t.task_id, t.lease_owner, t.fencing_token
    FROM tasks t
    WHERE t.status = 'verifying' AND t.lease_owner IS NOT NULL AND t.verifying_since IS NOT NULL
      AND (SELECT count(*)
           FROM audit_events e
           WHERE e.chain_id = CAST(t.task_id AS text)
             AND e.event_type = 'verification.failed'
             AND e.payload ? 'reason'
             AND e.created_at >= t.verifying_since) >= :max_errors
    ORDER BY t.verifying_since, t.created_at, t.task_id
    LIMIT :limit`)

// VerifyLimitBatch：每一轮最多终结多少条验收中的任务。
const VerifyLimitBatch = 500

func (l *Loops) stampVerifying(ctx context.Context, tx pgx.Tx) error {
	if l.deps.stampVerifying != nil {
		return l.deps.stampVerifying(ctx, tx)
	}
	_, err := tx.Exec(ctx, stampUnstampedVerifying.SQL)
	return err
}

func (l *Loops) verifyingTimedOut(ctx context.Context, tx pgx.Tx, timeoutSeconds int) ([]stuckVerification, error) {
	if l.deps.verifyingTimedOut != nil {
		return l.deps.verifyingTimedOut(ctx, tx, timeoutSeconds)
	}
	values, err := verifyingTimedOutStmt.Args(map[string]any{
		"timeout_seconds": float64(timeoutSeconds), "limit": int64(VerifyLimitBatch),
	})
	if err != nil {
		return nil, err
	}
	return scanStuckVerifications(ctx, tx, verifyingTimedOutStmt.SQL, values)
}

func (l *Loops) verifyingErroneous(ctx context.Context, tx pgx.Tx, maxErrors int) ([]stuckVerification, error) {
	if l.deps.verifyingErroneous != nil {
		return l.deps.verifyingErroneous(ctx, tx, maxErrors)
	}
	values, err := verifyingErroneousStmt.Args(map[string]any{
		"max_errors": int64(maxErrors), "limit": int64(VerifyLimitBatch),
	})
	if err != nil {
		return nil, err
	}
	return scanStuckVerifications(ctx, tx, verifyingErroneousStmt.SQL, values)
}

func (l *Loops) terminateVerifying(ctx context.Context, tx pgx.Tx, f lease.Fenced, errorText string) (string, bool, error) {
	if l.deps.terminateVerifying != nil {
		return l.deps.terminateVerifying(ctx, tx, f, errorText)
	}
	return lease.TerminateVerifying(ctx, tx, f, errorText)
}

func scanStuckVerifications(ctx context.Context, tx pgx.Tx, sql string, values []any) ([]stuckVerification, error) {
	rows, err := tx.Query(ctx, sql, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []stuckVerification{}
	for rows.Next() {
		var (
			r     stuckVerification
			task  control.UUID
			owner control.UUID
		)
		if err = rows.Scan(&task, &owner, &r.FencingToken); err != nil {
			return nil, err
		}
		r.TaskID, r.LeaseOwner = task.String(), owner.String()
		out = append(out, r)
	}
	return out, rows.Err()
}

// endedVerification：一条被终结的验收中任务——终结后的状态，以及是不是按取消终结的。
type endedVerification struct {
	TaskID    string
	Final     string
	Cancelled bool
}

// enforceVerifyLimits：验收阶段的两条时限。超时的优先于连续出错的（一条任务只终结一次，原因取超时）。
// 两个配置都为 0（不设限）时直接返回，不发出任何语句。返回这一轮里终结了的任务，按任务编号的先后。
func (l *Loops) enforceVerifyLimits(ctx context.Context, tx pgx.Tx) ([]endedVerification, error) {
	if l.VerifyTimeoutSeconds <= 0 && l.VerifyMaxErrors <= 0 {
		return nil, nil
	}
	if err := l.stampVerifying(ctx, tx); err != nil {
		return nil, err
	}
	// key：任务编号 → 原因。先收集再按编号顺序处理，结果与查询返回的先后无关
	reasons := map[string]string{}
	if l.VerifyTimeoutSeconds > 0 {
		timedOut, err := l.verifyingTimedOut(ctx, tx, l.VerifyTimeoutSeconds)
		if err != nil {
			return nil, err
		}
		for _, r := range timedOut {
			reasons[r.TaskID] = verifyTimeoutReason
		}
	}
	if l.VerifyMaxErrors > 0 {
		erroneous, err := l.verifyingErroneous(ctx, tx, l.VerifyMaxErrors)
		if err != nil {
			return nil, err
		}
		for _, r := range erroneous {
			if _, seen := reasons[r.TaskID]; !seen {
				reasons[r.TaskID] = verifierErrorsReason
			}
		}
	}
	taskIDs := make([]string, 0, len(reasons))
	for taskID := range reasons {
		taskIDs = append(taskIDs, taskID)
	}
	sort.Strings(taskIDs)
	ended := []endedVerification{}
	for _, taskID := range taskIDs {
		e, err := l.endStuckVerification(ctx, tx, taskID, reasons[taskID])
		if err != nil {
			return nil, err
		}
		if e != nil {
			ended = append(ended, *e)
		}
	}
	return ended, nil
}

// endStuckVerification：终结一条验收中的任务并收尾：作废审批请求、吊销任务级凭据、审计入链。
// 终结之后才发现任务已经不在验收中（验收器刚好交付了结论）的，什么都没动，直接跳过（返回 nil）。
func (l *Loops) endStuckVerification(ctx context.Context, tx pgx.Tx, taskID, reason string) (*endedVerification, error) {
	state, found, err := l.verifyingLeaseOf(ctx, tx, taskID)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	errorText := VerifyTimeoutText
	if reason == verifierErrorsReason {
		errorText = VerifierErrorsText
	}
	final, cancelled, err := l.terminateVerifying(ctx, tx, lease.Fenced{
		TaskID: taskID, WorkerID: state.LeaseOwner, FencingToken: state.FencingToken,
	}, errorText)
	if err != nil || final == "" {
		return nil, err
	}
	if _, err = l.cancelApprovals(ctx, tx, taskID); err != nil {
		return nil, err
	}
	if _, err = l.revokeForTask(ctx, tx, taskID, reason); err != nil {
		return nil, err
	}
	eventType := audit.TaskDeadLetter
	if cancelled {
		eventType = audit.TaskCancelled
	}
	if _, err = l.recordTask(ctx, tx, taskID, audit.Entry{
		Type:    eventType,
		Actor:   "control",
		Payload: py.NewOD("final_status", final, "reason", reason, "error", errorText),
	}); err != nil {
		return nil, err
	}
	slog.Warn("验收中的任务被显式终结", "task_id", taskID, "reason", reason, "final_status", final)
	return &endedVerification{TaskID: taskID, Final: final, Cancelled: cancelled}, nil
}

// verifyingLeaseStmt：终结之前再读一次任务此刻的租约主人与令牌（带行锁）——查询与终结之间任务可能被回收重派。
var verifyingLeaseStmt = control.MustCompile(
	"SELECT lease_owner, fencing_token FROM tasks WHERE task_id = :task_id AND status = 'verifying' " +
		"AND lease_owner IS NOT NULL FOR UPDATE")

func (l *Loops) verifyingLeaseOf(ctx context.Context, tx pgx.Tx, taskID string) (stuckVerification, bool, error) {
	if l.deps.verifyingLeaseOf != nil {
		return l.deps.verifyingLeaseOf(ctx, tx, taskID)
	}
	return readVerifyingLease(ctx, tx, taskID)
}

func readVerifyingLease(ctx context.Context, tx pgx.Tx, taskID string) (stuckVerification, bool, error) {
	task, err := control.ParseUUID(taskID)
	if err != nil {
		return stuckVerification{}, false, err
	}
	values, err := verifyingLeaseStmt.Args(map[string]any{"task_id": task})
	if err != nil {
		return stuckVerification{}, false, err
	}
	var (
		owner control.UUID
		state stuckVerification
	)
	err = tx.QueryRow(ctx, verifyingLeaseStmt.SQL, values...).Scan(&owner, &state.FencingToken)
	if errors.Is(err, pgx.ErrNoRows) {
		return stuckVerification{}, false, nil
	}
	if err != nil {
		return stuckVerification{}, false, err
	}
	state.TaskID, state.LeaseOwner = taskID, owner.String()
	return state, true, nil
}

// ─────────────────────────────────────────────────────────────
// 保留期清理：产物与按任务的短期凭据
// ─────────────────────────────────────────────────────────────

// RetentionPruneIntervalSeconds：产物与任务级凭据清理的间隔，与作业日志清理一样每小时至多一次
// （保留期以天计，没必要每轮都扫）。
const RetentionPruneIntervalSeconds = 3600

// RetentionPruneBatch：每轮最多删多少个产物、多少行凭据。任务多的时候清理会落后几轮，不影响正确性。
const RetentionPruneBatch = 500

// 任务级凭据清理记在系统链上的审计事件（audit.TaskCredentialsPruned）的载荷键：删了多少行、这一次的截止时间
// （到期时间早于它的记录才在删除之列；已吊销的不看到期时间）、保留期。键名刻意避开 audit.SensitiveKeys
// （规范化后是 credential / credentials 的键会被审计链拒收）——载荷里也不放任何一条凭据的标识或内容。
const (
	credentialPruneDeletedKey   = "deleted"
	credentialPruneCutoffKey    = "expires_before"
	credentialPruneRetentionKey = "retention_days"
)

// expiredArtifact：一条产物到期的任务。
type expiredArtifact struct {
	TaskID string
	Ref    string
}

// PruneStats：一轮清理的统计。
type PruneStats struct {
	Deleted int64 // 删掉的文件数
	Bytes   int64 // 删掉的文件共多少字节
	Failed  int64 // 删不掉、或写不了过期标记的个数
	Rows    int64 // 删掉的凭据行数
}

// expiredArtifactsStmt：终结了 retentionDays 天以上、有产物、还没删的任务，最早终结的在前。
// 终结时间的取法与索引 idx_tasks_artifact_retention 一致。
var expiredArtifactsStmt = control.MustCompile(`
    SELECT task_id, result_ref
    FROM tasks
    WHERE status IN ('completed', 'dead_letter')
      AND result_ref IS NOT NULL
      AND artifact_expired_at IS NULL
      AND COALESCE(finished_at, updated_at) < now() - :retention_days * interval '1 day'
    ORDER BY COALESCE(finished_at, updated_at), task_id
    LIMIT :limit`)

// markArtifactExpiredStmt：产物删掉之后记下时间——之后下载回 410 artifact_expired，这一行也不再被清理选中。
var markArtifactExpiredStmt = control.MustCompile(
	"UPDATE tasks SET artifact_expired_at = now() WHERE task_id = :task_id AND artifact_expired_at IS NULL")

// pruneTaskCredentialsStmt：任务级凭据里已经用不上的记录——已吊销的，或到期超过 retentionDays 天的。
// 到期但没吊销的记录留一段时间：认证按它区分「过期」与「不存在」，留着的这一段里应答与原因都不变。
// 已吊销的不看到期时间：吊销之后这张凭据就已经作废，记录只留到下一轮清理。
//
// 这张表上只有两条外键，都是它自己指向 tasks 与 workers 的（没有别的表指向它），所以删它的行不需要先删
// 别的什么；反过来，任务或工位的行要等它们的凭据记录删光之后才删得掉（控制面目前没有删这两种行的路径）。
var pruneTaskCredentialsStmt = control.MustCompile(`
    DELETE FROM task_credentials
    WHERE credential_id IN (
        SELECT credential_id
        FROM task_credentials
        WHERE status = 'revoked' OR expires_at < now() - :retention_days * interval '1 day'
        ORDER BY expires_at, credential_id
        LIMIT :limit)`)

// taskCredentialCutoffStmt：这一次清理的截止时间。与删除条件用的是同一个事务的 now()（事务开始的时间，一个
// 事务里不变），所以记进审计事件的时间正是刚才用来挑记录的那一个。没删掉行的时候不查。
var taskCredentialCutoffStmt = control.MustCompile(
	"SELECT now() - :retention_days * interval '1 day'")

func (l *Loops) expiredArtifacts(ctx context.Context, pool *pgxpool.Pool, retentionDays, limit int) ([]expiredArtifact, error) {
	if l.deps.expiredArtifacts != nil {
		return l.deps.expiredArtifacts(ctx, pool, retentionDays, limit)
	}
	var out []expiredArtifact
	err := control.InTx(ctx, pool, func(tx pgx.Tx) error {
		values, err := expiredArtifactsStmt.Args(map[string]any{
			"retention_days": float64(retentionDays), "limit": int64(limit),
		})
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, expiredArtifactsStmt.SQL, values...)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = nil
		for rows.Next() {
			var (
				r    expiredArtifact
				task control.UUID
			)
			if err = rows.Scan(&task, &r.Ref); err != nil {
				return err
			}
			r.TaskID = task.String()
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (l *Loops) removeArtifact(artifactDir, ref string) (int64, error) {
	if l.deps.removeArtifact != nil {
		return l.deps.removeArtifact(artifactDir, ref)
	}
	store, err := storage.NewArtifactStore(artifactDir)
	if err != nil {
		return 0, err
	}
	return store.RemoveArtifact(ref)
}

func (l *Loops) markArtifactExpired(ctx context.Context, pool *pgxpool.Pool, taskID string) error {
	if l.deps.markArtifactExpired != nil {
		return l.deps.markArtifactExpired(ctx, pool, taskID)
	}
	return control.InTx(ctx, pool, func(tx pgx.Tx) error {
		task, err := control.ParseUUID(taskID)
		if err != nil {
			return err
		}
		values, err := markArtifactExpiredStmt.Args(map[string]any{"task_id": task})
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, markArtifactExpiredStmt.SQL, values...)
		return err
	})
}

// pruneTaskCredentials：删掉已经用不上的任务级凭据记录；删掉了行的话，在同一个事务里往系统链上记一条
// task_credentials.pruned（只记删了多少行、截止时间、保留期）。审计写不进去就整体回滚——这一轮不删，下一轮再试，
// 不会出现「删了却没有审计」。
//
// 没删掉行时不记事件：清理每小时至多一轮，每轮都记一条「删了 0 行」只会把系统链撑大。
//
// 事务走 l.inTx（没有桩时就是连接池 l.Pool 上的一个短事务）；参数里的 pool 只给整段换成桩的
// deps.pruneTaskCredentials 用，调用方传的就是 l.Pool。
func (l *Loops) pruneTaskCredentials(ctx context.Context, pool *pgxpool.Pool, retentionDays, limit int) (int64, error) {
	if l.deps.pruneTaskCredentials != nil {
		return l.deps.pruneTaskCredentials(ctx, pool, retentionDays, limit)
	}
	var deleted int64
	err := l.inTx(ctx, func(tx pgx.Tx) error {
		n, cutoff, err := l.pruneCredentialRows(ctx, tx, retentionDays, limit)
		if err != nil {
			return err
		}
		deleted = n
		if n == 0 {
			return nil
		}
		_, err = l.recordSystem(ctx, tx, audit.Entry{
			Type:  audit.TaskCredentialsPruned,
			Actor: "control",
			Payload: py.NewOD(
				credentialPruneDeletedKey, n,
				credentialPruneCutoffKey, domain.ISOAuto(cutoff),
				credentialPruneRetentionKey, retentionDays,
			),
		})
		return err
	})
	return deleted, err
}

// pruneCredentialRows：执行删除，返回删了多少行与这一次的截止时间（没删掉行时截止时间是零值）。
func (l *Loops) pruneCredentialRows(ctx context.Context, tx pgx.Tx, retentionDays, limit int) (int64, time.Time, error) {
	if l.deps.pruneCredentialRows != nil {
		return l.deps.pruneCredentialRows(ctx, tx, retentionDays, limit)
	}
	values, err := pruneTaskCredentialsStmt.Args(map[string]any{
		"retention_days": float64(retentionDays), "limit": int64(limit),
	})
	if err != nil {
		return 0, time.Time{}, err
	}
	ct, err := tx.Exec(ctx, pruneTaskCredentialsStmt.SQL, values...)
	if err != nil {
		return 0, time.Time{}, err
	}
	deleted := ct.RowsAffected()
	if deleted == 0 {
		return 0, time.Time{}, nil
	}
	cutoffValues, err := taskCredentialCutoffStmt.Args(map[string]any{"retention_days": float64(retentionDays)})
	if err != nil {
		return 0, time.Time{}, err
	}
	var cutoff time.Time
	if err := tx.QueryRow(ctx, taskCredentialCutoffStmt.SQL, cutoffValues...).Scan(&cutoff); err != nil {
		return 0, time.Time{}, err
	}
	return deleted, cutoff, nil
}

// recordSystem：系统链上记一条事件。
func (l *Loops) recordSystem(ctx context.Context, tx pgx.Tx, e audit.Entry) (*audit.Event, error) {
	if l.deps.recordSystem != nil {
		return l.deps.recordSystem(ctx, tx, e)
	}
	return audit.RecordSystem(ctx, tx, e)
}

// retentionPruneDue：到没到保留期清理的时间（与 JobLogPruneDue 同一种计时：到了就记下本次时刻）。
// now 为 nil → 取 Monotonic()。
func (l *Loops) retentionPruneDue(intervalSeconds float64, now *float64) bool {
	at := l.monotonic()
	if now != nil {
		at = *now
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lastRetentionPrune != nil && at-*l.lastRetentionPrune < intervalSeconds {
		return false
	}
	l.lastRetentionPrune = &at
	return true
}

// pruneRetentions：删掉过了保留期的产物与任务级凭据。失败只记日志，不往外抛——清理出问题不能拖垮这一轮。
//
// 产物：先在库外的文件系统里删，再写过期标记。两步之间崩溃的话文件已经不在、标记还没写：下一轮清理会再选中
// 这条任务，文件已不在按删除成功处理并补写标记，不会漏。反过来的次序（先标记后删文件）会留下「标记说删了、
// 文件还在」的产物，所以不那样做。删文件不占着数据库事务。
func (l *Loops) pruneRetentions(ctx context.Context) {
	var stats PruneStats
	if l.ArtifactRetentionDays > 0 {
		l.pruneArtifacts(ctx, &stats)
	}
	if l.credentialRetentionEnabled() {
		deleted, err := l.pruneTaskCredentials(ctx, l.Pool, l.CredentialRetentionDays, RetentionPruneBatch)
		if err != nil {
			stats.Failed++
			slog.Error("task credential prune failed", "err", err)
		} else {
			stats.Rows = deleted
		}
	}
	slog.Info("保留期清理完成", "artifacts_deleted", stats.Deleted, "artifacts_bytes", stats.Bytes,
		"failed", stats.Failed, "credential_rows_deleted", stats.Rows)
}

func (l *Loops) pruneArtifacts(ctx context.Context, stats *PruneStats) {
	expired, err := l.expiredArtifacts(ctx, l.Pool, l.ArtifactRetentionDays, RetentionPruneBatch)
	if err != nil {
		stats.Failed++
		slog.Error("artifact prune failed", "err", err)
		return
	}
	for _, e := range expired {
		deletedBytes, err := l.removeArtifact(l.ArtifactDir, e.Ref)
		if err != nil {
			stats.Failed++
			slog.Warn("artifact prune: 删不掉产物", "task_id", e.TaskID, "err", err)
			continue
		}
		if err = l.markArtifactExpired(ctx, l.Pool, e.TaskID); err != nil {
			stats.Failed++
			slog.Warn("artifact prune: 写不了过期标记", "task_id", e.TaskID, "err", err)
			continue
		}
		stats.Deleted++
		stats.Bytes += deletedBytes
	}
}

// Validate：接线检查——两个间隔必须为正（锚间隔要是 0，每轮都会打锚）。
func (l *Loops) Validate() error {
	if l.Pool == nil && l.deps.inTx == nil {
		return errors.New("loops: 没给数据库连接池")
	}
	if l.ReapInterval < time.Second {
		return fmt.Errorf("loops: 回收间隔 %s 不足 1 秒", l.ReapInterval)
	}
	if l.AnchorInterval < time.Second {
		return fmt.Errorf("loops: 打锚间隔 %s 不足 1 秒", l.AnchorInterval)
	}
	// 请求取消的宽限期：settings.cancel_grace_seconds 的下限（pydantic 的 ge=30）。没接线（0）的话每轮都会把
	// 刚被请求取消的任务立刻收回，工位来不及执行收尾步骤
	if l.CancelGraceSeconds < 30 {
		return fmt.Errorf("loops: 请求取消的宽限期 %d 秒不足 30 秒", l.CancelGraceSeconds)
	}
	if problem := CheckWorkNames(l.TickHooks, l.AfterTickHooks, l.FeatureLoops); problem != "" {
		return errors.New("loops: " + problem)
	}
	return nil
}

// Run：常驻循环（run_forever）。一轮失败只记日志，不影响下一轮；ctx 取消后返回 nil。
//
// 节拍：每轮跑完等 ReapInterval 再跑下一轮（不足 1 秒按 1 秒算，带零头的向零截断）。
func (l *Loops) Run(ctx context.Context) error {
	if err := l.Validate(); err != nil {
		return err
	}
	interval := l.reapInterval()
	for {
		if ctx.Err() != nil {
			return nil
		}
		if _, err := l.Tick(ctx, false); err != nil && ctx.Err() == nil {
			l.tickError(err)
		}
		// 功能包登记的「巡检之后、自己开事务做」的周期工作排在 Tick 的事务提交之后：回收与强制取消刚终结的任务
		// 在这一轮就被任务树收口
		l.afterTick(ctx)
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

// tickHook：做一次随巡检的周期工作，包在保存点里。钩子出错、保存点开不了或收不了，都只回滚到保存点，错误带回给
// 调用方（错误里带钩子的名字）；成功时返回钩子的结果，以及它在这一轮的结果里说明的没有做到的部分（HookResult；
// 没有说明时为空）。
func (l *Loops) tickHook(ctx context.Context, tx pgx.Tx, h TickHook) (value any, missing string, err error) {
	var raw any
	err = l.savepoint(ctx, tx, func(sp pgx.Tx) error {
		v, err := h.Run(ctx, sp)
		if err != nil {
			return err
		}
		raw = v
		return nil
	})
	if err != nil {
		return nil, "", fmt.Errorf("周期工作 %s：%w", h.Name, err)
	}
	value, missing = hookValue(raw)
	return value, missing, nil
}

// afterTick：功能包登记的「巡检之后、自己开事务做」的周期工作。每轮巡检的事务提交之后逐个做，各开一个事务；
// 一个出错只记日志（经 OnTickError），不影响后面的。进程要停了（ctx 已取消）就不再做。
func (l *Loops) afterTick(ctx context.Context) {
	for _, h := range l.AfterTickHooks {
		err := l.inTx(ctx, func(tx pgx.Tx) error { return h.Run(ctx, tx) })
		if err != nil && ctx.Err() == nil {
			l.tickError(fmt.Errorf("巡检之后的周期工作 %s：%w", h.Name, err))
		}
		if ctx.Err() != nil {
			return
		}
	}
}

func (l *Loops) reapInterval() time.Duration {
	seconds := int64(l.ReapInterval / time.Second) // 向零截断，同 Python 的 int()
	if seconds < 1 {
		seconds = 1
	}
	return time.Duration(seconds) * time.Second
}

func (l *Loops) tickError(err error) {
	if l.OnTickError != nil {
		l.OnTickError(err)
		return
	}
	slog.Error("control-plane loop tick failed", "err", err)
}
