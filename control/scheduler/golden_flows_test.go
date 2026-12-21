package scheduler

// ── 金样：执行路径（假事务 + 桩）──────────────────────────────────────────────
//
// 每条流程 = 一次服务调用 + 它发出的每条语句（原文、实参、保存点）+ 调到的每个别的模块的函数（实参）+
// 返回值 / 抛的错。Go 这边用同样的输入、同样的假事务脚本再走一遍，逐条比轨迹。
// 桩只到「别的模块的函数」这一层——lease / approval / credential / audit 各自的 SQL 有自己的金样与库测试。

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/repos"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// scUUID：轨迹里的 UUID 实参。金样里原样记字符串（写法可以不是小写带连字符：repository_exists 的 repo_id、
// get 的 task_id 与 ids 都是调用方给的原文），Go 这边解成了 UUID——比的时候按字面量解析再比。
type scUUID string

// scFlow：金样里的一条流程。
type scFlow struct {
	name   string
	input  *py.OD // 调用的关键字实参（stats 没有）
	script []any  // 假事务的脚本：每条语句回什么（*py.OD）
	stubs  *py.OD // 桩的回执：轨迹里的名字 → {"value"} / {"error"} / {"by_task"}
	trace  []*py.OD
	value  any
	err    *scErr
}

func scLoadFlow(t *testing.T, od *py.OD) *scFlow {
	t.Helper()
	f := &scFlow{name: scStr(od, "case")}
	if v, ok := od.Get("input"); ok && v != nil {
		f.input, ok = scPlain(v).(*py.OD)
		if !ok {
			t.Fatalf("流程 %s 的 input 不是对象", f.name)
		}
	}
	if v, ok := od.Get("script"); ok {
		f.script = slices.Clone(v.([]any))
	}
	f.stubs, _ = dictGet(od, "stubs").(*py.OD)
	if v, ok := od.Get("trace"); ok {
		for _, item := range v.([]any) {
			f.trace = append(f.trace, item.(*py.OD))
		}
	}
	if v, ok := od.Get("value"); ok {
		f.value = scPlain(v)
	}
	if v, isOD := dictGet(od, "error").(*py.OD); isOD {
		// 业务错误带状态码；别的异常（IntegrityError 之类）只有类名与文案
		e := &scErr{Class: scStr(v, "class"), Code: scStr(v, "code"), Message: scStr(v, "message")}
		if status := dictGet(v, "http_status"); status != nil {
			n, err := scInt64(status)
			if err != nil {
				t.Fatalf("流程 %s 的错误缺 http_status：%v", f.name, err)
			}
			e.HTTPStatus = int(n)
		}
		f.err = e
	}
	return f
}

// scFixture：金样里钉死的两个值——uuid4 与应用时钟。
type scFixture struct {
	uuid4 control.UUID
	now   time.Time
}

func scMustUUID(t *testing.T, text string) control.UUID {
	t.Helper()
	id, err := control.ParseUUID(text)
	if err != nil {
		t.Fatalf("金样里的 fixed.uuid4 不是 UUID：%v", err)
	}
	return id
}

func TestGoldenSchedulerFlows(t *testing.T) {
	g := loadSchedulerGolden(t)
	groups := scDecode(t, g.Flows).(*py.OD)
	fixture := &scFixture{uuid4: scMustUUID(t, g.Fixed.UUID4), now: g.Fixed.Now.time()}
	list := scListLookup(t, g)
	runners := map[string]func(tx *scTx, flow *scFlow) (any, error){
		"submit":        scRunSubmit,
		"get":           scRunGet,
		"visible":       scRunCheckVisible,
		"list":          scRunListTasks,
		"record_result": scRunRecordResult,
		"stats":         scRunStats,
		"cancel":        scRunCancel,
		"verify":        scRunVerify,
		"tick":          scRunTick,
	}
	var known []string
	for name := range runners {
		known = append(known, name)
	}
	slices.Sort(known)
	recorded := slices.Clone(groups.Keys)
	slices.Sort(recorded)
	if !slices.Equal(recorded, known) {
		t.Fatalf("金样的流程组 %v 与这边的重放器 %v 对不上——新加了流程组？", groups.Keys, known)
	}
	for _, group := range groups.Keys {
		for _, item := range dictGet(groups, group).([]any) {
			flow := scLoadFlow(t, item.(*py.OD))
			t.Run(group+"."+flow.name, func(t *testing.T) {
				tx := scNewTx(t, group, flow, fixture, list)
				value, callErr := runners[group](tx, flow)
				// 脚本用不完是正常的：金样给每条流程备的步是「最坏情况」要发的语句（没走到就留着），
				// 两边发的语句是否一致看轨迹
				scCompareTrace(t, tx.trace, flow.trace)
				if flow.err != nil {
					scAssertError(t, "返回的错", callErr, flow.err)
					return
				}
				if callErr != nil {
					t.Errorf("Go 报了错，Python 正常返回：%v", callErr)
					return
				}
				got, err := py.Dumps(value)
				if err != nil {
					t.Fatalf("Go 的返回值编不成 JSON：%v", err)
				}
				want, err := py.Dumps(flow.value)
				if err != nil {
					t.Fatalf("金样里的返回值编不成 JSON：%v", err)
				}
				if got != want {
					_, at := scFirstDiff(want, got)
					t.Errorf("返回值与 Python 不同（第 %d 个字符起）\n  Python：%s\n  Go：    %s", at, want, got)
				}
			})
		}
	}
}

// ─────────────────────────────────────────────────────────────
// 各组流程：金样的 input → Go 的调用
// ─────────────────────────────────────────────────────────────

func scRunSubmit(tx *scTx, flow *scFlow) (any, error) {
	in := flow.input
	submit := SubmitInput{
		TenantID:             scStr(in, "tenant_id"),
		Payload:              scPlain(dictGet(in, "payload")),
		Priority:             scPlain(dictGet(in, "priority")),
		CapabilitiesRequired: scPlain(dictGet(in, "capabilities_required")),
		IsolationRequirement: scPlain(dictGet(in, "isolation_requirement")),
		CredentialsScope:     scPlain(dictGet(in, "credentials_scope")),
		MaxAttempts:          scPlain(dictGet(in, "max_attempts")),
		RepoID:               scStrp(in, "repo_id"),
		CreatedBy:            scStrp(in, "created_by"),
		TrustedSource:        scBool(in, "trusted_source"),
		IdempotencyKey:       scStrp(in, "idempotency_key"),
		AuditExtra:           scPlain(dictGet(in, "audit_extra")),
		// worker_group_id：没给 / None 都是 nil，Go 这边不校验、不绑
		WorkerGroupID: scPlain(dictGet(in, "worker_group_id")),
	}
	// 可空参数：金样里没给就是 None，Go 用 nil 指针表示
	if at, isTime := dictGet(in, "deadline_at").(time.Time); isTime {
		submit.DeadlineAt = &at
	}
	taskID, replayed, err := tx.svc.SubmitEx(context.Background(), tx, submit)
	return []any{taskID, replayed}, err
}

func scRunGet(tx *scTx, flow *scFlow) (any, error) {
	// get：金样只记显式传了的 viewer
	task, err := tx.svc.GetVisible(context.Background(), tx, scStr(flow.input, "task_id"), scStrp(flow.input, "viewer"))
	if err != nil {
		return nil, err
	}
	return task.Custom(), nil
}

// visible 组：金样里 task_id 带类型标签（可以是任何对象）。str 直接给 Go 的 CheckVisible（空串、坏字面量在它里面
// 同样不查库、404）；None / 整数 Go 的签名调不出来，只核金样记的是「没查、404、文案带 str(task_id)」。
func scRunCheckVisible(tx *scTx, flow *scFlow) (any, error) {
	tag, isOD := dictGet(flow.input, "task_id").(*py.OD)
	if !isOD {
		tx.t.Fatalf("check_visible 的 task_id 没带类型标签（%s）", scTypeName(dictGet(flow.input, "task_id")))
	}
	if kind := scStr(tag, "kind"); kind != "str" {
		if len(flow.trace) != 0 {
			tx.t.Fatalf("check_visible 的 task_id 是 %s：Python 不该查库，金样却有 %d 条轨迹", kind, len(flow.trace))
		}
		// uuid.UUID(str(task_id)) 解析不了 → 不查，直接 404（文案带 str(task_id)）
		return nil, domain.NotFound("task not found: " + py.Str(scPlain(dictGet(tag, "value"))))
	}
	return nil, tx.svc.CheckVisible(context.Background(), tx, scStr(tag, "value"), scStrp(flow.input, "viewer"))
}

func scRunListTasks(tx *scTx, flow *scFlow) (any, error) {
	in := flow.input
	tasks, total, err := tx.svc.ListTasks(context.Background(), tx, ListTasksInput{
		Status: scStr(in, "status"), WorkerID: scStr(in, "worker_id"), TenantID: scStr(in, "tenant_id"), Q: scStr(in, "q"),
		Viewer: scStrp(in, "viewer"), Limit: scIntPtr(in, "limit"), Offset: scIntPtr(in, "offset"),
	})
	if err != nil {
		return nil, err
	}
	items := make([]any, 0, len(tasks))
	for i := range tasks {
		items = append(items, tasks[i].Custom())
	}
	return []any{items, total}, nil
}

func scRunRecordResult(tx *scTx, flow *scFlow) (any, error) {
	in := flow.input
	err := tx.svc.RecordResult(context.Background(), tx, scStr(in, "task_id"),
		scPlain(dictGet(in, "summary")), scPlain(dictGet(in, "cost")))
	return nil, err
}

func scRunStats(tx *scTx, _ *scFlow) (any, error) {
	return tx.svc.Stats(context.Background(), tx)
}

func scRunCancel(tx *scTx, flow *scFlow) (any, error) {
	in := flow.input
	// cancel：金样只记显式传了的实参
	reason := "cancelled_by_user"
	if custom := scStr(in, "reason"); custom != "" {
		reason = custom
	}
	task, err := tx.svc.Cancel(context.Background(), tx, scStr(in, "task_id"), scStr(in, "actor"), reason)
	if err != nil {
		return nil, err
	}
	return task.Custom(), nil
}

func scRunVerify(tx *scTx, flow *scFlow) (any, error) {
	in := flow.input
	// fencing_token / attempts：字符串也照 int() 转
	fencing, err := py.Int(scPlain(dictGet(in, "fencing_token")))
	if err != nil {
		return nil, err
	}
	attempts, err := py.Int(scPlain(dictGet(in, "attempts")))
	if err != nil {
		return nil, err
	}
	final, err := tx.svc.ApplyVerification(context.Background(), tx, VerificationSubmission{
		TaskID: scStr(in, "task_id"), Passed: scBool(in, "passed"), WorkerID: scStr(in, "worker_id"),
		FencingToken: fencing, Detail: scPlain(dictGet(in, "detail")), Attempts: attempts,
	})
	return final, err
}

func scRunTick(tx *scTx, _ *scFlow) (any, error) {
	// 间隔、锚点时刻、钩子这些输入在造假事务时已经装进 Loops 了；这里只差「这一轮是不是强制打锚点」
	stats, err := tx.loops.Tick(context.Background(), scBool(tx.input, "force_anchor"))
	return stats.Dict(), err
}

// scFloat：金样里的数（解码后是 json.Number）→ float64。
func scFloat(v any) float64 {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		if err != nil {
			panic(err)
		}
		return f
	case float64:
		return x
	case int64:
		return float64(x)
	}
	return 0
}

// ─────────────────────────────────────────────────────────────
// 假事务与桩
// ─────────────────────────────────────────────────────────────

// scIntegrityErr：撞唯一索引。文案只挑类名比，这里给个占位。
func scIntegrityErr(code string) error {
	return &pgconn.PgError{Code: code, Message: "duplicate key value violates unique constraint"}
}

// scIntegrityCode：脚本这一步是不是「撞唯一索引」；是就回 SQLSTATE。
func scIntegrityCode(step *py.OD) string {
	code, _ := dictGet(step, "integrity").(string)
	return code
}

// scTx：假事务——记下 Go 发出的每条语句（还原成 :name 原文与具名实参）、保存点、调到的桩，按脚本回结果。
// 没实现的方法（CopyFrom / Begin / Prepare / …）调到就是 nil 接口：金样流程里不该有这些动作。
type scTx struct {
	pgx.Tx
	t      *testing.T
	input  *py.OD
	script []any
	stubs  *py.OD
	trace  []*py.OD
	list   map[string]*listTaskStmts
	svc    *Service
	loops  *Loops
}

func scNewTx(t *testing.T, group string, flow *scFlow, f *scFixture, list map[string]*listTaskStmts) *scTx {
	t.Helper()
	tx := &scTx{t: t, input: flow.input, script: slices.Clone(flow.script), stubs: flow.stubs, list: list}
	svc := &Service{
		Now: func() time.Time { return f.now },
		CancelApprovals: func(_ context.Context, _ pgx.Tx, taskID string) ([]string, error) {
			reply := tx.stub("approval.cancel_for_task", py.NewOD("task_id", taskID))
			return reply.asStrings(), reply.err
		},
	}
	svc.deps = serviceDeps{
		leaseCancel: func(_ context.Context, _ pgx.Tx, taskID, reason string) (string, error) {
			reply := tx.stub("lease.cancel", py.NewOD("task_id", taskID, "reason", reason))
			return reply.asString(), reply.err
		},
		leaseComplete: func(_ context.Context, _ pgx.Tx, fd lease.Fenced) (string, error) {
			reply := tx.stub("lease.complete", py.NewOD("task_id", fd.TaskID, "worker_id", fd.WorkerID, "fencing_token", fd.FencingToken))
			// 金样流程里没有被请求取消的验收：桩一律按「完成」回（真函数还会回「按取消终结」，见 lease.CompleteChecked）
			return lease.OutcomeCompleted, reply.err
		},
		leaseFail: func(_ context.Context, _ pgx.Tx, in lease.Failure) (string, error) {
			var deadline any // *time.Time 的 nil 指针在轨迹里显示不出来，这里拆成值或 nil
			if in.DeadlineAt != nil {
				deadline = *in.DeadlineAt
			}
			reply := tx.stub("lease.fail_verification", py.NewOD(
				"task_id", in.TaskID, "worker_id", in.WorkerID, "fencing_token", in.FencingToken,
				"error", in.Error, "max_attempts", int64(in.MaxAttempts), "deadline_at", deadline, "attempts", int64(in.Attempts)))
			return reply.asString(), reply.err
		},
		revokeForTask: func(_ context.Context, _ pgx.Tx, taskID, reason string) (int, error) {
			reply := tx.stub("credential.revoke_for_task", py.NewOD("task_id", taskID, "reason", reason))
			return int(reply.asInt64()), reply.err
		},
		recordTask: tx.recordTask,
		newUUID4: func() (control.UUID, error) {
			return f.uuid4, nil
		},
		requireVisible: func(ctx context.Context, tx2 pgx.Tx, repoID *string, viewer *string, missing string) error {
			// 轨迹里记 {"call", "args": [repo_id], "kwargs": {viewer, missing}}：repo_id 是位置实参（None 原样记）。
			// 金样里只有 get / visible 两组流程装了这个桩（get 组即使没备回执也装——viewer 为空的调用照样进轨迹）；
			// 别的组（cancel / verify 收尾时取任务）走的是真函数——viewer 为空直接放行、不查库，轨迹里
			// 什么也没有，Go 这边照样走真函数
			if group != "get" && group != "visible" {
				return (&repos.Service{}).RequireVisible(ctx, tx2, repoID, viewer, missing)
			}
			var repo any
			if repoID != nil {
				repo = *repoID
			}
			tx.trace = append(tx.trace, py.NewOD("call", "repos.require_visible", "args", []any{repo},
				"kwargs", py.NewOD("viewer", scDeref(viewer), "missing", missing)))
			return tx.stubReply("repos.require_visible").err
		},
	}
	tx.svc = svc

	loops := &Loops{
		AnchorInterval: time.Duration(scFloat(dictGet(flow.input, "anchor_interval_seconds")) * float64(time.Second)),
		Now:            func() time.Time { return f.now },
		Monotonic:      func() float64 { return scFloat(dictGet(flow.input, "monotonic")) },
	}
	// 请求取消的宽限期：扫「请求取消已超过宽限期」的任务时，截止时刻 = 应用时钟（上面钉死的 now）减去它
	loops.CancelGraceSeconds = 600
	if grace := dictGet(flow.input, "cancel_grace_seconds"); grace != nil {
		loops.CancelGraceSeconds = int(scFloat(grace))
	}
	// 作业日志的保留期清理（tick 的事务之外）：保留期（天）、产物目录、墙上时钟、上次清理的时刻都由金样的 input 给
	if days := dictGet(flow.input, "job_log_retention_days"); days != nil {
		loops.JobLogRetentionDays = int(scFloat(days))
		loops.ArtifactDir = scStr(flow.input, "artifact_dir")
		loops.WallClock = func() float64 { return scFloat(dictGet(flow.input, "wall")) }
	}
	if v := dictGet(flow.input, "last_job_log_prune"); v != nil {
		last := scFloat(v)
		loops.lastJobLogPrune = &last
	}
	hooks, _ := dictGet(flow.input, "hooks").([]any)
	// Python 的 tick 固定带预算巡检、run 的推进两个钩子，金样里每条统计都有 budget_tripped、runs 两个键。
	// 这里同样登记这两个随巡检做的周期工作：流程给了的，调金样里的桩；没给的，预算巡检记 0、run 的推进记 None，
	// 与 Python 没有钩子时写进统计的值相同。
	hasBudget, hasSweep := false, false
	for _, hook := range hooks {
		switch hook {
		case "budget":
			hasBudget = true
		case "sweep":
			hasSweep = true
		}
	}
	loops.TickHooks = []TickHook{
		{Name: "budget_tripped", Run: func(_ context.Context, _ pgx.Tx) (any, error) {
			if !hasBudget {
				return int64(0), nil
			}
			return tx.stub("budget_hook", nil).asInt64(), nil
		}},
		{Name: "runs", Run: func(_ context.Context, _ pgx.Tx) (any, error) {
			if !hasSweep {
				return nil, nil
			}
			return tx.stub("sweep_hook", nil).value, nil
		}},
	}
	if v := dictGet(flow.input, "last_anchor"); v != nil {
		last := scFloat(v)
		loops.lastAnchor = &last
	}
	loops.deps = loopsDeps{
		inTx: func(_ context.Context, fn func(pgx.Tx) error) error { return fn(tx) },
		// 金样记的是拆分前的调用序，钩子外面没有保存点：这里不做保存点，直接执行
		savepoint: func(_ context.Context, tx2 pgx.Tx, fn func(pgx.Tx) error) error { return fn(tx2) },
		systemRenew: func(_ context.Context, _ pgx.Tx) (int, error) {
			reply := tx.stub("lease.system_renew", py.NewOD())
			return int(reply.asInt64()), reply.err
		},
		reapExpired: func(_ context.Context, _ pgx.Tx) ([]lease.Reaped, error) {
			reply := tx.stub("lease.reap_expired", py.NewOD())
			return reply.asReaped(), reply.err
		},
		requeueAfterExpiry: func(_ context.Context, _ pgx.Tx, taskID string) (string, error) {
			reply := tx.stub("lease.requeue_after_expiry", py.NewOD("task_id", taskID))
			return reply.asString(), reply.err
		},
		cancelReason: func(_ context.Context, _ pgx.Tx, taskID string) (*string, error) {
			// 回执是字符串或 None：没给回执（None）→ nil
			reply := tx.stub("lease.cancel_reason", py.NewOD("task_id", taskID))
			reason, _ := reply.value.(string)
			if reason == "" {
				return nil, reply.err
			}
			return &reason, reply.err
		},
		cancelOverdue: func(_ context.Context, _ pgx.Tx, olderAt time.Time) ([]lease.OverdueCancel, error) {
			reply := tx.stub("lease.cancel_overdue", py.NewOD("older_than", olderAt))
			return reply.asOverdue(), reply.err
		},
		forceCancel: func(_ context.Context, _ pgx.Tx, taskID, reason string) (string, error) {
			// 强制取消：轨迹里的关键字实参带 force
			reply := tx.stub("lease.cancel", py.NewOD("task_id", taskID, "reason", reason, "force", true))
			return reply.asString(), reply.err
		},
		cancelApprovals: func(_ context.Context, _ pgx.Tx, taskID string) ([]string, error) {
			reply := tx.stub("approval.cancel_for_task", py.NewOD("task_id", taskID))
			return reply.asStrings(), reply.err
		},
		revokeForTask: func(_ context.Context, _ pgx.Tx, taskID, reason string) (int, error) {
			reply := tx.stub("credential.revoke_for_task", py.NewOD("task_id", taskID, "reason", reason))
			return int(reply.asInt64()), reply.err
		},
		recordTask: tx.recordTask,
		createAnchor: func(_ context.Context, _ pgx.Tx, _ time.Time) (*audit.AnchorResult, error) {
			// 轨迹里记的是 {"call", "now"}（None：没把时刻放进关键字实参）
			tx.trace = append(tx.trace, py.NewOD("call", "audit.create_anchor", "now", nil))
			return nil, nil
		},
		pruneJobLogs: func(artifactDir string, before float64) (int, int, error) {
			// 轨迹里记 {"call", "args": [产物目录], "kwargs": {"before": 截止时刻}}
			tx.trace = append(tx.trace, py.NewOD("call", "artifacts.prune_job_logs", "args", []any{artifactDir},
				"kwargs", py.NewOD("before", before)))
			reply := tx.stubReply("artifacts.prune_job_logs")
			if reply.err != nil {
				return 0, 0, reply.err
			}
			stats, _ := reply.value.(*py.OD)
			if stats == nil {
				tx.t.Fatalf("桩 artifacts.prune_job_logs 没给回执")
			}
			deleted, _ := stats.Get("deleted")
			failed, _ := stats.Get("failed")
			n, err := scInt64(deleted)
			if err != nil {
				tx.t.Fatalf("桩 artifacts.prune_job_logs 的 deleted 不是整数：%v", err)
			}
			m, err := scInt64(failed)
			if err != nil {
				tx.t.Fatalf("桩 artifacts.prune_job_logs 的 failed 不是整数：%v", err)
			}
			return int(n), int(m), nil
		},
	}
	tx.loops = loops
	return tx
}

// stubReply：一个桩的回执，不记轨迹（轨迹由调用方按各自的形状记）。回执是 {"value"} / {"error"}；
// error 带状态码的是业务错误，只有类名的是别的异常（清盘时的 OSError 之类）。
func (tx *scTx) stubReply(call string) scReply {
	reply := scReply{}
	if tx.stubs == nil {
		return reply
	}
	spec, ok := tx.stubs.Get(call)
	if !ok {
		return reply
	}
	od := spec.(*py.OD)
	if e, isOD := dictGet(od, "error").(*py.OD); isOD {
		if status := dictGet(e, "http_status"); status != nil {
			n, err := scInt64(status)
			if err != nil {
				tx.t.Fatalf("桩 %s 的错误缺 http_status：%v", call, err)
			}
			reply.err = domain.NewError(int(n), scStr(e, "code"), scStr(e, "message"))
			return reply
		}
		reply.err = fmt.Errorf("%s: %s", scStr(e, "class"), scStr(e, "message"))
		return reply
	}
	if byTask, isOD := dictGet(od, "by_task").(*py.OD); isOD {
		_ = byTask
		tx.t.Fatalf("桩 %s 的回执是 by_task，这里不该出现", call)
	}
	reply.value = scPlain(dictGet(od, "value"))
	return reply
}

// scReply：一个桩的回执。
type scReply struct {
	value any
	err   error
}

func (r scReply) asString() string {
	text, _ := r.value.(string)
	return text
}

func (r scReply) asInt64() int64 {
	n, _ := scInt64(r.value)
	return n
}

func (r scReply) asStrings() []string {
	items, _ := r.value.([]any)
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item.(string))
	}
	return out
}

// asReaped：[task_id, 旧持有者] 的列表（旧持有者是 None 时 Go 这边是空串）。
func (r scReply) asReaped() []lease.Reaped {
	items, _ := r.value.([]any)
	out := make([]lease.Reaped, 0, len(items))
	for _, item := range items {
		pair := item.([]any)
		owner, _ := pair[1].(string)
		out = append(out, lease.Reaped{TaskID: pair[0].(string), OldOwner: owner})
	}
	return out
}

// asOverdue：lease.cancel_overdue 的回执——[task_id, 请求取消时给的原因] 的列表（原因可为 None）。
func (r scReply) asOverdue() []lease.OverdueCancel {
	items, _ := r.value.([]any)
	out := make([]lease.OverdueCancel, 0, len(items))
	for _, item := range items {
		pair := item.([]any)
		found := lease.OverdueCancel{TaskID: pair[0].(string)}
		if reason, ok := pair[1].(string); ok {
			found.Reason = &reason
		}
		out = append(out, found)
	}
	return out
}

// stub：桩被调到——记一笔，再按金样给的回什么（{"value"} / {"error": 业务错误} / {"by_task": {task_id: …}}）。
// kwargs 传 nil 表示「没有关键字实参」（桩没给结果时回零值）。
func (tx *scTx) stub(call string, kwargs *py.OD) scReply {
	event := py.NewOD("call", call)
	if kwargs != nil {
		event.Set("kwargs", kwargs)
	}
	tx.trace = append(tx.trace, event)
	reply := scReply{}
	if tx.stubs == nil {
		return reply
	}
	spec, ok := tx.stubs.Get(call)
	if !ok {
		return reply
	}
	od := spec.(*py.OD)
	if e, isOD := dictGet(od, "error").(*py.OD); isOD {
		status, err := scInt64(dictGet(e, "http_status"))
		if err != nil {
			tx.t.Fatalf("桩 %s 的错误缺 http_status：%v", call, err)
		}
		reply.err = domain.NewError(int(status), scStr(e, "code"), scStr(e, "message"))
		return reply
	}
	if byTask, isOD := dictGet(od, "by_task").(*py.OD); isOD {
		taskID, _ := scDeref(dictGet(kwargs, "task_id")).(string)
		pick, has := byTask.Get(taskID)
		if !has {
			tx.t.Fatalf("桩 %s 没给 %s 的回执", call, taskID)
		}
		reply.value = scPlain(pick)
		return reply
	}
	reply.value = scPlain(dictGet(od, "value"))
	return reply
}

// recordTask：audit.record_task 的桩——载荷按 json.dumps 的缺省分隔符编成原文记下。
func (tx *scTx) recordTask(_ context.Context, _ pgx.Tx, taskID string, e audit.Entry) (*audit.Event, error) {
	payload, err := py.DumpsSeps(e.Payload, py.SpacedJSON)
	if err != nil {
		tx.t.Fatalf("task.%s 的载荷编不成 JSON：%v", e.Type, err)
	}
	tx.trace = append(tx.trace, py.NewOD(
		"call", "audit.record_task", "task_id", taskID, "event_type", e.Type, "actor", e.Actor, "payload_json", payload))
	return nil, nil
}

// ─────────────────────────────────────────────────────────────
// 假事务：语句
// ─────────────────────────────────────────────────────────────

func (tx *scTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	// 保存点的三条语句：进去记一笔，出来按成败记 release / rollback
	switch {
	case strings.HasPrefix(sql, "SAVEPOINT "):
		tx.trace = append(tx.trace, py.NewOD("call", "savepoint"))
		return pgconn.CommandTag{}, nil
	case strings.HasPrefix(sql, "RELEASE SAVEPOINT "):
		tx.trace = append(tx.trace, py.NewOD("call", "savepoint.release"))
		return pgconn.CommandTag{}, nil
	case strings.HasPrefix(sql, "ROLLBACK TO SAVEPOINT "):
		tx.trace = append(tx.trace, py.NewOD("call", "savepoint.rollback"))
		return pgconn.CommandTag{}, nil
	}
	step := tx.take(sql, args)
	if code := scIntegrityCode(step); code != "" {
		return pgconn.CommandTag{}, scIntegrityErr(code)
	}
	return pgconn.CommandTag{}, nil
}

func (tx *scTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	return scStepRow{step: tx.take(sql, args), costSelect: sql == taskCostOf.SQL}
}

func (tx *scTx) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	step := tx.take(sql, args)
	if code := scIntegrityCode(step); code != "" {
		return nil, scIntegrityErr(code)
	}
	rows, _ := scStepRows(step, scJSONBOf(sql)) // 不给行的一步（{}）就是零行
	return &scRows{rows: rows, i: -1}, nil
}

// scJSONBOf：一条语句的结果里哪些列是 jsonb（假行的值要编回 JSON 文本）。只有验收结论那条的最后一列 detail 是。
func scJSONBOf(sql string) []bool {
	if sql == latestVerificationsStmt.SQL {
		return []bool{false, false, false, false, true}
	}
	return nil
}

// scStepRow：单行查询（QueryRow）的假结果。
type scStepRow struct {
	step       *py.OD
	costSelect bool // record_result 读 cost 的那一条：列可空，且是 jsonb
}

func (r scStepRow) Scan(dest ...any) error {
	if code := scIntegrityCode(r.step); code != "" {
		return scIntegrityErr(code)
	}
	rows, givesRows := scStepRows(r.step, []bool{r.costSelect})
	if !givesRows {
		// {}：结果里什么都没有。只有 record_result 读 cost 那一条的空结果按「恰有一行、这一列是 NULL」处理（金样里记的是
		// scalar_one 的 None）；别的单行查询没有行就是 pgx 的 ErrNoRows。
		if r.costSelect {
			return scRow{}.Scan(dest...)
		}
		return pgx.ErrNoRows
	}
	if len(rows) == 0 {
		return pgx.ErrNoRows
	}
	return rows[0].Scan(dest...)
}

// scStepRows：脚本的一步 → 这条语句的结果行。不是「给行」的一步就回 false。jsonb：各列是不是 jsonb（任务行按列名定）。
func scStepRows(step *py.OD, jsonb []bool) ([]scRow, bool) {
	if rows, isList := dictGet(step, "rows").([]any); isList {
		out := make([]scRow, 0, len(rows))
		for _, row := range rows {
			od := row.(*py.OD)
			if _, isTask := od.Get("tenant_id"); isTask {
				out = append(out, scTaskRow(od))
				continue
			}
			out = append(out, scRow{vals: scValues(od), jsonb: jsonb})
		}
		return out, true
	}
	// one 是一行（对象，键序 = 列序）；scalar / scalar_one 是一个值
	if one, has := dictGet(step, "one").(*py.OD); has {
		return []scRow{{vals: scValues(one), jsonb: jsonb}}, true
	}
	for _, key := range []string{"scalar", "scalar_one"} {
		if v, has := step.Get(key); has {
			return []scRow{{vals: []any{v}, jsonb: jsonb}}, true
		}
	}
	return nil, false
}

// scRows：多行查询（Query）的假结果集。i 是当前行的下标，-1 表示还没 Next。
type scRows struct {
	pgx.Rows
	rows []scRow
	i    int
}

func (r *scRows) Next() bool {
	if r.i+1 >= len(r.rows) {
		return false
	}
	r.i++
	return true
}

func (r *scRows) Scan(dest ...any) error { return r.rows[r.i].Scan(dest...) }
func (r *scRows) Close()                 {}
func (r *scRows) Err() error             { return nil }

// take：记下 Go 发的一条语句——pgx 收到的是 $n 形式的 SQL 与位置实参，对着模块里的语句还原成金样里的
// :name 原文与具名实参——再从脚本里取这一步。
func (tx *scTx) take(sql string, args []any) *py.OD {
	text, names := tx.resolve(sql)
	// 可见范围那一片按金样的原文记（金样里的 _VISIBLE_TASK）：模块实际发的是 memberVisibleTask（ADR-008），
	// 见 scListLookup 的说明
	text = strings.ReplaceAll(text, memberVisibleTask, visibleTask)
	if len(args) != len(names) {
		tx.t.Fatalf("语句的实参 %d 个、绑定名 %d 个：%s", len(args), len(names), text)
	}
	params := py.NewOD()
	for i, name := range names {
		params.Set(name, scShape(args[i]))
	}
	tx.trace = append(tx.trace, py.NewOD("call", "sql", "text", text, "params", params))
	if len(tx.script) == 0 {
		tx.t.Fatalf("脚本走完了还有语句要发：%s", text)
	}
	step, _ := tx.script[0].(*py.OD)
	tx.script = tx.script[1:]
	return step
}

// resolve：pgx 收到的 $n 形式的 SQL → 模块里的那条语句的 :name 原文与绑定名。固定语句逐条认；列表的两条语句
// 按 WHERE 子句现编（16 种组合），事先各编一遍建了反查表。
func (tx *scTx) resolve(sql string) (string, []string) {
	for _, row := range scSQL {
		if row.stmt.SQL == sql {
			return row.stmt.Src, row.stmt.Names
		}
	}
	if getTaskStmt.SQL == sql {
		return getTaskStmt.Src, getTaskStmt.Names
	}
	if pair := tx.list[sql]; pair != nil {
		if strings.HasPrefix(sql, "SELECT count(*) FROM tasks t") {
			return pair.count.Src, pair.count.Names
		}
		return pair.rows.Src, pair.rows.Names
	}
	tx.t.Fatalf("金样流程里出现了模块里没有的语句：%s", sql)
	return "", nil
}

// scListLookup：列表语句的五种过滤各有无，共 32 种组合——按子句（金样里四个条件片段 + 可见范围片段拼出来）各编一遍，
// 按 pgx 收到的 $n 形式索引。pgx 那边只有 $n 形式，要知道它对应哪条 :name 原文与绑定名，只能反过来查。
func scListLookup(t *testing.T, g *scGolden) map[string]*listTaskStmts {
	t.Helper()
	type filter struct {
		text  string
		names []string
	}
	var filters []filter
	keys := []string{"list_tasks.where.status", "list_tasks.where.worker_id", "list_tasks.where.tenant_id", "list_tasks.where.q",
		"_VISIBLE_TASK"}
	for _, key := range keys {
		row, ok := g.SQL[key]
		if !ok {
			t.Fatalf("金样里没有 %s", key)
		}
		filters = append(filters, filter{strings.TrimRight(row.Text, " \t\r\n"), row.Names})
	}
	// 可见范围那一片：金样里记的是 _VISIBLE_TASK；模块实际拼进语句的是 memberVisibleTask（ADR-008）
	// （申请人本人，或者成员表里有这个人）。反查表按模块实际发出去的语句编，所以这一片换成模块里的那一个；
	// 记轨迹时再换回金样的原文（见 take）。两条子句各自的原文由 golden_test 钉着，这里不比它们。
	if len(filters) != len(keys) {
		t.Fatalf("过滤片段应恰有 %d 个", len(keys))
	}
	filters[len(filters)-1] = filter{memberVisibleTask, filters[len(filters)-1].names}
	out := map[string]*listTaskStmts{}
	for mask := 0; mask < 1<<len(filters); mask++ {
		var conds []string
		for bit, f := range filters {
			if mask&(1<<bit) != 0 {
				conds = append(conds, f.text)
			}
		}
		clause := ""
		if len(conds) > 0 {
			clause = " WHERE " + strings.Join(conds, " AND ")
		}
		pair, err := listTaskStmtsFor(clause)
		if err != nil {
			t.Fatalf("按子句编列表语句（%d 号组合）：%v", mask, err)
		}
		out[pair.count.SQL], out[pair.rows.SQL] = pair, pair
	}
	return out
}

// scShape：实参 → 可比较的形状。UUID 记成 scUUID（比的时候先按字面量解析）；UUID 数组同理；别的原样。
func scShape(v any) any {
	switch x := v.(type) {
	case control.UUID:
		return scUUID(x.String())
	case []control.UUID:
		out := make([]any, len(x))
		for i, u := range x {
			out[i] = scUUID(u.String())
		}
		return out
	}
	return v
}

// ─────────────────────────────────────────────────────────────
// 轨迹的比较
// ─────────────────────────────────────────────────────────────

func scCompareTrace(t *testing.T, got, want []*py.OD) {
	t.Helper()
	for i := range max(len(got), len(want)) {
		if i >= len(got) || i >= len(want) {
			side := "Python"
			if i >= len(want) {
				side = "Go"
			}
			t.Errorf("轨迹第 %d 条：只有 %s 有（Python %d 条，Go %d 条）：%s", i+1, side, len(want), len(got), scShowSide(got, want, i))
			return
		}
		scCompareEvent(t, i+1, got[i], want[i])
	}
}

func scShowSide(got, want []*py.OD, i int) string {
	if i < len(want) {
		return scShow(want[i])
	}
	return scShow(got[i])
}

func scCompareEvent(t *testing.T, index int, got, want *py.OD) {
	t.Helper()
	call, _ := want.Get("call")
	gotCall, _ := got.Get("call")
	if call != gotCall {
		t.Errorf("轨迹第 %d 条：Python 是 %v，Go 是 %v", index, call, gotCall)
		return
	}
	for _, key := range want.Keys {
		wv, _ := want.Get(key)
		gv, has := got.Get(key)
		if !has {
			t.Errorf("轨迹第 %d 条（%v）：Go 少记了 %s", index, call, key)
			continue
		}
		if key == "text" {
			a, b := wv.(string), gv.(string)
			if strings.TrimRight(a, " \t\r\n") != strings.TrimRight(b, " \t\r\n") {
				_, line := scFirstDiff(a, b)
				t.Errorf("轨迹第 %d 条（%v）的语句原文不同（第 %d 行）\n  Python：%q\n  Go：    %q",
					index, call, line, scLineAt(a, line), scLineAt(b, line))
			}
			continue
		}
		if key == "params" {
			// list_tasks 的计数语句：金样里分页参数也一并记了（两条语句共用同一个实参字典，驱动只用得上的），
			// Go 只带语句里有的名字
			if text, _ := want.Get("text"); strings.HasPrefix(text.(string), "SELECT count(*) FROM tasks t") {
				wv = scWithout(wv.(*py.OD), "limit", "offset")
			}
		}
		if !scEqual(gv, wv) {
			t.Errorf("轨迹第 %d 条（%v）的 %s 不同\n  Python：%s\n  Go：    %s", index, call, key, scShow(wv), scShow(gv))
		}
	}
	for _, key := range got.Keys {
		if _, has := want.Get(key); has {
			continue
		}
		// 金样里 kwargs 是空字典时轨迹里不记这个键
		if kwargs, isOD := got.Vals[key].(*py.OD); key == "kwargs" && isOD && len(kwargs.Keys) == 0 {
			continue
		}
		t.Errorf("轨迹第 %d 条（%v）：Go 多记了 %s", index, call, key)
	}
}

// scWithout：去掉几个键的新对象。
func scWithout(od *py.OD, keys ...string) *py.OD {
	out := py.NewOD()
	for _, key := range od.Keys {
		if !slices.Contains(keys, key) {
			out.Set(key, od.Vals[key])
		}
	}
	return out
}

// scDeref：Go 这边可空的列值 / 实参是指针（*string、*int64、*time.Time…），比之前拆成值或 nil。
func scDeref(v any) any {
	switch x := v.(type) {
	case *string:
		if x == nil {
			return nil
		}
		return *x
	case *int64:
		if x == nil {
			return nil
		}
		return *x
	case *int:
		if x == nil {
			return nil
		}
		return int64(*x)
	case *bool:
		if x == nil {
			return nil
		}
		return *x
	case *float64:
		if x == nil {
			return nil
		}
		return *x
	case *time.Time:
		if x == nil {
			return nil
		}
		return *x
	}
	return v
}

// scEqual：Go 记的值与金样里的值是否相等。对象按键比（不比键序：实参的键序没有意义——要比键序的 JSON 原文
// 两边都是字符串）；数字按数值比（整数要精确，Python 的 int 是任意精度）；UUID 按字面量解析后比。
func scEqual(got, want any) bool {
	if scNil(want) {
		return scNil(got)
	}
	if scNil(got) {
		return false
	}
	got = scDeref(got)
	if id, isID := got.(scUUID); isID {
		text, isText := want.(string)
		return isText && scSameUUID(string(id), text)
	}
	switch w := want.(type) {
	case *py.OD:
		if at, isTime := scTimeOf(w); isTime {
			switch g := got.(type) {
			case time.Time:
				return g.Equal(at)
			}
			return false
		}
		g, isOD := got.(*py.OD)
		if !isOD || len(g.Keys) != len(w.Keys) {
			return false
		}
		for _, key := range w.Keys {
			gv, has := g.Get(key)
			if !has || !scEqual(gv, w.Vals[key]) {
				return false
			}
		}
		return true
	case []any:
		g, isList := got.([]any)
		if !isList || len(g) != len(w) {
			return false
		}
		for i := range w {
			if !scEqual(g[i], w[i]) {
				return false
			}
		}
		return true
	case json.Number:
		g, ok := scNumberText(got)
		return ok && scNumberEqual(g, w.String())
	case string:
		g, isText := got.(string)
		return isText && g == w
	case bool:
		g, isBool := got.(bool)
		return isBool && g == w
	}
	return false
}

// scSameUUID：同一个 UUID 的两种写法（金样里原样记调用方给的原文，Go 这边解成了规范的小写写法）。
func scSameUUID(a, b string) bool {
	if a == b {
		return true
	}
	x, errX := control.ParseUUID(a)
	y, errY := control.ParseUUID(b)
	return errX == nil && errY == nil && x == y
}

func scNumberText(v any) (string, bool) {
	switch x := v.(type) {
	case json.Number:
		return x.String(), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case int:
		return strconv.Itoa(x), true
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64), true
	}
	return "", false
}

// scNumberEqual：按数值比：写法不同（120 与 120.0、1e+20 与 100000000000000000000）也算相等。
func scNumberEqual(a, b string) bool {
	if a == b {
		return true
	}
	x, xok := new(big.Rat).SetString(a)
	y, yok := new(big.Rat).SetString(b)
	return xok && yok && x.Cmp(y) == 0
}
