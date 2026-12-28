package api_test

// 认领之后功能包的补充（api 包的 ClaimSupplementFunc、claimSupplements 与 handlers_runners.go 的 claimOnceReal）：经接口层
// 走 HTTP、连真库。样例功能包是内核里的测试样例，不是任何功能包；四个测试各用自己的审计事件名（事件名在一个进程里登记
// 之后没有撤销的办法，换一个归属登记同一个名字是登记错误）。
// 工位按夹具的写法登记（apitest.Version，runner-protocol/1.0）：应答里不会有 task_credential；runner_version 有没有取决于
// 登记时写的版本——断言位置时这两个键都只当作「可能有的内核键」。

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/api"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apitest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/app"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apptest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// ─────────────────────────────────────────────────────────────
// 样例功能包与断言（只在这个文件里用）
// ─────────────────────────────────────────────────────────────

// csArgs：样例钩子一次调用收到的入参里要断言的几项。
type csArgs struct {
	claimedTaskID string // claimed.TaskID
	rowTaskID     string // task.TaskID（任务表上的那一行）
	payloadNil    bool   // task.Payload 是不是空
	workerID      string // worker.WorkerID
}

// csHook：样例功能包「认领之后的补充」的钩子。supplement 是交回的补充（不给就是交回空）；failOnce 给了时第一次调用
// 交回这个错误，之后的调用照常交回补充——看一次作废的认领之后同一个工位还能不能领到。order 是几个样例共用的调用记录，
// 每被调用一次追加自己的名字；calls 数调用次数，seen 记每次的入参。
type csHook struct {
	name       string
	supplement *api.ClaimSupplement
	failOnce   error
	order      *[]string
	calls      int
	seen       []csArgs
}

// claimed：登记进 Feature.Claimed 的那一个函数（api.ClaimSupplementFunc 的形状）。
func (h *csHook) claimed(_ context.Context, _ pgx.Tx, claimed *lease.ClaimedTask, task *scheduler.Task,
	worker *credential.WorkerIdentity) (*api.ClaimSupplement, error) {
	h.calls++
	*h.order = append(*h.order, h.name)
	h.seen = append(h.seen, csArgs{claimed.TaskID, task.TaskID, task.Payload == nil, worker.WorkerID})
	if h.failOnce != nil {
		err := h.failOnce
		h.failOnce = nil
		return nil, err
	}
	return h.supplement, nil
}

// csFeature：登记一个样例功能包——名字 name、钩子 hook（nil 表示这个功能包没有钩子）；event 是它的审计事件名，登记在
// AuditEvents 里（记审计事件时内核只认登记过的名字）。
func csFeature(name, event string, hook *csHook) app.FeatureFunc {
	var claimed api.ClaimSupplementFunc
	if hook != nil {
		claimed = hook.claimed
	}
	return func(*api.Services) (app.Feature, error) {
		return app.Feature{Name: name, Claimed: claimed, AuditEvents: []domain.EventTypeDecl{{Name: event}}}, nil
	}
}

// csKernelTaskKeys：认领应答里 task 对象的九个内核键，按内核放进去的先后；功能包加进 task 的项接在它们之后。
var csKernelTaskKeys = []string{"task_id", "mode", "priority", "type", "capabilities_required", "payload",
	"credentials_scope", "deadline_at", "isolation_requirement"}

// expectStrings：what 应与 want 逐项相同（先后也要相同）。
func expectStrings(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("%s是 %q，应为 %q", what, got, want)
	}
}

// expectLast：what 的最后几项应与 want 相同（不够 want 这么多项也算不对）。
func expectLast(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if len(got) < len(want) || !slices.Equal(got[len(got)-len(want):], want) {
		t.Fatalf("%s的最后几项是 %q，应为 %q（全部：%q）", what, got[max(len(got)-len(want), 0):], want, got)
	}
}

// expectRows：按 sql 数出来的行数应等于 want（args 是 sql 的参数）。
func expectRows(e *apitest.Env, what, sql string, want int64, args ...any) {
	e.T.Helper()
	n, ok := apitest.Int(e.Scalar(sql, args...))
	if !ok {
		e.T.Fatalf("%s的行数不是整数：%v", what, e.Scalar(sql, args...))
	}
	if n != want {
		e.T.Fatalf("%s有 %d 行，应为 %d 行", what, n, want)
	}
}

// expectClaimed：认领应交回 200，应答正文（data，键的先后在它的 Keys 里）交回来看。
func expectClaimed(e *apitest.Env, r apitest.Resp) *py.OD {
	e.T.Helper()
	return apitest.OD(e.T, e.OK(r, 200), "认领的应答")
}

// expectClaimLayout：认领应答顶层的布局——task、lease、grants 在最前；responses 紧跟在 grants 之后（功能包加进顶层的项，
// 按先后）；tails 是最后几项（功能包加在末尾的项，按先后）；两者之间只可能有内核的 task_credential、runner_version。
func expectClaimLayout(t *testing.T, data *py.OD, responses, tails []string) {
	t.Helper()
	head := append([]string{"task", "lease", "grants"}, responses...)
	if len(data.Keys) < len(head)+len(tails) {
		t.Fatalf("应答的键是 %q，容不下开头 %q 与末尾 %q", data.Keys, head, tails)
	}
	expectStrings(t, "应答开头的键", data.Keys[:len(head)], head)
	expectStrings(t, "应答末尾的键", data.Keys[len(data.Keys)-len(tails):], tails)
	for _, key := range data.Keys[len(head) : len(data.Keys)-len(tails)] {
		if key != "task_credential" && key != "runner_version" {
			t.Fatalf("顶层的项与末尾的项之间只该有内核的 task_credential、runner_version，却有 %s：%q", key, data.Keys)
		}
	}
}

// expectInternal：没预料到的异常的应答——500、固定的纯文本 Internal Server Error：不带信封（解不出对象），Content-Type 是
// text/plain，不带 hidden（错误原文）。
func expectInternal(t *testing.T, r apitest.Resp, hidden string) {
	t.Helper()
	if r.Status != 500 || r.Text != "Internal Server Error" {
		t.Fatalf("状态 %d、正文 %q；要 500 Internal Server Error", r.Status, r.Text)
	}
	if r.Body != nil {
		t.Fatalf("500 的正文应是纯文本，却解出了信封：%s", py.Repr(r.Body))
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("500 的 Content-Type 是 %q，应为 text/plain", ct)
	}
	if strings.Contains(r.Text, hidden) {
		t.Fatalf("500 的正文带出了错误原文 %q", hidden)
	}
}

// expectVoidedClaim：一次作废的认领在库里不留痕迹——任务仍是 queued，没有租约、没有凭据的授权、没有任务级凭据；任务链上
// 没有 task.claimed，也没有 featureEvents 里的任何一个事件。
func expectVoidedClaim(e *apitest.Env, taskID string, featureEvents ...string) {
	e.T.Helper()
	id := pgtest.MustUUID(e.T, taskID)
	if status := e.Scalar("SELECT status::text FROM tasks WHERE task_id = $1", id); status != "queued" {
		e.T.Fatalf("任务的状态是 %v，作废的认领之后应仍是 queued", status)
	}
	expectRows(e, "这个任务的租约", "SELECT count(*) FROM leases WHERE task_id = $1", 0, id)
	expectRows(e, "这个任务的凭据授权", "SELECT count(*) FROM credential_grants WHERE task_id = $1", 0, id)
	expectRows(e, "这个任务的任务级凭据", "SELECT count(*) FROM task_credentials WHERE task_id = $1", 0, id)
	types := e.EventTypes(taskID)
	for _, eventType := range append([]string{audit.TaskClaimed}, featureEvents...) {
		if slices.Contains(types, eventType) {
			e.T.Fatalf("作废的认领不该在任务链上留事件，却有 %s：%q", eventType, types)
		}
	}
}

// ─────────────────────────────────────────────────────────────
// 用例
// ─────────────────────────────────────────────────────────────

// 补充各就各位：加进 task 对象的项接在内核的九个键之后；加进顶层的项紧跟在 grants 之后；加在末尾的项是应答的最后一项，
// 它与顶层的项之间只可能有内核的 task_credential、runner_version；审计事件记在 task.claimed 之后。钩子只被调用一次，
// 收到的是认领到的任务号、任务表上的那一行（载荷不是空）与认领的工位。
func TestPGClaimSupplement_PlacedInTaskResponseTailAndAudit(t *testing.T) {
	var order []string
	probe := &csHook{name: "probe", order: &order, supplement: &api.ClaimSupplement{
		Task:     py.NewOD("t_ext", "T"),
		Response: py.NewOD("r_ext", "R"),
		Tail:     py.NewOD("tail_ext", "L"),
		Audit:    []audit.Entry{{Type: "xtest_claim.note", Actor: "probe", Payload: py.NewOD("n", apitest.Num(1))}},
	}}
	e := apptest.New(t, csFeature("probe", "xtest_claim.note", probe))
	taskID := e.Submit(nil, nil)
	w := e.RegisterWorker("claim-1")
	data := expectClaimed(e, w.ClaimRaw())

	// task 对象：九个内核键之后紧接 t_ext
	task := apitest.OD(t, apitest.Val(data, "task"), "task")
	expectStrings(t, "task 对象的键", task.Keys, append(slices.Clone(csKernelTaskKeys), "t_ext"))
	if got := apitest.Val(task, "t_ext"); got != "T" {
		t.Fatalf("task 里的 t_ext 是 %v，应为 T", got)
	}

	// 顶层：grants 之后紧跟 r_ext；tail_ext 是最后一个键
	expectClaimLayout(t, data, []string{"r_ext"}, []string{"tail_ext"})
	if got := apitest.Val(data, "r_ext"); got != "R" {
		t.Fatalf("顶层的 r_ext 是 %v，应为 R", got)
	}
	if got := apitest.Val(data, "tail_ext"); got != "L" {
		t.Fatalf("末尾的 tail_ext 是 %v，应为 L", got)
	}

	// 审计：task.claimed 之后记功能包的事件
	expectLast(t, "任务链上的事件", e.EventTypes(taskID), audit.TaskClaimed, "xtest_claim.note")

	// 钩子：只调用一次，入参是认领到的任务、任务表上的那一行、认领的工位
	expectStrings(t, "钩子被调用的先后", order, []string{"probe"})
	if len(probe.seen) != 1 {
		t.Fatalf("钩子记下了 %d 次调用，应为 1 次", len(probe.seen))
	}
	if seen := probe.seen[0]; seen.claimedTaskID != taskID || seen.rowTaskID != taskID || seen.payloadNil ||
		seen.workerID != w.WorkerID {
		t.Fatalf("钩子的入参是 %+v，应为任务 %s、任务表上的同一行、载荷不是空、工位 %s", seen, taskID, w.WorkerID)
	}
}

// 钩子返回错误时整次认领作废。业务错误按它的状态码与 code 回（409 conflict）；普通错误是 500 的纯文本 Internal Server Error，
// 不带错误原文。两种情况下事务都回滚：任务仍是 queued，没有租约、没有凭据的授权、没有任务级凭据，任务链上没有 task.claimed，
// 排在它前面的功能包已经算出来的补充也一并不算。随后同一个工位再认领一次：200，领到同一个任务（工位没有被这次作废的认领占着）。
// 夹具工位讲的是协议 1.0，本来就不会签发任务级凭据；这一表与租约、授权一起核对。
func TestPGClaimSupplement_HookErrorVoidsTheWholeClaim(t *testing.T) {
	for _, c := range []struct {
		name   string
		err    error // 第二个功能包的钩子交回的错误
		plain  bool  // 是普通错误（不是业务错误）
		hidden string
	}{
		{name: "业务错误", err: domain.NewError(409, "conflict", "样例：补充失败")},
		{name: "普通错误", err: errors.New("xtest-internal-detail"), plain: true, hidden: "xtest-internal-detail"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var order []string
			first := &csHook{name: "first", order: &order, supplement: &api.ClaimSupplement{
				Task:  py.NewOD("t_first", "F"),
				Audit: []audit.Entry{{Type: "xtest_claim.first", Actor: "first"}},
			}}
			// 钩子只在第一次认领时出错：之后同一个工位再认领时它照常通过，才看得出工位没有被作废的认领占着
			second := &csHook{name: "second", order: &order, failOnce: c.err}
			e := apptest.New(t, csFeature("first", "xtest_claim.first", first), csFeature("second", "xtest_claim.second", second))
			taskID := e.Submit(nil, nil)
			w := e.RegisterWorker("claim-voided")

			r := w.ClaimRaw()
			if c.plain {
				expectInternal(t, r, c.hidden)
			} else if errPart := e.Fail(r, 409, "conflict"); apitest.Str(errPart, "message") != "样例：补充失败" {
				t.Fatalf("409 的文案是 %q，应为功能包给的那一句", apitest.Str(errPart, "message"))
			}
			expectVoidedClaim(e, taskID, "xtest_claim.first")
			// 两个钩子各走到一次：first 算出了补充，second 出错
			expectStrings(t, "钩子被调用的先后", order, []string{"first", "second"})

			again := e.ParseClaim(w.ClaimRaw())
			if again == nil || again.TaskID != taskID {
				t.Fatalf("同一个工位再认领一次应领到原来的任务 %s，得到：%v", taskID, again)
			}
		})
	}
}

// 按登记的先后：两个功能包的钩子被调用的先后、task 里两项的先后、顶层两项的先后（都紧跟在 grants 之后）、末尾两项的先后、
// 审计最后三条（task.claimed 之后两个功能包的事件）都与登记的先后一致；换过来登记就全部反过来。
func TestPGClaimSupplement_RegistrationOrder(t *testing.T) {
	for _, c := range []struct {
		name  string
		order []string // 登记的先后
	}{
		{name: "先 first 后 second", order: []string{"first", "second"}},
		{name: "先 second 后 first", order: []string{"second", "first"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var order []string
			hooks := map[string]*csHook{}
			features := make([]app.FeatureFunc, 0, len(c.order))
			for _, name := range c.order {
				hooks[name] = &csHook{name: name, order: &order, supplement: &api.ClaimSupplement{
					Task:     py.NewOD("t_"+name, "T "+name),
					Response: py.NewOD("r_"+name, "R "+name),
					Tail:     py.NewOD("tail_"+name, "L "+name),
					Audit:    []audit.Entry{{Type: "xtest_claim." + name, Actor: name}},
				}}
				features = append(features, csFeature(name, "xtest_claim."+name, hooks[name]))
			}
			e := apptest.New(t, features...)
			taskID := e.Submit(nil, nil)
			w := e.RegisterWorker("claim-order")
			data := expectClaimed(e, w.ClaimRaw())
			first, second := c.order[0], c.order[1]

			expectStrings(t, "钩子被调用的先后", order, c.order)
			task := apitest.OD(t, apitest.Val(data, "task"), "task")
			expectStrings(t, "task 对象的键", task.Keys, append(slices.Clone(csKernelTaskKeys), "t_"+first, "t_"+second))
			expectClaimLayout(t, data, []string{"r_" + first, "r_" + second}, []string{"tail_" + first, "tail_" + second})
			expectLast(t, "任务链上的事件", e.EventTypes(taskID), audit.TaskClaimed, "xtest_claim."+first, "xtest_claim."+second)
		})
	}
}

// 没有钩子的功能包跳过，钩子交回空的功能包不往应答里加东西：按先后登记 nohook（没有钩子）、notmine（交回空）、mine，
// 应答的 task 对象、顶层与末尾只有 mine 的项，任务链上只多出 task.claimed 与 mine 的事件；notmine 的钩子照常被调用一次，
// mine 的在它之后。
func TestPGClaimSupplement_FeaturesWithoutAHookAreSkipped(t *testing.T) {
	var order []string
	notmine := &csHook{name: "notmine", order: &order}
	mine := &csHook{name: "mine", order: &order, supplement: &api.ClaimSupplement{
		Task:     py.NewOD("t_mine", "M"),
		Response: py.NewOD("r_mine", "R"),
		Tail:     py.NewOD("tail_mine", "L"),
		Audit:    []audit.Entry{{Type: "xtest_claim.mine", Actor: "mine"}},
	}}
	e := apptest.New(t,
		csFeature("nohook", "xtest_claim.nohook", nil),
		csFeature("notmine", "xtest_claim.notmine", notmine),
		csFeature("mine", "xtest_claim.mine", mine),
	)
	taskID := e.Submit(nil, nil)
	before := e.EventTypes(taskID)
	w := e.RegisterWorker("claim-skipped")
	data := expectClaimed(e, w.ClaimRaw())

	task := apitest.OD(t, apitest.Val(data, "task"), "task")
	expectStrings(t, "task 对象的键", task.Keys, append(slices.Clone(csKernelTaskKeys), "t_mine"))
	expectClaimLayout(t, data, []string{"r_mine"}, []string{"tail_mine"})

	// 审计：只多了 task.claimed 与 mine 的事件（nohook、notmine 登记的事件名都没有出现）
	expectStrings(t, "认领之后任务链上的事件", e.EventTypes(taskID), append(slices.Clone(before), audit.TaskClaimed, "xtest_claim.mine"))

	// 钩子：notmine 被调用一次，mine 在它之后
	expectStrings(t, "钩子被调用的先后", order, []string{"notmine", "mine"})
}
