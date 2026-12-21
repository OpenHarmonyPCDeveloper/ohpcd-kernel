package scheduler

// 真 PG 的库测试：scheduler 的提交 / 查询 / 取消 / 看板，加 loops 的一轮 tick。
// 夹具在 scheduler_pgtest_test.go。
//
// 返回值是带 json tag 的结构体，这里先转成 JSON 形状（taskDict / jsonDict）再逐键比。
// 状态、事件类型一律写字面量。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/storage"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// ─────────────────────────────────────────────────────────────
// 提交（Submit）
// ─────────────────────────────────────────────────────────────

// 不指定隔离要求、不指定 max_attempts：落库是 queued / strong / 3，审计链上记一条 task.created。
func TestSubmitSubmitDefaultsToStrongAndAudits(t *testing.T) {
	d := newDB(t)
	var taskID string
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		var err error
		taskID, err = d.svc.Submit(d.ctx, tx, SubmitInput{TenantID: tid, Payload: wishPayload(), CreatedBy: py.Strp("alice")})
		d.must(err)

		var status, isolation string
		var maxAttempts int
		d.must(tx.QueryRow(d.ctx,
			"SELECT status, isolation_requirement, max_attempts FROM tasks WHERE task_id = $1", mustUUID(t, taskID),
		).Scan(&status, &isolation, &maxAttempts))
		if status != "queued" || isolation != "strong" {
			t.Fatalf("落库是 (%s, %s)，应为 (\"queued\", \"strong\")", status, isolation)
		}
		if maxAttempts != 3 {
			t.Fatalf("max_attempts = %d，应为 3", maxAttempts)
		}
	})
	// 审计在会话提交之后读（event_types 自己开会话）
	expectEventTypes(t, taskID, eventTypes(d, taskID), "task.created")
}

// payload 必须带 type（字符串）与 acceptance（dict）：四组坏 payload 一律 Validation。
func TestSubmitSubmitRequiresTypeAndAcceptance(t *testing.T) {
	d := newDB(t)
	cases := []struct {
		name string
		bad  *py.OD
	}{
		{"只有 type", py.NewOD("type", "x")},                                 // {"type": "x"}
		{"acceptance 是空的", py.NewOD("acceptance", py.NewOD())},             // {"acceptance": {}}
		{"type 是整数", py.NewOD("type", int64(1), "acceptance", py.NewOD())}, // {"type": 1, "acceptance": {}}
		{"空 payload", py.NewOD()},                                          // {}
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := d.forCase(t)
			e.tx(func(tx pgx.Tx) {
				tid := seedTenant(e, tx)
				_, err := e.svc.Submit(e.ctx, tx, SubmitInput{TenantID: tid, Payload: c.bad})
				expectValidation(t, err)
			})
		})
	}
}

// ADR-004：不可信来源的任务不得把隔离要求降到 strong 以下。
func TestSubmitUntrustedSourceCannotLowerIsolation(t *testing.T) {
	d := newDB(t)
	var tid string
	d.tx(func(tx pgx.Tx) {
		tid = seedTenant(d, tx)

		_, err := d.svc.Submit(d.ctx, tx, SubmitInput{TenantID: tid, Payload: wishPayload(), IsolationRequirement: "degraded"})
		expectValidationMatch(t, err, "trusted_source")

		// 拿到的 task_id 必须非空
		if taskID := mustSubmit(d, tx, SubmitInput{
			TenantID: tid, Payload: wishPayload(), IsolationRequirement: "degraded", TrustedSource: true,
		}); taskID == "" {
			t.Fatal("受信任来源的任务应提交成功，task_id 不该是空串")
		}
	})
	// 第二段在第一个事务提交之后另开一个事务
	d.tx(func(tx pgx.Tx) {
		_, err := d.svc.Submit(d.ctx, tx, SubmitInput{TenantID: tid, Payload: wishPayload(), IsolationRequirement: "root"})
		expectValidationMatch(t, err, "未知的隔离级别")
	})
}

// ─────────────────────────────────────────────────────────────
// 列表与读取（ListTasks / Get）
// ─────────────────────────────────────────────────────────────

func TestListAndGetGetReturnsContractShape(t *testing.T) {
	d := newDB(t)
	var taskID string
	var got *py.OD
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		taskID = mustSubmit(d, tx, SubmitInput{
			TenantID: tid, Payload: wishPayload(), Priority: int64(5), CapabilitiesRequired: []string{"shell"},
		})
		task, err := d.svc.Get(d.ctx, tx, taskID)
		d.must(err)
		got = taskDict(t, task)
	})

	idOK := fieldText(t, got, "task_id") == taskID
	typeText := fieldText(t, got, "type")
	priority := field(t, got, "priority")
	if !idOK || typeText != "wish.adapt" || !pyEqual(priority, json.Number("5")) {
		t.Fatalf("task_id 对得上 = %v，type 是 %s，priority 是 %s；应为 true、\"wish.adapt\"、5", idOK, typeText, pyShow(priority))
	}

	// 字典相等：键一个不多、一个不少，值逐个相等
	expectEqual(t, `got["lease"]`, field(t, got, "lease"),
		py.NewOD("owner", nil, "fencing_token", json.Number("0"), "expires_at", nil))
	expectEqual(t, `got["cost"]`, field(t, got, "cost"),
		py.NewOD("token_in", json.Number("0"), "token_out", json.Number("0"), "money", json.Number("0.0")))

	if !isNil(field(t, got, "verification")) || fieldText(t, fieldDict(t, got, "payload"), "goal") != "适配 numpy" {
		t.Fatalf("verification 是 %s（应为 None），payload.goal 是 %s（应为 \"适配 numpy\"）",
			pyShow(field(t, got, "verification")), pyShow(field(t, fieldDict(t, got, "payload"), "goal")))
	}

	// created_at 是 ISO8601 UTC 的文本（以 Z 结尾），序列化后仍是文本
	if createdAt := fieldText(t, got, "created_at"); !strings.HasSuffix(createdAt, "Z") {
		t.Fatalf("created_at 是 %s，应以 Z 结尾", createdAt)
	}
}

func TestListAndGetListFiltersAndPaginatesWithoutPayload(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		other := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		a := mustSubmit(d, tx, SubmitInput{TenantID: tid, Payload: wishPayload(), Priority: int64(1)})
		b := mustSubmit(d, tx, SubmitInput{TenantID: other, Payload: wishPayload()})
		if got, _ := claimAndStart(d, tx, tid, wid); got != a { // 优先级高、创建早的先被领
			t.Fatalf("先被领走的是 %s，应为 %s", got, a)
		}

		// 列表接口：返回 (各项, 总数)
		list := func(in ListTasksInput) ([]*py.OD, int64) {
			items, total, err := d.svc.ListTasks(d.ctx, tx, in)
			d.must(err)
			return taskDicts(t, items), total
		}

		items, total := list(ListTasksInput{TenantID: tid})
		if total != 1 || fieldText(t, itemAt(t, items, 0), "task_id") != a || hasKey(itemAt(t, items, 0), "payload") {
			t.Fatalf("list_tasks(tenant_id=tid)：total = %d、%d 项，应为 total = 1、首项是 a 且不带 payload", total, len(items))
		}

		items, total = list(ListTasksInput{Status: "queued"})
		if total != 1 || fieldText(t, itemAt(t, items, 0), "task_id") != b {
			t.Fatalf("list_tasks(status=\"queued\")：total = %d、%d 项，应为 total = 1、首项是 b", total, len(items))
		}

		items, total = list(ListTasksInput{WorkerID: wid})
		if total != 1 || fieldText(t, fieldDict(t, itemAt(t, items, 0), "lease"), "owner") != wid {
			t.Fatalf("list_tasks(worker_id=wid)：total = %d、%d 项，应为 total = 1、首项的 lease.owner 是 wid", total, len(items))
		}

		items, total = list(ListTasksInput{Q: b[:8]})
		if total != 1 || fieldText(t, itemAt(t, items, 0), "task_id") != b {
			t.Fatalf("list_tasks(q=b[:8])：total = %d、%d 项，应为 total = 1、首项是 b", total, len(items))
		}

		one := 1 // limit=1, offset=1
		items, total = list(ListTasksInput{Limit: &one, Offset: &one})
		if total != 2 || len(items) != 1 {
			t.Fatalf("list_tasks(limit=1, offset=1)：total = %d、%d 项，应为 total = 2、1 项", total, len(items))
		}
	})
}

func TestListAndGetGetMissingTask404(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		_, err := d.svc.Get(d.ctx, tx, d.newID())
		expectNotFound(t, err)
	})
}

// ─────────────────────────────────────────────────────────────
// 取消（Cancel）
// ─────────────────────────────────────────────────────────────

func TestCancelCancelQueuedAndAudits(t *testing.T) {
	d := newDB(t)
	var taskID string
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		taskID = mustSubmit(d, tx, SubmitInput{TenantID: tid, Payload: wishPayload()})
		// reason 由调用方给：这里给缺省的 cancelled_by_user
		got, err := d.svc.Cancel(d.ctx, tx, taskID, "alice", "cancelled_by_user")
		d.must(err)
		dict := taskDict(t, got)
		if status, reason := fieldText(t, dict, "status"), fieldText(t, dict, "error"); status != "dead_letter" || reason != "cancelled_by_user" {
			t.Fatalf("取消后是 (%s, %s)，应为 (\"dead_letter\", \"cancelled_by_user\")", status, reason)
		}
	})
	expectEventTypes(t, taskID, eventTypes(d, taskID), "task.created", "task.cancelled")
}

// 取消还在工位上的任务只是请求取消：状态、租约都不变（工位照常续租），审计记 task.cancel_requested。
func TestCancelCancelRunningOnlyRequestsAndWaitsForTheWorker(t *testing.T) {
	d := newDB(t)
	var taskID string
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		mustSubmit(d, tx, SubmitInput{TenantID: tid, Payload: wishPayload()})
		var token int64
		taskID, token = claimAndStart(d, tx, tid, wid)
		got, err := d.svc.Cancel(d.ctx, tx, taskID, "alice", "by_admin")
		d.must(err)
		dict := taskDict(t, got)
		if status := fieldText(t, dict, "status"); status != "running" {
			t.Fatalf("请求取消后状态是 %s，任务应仍在工位手上（running）", status)
		}
		if reason := field(t, dict, "error"); !scTestNil(reason) {
			t.Fatalf("请求取消后 error 是 %v，应为 null", reason)
		}
		request := fieldDict(t, dict, "cancel_request")
		if reason := fieldText(t, request, "reason"); reason != "by_admin" {
			t.Errorf("取消请求的原因是 %q，应为 by_admin", reason)
		}
		if at, _ := request.Get("requested_at"); scTestNil(at) {
			t.Error("取消请求没有记下请求时间")
		}
		leaseDict := fieldDict(t, dict, "lease")
		if owner := fieldText(t, leaseDict, "owner"); owner != wid {
			t.Errorf("租约的持有者是 %q，应为 %s", owner, wid)
		}
		// 租约里的 fencing_token 是 JSON 形状的数（json.Number），要按数值比
		if token2 := field(t, leaseDict, "fencing_token"); !pyEqual(token2, token) {
			t.Errorf("fencing_token 是 %s，应为 %d", pyShow(token2), token)
		}
		// 工位照常续租
		if _, err = lease.Renew(d.ctx, tx, fencedAt(taskID, wid, token)); err != nil {
			t.Fatalf("被请求取消的任务续租被拒：%v", err)
		}
	})
	expectEventTypes(t, taskID, eventTypes(d, taskID), "task.created", "task.cancel_requested")
}

// scTestNil：None（nil，或包着 nil 的指针）。
func scTestNil(v any) bool {
	if v == nil {
		return true
	}
	return reflect.ValueOf(v).Kind() == reflect.Ptr && reflect.ValueOf(v).IsNil()
}

// 重复取消一个已在等收尾的任务：原因留在第一次请求时的那条，审计也只有一条 task.cancel_requested。
func TestCancelCancellingTwiceRecordsTheRequestOnce(t *testing.T) {
	d := newDB(t)
	var taskID string
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		mustSubmit(d, tx, SubmitInput{TenantID: tid, Payload: wishPayload()})
		taskID, _ = claimAndStart(d, tx, tid, wid)
		if _, err := d.svc.Cancel(d.ctx, tx, taskID, "alice", "first"); err != nil {
			t.Fatalf("第一次取消：%v", err)
		}
		again, err := d.svc.Cancel(d.ctx, tx, taskID, "bob", "second")
		d.must(err)
		if reason := fieldText(t, fieldDict(t, taskDict(t, again), "cancel_request"), "reason"); reason != "first" {
			t.Fatalf("第二次取消之后原因变成 %q，应留在 first", reason)
		}
	})
	expectEventTypes(t, taskID, eventTypes(d, taskID), "task.created", "task.cancel_requested")
}

// ─────────────────────────────────────────────────────────────
// 看板（Stats）
// ─────────────────────────────────────────────────────────────

func TestStatsStatsCounts(t *testing.T) {
	d := newDB(t)
	var st *py.OD
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		seedWorker(d, tx, tid, workerOpts{isolation: "degraded"})
		seedWorker(d, tx, tid, workerOpts{isolation: "strong"})
		mustSubmit(d, tx, SubmitInput{TenantID: tid, Payload: wishPayload()})
		mustSubmit(d, tx, SubmitInput{TenantID: tid, Payload: wishPayload()})
		stats, err := d.svc.Stats(d.ctx, tx)
		d.must(err)
		st = jsonDict(t, stats, "stats")
	})

	tasks := fieldDict(t, st, "tasks")
	queued, completed := field(t, tasks, "queued"), field(t, tasks, "completed")
	if !pyEqual(queued, json.Number("2")) || !pyEqual(completed, json.Number("0")) {
		t.Fatalf("tasks 是 (queued=%s, completed=%s)，应为 (2, 0)", pyShow(queued), pyShow(completed))
	}

	workers := fieldDict(t, st, "workers")
	total, online := field(t, workers, "total"), field(t, workers, "online")
	if !pyEqual(total, json.Number("2")) || !pyEqual(online, json.Number("2")) {
		t.Fatalf("workers 是 (total=%s, online=%s)，应为 (2, 2)", pyShow(total), pyShow(online))
	}

	// 字典相等：三个隔离级别都要在，值逐个相等
	expectEqual(t, `st["workers"]["by_isolation"]`, field(t, workers, "by_isolation"),
		py.NewOD("strong", json.Number("1"), "workspace", json.Number("0"), "degraded", json.Number("1")))

	pending, money := field(t, st, "approvals_pending"), field(t, fieldDict(t, st, "cost"), "money")
	if !pyEqual(pending, json.Number("0")) || !pyEqual(money, json.Number("0.0")) {
		t.Fatalf("approvals_pending 是 %s（应为 0），cost.money 是 %s（应为 0.0）", pyShow(pending), pyShow(money))
	}

	// generated_at 是 ISO8601 UTC 的文本（以 Z 结尾）
	if generated := fieldText(t, st, "generated_at"); !strings.HasSuffix(generated, "Z") {
		t.Fatalf("generated_at 是 %s，应以 Z 结尾", generated)
	}
}

// 库里只有功能包的任务、而且它登记为「可认领」（等着续做）时，看板的 tasks 同样把功能包登记的状态都列出来
// （没有任务的补 0），排在内核的十个状态之后——与库里只有「停下等待」的任务时相同。登记与库都用内核的样例功能包。
func TestStatsListsFeatureStatusesWhenOnlyClaimableFeatureTasksExist(t *testing.T) {
	d := newSampleDB(t)
	var tasks *py.OD
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		mustSubmit(d, tx, SubmitInput{TenantID: tid, Payload: wishPayload()})
		if _, err := tx.Exec(d.ctx, `UPDATE tasks SET status = $1 WHERE tenant_id = $2`, pgtest.SampleClaimable, tid); err != nil {
			t.Fatalf("把任务置为等着续做：%v", err)
		}
		stats, err := d.svc.Stats(d.ctx, tx)
		d.must(err)
		tasks = fieldDict(t, jsonDict(t, stats, "stats"), "tasks")
	})
	for _, status := range domain.FeatureStatuses() {
		v, ok := tasks.Get(status)
		if !ok {
			t.Errorf("tasks 里没有 %s：%v", status, pyShow(tasks))
			continue
		}
		want := json.Number("0")
		if status == pgtest.SampleClaimable {
			want = json.Number("1")
		}
		if !pyEqual(v, want) {
			t.Errorf("tasks[%s] 是 %s，应为 %s", status, pyShow(v), want)
		}
	}
	if v, ok := tasks.Get("queued"); !ok || !pyEqual(v, json.Number("0")) {
		t.Errorf("tasks[queued] 是 %s（在：%v），应为 0", pyShow(v), ok)
	}
}

// ─────────────────────────────────────────────────────────────
// 周期循环（Loops）
// ─────────────────────────────────────────────────────────────

// 工位失联 → tick 回收 → 不计次重入队，审计两条事件。
func TestLoopsTickReapsAndRequeuesWithAudit(t *testing.T) {
	d := newDB(t)
	var taskID string
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		mustSubmit(d, tx, SubmitInput{TenantID: tid, Payload: wishPayload()})
		// token 这里用不上
		claimed, _ := claimAndStart(d, tx, tid, wid)
		taskID = claimed
	})

	// PG 的 now() 是事务开始时间：认领与回收分属两个事务，等 TTL 过去，tick 再开它自己的事务
	time.Sleep(1500 * time.Millisecond) // TTL=1s

	out, err := newLoops(d).Tick(d.ctx, true)
	d.must(err)
	if out.Reaped != 1 || out.Requeued != 1 || !out.Anchored {
		t.Fatalf("tick 的结果是 (reaped=%d, requeued=%d, anchored=%v)，应为 (1, 1, true)", out.Reaped, out.Requeued, out.Anchored)
	}
	expectEventTypes(t, taskID, eventTypes(d, taskID), "task.created", "task.lease_expired", "task.requeued")

	var total int64
	d.tx(func(tx pgx.Tx) {
		task, err := d.svc.Get(d.ctx, tx, taskID)
		d.must(err)
		got := taskDict(t, task)
		if status, attempts := fieldText(t, got, "status"), field(t, got, "attempts"); status != "queued" || !pyEqual(attempts, json.Number("0")) {
			t.Fatalf("回收后任务是 (%s, attempts=%s)，应为 (\"queued\", 0)", status, pyShow(attempts))
		}
		// limit 取缺省 50
		anchors, err := audit.ListAnchors(d.ctx, tx, 50, 0)
		d.must(err)
		total = anchors.Total
	})
	if total != 1 {
		t.Fatalf("审计锚有 %d 个，应为 1", total)
	}
}

// 手动打锚（force_anchor）必定打；紧接着还没到期的第二轮不打，也没东西可回收。
func TestLoopsTickWithoutDueDoesNotAnchor(t *testing.T) {
	d := newDB(t)
	loops := newLoops(d) // 两轮用同一个：上次打锚的时刻记在实例上

	out, err := loops.Tick(d.ctx, true)
	d.must(err)
	out2, err := loops.Tick(d.ctx, false)
	d.must(err)
	if !out.Anchored || out2.Anchored || out2.Reaped != 0 {
		t.Fatalf("两轮的结果是 (anchored=%v, anchored=%v, reaped=%d)，应为 (true, false, 0)", out.Anchored, out2.Anchored, out2.Reaped)
	}
}

// 随巡检做的周期工作拿到的是本轮事务里属于它的保存点（不是 nil，能在上面执行语句），返回值按名字记进统计。
func TestLoopsTickHookReceivesSavepointAndCounts(t *testing.T) {
	d := newDB(t)
	loops := newLoops(d)
	calls := 0            // 钩子每被调一次记一笔
	var onSavepoint error // 在保存点上执行语句的结果
	loops.TickHooks = []TickHook{{Name: "budget_tripped", Run: func(ctx context.Context, tx pgx.Tx) (any, error) {
		calls++
		if tx == nil {
			return nil, errors.New("保存点是 nil")
		}
		_, onSavepoint = tx.Exec(ctx, "SELECT 1")
		return 2, nil
	}}}

	out, err := loops.Tick(d.ctx, true)
	d.must(err)
	if value, ok := out.Hook("budget_tripped"); !ok || value != 2 {
		t.Fatalf("budget_tripped = (%v, %v)，应为 (2, true)", value, ok)
	}
	if calls != 1 {
		t.Fatalf("budget_tripped 被调了 %d 次，应为 1 次", calls)
	}
	if onSavepoint != nil {
		t.Fatalf("在钩子收到的保存点上执行语句出错：%v", onSavepoint)
	}
	if _, ok := out.Hook("runs"); ok {
		t.Fatal("没有登记的周期工作出现在统计里")
	}
}

// 与巡检同一件事务的周期工作出错时（设计文档 6.2）：只回滚到它自己的保存点，这一轮里其余的步骤照常提交——
// 它写过的东西不在库里，内核自己的步骤和后面登记的钩子照常生效，出错的那个不列入统计，日志里有一条记录。
func TestLoopsTickHookFailureLeavesTheRestOfTheRoundCommitted(t *testing.T) {
	d := newDB(t)
	loops := newLoops(d)
	d.tx(func(tx pgx.Tx) {
		// 测试库在各次运行之间留着：上一次运行建的表先删掉
		_, err := tx.Exec(d.ctx, "DROP TABLE IF EXISTS tick_hook_probe")
		d.must(err)
		_, err = tx.Exec(d.ctx, "CREATE TABLE tick_hook_probe (name text NOT NULL)")
		d.must(err)
	})
	// 这一轮的日志收进缓冲区
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(prev)

	var calls []string
	loops.TickHooks = []TickHook{
		{Name: "broken", Run: func(ctx context.Context, tx pgx.Tx) (any, error) {
			calls = append(calls, "broken")
			if _, err := tx.Exec(ctx, "INSERT INTO tick_hook_probe (name) VALUES ('broken')"); err != nil {
				return nil, err
			}
			return nil, errors.New("这个钩子出错了")
		}},
		{Name: "fine", Run: func(ctx context.Context, tx pgx.Tx) (any, error) {
			calls = append(calls, "fine")
			if _, err := tx.Exec(ctx, "INSERT INTO tick_hook_probe (name) VALUES ('fine')"); err != nil {
				return nil, err
			}
			return "做了", nil
		}},
	}

	out, err := loops.Tick(d.ctx, true)
	d.must(err)
	if !slices.Equal(calls, []string{"broken", "fine"}) {
		t.Fatalf("钩子的调用次序是 %v，应为 [broken fine]", calls)
	}
	// 内核自己的步骤在出错的钩子之后照常做了（这一轮打上了锚），后面的钩子写的东西提交了，出错钩子写的撤掉了
	if !out.Anchored {
		t.Fatal("钩子出错之后这一轮没有打锚：内核自己的步骤没有照常做")
	}
	var names []string
	d.tx(func(tx pgx.Tx) {
		rows, err := tx.Query(d.ctx, "SELECT name FROM tick_hook_probe ORDER BY name")
		d.must(err)
		defer rows.Close()
		for rows.Next() {
			var name string
			d.must(rows.Scan(&name))
			names = append(names, name)
		}
		d.must(rows.Err())
	})
	if !slices.Equal(names, []string{"fine"}) {
		t.Fatalf("库里的记录是 %v，应只有 [fine]（出错的钩子写的那一条随保存点撤掉）", names)
	}
	if value, ok := out.Hook("fine"); !ok || value != "做了" {
		t.Fatalf("fine 的统计是 (%v, %v)，应为 (做了, true)", value, ok)
	}
	if _, ok := out.Hook("broken"); ok {
		t.Fatal("出错的钩子出现在统计里")
	}
	if _, ok := out.Dict().Get("broken"); ok {
		t.Fatal("出错的钩子出现在这一轮的统计字典里")
	}
	if said := logs.String(); !strings.Contains(said, "broken") || !strings.Contains(said, "这个钩子出错了") {
		t.Fatalf("日志里没有记下出错的钩子：%s", said)
	}
}

// 巡检之后做的周期工作：在每一轮巡检的事务提交之后、各开一个事务做（能读到这一轮刚提交的东西）；
// 一个出错只上报，后面的照常做。
func TestLoopsAfterTickHooksRunAfterTheRoundInTheirOwnTransactions(t *testing.T) {
	d := newDB(t)
	loops := newLoops(d)
	d.tx(func(tx pgx.Tx) {
		// 测试库在各次运行之间留着：上一次运行建的表先删掉
		_, err := tx.Exec(d.ctx, "DROP TABLE IF EXISTS after_tick_probe")
		d.must(err)
		_, err = tx.Exec(d.ctx, "CREATE TABLE after_tick_probe (name text NOT NULL)")
		d.must(err)
	})
	var reported []error
	loops.OnTickError = func(err error) { reported = append(reported, err) }
	var calls []string
	loops.TickHooks = []TickHook{{Name: "writer", Run: func(ctx context.Context, tx pgx.Tx) (any, error) {
		_, err := tx.Exec(ctx, "INSERT INTO after_tick_probe (name) VALUES ('this round')")
		return nil, err
	}}}
	var seen int
	loops.AfterTickHooks = []AfterTickHook{
		{Name: "broken", Run: func(context.Context, pgx.Tx) error {
			calls = append(calls, "broken")
			return errors.New("巡检之后的这个钩子出错了")
		}},
		{Name: "reader", Run: func(ctx context.Context, tx pgx.Tx) error {
			calls = append(calls, "reader")
			return tx.QueryRow(ctx, "SELECT count(*) FROM after_tick_probe").Scan(&seen)
		}},
	}

	_, err := loops.Tick(d.ctx, true)
	d.must(err)
	if len(reported) != 0 || len(calls) != 0 {
		t.Fatalf("只调 Tick 时不做巡检之后的周期工作：上报 %d 次、调用 %v", len(reported), calls)
	}
	loops.afterTick(d.ctx)
	if !slices.Equal(calls, []string{"broken", "reader"}) {
		t.Fatalf("巡检之后的钩子的调用次序是 %v，应为 [broken reader]", calls)
	}
	if len(reported) != 1 || !strings.Contains(reported[0].Error(), "broken") {
		t.Fatalf("出错的巡检之后的钩子要上报一次（错误里带名字），收到 %v", reported)
	}
	if seen != 1 {
		t.Fatalf("巡检之后的钩子读到的行数是 %d，应为 1（这一轮巡检的事务已经提交）", seen)
	}
}

// ─────────────────────────────────────────────────────────────
// 作业日志的保留期清理
// ─────────────────────────────────────────────────────────────

// brPlace：在产物目录里给某个任务摆一个文件（job.log 或同目录下的别的文件），修改时间拨到 ageDays 天前
// （nil = 不动）。返回路径。
func brPlace(t *testing.T, root, taskID, name string, ageDays *float64) string {
	t.Helper()
	path := filepath.Join(root, taskID[:2], taskID, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("建目录：%v", err)
	}
	if err := os.WriteFile(path, []byte("data"), 0o666); err != nil {
		t.Fatalf("写文件：%v", err)
	}
	if ageDays != nil {
		stamp := time.Now().Add(time.Duration(-*ageDays * 24 * float64(time.Hour)))
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatalf("改修改时间：%v", err)
		}
	}
	return path
}

// 日志保留期：周期循环里的低频动作——删掉过了保留期的 job.log，别的文件一概不碰；每小时至多一次；保留期配成 0
// 不清理；清理出问题只记进统计与日志，这一轮的其它动作照常。
func TestLoopsTickPrunesExpiredJobLogs(t *testing.T) {
	d := newDB(t)
	root := t.TempDir()
	loops := newLoops(d)
	loops.ArtifactDir, loops.JobLogRetentionDays = root, 30
	days := func(n float64) *float64 { return &n }
	old, fresh, edge := d.newID(), d.newID(), d.newID()
	expiredLog := brPlace(t, root, old, "job.log", days(31))
	oldArtifact := brPlace(t, root, old, "artifact.bin", days(31))
	oldOther := brPlace(t, root, old, "notes.txt", days(400))
	freshLog := brPlace(t, root, fresh, "job.log", nil)
	edgeLog := brPlace(t, root, edge, "job.log", days(29.9)) // 保留期 30 天：还没过期
	exists := func(path string) bool {
		_, err := os.Stat(path)
		return err == nil
	}

	// 周期循环里的低频动作：删掉过了保留期的 job.log，别的文件一概不碰
	out, err := loops.Tick(d.ctx, false)
	d.must(err)
	if got, want := out.JobLogs, (storage.PruneJobLogStats{Deleted: 1}); got != want {
		t.Fatalf("这一轮的 job_logs 是 %#v，应为 %#v", got, want)
	}
	for path, want := range map[string]bool{expiredLog: false, oldArtifact: true, oldOther: true, freshLog: true, edgeLog: true} {
		if got := exists(path); got != want {
			t.Errorf("清理之后 %s 存在 = %v，应为 %v", filepath.Base(path), got, want)
		}
	}

	// 每小时至多一次：紧接着再来一轮不做
	out, err = loops.Tick(d.ctx, false)
	d.must(err)
	if out.JobLogs != nil {
		t.Fatalf("紧接着的一轮不该再清理，job_logs 是 %#v，应为 nil", out.JobLogs)
	}

	// 保留期配成 0：不清理
	loops.JobLogRetentionDays = 0
	loops.lastJobLogPrune = nil
	again := brPlace(t, root, old, "job.log", days(400))
	out, err = loops.Tick(d.ctx, false)
	d.must(err)
	if out.JobLogs != nil || !exists(again) {
		t.Fatalf("保留期 0 不该清理：job_logs 是 %#v，文件存在 = %v", out.JobLogs, exists(again))
	}

	// 清理出问题：只记进统计与日志，这一轮的其它动作照常
	loops.JobLogRetentionDays = 30
	loops.lastJobLogPrune = nil
	loops.deps.pruneJobLogs = func(string, float64) (int, int, error) {
		return 0, 0, errors.New("simulated: artifact volume disappeared")
	}
	out, err = loops.Tick(d.ctx, false)
	d.must(err)
	if got, want := out.JobLogs, (storage.PruneJobLogStats{Failed: 1}); got != want {
		t.Fatalf("清理出问题时 job_logs 是 %#v，应为 %#v", got, want)
	}
	// TickStats 里恒有 anchored 这一项；这一轮没到打锚时间所以是 false
	if out.Reaped != 0 || out.Renewed != 0 || out.Anchored {
		t.Fatalf("清理出问题不该影响这一轮的其它动作：reaped=%d renewed=%d anchored=%v", out.Reaped, out.Renewed, out.Anchored)
	}
	if !exists(again) {
		t.Fatal("清理出问题时文件不该被删")
	}
}
