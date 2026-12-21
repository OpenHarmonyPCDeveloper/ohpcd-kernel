package api_test

import (
	"bytes"
	"fmt"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/api"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apitest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apptest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/storage"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/verifier"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	pgx "github.com/jackc/pgx/v5"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 内核的测试（经接口层走 HTTP、真库）

// accVerifierID：验收器的 ID。
const accVerifierID = "acc-test"

// accTransport：验收器交结论用的传输层：请求不出进程，直接交给这个
// 环境里的控制面（与 accEnv.send 走同一个 serve）。
type accTransport struct{ e *apitest.Env }

func (t accTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	var headers [][2]string
	for name, values := range req.Header {
		for _, value := range values {
			headers = append(headers, [2]string{strings.ToLower(name), value})
		}
	}
	rec := api.Serve(t.e.Srv, req.Method, req.URL.Path, headers, body)
	return &http.Response{
		StatusCode:    rec.Code,
		Header:        rec.Header(),
		Body:          io.NopCloser(bytes.NewReader(rec.Body.Bytes())),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		ContentLength: int64(rec.Body.Len()),
	}, nil
}

// verify：跑一轮验收器，处理所有 verifying 任务，返回统计。
//
// 独立进程形态：RunOnce 把每个任务的证据写进自己的事务（从连接池开）并提交，再经 commit 把结论交回控制面——
// 这里是真实的 verifier.Reporter：POST /internal/verifications，由控制面在**另一个数据库连接**里推进状态。
func verify(e *apitest.Env) verifier.Stats {
	e.T.Helper()
	token := apitest.InternalToken
	reporter, err := verifier.NewReporter("http://test", &token, accTransport{e: e}, 0)
	if err != nil {
		e.T.Fatalf("ControlReporter 没建起来：%v", err)
	}
	store, err := storage.NewArtifactStore(e.Svc.ArtifactDir)
	if err != nil {
		e.T.Fatalf("打不开产物库：%v", err)
	}
	svc := &verifier.Service{Pool: e.DB.Pool}
	var stats verifier.Stats
	// 传给 RunOnce 的事务只用来读任务清单：证据与状态都不在这里写
	err = control.InTx(e.Ctx, e.DB.Pool, func(tx pgx.Tx) error {
		var inner error
		stats, inner = svc.RunOnce(e.Ctx, tx, store, accVerifierID, reporter.Commit)
		return inner
	})
	e.DB.Must(err)
	return stats
}

// accVerifyOut：一轮验收的统计，换成与期望值同样的形状（对象不看键序、整数是 json.Number）。
func accVerifyOut(s verifier.Stats) *py.OD {
	return py.NewOD("checked", apitest.Num(int64(s.Checked)), "passed", apitest.Num(int64(s.Passed)),
		"failed", apitest.Num(int64(s.Failed)), "errors", apitest.Num(int64(s.Errors)))
}

// accRewindBackoff：把退避时间拨到过去。另开一个事务：PG 的 now() 是事务开始时间。
func accRewindBackoff(e *apitest.Env, taskID string) {
	e.Exec("UPDATE tasks SET next_retry_at = now() - interval '1 second' WHERE task_id = CAST($1 AS uuid)", taskID)
}

// accTaskRow：tasks 表里的一行。可空列（error、next_retry_at、lease_owner）为 NULL 时是 nil；
// cost 列这几条用例用不到，没有取。
type accTaskRow struct {
	status      string
	attempts    int64
	errText     *string
	nextRetryAt *time.Time
	fencing     int64
	leaseOwner  *string
}

// accDBTask：按 task_id 取那一行（status、attempts、error、next_retry_at、fencing_token、lease_owner）。
func accDBTask(t *testing.T, e *apitest.Env, taskID string) *accTaskRow {
	t.Helper()
	rows := e.Values("SELECT status, attempts, error, next_retry_at, fencing_token, lease_owner::text "+
		"FROM tasks WHERE task_id = CAST($1 AS uuid)", taskID)
	if len(rows) != 1 {
		t.Fatalf("任务 %s 在库里应有 1 行，得到 %d 行", taskID, len(rows))
	}
	row := rows[0]
	attempts, ok := apitest.Int(row[1])
	if !ok {
		t.Fatalf("tasks.attempts 不是整数：%T", row[1])
	}
	fencing, ok := apitest.Int(row[4])
	if !ok {
		t.Fatalf("tasks.fencing_token 不是整数：%T", row[4])
	}
	return &accTaskRow{
		status:      accText(t, row[0], "tasks.status"),
		attempts:    attempts,
		errText:     api.TextPtr(row[2]),
		nextRetryAt: accTime(row[3]),
		fencing:     fencing,
		leaseOwner:  api.TextPtr(row[5]),
	}
}

// accTime：库里的时间列（pgx 的 Values() 给的是 time.Time）→ *time.Time；NULL → nil。
func accTime(v any) *time.Time {
	at, ok := v.(time.Time)
	if !ok {
		return nil
	}
	return &at
}

// accSecondsUntil：到 at 还有多少秒；at 为空（next_retry_at 是 NULL）即测试失败。
func accSecondsUntil(t *testing.T, at *time.Time, what string) float64 {
	t.Helper()
	if at == nil {
		t.Fatalf("%s 是 NULL，算不出还剩多少秒", what)
	}
	return time.Until(*at).Seconds()
}

// accInBackoff：还剩的秒数落在 (low, high]——退避档位 30s / 120s / 600s，下界各留几秒余量。
func accInBackoff(left, low, high float64) bool { return low < left && left <= high }

// accCount：types 里 expected 出现的次数。
func accCount(types []string, expected string) int {
	n := 0
	for _, got := range types {
		if got == expected {
			n++
		}
	}
	return n
}

// tick：手动跑一轮周期循环（回收、重派；两个钩子都不给，打锚按配置的间隔）。
func tick(e *apitest.Env) scheduler.TickStats {
	e.T.Helper()
	loops := &scheduler.Loops{
		Pool:           e.DB.Pool,
		ReapInterval:   time.Duration(e.Svc.Settings.ReaperIntervalSeconds) * time.Second,
		AnchorInterval: time.Duration(e.Svc.Settings.AnchorIntervalSeconds) * time.Second,
		Credentials:    e.Svc.Credentials,
	}
	out, err := loops.Tick(e.Ctx, false)
	e.DB.Must(err)
	return out
}

// accFailOnce：把退避时间拨到过去，让 w 领到同一个任务，报一次骗人的结果，验收不过；
// 返回库里的那一行。
func accFailOnce(t *testing.T, e *apitest.Env, w *apitest.Worker, taskID string) *accTaskRow {
	t.Helper()
	accRewindBackoff(e, taskID)
	c := accClaimTask(t, w, taskID)
	w.Execute(c, apitest.JSON(t, apitest.Liar), nil, nil, nil)
	apitest.Want(t, "验收的统计", accVerifyOut(verify(e)),
		apitest.JSON(t, `{"checked": 1, "passed": 0, "failed": 1, "errors": 0}`))
	return accDBTask(t, e, taskID)
}

// 20 个 wish.adapt：一个 strong 工位分 4 批（认领→进度→产物→结果），验收 100% completed，
// 每条任务链 verify 为 ok，详情带验收结论。
func TestACM01_TwentyWishAdaptTasksCompleteEndToEnd(t *testing.T) {
	e := apptest.New(t)
	w := e.RegisterWorker("w-strong", func(r *apitest.RegisterOptions) { r.MaxConcurrent = 5 })
	ids := make([]string, 20)
	for i := range ids {
		ids[i] = e.Submit(nil, nil)
	}
	for batch := 0; batch < 4; batch++ {
		claims := make([]*apitest.Claimed, 5)
		for slot := range claims {
			if claims[slot] = w.Claim(); claims[slot] == nil {
				t.Fatalf("第 %d 批的 5 次认领都必须领到：第 %d 次没领到", batch+1, slot+1)
			}
		}
		for _, c := range claims {
			if !slices.Contains(ids, c.TaskID) || apitest.Str(c.Task, "type") != "wish.adapt" {
				t.Fatalf("领到的应是这 20 个任务里的 wish.adapt：task_id %s、type %q", c.TaskID, apitest.Str(c.Task, "type"))
			}
			acceptance := apitest.OD(t, apitest.Val(apitest.OD(t, apitest.Val(c.Task, "payload"), "任务的 payload"), "acceptance"),
				"任务的 payload.acceptance")
			apitest.Want(t, "payload.acceptance.artifact.required", apitest.Val(apitest.OptOD(acceptance, "artifact"), "required"), true)
			if !py.Truthy(apitest.Val(acceptance, "assertions")) {
				t.Fatalf("payload.acceptance.assertions 不该是空的：%s", py.Repr(apitest.Val(acceptance, "assertions")))
			}
			progress := py.NewOD("step", fmt.Sprintf("build-%d", batch), "percent", apitest.Num(int64(batch*25)))
			w.Execute(c, nil, nil, nil, progress)
		}
		apitest.Want(t, fmt.Sprintf("第 %d 批验收的统计", batch+1), accVerifyOut(verify(e)),
			apitest.JSON(t, `{"checked": 5, "passed": 5, "failed": 0, "errors": 0}`))
	}

	statuses := make([]*py.OD, len(ids))
	uncompleted := 0
	for i, id := range ids {
		statuses[i] = e.TaskDetail(id, "")
		if apitest.Str(statuses[i], "status") != "completed" {
			uncompleted++
		}
	}
	if uncompleted != 0 {
		t.Fatalf("闭环必须 100%% 完成：%d 个任务没到 completed", uncompleted)
	}
	for i, x := range statuses {
		leaseView := apitest.OptOD(x, "lease")
		verification := apitest.OptOD(x, "verification")
		if apitest.IntAt(t, x, "attempts") != 0 || apitest.Val(x, "error") != nil || !py.Truthy(apitest.Val(x, "finished_at")) ||
			apitest.Val(leaseView, "owner") != nil || apitest.Val(leaseView, "expires_at") != nil {
			t.Errorf("任务 %s 完成后应 attempts=0、没有 error、有 finished_at、租约已释放：%s", ids[i], py.Repr(x))
		}
		if apitest.Val(verification, "passed") != true {
			t.Errorf("任务 %s 的验收结论应为通过：%s", ids[i], py.Repr(verification))
		}
		if got := apitest.Str(verification, "ruleset_version"); got != "m0-1" {
			t.Errorf("任务 %s 的验收 ruleset_version 应为 m0-1，得到 %q", ids[i], got)
		}
		detail := apitest.OD(t, apitest.Val(verification, "detail"), "任务 "+ids[i]+" 的 verification.detail")
		checks := apitest.List(t, detail, "checks")
		names := make([]string, 0, len(checks))
		for _, check := range checks {
			names = append(names, apitest.Str(apitest.OD(t, check, "verification.detail.checks"), "name"))
		}
		// 验收检查项只有内核自己的四条；功能包登记的规则（验收项里的 budget 是其中一条）由功能包自己的测试核对
		apitest.Want(t, "任务 "+ids[i]+" 的验收检查项", names,
			[]string{"artifact_exists", "format", "test", "assertion"})
		if !strings.HasSuffix(apitest.Str(apitest.OptOD(x, "progress"), "artifact"), "/artifact.bin") {
			t.Errorf("任务 %s 的 progress.artifact 应指向产物：%s", ids[i], py.Repr(apitest.Val(x, "progress")))
		}
	}
	for _, id := range ids {
		v := e.ChainVerify(id)
		if apitest.Val(v, "ok") != true || apitest.Val(v, "broken_at_seq") != nil || apitest.IntAt(t, v, "checked") < 6 {
			t.Errorf("任务 %s 的审计链应完整、至少校验 6 条：%s", id, py.Repr(v))
		}
	}
	types := e.EventTypes(ids[0])
	for _, expected := range []string{"task.created", "task.claimed", "task.started", "task.progress",
		"task.result_reported", "verification.passed", "task.completed"} {
		if !slices.Contains(types, expected) {
			t.Errorf("任务 %s 的轨迹应含 %s：%v", ids[0], expected, types)
		}
	}
	if n := len(types); n == 0 || types[0] != "task.created" || types[n-1] != "task.completed" {
		t.Errorf("轨迹应以 task.created 开头、task.completed 收尾：%v", types)
	}
	if slices.Contains(types, "task.dead_letter") || slices.Contains(types, "task.requeued") {
		t.Errorf("轨迹里不得有 task.dead_letter / task.requeued：%v", types)
	}
	tasks := apitest.OD(t, apitest.Val(e.Stats(), "tasks"), "/v1/stats 的 tasks")
	total := 0
	for _, k := range tasks.Keys {
		total += apitest.IntAt(t, tasks, k)
	}
	if apitest.IntAt(t, tasks, "completed") != 20 || total != 20 {
		t.Fatalf("/v1/stats 应有 20 个任务、全部 completed：%s", py.Repr(tasks))
	}
}

// 工位 A 认领并开始后不再心跳（TTL 压到 1s，跨事务等 1.5s）→ tick 回收重派 → 工位 B 能领到；
// A 用旧 token 上报 → 409 fencing_conflict。
func TestACM03_DeadWorkerLeaseReapedReassignedAndOldTokenRejected(t *testing.T) {
	// lease.LeaseTTL 是进程内共享的——本包的库测试都不 t.Parallel；用例结束恢复
	normal := lease.LeaseTTL
	lease.LeaseTTL = time.Second
	t.Cleanup(func() { lease.LeaseTTL = normal })
	e := apptest.New(t)
	a := e.RegisterWorker("w-a")
	b := e.RegisterWorker("w-b")
	taskID := e.Submit(nil, nil)

	ca := accClaimTask(t, a, taskID)
	if ca.Fencing != 1 || apitest.IntAt(t, ca.Lease, "lease_ttl_sec") != 1 {
		t.Fatalf("首次认领的 fencing_token 应为 1、lease_ttl_sec 应为 1：得到 %d、%s",
			ca.Fencing, py.Repr(apitest.Val(ca.Lease, "lease_ttl_sec")))
	}
	a.Start(ca)
	row := accDBTask(t, e, taskID)
	if row.status != "running" {
		t.Fatalf("开始执行后任务应在 running：得到 %q", row.status)
	}

	time.Sleep(1500 * time.Millisecond) // 不再心跳；HTTP 请求各自一个事务，PG 的 now() 已前进

	out := tick(e)
	if out.Reaped != 1 || out.Requeued != 1 || out.DeadLettered != 0 {
		t.Fatalf("tick 应回收 1、重派 1、死信 0：得到 reaped=%d requeued=%d dead_lettered=%d",
			out.Reaped, out.Requeued, out.DeadLettered)
	}
	row = accDBTask(t, e, taskID)
	if row.status != "queued" || row.leaseOwner != nil {
		t.Fatalf("回收后任务应回到 queued、租约主人清空：状态 %q、lease_owner %v", row.status, row.leaseOwner)
	}
	if row.fencing != 2 {
		t.Fatalf("回收时 fencing +1：旧 token 从此失效，得到 %d", row.fencing)
	}
	if row.attempts != 0 {
		t.Fatalf("工位失联是基础设施错误，不计 attempts，得到 %d", row.attempts)
	}
	if left := accSecondsUntil(t, row.nextRetryAt, "next_retry_at"); !accInBackoff(left, 25, 30) {
		t.Fatalf("过期重派按 30s 退避，还剩 %.3f 秒", left)
	}
	types := e.EventTypes(taskID)
	if n := len(types); n < 2 || types[n-2] != "task.lease_expired" || types[n-1] != "task.requeued" {
		t.Fatalf("轨迹应以 task.lease_expired、task.requeued 收尾：%v", types)
	}

	// 退避未到，B 还领不到；拨到过去后 B 领到同一个任务、拿到新 token
	if got := b.Claim(); got != nil {
		t.Fatalf("退避未到，B 不该领到任务，却领到了 %s", got.TaskID)
	}
	accRewindBackoff(e, taskID)
	cb := accClaimTask(t, b, taskID)
	if cb.Fencing != 3 {
		t.Fatalf("重派后再认领 fencing_token 应为 3，得到 %d", cb.Fencing)
	}

	// 旧主 A 带着旧 token 回来：每一种回写都被拒
	e.Fail(a.ReportRaw(ca, py.NewOD("step", "zombie"), nil), 409, "fencing_conflict")
	e.Fail(a.StartRaw(ca), 409, "fencing_conflict")
	e.Fail(e.Send(http.MethodPut, "/v1/runners/tasks/"+taskID+"/artifact", a.FencedHeaders(1), []byte("zombie"), ""),
		409, "fencing_conflict")
	e.Fail(e.Call(http.MethodPost, "/v1/runners/heartbeat", a.Headers(), py.NewOD(
		"task_id", taskID, "fencing_token", apitest.Num(1), "running_tasks", apitest.Num(1))), 409, "fencing_conflict")
	row = accDBTask(t, e, taskID)
	if row.status != "claimed" {
		t.Fatalf("旧主的回写都不得生效，任务应仍是 claimed：得到 %q", row.status)
	}
	apitest.Want(t, "任务详情的 progress", apitest.Val(e.TaskDetail(taskID, ""), "progress"), apitest.JSON(t, `{}`))

	// 新主 B 正常推进到完成
	b.Execute(cb, nil, nil, nil, nil)
	apitest.Want(t, "验收的统计", accVerifyOut(verify(e)), apitest.JSON(t, `{"checked": 1, "passed": 1, "failed": 0, "errors": 0}`))
	if got := apitest.Str(e.TaskDetail(taskID, ""), "status"); got != "completed" {
		t.Fatalf("新主 B 执行完、验收通过后任务应 completed：得到 %q", got)
	}
	if apitest.Val(e.ChainVerify(taskID), "ok") != true {
		t.Fatalf("审计链应完整：%s", py.Repr(e.ChainVerify(taskID)))
	}
}

// 工位上报 success=True 但断言不过 → 验收后不进 completed（queued，attempts=1）；断言通过的 → completed。
func TestACM04_SelfReportedSuccessWithoutPassingAssertionsNeverCompletes(t *testing.T) {
	e := apptest.New(t)
	w := e.RegisterWorker("w-strong", func(r *apitest.RegisterOptions) { r.MaxConcurrent = 2 })
	liarID := e.Submit(nil, nil)
	goodID := e.Submit(nil, nil)
	c1, c2 := w.Claim(), w.Claim()
	if c1 == nil || c2 == nil {
		t.Fatal("两次认领都必须领到")
	}
	if !(c1.TaskID == liarID && c2.TaskID == goodID) && !(c1.TaskID == goodID && c2.TaskID == liarID) {
		t.Fatalf("两次认领应恰好领到 liar / good 这两个任务：得到 %s、%s", c1.TaskID, c2.TaskID)
	}
	for _, step := range []struct {
		c       *apitest.Claimed
		summary string // 自报结果（JSON 原文）
	}{{c1, apitest.Liar}, {c2, apitest.Good}} {
		// 执行侧的视角：两种上报都"成功"，控制面都收下并进入 verifying
		w.Execute(step.c, apitest.JSON(t, step.summary), nil, nil, nil)
		d := e.TaskDetail(step.c.TaskID, "")
		if apitest.Str(d, "status") != "verifying" || apitest.Val(apitest.OptOD(d, "result_summary"), "success") != true {
			t.Fatalf("任务 %s 应在 verifying、result_summary.success 为 true：状态 %q、success %s",
				step.c.TaskID, apitest.Str(d, "status"), py.Repr(apitest.Val(apitest.OptOD(d, "result_summary"), "success")))
		}
	}

	apitest.Want(t, "验收的统计", accVerifyOut(verify(e)),
		apitest.JSON(t, `{"checked": 2, "passed": 1, "failed": 1, "errors": 0}`))

	bad := e.TaskDetail(liarID, "")
	if got := apitest.Str(bad, "status"); got != "queued" {
		t.Fatalf("自称成功但断言不过的任务不得进入 completed：得到 %q", got)
	}
	if apitest.IntAt(t, bad, "attempts") != 1 || apitest.Val(apitest.OptOD(bad, "verification"), "passed") != false {
		t.Fatalf("断言不过的任务应 attempts=1、验收结论为不通过：得到 %s", py.Repr(bad))
	}
	if !strings.Contains(apitest.Str(bad, "error"), "assertion") || !py.Truthy(apitest.Val(bad, "next_retry_at")) {
		t.Fatalf("断言不过的任务的 error 应提到 assertion、应带 next_retry_at：得到 %s", py.Repr(bad))
	}
	good := e.TaskDetail(goodID, "")
	if apitest.Str(good, "status") != "completed" || apitest.IntAt(t, good, "attempts") != 0 {
		t.Fatalf("断言通过的任务应 completed、attempts=0：得到 %s", py.Repr(good))
	}
	if apitest.Val(apitest.OptOD(good, "verification"), "passed") != true || apitest.Val(good, "error") != nil {
		t.Fatalf("断言通过的任务验收结论应为通过、没有 error：得到 %s", py.Repr(good))
	}
	tasks := apitest.OD(t, apitest.Val(e.Stats(), "tasks"), "/v1/stats 的 tasks")
	if apitest.IntAt(t, tasks, "queued") != 1 || apitest.IntAt(t, tasks, "completed") != 1 {
		t.Fatalf("/v1/stats 应是 queued=1、completed=1：%s", py.Repr(tasks))
	}
}

// 同一任务连续三次验收不过 → dead_letter；退避 30s/120s；死信后再也领不到。max_attempts=4 的另一个任务
// 把第三档 600s 也钉住。两个任务要求不同的能力，各由一个工位认领，互不抢队列。
func TestACM05_ThreeFailedVerificationsDeadLetterWithBackoff(t *testing.T) {
	e := apptest.New(t)
	w3 := e.RegisterWorker("w-three", func(r *apitest.RegisterOptions) { r.Capabilities = []any{"shell"} })
	w4 := e.RegisterWorker("w-four", func(r *apitest.RegisterOptions) { r.Capabilities = []any{"rust"} })
	three := e.Submit(nil, py.NewOD("max_attempts", apitest.Num(3), "capabilities_required", []any{"shell"}))
	four := e.Submit(nil, py.NewOD("max_attempts", apitest.Num(4), "capabilities_required", []any{"rust"}))

	row := accFailOnce(t, e, w3, three)
	if row.status != "queued" || row.attempts != 1 {
		t.Fatalf("第一次验收不过应 queued、attempts=1：得到 %q、%d", row.status, row.attempts)
	}
	if left := accSecondsUntil(t, row.nextRetryAt, "next_retry_at"); !accInBackoff(left, 25, 30) {
		t.Fatalf("第一次不过按 30s 退避，还剩 %.3f 秒", left)
	}
	row = accFailOnce(t, e, w3, three)
	if row.status != "queued" || row.attempts != 2 {
		t.Fatalf("第二次验收不过应 queued、attempts=2：得到 %q、%d", row.status, row.attempts)
	}
	if left := accSecondsUntil(t, row.nextRetryAt, "next_retry_at"); !accInBackoff(left, 115, 120) {
		t.Fatalf("第二次不过按 120s 退避，还剩 %.3f 秒", left)
	}
	row = accFailOnce(t, e, w3, three)
	if row.status != "dead_letter" || row.attempts != 3 {
		t.Fatalf("第三次验收不过应 dead_letter、attempts=3：得到 %q、%d", row.status, row.attempts)
	}
	if row.nextRetryAt != nil || row.leaseOwner != nil {
		t.Fatalf("死信任务应没有 next_retry_at、租约主人清空：next_retry_at %v、lease_owner %v",
			row.nextRetryAt, row.leaseOwner)
	}
	if row.errText == nil || *row.errText != "verification failed: assertion" {
		t.Fatalf("死信任务的 error 应是「verification failed: assertion」：%v", row.errText)
	}
	if got := apitest.Str(e.TaskDetail(three, ""), "status"); got != "dead_letter" {
		t.Fatalf("任务详情的状态应是 dead_letter：得到 %q", got)
	}

	// 死信后再也领不到：w3 的队列里只剩这一条死信
	accRewindBackoff(e, three) // 即便有人把它的 next_retry_at 拨了也无济于事
	if got := w3.Claim(); got != nil {
		t.Fatalf("死信不再派发，w3 却领到了 %s", got.TaskID)
	}
	tasks := apitest.OD(t, apitest.Val(e.Stats(), "tasks"), "/v1/stats 的 tasks")
	if got := apitest.IntAt(t, tasks, "dead_letter"); got != 1 {
		t.Fatalf("/v1/stats 的 dead_letter 应为 1，得到 %d", got)
	}

	var delays [3]float64
	for i, wantAttempt := range []int64{1, 2, 3} {
		row = accFailOnce(t, e, w4, four)
		if row.status != "queued" || row.attempts != wantAttempt {
			t.Fatalf("max_attempts=4 的任务第 %d 次不过应 queued、attempts=%d：得到 %q、%d",
				i+1, wantAttempt, row.status, row.attempts)
		}
		delays[i] = accSecondsUntil(t, row.nextRetryAt, "next_retry_at")
	}
	if !accInBackoff(delays[0], 25, 30) || !accInBackoff(delays[1], 115, 120) || !accInBackoff(delays[2], 590, 600) {
		t.Fatalf("退避应为 30s / 120s / 600s，还剩 %.3f / %.3f / %.3f 秒", delays[0], delays[1], delays[2])
	}

	types := e.EventTypes(three)
	if n := accCount(types, "verification.failed"); n != 3 {
		t.Fatalf("轨迹里应有 3 条 verification.failed，得到 %d 条：%v", n, types)
	}
	if accCount(types, "task.requeued") != 2 || accCount(types, "task.dead_letter") != 1 {
		t.Fatalf("轨迹里应有 2 条 task.requeued、1 条 task.dead_letter：%v", types)
	}
	if slices.Contains(types, "task.completed") {
		t.Fatalf("轨迹里不得有 task.completed：%v", types)
	}
	if apitest.Val(e.ChainVerify(three), "ok") != true {
		t.Fatalf("审计链应完整：%s", py.Repr(e.ChainVerify(three)))
	}
}

// 控制面部分：任务到终态（completed / dead_letter）后，它名下的 credential_grants 没有一条还是 active，
// scoped token 随之失效。（工位侧的一次性目录清理由 Runner 实现，本用例不覆盖。）
func TestACM09_NoActiveGrantsSurviveATerminalState(t *testing.T) {
	e := apptest.New(t)
	w := e.RegisterWorker("w-strong", func(r *apitest.RegisterOptions) { r.MaxConcurrent = 2 })
	doneID := e.Submit(nil, py.NewOD("credentials_scope", []any{apitest.GitLabel}))
	deadID := e.Submit(nil, py.NewOD("credentials_scope", []any{apitest.GitLabel}))
	var tokens []string // 两个任务的 scoped token（先 done 后 dead）：只拿去换明文，不进失败信息
	for _, taskID := range []string{doneID, deadID} {
		c := accClaimTask(t, w, taskID)
		if len(c.Grants) == 0 {
			t.Fatalf("任务 %s 的认领应带 grant", taskID)
		}
		scoped := apitest.Str(apitest.OD(t, c.Grants[0], "grants[0]"), "token")
		tokens = append(tokens, scoped)
		// 终态之前 grant 是有效的：先证明它换得到明文，再证明终结后换不到
		withToken := map[string]string{"authorization": "Bearer " + scoped}
		resolved := apitest.OD(t, e.OK(e.Send(http.MethodPost, "/v1/credentials/resolve", withToken, nil, ""), 200), "resolve")
		if apitest.Val(resolved, "value") != apitest.GitSecret {
			t.Fatalf("终态之前 scoped token 应换得到 git:read 的明文（任务 %s）", taskID)
		}
		if taskID == doneID {
			w.Execute(c, nil, nil, nil, nil)
		} else {
			w.Start(c)
			asked := apitest.OD(t, e.OK(e.Call(http.MethodPost, "/v1/runners/tasks/"+taskID+"/ask-approval", w.FencedHeaders(c.Fencing),
				py.NewOD("action", "publish", "reason", "发布适配包")), 200), "ask-approval")
			if got := apitest.Str(asked, "status"); got != "pending" {
				t.Fatalf("申请审批的 status 应为 pending，得到 %q", got)
			}
		}
	}
	pending := apitest.OD(t, e.OK(e.Send(http.MethodGet, "/v1/approvals?status=pending", e.UserHeaders(apitest.Approver), nil, ""), 200),
		"审批列表")
	apitest.Want(t, "待审批列表的任务", accTaskIDs(t, pending), []string{deadID})
	items := apitest.List(t, pending, "items")
	if len(items) != 1 {
		t.Fatalf("待审批列表应只有 1 条，得到 %d 条", len(items))
	}
	e.OK(accDecide(e, apitest.Str(apitest.OD(t, items[0], "items[0]"), "request_id"), apitest.Approver,
		py.NewOD("approve", false, "note", "no")), 200)
	if got := verify(e).Passed; got != 1 {
		t.Fatalf("验收通过的任务数应为 1，得到 %d", got)
	}
	if got := apitest.Str(e.TaskDetail(doneID, ""), "status"); got != "completed" {
		t.Fatalf("done 任务应 completed：得到 %q", got)
	}
	if got := apitest.Str(e.TaskDetail(deadID, ""), "status"); got != "dead_letter" {
		t.Fatalf("dead 任务应 dead_letter：得到 %q", got)
	}

	grants := e.Values("SELECT task_id::text, status, revoked_at, revoke_reason FROM credential_grants "+
		"WHERE task_id = ANY(CAST($1 AS uuid[])) ORDER BY task_id",
		[]control.UUID{pgtest.MustUUID(t, doneID), pgtest.MustUUID(t, deadID)})
	if len(grants) != 2 {
		t.Fatalf("两个任务各颁过一枚 grant，得到 %d 行", len(grants))
	}
	holders := map[string]bool{}
	for _, r := range grants {
		if r[1] == "active" || accTime(r[2]) == nil || !py.Truthy(r[3]) {
			t.Errorf("终态任务名下的 grant 应已撤销（status 不是 active，revoked_at、revoke_reason 都有）"+
				"：status=%v revoked_at=%v revoke_reason=%v", r[1], r[2], r[3])
		}
		holders[accText(t, r[0], "credential_grants.task_id")] = true
	}
	if len(holders) != 2 || !holders[doneID] || !holders[deadID] {
		t.Fatalf("颁过 grant 的应恰是这两个任务：%v", holders)
	}
	if n, ok := apitest.Int(e.Scalar("SELECT count(*) FROM credential_grants WHERE status = 'active'")); !ok || n != 0 {
		t.Fatalf("不该还有 active 的 grant：%v 条", e.Scalar("SELECT count(*) FROM credential_grants WHERE status = 'active'"))
	}
	for _, tok := range tokens {
		resp := e.Send(http.MethodPost, "/v1/credentials/resolve",
			map[string]string{"authorization": "Bearer " + tok}, nil, "")
		// 先只看状态码：e.fail 对不上时会把应答体打进失败信息，而换凭证的应答体不该有机会带明文
		if resp.Status != 401 {
			t.Fatalf("终结后 scoped token 换凭证应被拒（401）：得到 %d", resp.Status)
		}
		e.Fail(resp, 401, "auth_token_revoked")
	}
}

// 完整链校验通过；直接改库篡改一条 payload → ok=false 且 broken_at_seq 指向它；删一条 → 断点落在它后面那条。
func TestACM10_ChainVerifiesAndTamperingIsLocated(t *testing.T) {
	e := apptest.New(t)
	w := e.RegisterWorker("w-strong", func(r *apitest.RegisterOptions) { r.MaxConcurrent = 2 })
	a, b := e.Submit(nil, nil), e.Submit(nil, nil)
	for _, taskID := range []string{a, b} {
		c := accClaimTask(t, w, taskID)
		w.Execute(c, nil, nil, nil, nil)
	}
	if got := verify(e).Passed; got != 2 {
		t.Fatalf("验收通过的任务数应为 2，得到 %d", got)
	}
	var v *py.OD
	for _, taskID := range []string{a, b} {
		v = e.ChainVerify(taskID)
		if apitest.Val(v, "ok") != true || apitest.Val(v, "broken_at_seq") != nil || apitest.Val(v, "broken_reason") != nil {
			t.Errorf("任务 %s 的审计链应完整：%s", taskID, py.Repr(v))
		}
		if apitest.Str(v, "chain_id") != taskID || apitest.IntAt(t, v, "checked") != len(e.EventTypes(taskID)) {
			t.Errorf("任务 %s 的 chain_id 应是它自己、checked 应等于轨迹的条数：%s", taskID, py.Repr(v))
		}
	}
	if got := apitest.IntAt(t, e.ChainVerify(a), "checked"); got < 6 {
		t.Fatalf("完整链至少校验 6 条，得到 %d 条", got)
	}

	// 篡改 a 的第 3 条 payload（不动 payload_digest）
	e.Exec("UPDATE audit_events SET payload = payload || '{\"tampered\": true}'::jsonb WHERE chain_id = $1 AND seq = 3", a)
	v = e.ChainVerify(a)
	if apitest.Val(v, "ok") != false || apitest.IntAt(t, v, "broken_at_seq") != 3 {
		t.Fatalf("篡改后链应校验不过、断在第 3 条：%s", py.Repr(v))
	}
	if !strings.HasPrefix(apitest.Str(v, "broken_reason"), "payload_digest_mismatch") {
		t.Fatalf("断点原因应以 payload_digest_mismatch 开头：%s", py.Repr(v))
	}
	if got := apitest.IntAt(t, v, "checked"); got != 2 {
		t.Fatalf("断点之前的 2 条仍校验通过，得到 %d 条", got)
	}
	if apitest.Val(e.ChainVerify(b), "ok") != true {
		t.Fatalf("别的链不受影响：%s", py.Repr(e.ChainVerify(b)))
	}

	// 删掉 b 的第 3 条：下一条的 seq 排不上号
	e.Exec("DELETE FROM audit_events WHERE chain_id = $1 AND seq = 3", b)
	v = e.ChainVerify(b)
	if apitest.Val(v, "ok") != false || apitest.IntAt(t, v, "broken_at_seq") != 4 || apitest.IntAt(t, v, "checked") != 2 {
		t.Fatalf("删掉第 3 条后链应校验不过、断在第 4 条、之前 2 条仍通过：%s", py.Repr(v))
	}
}

// 上报 cost={token_in:120, token_out:30, money:0.5} → 详情 cost 与 /v1/stats 合计一致。
func TestACM11_ReportedCostMatchesTaskDetailAndStats(t *testing.T) {
	e := apptest.New(t)
	w := e.RegisterWorker("w-strong", func(r *apitest.RegisterOptions) { r.MaxConcurrent = 2 })
	first, second := e.Submit(nil, nil), e.Submit(nil, nil)
	c1, c2 := w.Claim(), w.Claim()
	if c1 == nil || c2 == nil {
		t.Fatal("两次认领都必须领到")
	}
	w.Execute(c1, nil, nil, apitest.JSON(t, `{"token_in": 120, "token_out": 30, "money": 0.5}`), nil)
	w.Execute(c2, nil, nil, apitest.JSON(t, `{"token_in": 80, "token_out": 20, "money": 0.25}`), nil)
	if got := verify(e).Passed; got != 2 {
		t.Fatalf("验收通过的任务数应为 2，得到 %d", got)
	}

	apitest.Want(t, "任务 "+first+" 详情里的 cost", apitest.Val(e.TaskDetail(first, ""), "cost"),
		apitest.JSON(t, `{"token_in": 120, "token_out": 30, "money": 0.5}`))
	apitest.Want(t, "任务 "+second+" 详情里的 cost", apitest.Val(e.TaskDetail(second, ""), "cost"),
		apitest.JSON(t, `{"token_in": 80, "token_out": 20, "money": 0.25}`))
	apitest.Want(t, "/v1/stats 的 cost", apitest.Val(e.Stats(), "cost"),
		apitest.JSON(t, `{"token_in": 200, "token_out": 50, "money": 0.75}`))

	// numeric / bigint 的合计在 SQL 里转成文本与浮点，再与期望值比
	sums := e.Values("SELECT sum((cost->>'token_in')::bigint)::text AS i, sum((cost->>'token_out')::bigint)::text AS o, " +
		"sum((cost->>'money')::numeric)::float8 AS m FROM tasks")
	sumIn, errIn := strconv.ParseInt(accText(t, sums[0][0], "tasks 里 token_in 的合计"), 10, 64)
	sumOut, errOut := strconv.ParseInt(accText(t, sums[0][1], "tasks 里 token_out 的合计"), 10, 64)
	sumMoney, _ := apitest.Float(sums[0][2])
	if errIn != nil || errOut != nil || sumIn != 200 || sumOut != 50 || sumMoney != 0.75 {
		t.Fatalf("tasks 表里 cost 的合计应为 (200, 50, 0.75)，得到 (%d, %d, %v)", sumIn, sumOut, sums[0][2])
	}

	listed := apitest.OD(t, e.OK(e.Send(http.MethodGet, "/v1/tasks?status=completed", e.UserHeaders(apitest.Admin), nil, ""), 200),
		"任务列表")
	if got := apitest.IntAt(t, listed, "total"); got != 2 {
		t.Fatalf("已完成的任务应有 2 个，得到 %d", got)
	}
	costs := map[string]any{}
	for _, item := range apitest.List(t, listed, "items") {
		x := apitest.OD(t, item, "items")
		costs[apitest.Str(x, "task_id")] = apitest.Val(x, "cost")
	}
	apitest.Want(t, "任务列表里各任务的 cost", costs, map[string]any{
		first:  apitest.JSON(t, `{"token_in": 120, "token_out": 30, "money": 0.5}`),
		second: apitest.JSON(t, `{"token_in": 80, "token_out": 20, "money": 0.25}`),
	})
}
