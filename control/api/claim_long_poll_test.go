package api

// 认领接口的长轮询（不连库的那一半）：等待、唤醒与应答形状（同原实现的对应单元测试）。
// 认领本身（claimOnceReal）要连库，在这里换成桩；等到了任务、回滚不叫醒那几条要连库，见连库测试。

import (
	"context"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// claimRequest：按真实路由的步骤校验过的请求体（校验不过直接让用例失败）。
func claimRequest(t *testing.T, body string) *Request {
	t.Helper()
	obj, err := py.DecodeJSONOrdered([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	out, issues := validateBody("ClaimBody", obj.(*py.OD))
	if len(issues) > 0 {
		t.Fatalf("请求体没通过校验：%v", issues)
	}
	return &Request{Body: out, Auth: Identity{Worker: &credential.WorkerIdentity{WorkerID: "w-1", TenantID: "00000000-0000-4000-8000-000000000001"}}}
}

// claimNothing：认领一次，没有可领的任务。
func claimNothing() func(context.Context, credential.WorkerIdentity) (*py.OD, error) {
	return func(context.Context, credential.WorkerIdentity) (*py.OD, error) { return nil, nil }
}

// drainTaskEnqueued：把留着的「任务入库」信号收走，免得上一个用例的叫醒串到这一个里。
func drainTaskEnqueued() {
	for {
		select {
		case <-control.TaskEnqueued():
		default:
			return
		}
	}
}

func wantClaimWaitMS(t *testing.T, out any, want int64, present bool) {
	t.Helper()
	data, ok := out.(*py.OD)
	if !ok {
		t.Fatalf("应答不是有序字典：%T", out)
	}
	got, has := data.Get("claim_wait_ms")
	if has != present {
		t.Fatalf("应答里有没有 claim_wait_ms = %v，应为 %v：%v", has, present, data.Vals)
	}
	if present && got != want {
		t.Fatalf("claim_wait_ms = %v（%T），应为 %d", got, got, want)
	}
	if v, _ := data.Get("task"); v != nil {
		t.Fatalf("没有领到任务，应答里却有 task：%v", v)
	}
}

func TestClaimWithoutWaitMsReturnsAtOnce(t *testing.T) {
	h := &Handlers{Svc: &Services{Settings: testSettings(t, nil)}}
	calls := 0
	h.claimOnce = func(ctx context.Context, id credential.WorkerIdentity) (*py.OD, error) {
		calls++
		return nil, nil
	}
	started := time.Now()
	out, err := h.claim(context.Background(), claimRequest(t, `{}`))
	if err != nil {
		t.Fatal(err)
	}
	wantClaimWaitMS(t, out, 0, false)
	if calls != 1 || time.Since(started) > 500*time.Millisecond {
		t.Fatalf("不带 wait_ms 时试了 %d 回、用了 %s（应只试一回、立刻回空）", calls, time.Since(started))
	}
}

func TestClaimWithZeroWaitMsReturnsAtOnce(t *testing.T) {
	h := &Handlers{Svc: &Services{Settings: testSettings(t, nil)}}
	h.claimOnce = claimNothing()
	started := time.Now()
	out, err := h.claim(context.Background(), claimRequest(t, `{"wait_ms": 0}`))
	if err != nil {
		t.Fatal(err)
	}
	wantClaimWaitMS(t, out, 0, false)
	if time.Since(started) > 500*time.Millisecond {
		t.Fatalf("wait_ms = 0 时用了 %s（应立刻回空）", time.Since(started))
	}
}

func TestClaimWaitTimesOutWithClaimWaitMs(t *testing.T) {
	h := &Handlers{Svc: &Services{Settings: testSettings(t, nil)}}
	h.claimOnce = claimNothing()
	started := time.Now()
	out, err := h.claim(context.Background(), claimRequest(t, `{"wait_ms": 300}`))
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(started)
	wantClaimWaitMS(t, out, 300, true)
	if elapsed < 300*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("等了 %s（应在 300 毫秒到 2 秒之间）", elapsed)
	}
}

func TestClaimWaitIsCappedBySettings(t *testing.T) {
	h := &Handlers{Svc: &Services{Settings: testSettings(t, map[string]string{"OHPCD_CONTROL_CLAIM_WAIT_MAX_MS": "200"})}}
	h.claimOnce = claimNothing()
	started := time.Now()
	out, err := h.claim(context.Background(), claimRequest(t, `{"wait_ms": 5000}`))
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(started)
	wantClaimWaitMS(t, out, 200, true)
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("工位要等 5 秒、配置上限 200 毫秒，实际等了 %s", elapsed)
	}
}

func TestClaimLongPollDisabledReturnsAtOnce(t *testing.T) {
	h := &Handlers{Svc: &Services{Settings: testSettings(t, map[string]string{"OHPCD_CONTROL_CLAIM_WAIT_MAX_MS": "0"})}}
	h.claimOnce = claimNothing()
	started := time.Now()
	out, err := h.claim(context.Background(), claimRequest(t, `{"wait_ms": 5000}`))
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(started)
	wantClaimWaitMS(t, out, 0, true)
	if elapsed > 500*time.Millisecond {
		t.Fatalf("长轮询关掉了还等了 %s", elapsed)
	}
}

func TestNegativeWaitMsIsRejected(t *testing.T) {
	obj, err := py.DecodeJSONOrdered([]byte(`{"wait_ms": -1}`))
	if err != nil {
		t.Fatal(err)
	}
	_, issues := validateBody("ClaimBody", obj.(*py.OD))
	if len(issues) != 1 || issues[0].Type != "greater_than_equal" || len(issues[0].Loc) != 1 || issues[0].Loc[0] != "wait_ms" {
		t.Fatalf("wait_ms = -1 的校验结果不对：%v", issues)
	}
}

func TestTaskEnqueuedWhileWaitingIsClaimedWithoutWaitingForTheFallback(t *testing.T) {
	// 兜底间隔拉到 30 秒：这么短的时间里领到了，只可能是被叫醒的
	saved := claimFallback
	claimFallback = 30 * time.Second
	t.Cleanup(func() { claimFallback = saved })
	control.NotifyTaskEnqueued()
	drainTaskEnqueued()

	h := &Handlers{Svc: &Services{Settings: testSettings(t, nil)}}
	calls := 0
	claimed := py.NewOD("task", py.NewOD("task_id", "t-1"), "lease", py.NewOD("fencing_token", int64(1)), "grants", []any{})
	h.claimOnce = func(ctx context.Context, id credential.WorkerIdentity) (*py.OD, error) {
		calls++
		if calls == 1 {
			return nil, nil // 工位来认领时还没有任务
		}
		return claimed, nil
	}
	type result struct {
		out any
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := h.claim(context.Background(), claimRequest(t, `{"wait_ms": 20000}`))
		done <- result{out, err}
	}()
	time.Sleep(150 * time.Millisecond)
	control.NotifyTaskEnqueued() // 这期间有任务入库

	select {
	case r := <-done:
		if r.err != nil {
			t.Fatal(r.err)
		}
		if data, ok := r.out.(*py.OD); !ok || data.Vals["task"] == nil {
			t.Fatalf("被叫醒之后应该领到任务，得到：%v", r.out)
		}
		if calls != 2 {
			t.Fatalf("认领了 %d 回（应为 2：一回空的、一回领到）", calls)
		}
		// 领到一个之后再叫了一回：同一次入库可能有多个任务，让其余在等的工位也再看一眼
		select {
		case <-control.TaskEnqueued():
		default:
			t.Fatal("领到任务之后没有再叫一回")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("任务入库 5 秒后还在等：没有被叫醒")
	}
}

func TestClientDisconnectEndsTheWait(t *testing.T) {
	saved := claimFallback
	claimFallback = 30 * time.Second
	t.Cleanup(func() { claimFallback = saved })

	h := &Handlers{Svc: &Services{Settings: testSettings(t, nil)}}
	h.claimOnce = claimNothing()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan any, 1)
	go func() {
		out, err := h.claim(ctx, claimRequest(t, `{"wait_ms": 20000}`))
		if err != nil {
			t.Error(err)
		}
		done <- out
	}()
	time.Sleep(150 * time.Millisecond)
	cancel() // 工位断开了连接

	select {
	case out := <-done:
		wantClaimWaitMS(t, out, 20000, true)
	case <-time.After(3 * time.Second):
		t.Fatal("工位断开 3 秒后认领请求还没结束")
	}
}

func TestFullWorkerIsReportedWithoutWaiting(t *testing.T) {
	h := &Handlers{Svc: &Services{Settings: testSettings(t, nil)}}
	h.claimOnce = func(ctx context.Context, id credential.WorkerIdentity) (*py.OD, error) {
		return nil, domain.NewError(429, "worker_at_capacity", "w-1 at capacity 1/1")
	}
	started := time.Now()
	_, err := h.claim(context.Background(), claimRequest(t, `{"wait_ms": 20000}`))
	wantErr(t, err, 429, "worker_at_capacity", "at capacity")
	if time.Since(started) > 500*time.Millisecond {
		t.Fatalf("工位满载时等了 %s（应立刻回 429）", time.Since(started))
	}
}
