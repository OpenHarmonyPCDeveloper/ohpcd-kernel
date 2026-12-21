package api_test

import (
	"errors"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/api"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apitest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apptest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	pgx "github.com/jackc/pgx/v5"
	"net/http"
	"testing"
	"time"
)

// 内核的测试（经接口层走 HTTP、真库）

// slowClaimFallback：兜底间隔拉到 30 秒——这么短的时间里领到了，只可能是被叫醒的。用完恢复。
func slowClaimFallback(t *testing.T) {
	t.Helper()
	saved := *api.ClaimFallback
	*api.ClaimFallback = 30 * time.Second
	t.Cleanup(func() { *api.ClaimFallback = saved })
}

// claimLater：另起一个协程去认领（请求会挂着），应答经 done 送回来。
func claimLater(e *apitest.Env, w *apitest.Worker, waitMS int64) <-chan apitest.Resp {
	done := make(chan apitest.Resp, 1)
	go func() {
		done <- e.Call(http.MethodPost, "/v1/runners/claim", w.Headers(), py.NewOD("wait_ms", apitest.Num(waitMS)))
	}()
	return done
}

// stillWaiting：等一会儿之后认领请求还挂着（库里没有它可领的任务）。
func stillWaiting(t *testing.T, done <-chan apitest.Resp, what string) {
	t.Helper()
	time.Sleep(300 * time.Millisecond)
	select {
	case r := <-done:
		t.Fatalf("%s：认领请求不该结束，却回了 %d %s", what, r.Status, r.Text)
	default:
	}
}

func TestPGClaimTaskCommittedWhileWaitingIsClaimedAtOnce(t *testing.T) {
	slowClaimFallback(t)
	drainTaskEnqueued()
	e := apptest.New(t)
	w := e.RegisterWorker("long-poll-1")
	done := claimLater(e, w, 5000)
	stillWaiting(t, done, "还没有任务时")

	started := time.Now()
	taskID := e.Submit(nil, nil) // 走任务入库的正门：请求的事务提交之后叫醒
	var r apitest.Resp
	select {
	case r = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("任务入库 5 秒后认领请求还挂着：没有被叫醒")
	}
	elapsed := time.Since(started)
	data := apitest.OD(t, e.OK(r, 200), "认领的应答")
	if apitest.Str(apitest.OD(t, apitest.Val(data, "task"), "task"), "task_id") != taskID {
		t.Fatalf("领到的不是刚入库的那个任务：%s", py.Repr(data))
	}
	if _, has := data.Get("claim_wait_ms"); has {
		t.Fatalf("领到了任务的应答不该带 claim_wait_ms：%s", py.Repr(data))
	}
	// 入库并提交之后远早于兜底间隔（这里拉到了 30 秒）就领到了：靠的是提交之后的叫醒
	if elapsed > 2*time.Second {
		t.Fatalf("任务入库之后过了 %s 才领到（应在 2 秒内）", elapsed)
	}
}

func TestPGRolledBackInsertDoesNotWakeOrHandOutAnything(t *testing.T) {
	slowClaimFallback(t)
	drainTaskEnqueued()
	e := apptest.New(t)
	w := e.RegisterWorker("long-poll-2")
	done := claimLater(e, w, 400)

	// 入库之后事务回滚：这一条不该被领到，也不该叫醒谁
	rolled := errors.New("roll this back")
	err := control.InTx(e.Ctx, e.DB.Pool, func(tx pgx.Tx) error {
		_, replayed, err := e.Svc.Scheduler.SubmitEx(e.Ctx, tx, scheduler.SubmitInput{
			TenantID: apitest.DefaultTenant,
			Payload:  py.NewOD("type", "wish.adapt", "acceptance", py.NewOD("mode", "lenient")),
		})
		if err != nil {
			return err
		}
		if replayed {
			t.Error("第一次提交这个任务，不该算重投")
		}
		if len(control.TaskEnqueued()) != 0 {
			t.Error("事务还没提交就叫醒了")
		}
		return rolled
	})
	if !errors.Is(err, rolled) {
		t.Fatalf("事务没有按预期回滚：%v", err)
	}
	if len(control.TaskEnqueued()) != 0 {
		t.Fatal("事务回滚了还叫醒")
	}
	if n := runCount(e, "tasks"); n != 0 {
		t.Fatalf("回滚之后任务表里还有 %d 行", n)
	}

	select {
	case r := <-done:
		apitest.Want(t, "回滚之后的认领应答", e.OK(r, 200), apitest.JSON(t,
			`{"task": null, "lease": null, "grants": [], "claim_wait_ms": 400}`))
	case <-time.After(3 * time.Second):
		t.Fatal("等满了 400 毫秒认领请求还没结束")
	}
}

func TestPGWaitingClaimLeavesTheWorkerFreeForHeartbeats(t *testing.T) {
	slowClaimFallback(t)
	drainTaskEnqueued()
	e := apptest.New(t)
	w := e.RegisterWorker("long-poll-3")
	done := claimLater(e, w, 500)
	stillWaiting(t, done, "等满了之前")

	// 等待期间不占着工位这一行：同一个工位的心跳照常写得进去
	started := time.Now()
	beat := e.Call(http.MethodPost, "/v1/runners/heartbeat", w.Headers(), py.NewOD("running_tasks", apitest.Num(0), "available", true))
	beatElapsed := time.Since(started)
	e.OK(beat, 200)
	if beatElapsed > 300*time.Millisecond {
		t.Fatalf("心跳被还在等的认领请求挡了 %s", beatElapsed)
	}

	select {
	case r := <-done:
		data := apitest.OD(t, e.OK(r, 200), "认领的应答")
		if apitest.Val(data, "task") != nil {
			t.Fatalf("库里没有任务，却领到了：%s", py.Repr(data))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("等满了 500 毫秒认领请求还没结束")
	}
}
