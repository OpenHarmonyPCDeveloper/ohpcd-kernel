package scheduler

// 周期循环的提交后的通知（连库）：任务所属的租户读的是任务表上的真值，改动在这一轮的事务提交之后才交。
// 不连库的部分（先后、每一条的种类与结论、这一轮失败时不交）在 loops_notify_test.go。
// 没给连接串时整组跳过（pgtest.Open 自己 Skip）。

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// notifyRecorder：记下周期循环交来的任务改动。
type notifyRecorder struct{ changes []domain.TaskChange }

func (r *notifyRecorder) onChange(_ context.Context, change domain.TaskChange) {
	r.changes = append(r.changes, change)
}

// conclusionOf：任务改动里的结论，写成一行字（没有结论是 "-"）。
func conclusionOf(change domain.TaskChange) string {
	if change.Conclusion == nil {
		return "-"
	}
	return *change.Conclusion
}

// 工位失联、租约过期被回收重派的任务：提交以后交上去一条租约过期，带任务在库里的租户，还没有结论；
// 重新排队之后任务没有再变，下一轮不再交。
func TestLoopNotify_PG_ATaskReapedByLeaseExpiryIsHandedOverWithItsTenant(t *testing.T) {
	d := newDB(t)
	var (
		taskID string
		tenant string
	)
	d.tx(func(tx pgx.Tx) {
		tenant = seedTenant(d, tx)
		wid := seedWorker(d, tx, tenant, workerOpts{})
		mustSubmit(d, tx, SubmitInput{TenantID: tenant, Payload: wishPayload()})
		taskID, _ = claimAndStart(d, tx, tenant, wid)
	})
	// PG 的 now() 是事务开始时间：认领与回收分属两个事务，等 TTL 过去，tick 再开它自己的事务
	time.Sleep(1500 * time.Millisecond) // TTL=1s

	var rec notifyRecorder
	loops := newLoops(d)
	loops.OnTaskChange = rec.onChange
	out, err := loops.Tick(d.ctx, true)
	d.must(err)
	if out.Reaped != 1 || out.Requeued != 1 {
		t.Fatalf("这一轮回收 %d 条、重派 %d 条，应为 (1, 1)", out.Reaped, out.Requeued)
	}
	if len(rec.changes) != 1 {
		t.Fatalf("交上去的任务改动有 %d 条，应为 1 条：%+v", len(rec.changes), rec.changes)
	}
	got := rec.changes[0]
	if got.TaskID != taskID || got.TenantID != tenant || got.Kind != domain.ChangeLeaseExpired ||
		got.Actor != "reaper" || conclusionOf(got) != "-" {
		t.Errorf("交上去的是 (%s, %s, %s, %s, %s)，应为 (%s, %s, lease_expired, reaper, -)",
			got.TaskID, got.TenantID, got.Kind, got.Actor, conclusionOf(got), taskID, tenant)
	}
	if got.At.IsZero() {
		t.Error("交上去的任务改动没有带时间")
	}
	if _, err = loops.Tick(d.ctx, false); err != nil {
		t.Fatalf("第二轮：%v", err)
	}
	if len(rec.changes) != 1 {
		t.Errorf("第二轮又交了 %d 条；任务重新排队之后没有再变，不该再交", len(rec.changes)-1)
	}
}

// 验收超时被显式终结的任务：交上去的是任务失败终结，结论是任务的状态；被请求取消过的按取消交。
func TestLoopNotify_PG_ATaskEndedByTheVerifyLimitIsHandedOver(t *testing.T) {
	for _, c := range []struct {
		name       string
		dials      string
		kind       domain.ChangeKind
		conclusion string
		wantStatus string
	}{
		{"超时，没有被请求取消", ", verifying_since = now() - interval '2 hours'",
			domain.ChangeFailed, domain.StatusDeadLetter, "dead_letter"},
		{"超时，且被请求过取消", ", verifying_since = now() - interval '2 hours', cancel_requested_at = now(), cancel_reason = '用户取消'",
			domain.ChangeCancelled, "cancelled", "dead_letter"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := verifyDB(t)
			v := newVerifyingTask(d, nil)
			keepLeased(d, v.taskID, c.dials)
			var rec notifyRecorder
			loops := vLoops(d)
			loops.VerifyTimeoutSeconds = 3600
			loops.OnTaskChange = rec.onChange
			if _, err := loops.Tick(d.ctx, false); err != nil {
				t.Fatalf("tick：%v", err)
			}
			if got := readTask(d, v.taskID); got.status != c.wantStatus {
				t.Fatalf("造数：终结之后任务是 %s，应为 %s", got.status, c.wantStatus)
			}
			if len(rec.changes) != 1 {
				t.Fatalf("交上去的任务改动有 %d 条，应为 1 条：%+v", len(rec.changes), rec.changes)
			}
			got := rec.changes[0]
			if got.TaskID != v.taskID || got.TenantID != v.tenantID || got.Kind != c.kind ||
				got.Actor != "control" || conclusionOf(got) != c.conclusion {
				t.Errorf("交上去的是 (%s, %s, %s, %s, %s)，应为 (%s, %s, %s, control, %s)",
					got.TaskID, got.TenantID, got.Kind, got.Actor, conclusionOf(got), v.taskID, v.tenantID, c.kind, c.conclusion)
			}
		})
	}
}
