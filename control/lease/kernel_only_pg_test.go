package lease

// 只有内核的库——只应用了内核的迁移、没有装任何功能包——上，内核自己的流程照常走得通：提交任务、工位认领、
// 推进到运行、续租、上报进度、报告结果、完成，以及取消排队中的任务。内核的代码只读写内核自己的表，
// 这是服务端拆分后「内核只用自己的表」的底线；哪一处内核的语句碰了功能包的表或列，这里第一个红。

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
)

func TestKernelFlowsOnAKernelOnlyDatabase(t *testing.T) {
	base := pgtest.Open(t)
	schema := pgtest.NewSchema(t, base, "kernel_only_")
	ctx := context.Background()
	applied, err := control.Migrate(ctx, schema.Pool)
	if err != nil {
		t.Fatalf("只应用内核的迁移失败：%v", err)
	}
	if len(applied) == 0 {
		t.Fatal("空的库上应当应用内核的迁移")
	}
	// 库里只有内核的东西：没有功能包的迁移，没有 AI、CI 的表，task_status 里没有 AI 登记的三个状态
	for what, sql := range map[string]string{
		"功能包的迁移":   "SELECT count(*)::text FROM schema_migrations WHERE version >= 1000",
		"AI 的扩展表":  "SELECT (to_regclass('ai_task_ext') IS NOT NULL)::int::text",
		"AI 的团队表":  "SELECT (to_regclass('teams') IS NOT NULL)::int::text",
		"CI 的构建表":  "SELECT (to_regclass('runs') IS NOT NULL)::int::text",
		"AI 的任务状态": "SELECT count(*)::text FROM pg_enum WHERE enumtypid = 'task_status'::regtype AND enumlabel IN ('waiting_children', 'waiting_answer', 'ready_to_resume')",
	} {
		if got := schema.One(sql); got != "0" {
			t.Fatalf("只有内核的库上不该有%s", what)
		}
	}

	d := &testDB{t: t, ctx: ctx, pool: schema.Pool}
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		task := seedTask(d, tx, tid, taskOpts{payload: `{"title": "build", "steps": [1, 2, 3]}`})
		got := mustClaim(d, tx, tid, wid)
		expectClaimed(t, got, task)
		token := got.FencingToken
		f := fencedAt(task, wid, token)
		d.must(MarkRunning(ctx, tx, f))
		if _, err := Renew(ctx, tx, f); err != nil {
			t.Fatalf("续租失败：%v", err)
		}
		checkpoint := "cp/1"
		d.must(ReportProgress(ctx, tx, f, map[string]any{"step": 2}, &checkpoint))
		d.must(MarkVerifying(ctx, tx, f, "r/1"))
		d.must(Complete(ctx, tx, f))
		if st := readTaskState(d, tx, task); st.status != "completed" {
			t.Fatalf("任务状态 %q，应为 \"completed\"", st.status)
		}

		queued := seedTask(d, tx, tid, taskOpts{})
		status, err := Cancel(ctx, tx, queued, "by_user", false)
		d.must(err)
		if status != "dead_letter" {
			t.Fatalf("取消结果是 %q，应为 \"dead_letter\"", status)
		}
		expectNoTask(t, mustClaim(d, tx, tid, wid))
		if have := rowInt(t, getWorker(d, tx, wid), "running_tasks"); have != 0 {
			t.Fatalf("工位 running_tasks = %d，应为 0", have)
		}
	})
}
