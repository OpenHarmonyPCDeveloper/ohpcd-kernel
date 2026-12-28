package scheduler

// 提交任务时写标题与最低协议次版本（SubmitInput 的 Title / MinProtocolMinor）：给了哪项写哪项，没给的留在表上的缺省；
// 次版本只能是 10 或 11；同一幂等键的重放带回第一次的任务、不再写这两列（换了标题与次版本再提交也一样）。夹具在
// scheduler_pgtest_test.go。

import (
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// taskProfile：tasks 表上这几条用例关心的两列。
type taskProfile struct {
	title *string // 可空：没给标题就是空
	minor int     // min_protocol_minor；表上的缺省是 10（协议 1.0）
}

// readProfile：不经被测的 scheduler，直接读 title 与 min_protocol_minor 两列。
func readProfile(d *testDB, tx pgx.Tx, taskID string) taskProfile {
	d.t.Helper()
	var p taskProfile
	d.must(tx.QueryRow(d.ctx, "SELECT title, min_protocol_minor FROM tasks WHERE task_id = $1",
		mustUUID(d.t, taskID)).Scan(&p.title, &p.minor))
	return p
}

// tasksOfTenant：这个租户下有几条任务（「没有建出任务」的取证）。
func tasksOfTenant(d *testDB, tx pgx.Tx, tenantID string) int64 {
	d.t.Helper()
	var n int64
	d.must(tx.QueryRow(d.ctx, "SELECT count(*) FROM tasks WHERE tenant_id = $1", mustUUID(d.t, tenantID)).Scan(&n))
	return n
}

// titleShow：可空标题的写法（失败信息里用）——空按 Python 的样子写 None。
func titleShow(s *string) string {
	if s == nil {
		return "None"
	}
	return *s
}

// expectProfile：两列应与 want 相同。
func expectProfile(t *testing.T, what string, got, want taskProfile) {
	t.Helper()
	sameTitle := (got.title == nil && want.title == nil) || (got.title != nil && want.title != nil && *got.title == *want.title)
	if !sameTitle || got.minor != want.minor {
		t.Fatalf("%s：title 是 %s、min_protocol_minor 是 %d，应为 %s、%d",
			what, titleShow(got.title), got.minor, titleShow(want.title), want.minor)
	}
}

// 两项给了哪项写哪项；没给的留在表上的缺省——标题是空、min_protocol_minor 是 10。
func TestSubmit_WritesTitleAndMinProtocolMinorWhenGiven(t *testing.T) {
	base := newDB(t)
	title := py.Strp("适配 numpy")
	cases := []struct {
		name  string
		title *string
		minor int
		want  taskProfile
	}{
		{"两项都给", title, 11, taskProfile{title: title, minor: 11}},
		{"只给标题", title, 0, taskProfile{title: title, minor: 10}},
		{"只给次版本", nil, 11, taskProfile{minor: 11}},
		{"两项都不给", nil, 0, taskProfile{minor: 10}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := base.forCase(t)
			d.tx(func(tx pgx.Tx) {
				tid := seedTenant(d, tx)
				taskID, replayed, err := d.svc.SubmitEx(d.ctx, tx, SubmitInput{
					TenantID: tid, Payload: wishPayload(), Title: c.title, MinProtocolMinor: c.minor,
				})
				d.must(err)
				if replayed {
					t.Fatal("新建的任务不该是重放，replayed 却是 true")
				}
				expectProfile(t, "提交之后", readProfile(d, tx, taskID), c.want)
			})
		})
	}
}

// 次版本只能是 10（协议 1.0）或 11（协议 1.1）：别的值在发 SQL 之前就被拒（422），这个租户下也没有建出任务。
func TestSubmit_RejectsAMinProtocolMinorThatIsNot10Or11(t *testing.T) {
	base := newDB(t)
	for _, minor := range []int{9, 12} {
		t.Run(fmt.Sprintf("次版本 %d", minor), func(t *testing.T) {
			d := base.forCase(t)
			d.tx(func(tx pgx.Tx) {
				tid := seedTenant(d, tx)
				_, _, err := d.svc.SubmitEx(d.ctx, tx, SubmitInput{TenantID: tid, Payload: wishPayload(), MinProtocolMinor: minor})
				expectValidationMatch(t, err, "min_protocol_minor 只能是 10（协议 1.0）或 11（协议 1.1）")
				if n := tasksOfTenant(d, tx, tid); n != 0 {
					t.Fatalf("被拒的提交不该建出任务，这个租户下却有 %d 条", n)
				}
			})
		})
	}
}

// 同一租户、同一幂等键提交三次：第二次是同样的输入，第三次换了标题与次版本——两次重放都带回第一次的任务号、replayed
// 是 true，两列仍是第一次提交时的值。第三次换值是为了分出「重放不再写两列」和「又写了一遍相同的值」。
func TestSubmit_IdempotentReplayKeepsTheProfile(t *testing.T) {
	d := newDB(t)
	var tid string
	want := taskProfile{title: py.Strp("第一次"), minor: 11}
	d.tx(func(tx pgx.Tx) {
		tid = seedTenant(d, tx)
	})
	// 同一租户、同一幂等键；标题与次版本每次由调用方给
	submit := func(tx pgx.Tx, title *string, minor int) (string, bool) {
		taskID, replayed, err := d.svc.SubmitEx(d.ctx, tx, SubmitInput{
			TenantID: tid, Payload: wishPayload(), IdempotencyKey: py.Strp("run-1/job-1"),
			Title: title, MinProtocolMinor: minor,
		})
		d.must(err)
		return taskID, replayed
	}
	var first string
	d.tx(func(tx pgx.Tx) {
		var replayed bool
		first, replayed = submit(tx, want.title, want.minor)
		if replayed {
			t.Fatal("第一次提交不该是重放，replayed 却是 true")
		}
		expectProfile(t, "第一次提交之后", readProfile(d, tx, first), want)
	})
	// 后两次提交各在第一个事务提交之后另开一个事务
	d.tx(func(tx pgx.Tx) {
		second, replayed := submit(tx, want.title, want.minor)
		if second != first {
			t.Fatalf("同样的输入再提交一次，带回的任务号是 %s，应为第一次的 %s", second, first)
		}
		if !replayed {
			t.Fatal("同一幂等键的第二次提交应是重放，replayed 却是 false")
		}
		expectProfile(t, "同样的输入重放之后", readProfile(d, tx, second), want)
	})
	// 换了标题与次版本再提交：仍是重放，两列不被改写
	d.tx(func(tx pgx.Tx) {
		third, replayed := submit(tx, py.Strp("第二次"), 10)
		if third != first {
			t.Fatalf("换了标题与次版本再提交，带回的任务号是 %s，应为第一次的 %s", third, first)
		}
		if !replayed {
			t.Fatal("换了标题与次版本的提交仍是同一幂等键的重放，replayed 却是 false")
		}
		expectProfile(t, "换了标题与次版本重放之后", readProfile(d, tx, third), want)
	})
}
