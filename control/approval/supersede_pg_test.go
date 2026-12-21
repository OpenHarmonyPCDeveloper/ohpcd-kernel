package approval

// 真 PG 的库测试：旧 pending 作废——P2。另带文件末尾那条异常类层级的检查。
// 移植自原实现的 TestSupersede 与独立函数
// test_error_hierarchy_is_control_errors。夹具在 service_pgtest_test.go。
//
// 函数名是「类名 + 方法名」的驼峰连写。断言的条数与 Python 一一对应，不多不少。Python 引用模块常量的地方
// （approval.SUPERSEDED_NOTE）这里同样引用常量。

import (
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
)

// ─────────────────────────────────────────────────────────────
// Python：TestSupersede
// ─────────────────────────────────────────────────────────────

// Python：TestSupersede::test_orphaned_pending_is_cancelled_when_the_task_asks_again
// 任务在等待期间换了主人、新主再申请：旧请求作废，队列里只剩新的那一条。
func TestSupersedeOrphanedPendingIsCancelledWhenTheTaskAsksAgain(t *testing.T) {
	d := newDB(t)
	old := pending(d)
	newOwner := handTaskToNewWorker(d, old)
	fresh := ask(d, newOwner, askOpts{action: "publish", target: "registry/ohpcd"})

	var rows []*storedRequest
	var items []*ApprovalRequest
	var total int64
	var stale *ApprovalRequest
	var requested []taskEvent
	d.tx(func(tx pgx.Tx) {
		rows = allRequests(d, tx)
		var err error
		items, total, err = d.svc.ListPending(d.ctx, tx, PageInput{})
		d.must(err)
		if len(rows) == 0 {
			t.Fatalf("approval_requests 有 %d 行，取不了第一条", len(rows))
		}
		stale, err = d.svc.Get(d.ctx, tx, rows[0].requestID)
		d.must(err)
		for _, e := range taskEvents(d, tx, old.task) {
			if e.eventType == "approval.requested" {
				requested = append(requested, e)
			}
		}
	})

	if len(rows) != 2 {
		t.Fatalf("approval_requests 有 %d 行，应为 2", len(rows))
	}
	if stale.Status != "cancelled" || strOf(stale.DecidedBy) != "system" {
		t.Fatalf("旧请求的 (status, decided_by) 是 (%s, %s)，应为 (\"cancelled\", \"system\")", stale.Status, strOf(stale.DecidedBy))
	}
	if strOf(stale.DecisionNote) != SupersededNote {
		t.Fatalf("旧请求的 decision_note 是否等于 SUPERSEDED_NOTE = %v，应为 true", strOf(stale.DecisionNote) == SupersededNote)
	}
	if total != 1 || len(items) != 1 || items[0].RequestID != fresh.RequestID {
		t.Fatalf("待审批 total 是 %d、共 %d 项、是否只有新申请 = %v，应为 (1, 1, true)", total, len(items),
			len(items) == 1 && items[0].RequestID == fresh.RequestID)
	}
	if len(requested) != 2 || !pyEqual(field(t, requested[1].payload, "superseded"), []any{stale.RequestID}) {
		t.Fatalf("approval.requested 有 %d 条，应为 2；第二条的 superseded 是否就是 [旧请求的 request_id] = %v",
			len(requested), len(requested) == 2 && pyEqual(field(t, requested[1].payload, "superseded"), []any{stale.RequestID}))
	}
}

// Python：TestSupersede::test_nothing_is_superseded_on_the_first_request
func TestSupersedeNothingIsSupersededOnTheFirstRequest(t *testing.T) {
	d := newDB(t)
	r := runningTask(d, 1)
	req := ask(d, r, askOpts{})
	var rows []*storedRequest
	d.tx(func(tx pgx.Tx) { rows = allRequests(d, tx) })

	if len(rows) != 1 || rows[0].status != "pending" {
		t.Fatalf("approval_requests 有 %d 行、第一行 status 是 %s，应为 (1, \"pending\")", len(rows), statusOf(rows))
	}
	if req.Status != "pending" {
		t.Fatalf("req.status 是 %s，应为 \"pending\"", req.Status)
	}
}

// ─────────────────────────────────────────────────────────────
// Python：文件末尾的独立函数
// ─────────────────────────────────────────────────────────────

// Python：test_error_hierarchy_is_control_errors（文件末尾的独立函数；Python 那边带着 engine 夹具，但不碰库）
// API 层的映射依赖这些类型：Conflict / NotFound / Validation 都是 ControlError。
func TestErrorHierarchyIsControlErrors(t *testing.T) {
	// for cls in (Conflict, NotFound, Validation): assert issubclass(cls, ControlError)
	// —— 由类型系统保证：Go 的这三个构造函数的返回类型就是 *domain.Error，不可能是别的；这里只确认每个构造出来
	// 的错都能按领域错误取回。
	for name, err := range map[string]error{
		"Conflict":   domain.Conflict("x"),
		"NotFound":   domain.NotFound("x"),
		"Validation": domain.Validation("x"),
	} {
		if _, ok := domain.AsError(err); !ok {
			t.Fatalf("%s 构造出来的错应当是领域错误", name)
		}
	}
	conflict, notFound := domain.Conflict("x"), domain.NotFound("x")
	if conflict.Status != 409 || notFound.Status != 404 {
		t.Fatalf("Conflict 的状态码是 %d、NotFound 的状态码是 %d，应为 (409, 404)", conflict.Status, notFound.Status)
	}
	// assert not issubclass(lease.FencingConflict, ControlError), "由 API 层单独映射成 409"
	// 近似：Python 断言的是类层级上的「不是子类」；Go 没有类层级——租约类错误同样是 *domain.Error（409
	// fencing_conflict），与业务错误共用一套类型、靠错误码区分，对外的状态码与错误码不变。这里断言的是它能被
	// 单独认出来：lease.IsLeaseError 认它、不认普通的 Conflict，身份是 (fencing_conflict, 409)。
	fencing := lease.FencingConflict("x")
	if !lease.IsLeaseError(fencing) || fencing.Code != pyErrFencingConflict || fencing.Status != 409 {
		t.Fatalf("FencingConflict：是租约类错误 = %v、(code, status) 是 (%s, %d)，应为 (true, fencing_conflict, 409)",
			lease.IsLeaseError(fencing), fencing.Code, fencing.Status)
	}
	if lease.IsLeaseError(conflict) {
		t.Fatalf("普通的 Conflict 不该被当成租约类错误")
	}
}
