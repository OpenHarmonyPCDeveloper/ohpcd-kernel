package approval

// 真 PG 的库测试：查询——形状 / 分页 / 过滤 / task_status。
// 夹具在 service_pgtest_test.go。
//
// list_pending / list_all / get 返回的是 *ApprovalRequest。取 request_id / status /
// task_status 直接读字段，比键集与序列化时对着 Dict()。

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// statusesOf：各条请求的状态，按原来的次序。
func statusesOf(items []*ApprovalRequest) []string {
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = item.Status
	}
	return out
}

// ─────────────────────────────────────────────────────────────
// Listing
// ─────────────────────────────────────────────────────────────

func TestListingEmptyQueue(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		items, total, err := d.svc.ListPending(d.ctx, tx, PageInput{})
		d.must(err)
		if len(items) != 0 || total != 0 {
			t.Fatalf("空库的 list_pending 是 (%d 项, %d)，应为 (0, 0)", len(items), total)
		}
		items, total, err = d.svc.ListAll(d.ctx, tx, PageInput{})
		d.must(err)
		if len(items) != 0 || total != 0 {
			t.Fatalf("空库的 list_all 是 (%d 项, %d)，应为 (0, 0)", len(items), total)
		}
	})
}

// list_pending 的 task_status 正确；先进先出；决定后即时反映。
func TestListingPendingQueueIsFifoAndTracksTaskStatus(t *testing.T) {
	d := newDB(t)
	runs := runningTasks(d, 3)
	var reqs []*ApprovalRequest
	for i, run := range runs {
		reqs = append(reqs, ask(d, run, askOpts{action: fmt.Sprintf("act%d", i)}))
	}
	wantIDs := requestIDs(reqs)

	d.tx(func(tx pgx.Tx) {
		items, total, err := d.svc.ListPending(d.ctx, tx, PageInput{})
		d.must(err)
		if total != 3 {
			t.Fatalf("待审批 total 是 %d，应为 3", total)
		}
		if got := requestIDs(items); !slices.Equal(got, wantIDs) {
			t.Fatalf("待审批的 request_id 顺序对得上 = %v，应为先进先出", slices.Equal(got, wantIDs))
		}
		if got := taskStatuses(items); !slices.Equal(got, []string{"waiting_human", "waiting_human", "waiting_human"}) {
			t.Fatalf("task_status 列表是 %v，应为三个 waiting_human", got)
		}

		mustDecide(d, tx, DecideInput{RequestID: reqs[1].RequestID, Approver: "alice", Approve: true})
	})
	d.tx(func(tx pgx.Tx) {
		items, total, err := d.svc.ListPending(d.ctx, tx, PageInput{})
		d.must(err)
		if total != 2 || !slices.Equal(requestIDs(items), []string{reqs[0].RequestID, reqs[2].RequestID}) {
			t.Fatalf("批准一条之后待审批 total 是 %d、共 %d 项，应为 (2, 另外两条)", total, len(items))
		}
		item, err := d.svc.Get(d.ctx, tx, reqs[1].RequestID)
		d.must(err)
		if taskStatusOf(item) != "running" {
			t.Fatalf("被批准那条的 task_status 是 %s，应为 \"running\"", taskStatusOf(item))
		}

		mustDecide(d, tx, DecideInput{RequestID: reqs[0].RequestID, Approver: "alice", Approve: false, Note: "no"})
	})

	var everything, approved, pendings []*ApprovalRequest
	var n, nApproved, nPending int64
	d.tx(func(tx pgx.Tx) {
		items, total, err := d.svc.ListPending(d.ctx, tx, PageInput{})
		d.must(err)
		if total != 1 || !slices.Equal(requestIDs(items), []string{reqs[2].RequestID}) {
			t.Fatalf("再拒绝一条之后待审批 total 是 %d、共 %d 项，应为 (1, 最后一条)", total, len(items))
		}
		item, err := d.svc.Get(d.ctx, tx, reqs[0].RequestID)
		d.must(err)
		if taskStatusOf(item) != "dead_letter" {
			t.Fatalf("被拒绝那条的 task_status 是 %s，应为 \"dead_letter\"", taskStatusOf(item))
		}

		everything, n, err = d.svc.ListAll(d.ctx, tx, PageInput{})
		d.must(err)
		approved, nApproved, err = d.svc.ListAll(d.ctx, tx, PageInput{Status: "approved"})
		d.must(err)
		pendings, nPending, err = d.svc.ListAll(d.ctx, tx, PageInput{Status: "pending"})
		d.must(err)
	})
	if n != 3 || !slices.Equal(statusesOf(everything), []string{"rejected", "approved", "pending"}) {
		t.Fatalf("list_all 共 %d 条、status 顺序是 %v，应为 (3, [rejected approved pending])", n, statusesOf(everything))
	}
	if nApproved != 1 || len(approved) != 1 || approved[0].RequestID != reqs[1].RequestID {
		t.Fatalf("approved 共 %d 条、是否就是被批准那条 = %v，应为 (1, true)", nApproved,
			len(approved) == 1 && approved[0].RequestID == reqs[1].RequestID)
	}
	if nPending != 1 || !slices.Equal(requestIDs(pendings), []string{reqs[2].RequestID}) {
		t.Fatalf("pending 共 %d 条、是否只剩最后一条 = %v，应为 (1, true)", nPending,
			slices.Equal(requestIDs(pendings), []string{reqs[2].RequestID}))
	}
}

func TestListingPagination(t *testing.T) {
	d := newDB(t)
	runs := runningTasks(d, 3)
	var reqs []*ApprovalRequest
	for i, run := range runs {
		reqs = append(reqs, ask(d, run, askOpts{action: fmt.Sprintf("act%d", i)}))
	}
	pendingPage := func(tx pgx.Tx, in PageInput) ([]*ApprovalRequest, int64) {
		items, total, err := d.svc.ListPending(d.ctx, tx, in)
		d.must(err)
		return items, total
	}

	var first, rest, beyond, zero []*ApprovalRequest
	var total int64
	d.tx(func(tx pgx.Tx) {
		first, total = pendingPage(tx, PageInput{Limit: int64(2)})
		rest, _ = pendingPage(tx, PageInput{Limit: int64(2), Offset: int64(2)})
		beyond, _ = pendingPage(tx, PageInput{Limit: int64(5), Offset: int64(9)})
		zero, _ = pendingPage(tx, PageInput{Limit: int64(0)})
	})
	if total != 3 || len(first) != 2 || len(rest) != 1 {
		t.Fatalf("(total, 第一页项数, 第二页项数) 是 (%d, %d, %d)，应为 (3, 2, 1)", total, len(first), len(rest))
	}
	var joined []*ApprovalRequest // 两页接在一起
	joined = append(joined, first...)
	joined = append(joined, rest...)
	if !slices.Equal(requestIDs(joined), requestIDs(reqs)) {
		t.Fatalf("两页拼起来是否就是全部三条 = %v，应为 true", slices.Equal(requestIDs(joined), requestIDs(reqs)))
	}
	if len(beyond) != 0 || len(zero) != 0 {
		t.Fatalf("越过末尾的一页有 %d 项、limit=0 的一页有 %d 项，应都是 0 项", len(beyond), len(zero))
	}
}

// 请求表没有租户列：按租户过滤要经任务这一层。
func TestListingTenantFilterGoesThroughTheTask(t *testing.T) {
	d := newDB(t)
	a := runningTask(d, 1)
	b := runningTask(d, 1)
	qa := ask(d, a, askOpts{})
	qb := ask(d, b, askOpts{})

	var onlyA, everything, byStatus []*ApprovalRequest
	var totalA, total int64
	d.tx(func(tx pgx.Tx) {
		var err error
		onlyA, totalA, err = d.svc.ListPending(d.ctx, tx, PageInput{TenantID: a.tenant})
		d.must(err)
		everything, total, err = d.svc.ListPending(d.ctx, tx, PageInput{})
		d.must(err)
		byStatus, _, err = d.svc.ListAll(d.ctx, tx, PageInput{Status: "pending", TenantID: b.tenant})
		d.must(err)
		_, _, err = d.svc.ListPending(d.ctx, tx, PageInput{TenantID: "not-a-uuid"})
		expectValidation(t, err)
	})
	if totalA != 1 || len(onlyA) != 1 || onlyA[0].RequestID != qa.RequestID {
		t.Fatalf("按租户过滤：total 是 %d、共 %d 项、是否只有 qa = %v，应为 (1, 1, true)", totalA, len(onlyA),
			len(onlyA) == 1 && onlyA[0].RequestID == qa.RequestID)
	}
	if total != 2 {
		t.Fatalf("不过滤的 total 是 %d、共 %d 项，应为 2", total, len(everything))
	}
	if !slices.Equal(requestIDs(byStatus), []string{qb.RequestID}) {
		t.Fatalf("list_all(status=pending, tenant_id=b.tenant) 是否只有 qb = %v，应为 true",
			slices.Equal(requestIDs(byStatus), []string{qb.RequestID}))
	}
}

// get 的返回值、list_pending 的条目、Dict() 三份形状相同：键与顺序同 specKeys，时间戳能过 ISO 正则，
// API 层拿去就能序列化。
func TestListingItemShapeMatchesSpecSection7(t *testing.T) {
	d := newDB(t)
	r := runningTask(d, 1)
	req := ask(d, r, askOpts{action: "publish", target: "registry/ohpcd", reason: "发布适配包"})
	var item *ApprovalRequest
	var items []*ApprovalRequest
	d.tx(func(tx pgx.Tx) {
		var err error
		item, err = d.svc.Get(d.ctx, tx, req.RequestID)
		d.must(err)
		items, _, err = d.svc.ListPending(d.ctx, tx, PageInput{})
		d.must(err)
	})
	if len(items) != 1 {
		t.Fatalf("待审批有 %d 项，应只有 1 项", len(items))
	}

	shapes := []struct {
		name  string
		shape *py.OD
	}{
		{"item", item.Dict()},
		{"items[0]", items[0].Dict()},
		{"to_dict(req)", req.Dict()},
	}
	for _, s := range shapes {
		if !slices.Equal(s.shape.Keys, specKeys) {
			t.Fatalf("%s 的键与顺序是 %v，应为规格 §7 的 %v", s.name, s.shape.Keys, specKeys)
		}
		requestedAt := fieldText(t, s.shape, "requested_at")
		if !isoRe.MatchString(requestedAt) || !strings.HasSuffix(requestedAt, "Z") {
			t.Fatalf("%s 的 requested_at 是 %q：符合 ISO 正则 = %v、以 Z 结尾 = %v，应都为 true", s.name, requestedAt,
				isoRe.MatchString(requestedAt), strings.HasSuffix(requestedAt, "Z"))
		}
		if text, err := py.Dumps(s.shape); err != nil || text == "" {
			t.Fatalf("%s 写不成 JSON（%v）：API 层拿去就能序列化", s.name, err)
		}
	}

	itemDict := item.Dict()
	if fieldText(t, itemDict, "risk") != "destructive" || fieldText(t, itemDict, "status") != "pending" ||
		fieldText(t, itemDict, "task_status") != "waiting_human" {
		t.Fatalf("(risk, status, task_status) 是 (%s, %s, %s)，应为 (\"destructive\", \"pending\", \"waiting_human\")",
			fieldText(t, itemDict, "risk"), fieldText(t, itemDict, "status"), fieldText(t, itemDict, "task_status"))
	}
	_, isInt := field(t, itemDict, "fencing_token").(int64)
	_, isList := field(t, itemDict, "injection_signals").([]any)
	if !isInt || !isList {
		t.Fatalf("fencing_token 是整数 = %v、injection_signals 是数组 = %v，应都为 true", isInt, isList)
	}
}

func TestListingUnknownStatusAndBadIds(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		_, _, err := d.svc.ListAll(d.ctx, tx, PageInput{Status: "decided"})
		expectValidation(t, err)
		_, err = d.svc.Get(d.ctx, tx, "nope")
		expectValidation(t, err)
		_, err = d.svc.Get(d.ctx, tx, d.newID())
		expectNotFound(t, err)
	})
}
