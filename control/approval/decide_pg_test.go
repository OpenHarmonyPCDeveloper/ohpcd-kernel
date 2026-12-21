package approval

// 真 PG 的库测试：审批——只推进 pending 请求、用请求行里的租约、审计。
// 夹具在 service_pgtest_test.go。
//
// 参数化用例是 t.Run 的子测试，每个子测试各清一次表。错误码、状态码钉字面量；长度上限引用常量。
//
// 被测函数报的错在事务函数里接住并断言，不回滚。

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
)

// ─────────────────────────────────────────────────────────────
// Decide
// ─────────────────────────────────────────────────────────────

// 批准回 running，还是原来那一代租约，工位可以直接接着干活。
func TestDecideApproveResumesTaskAndKeepsTheLease(t *testing.T) {
	d := newDB(t)
	r := pending(d)
	requestID := soleRequestID(d)

	var req *ApprovalRequest
	var st taskStateRow
	var load int64
	var events []taskEvent
	d.tx(func(tx pgx.Tx) {
		req = mustDecide(d, tx, DecideInput{RequestID: requestID, Approver: "alice", Approve: true, Note: "ok"})
		st = taskState(d, tx, r.task)
		load = workerLoad(d, tx, r.worker)
		// 批准后工位用原来的 token 上报进度——租约没断
		d.must(lease.ReportProgress(d.ctx, tx, fencedAt(r.task, r.worker, r.token), map[string]any{"step": 2}, nil))
		events = taskEvents(d, tx, r.task)
		chain, err := audit.VerifyChain(d.ctx, tx, r.task)
		d.must(err)
		if !chain.OK {
			t.Fatalf("审计链应完整（ok = true），得到 ok = false（已核对 %d 条）", chain.Checked)
		}
	})

	if req.Status != "approved" || strOf(req.DecidedBy) != "alice" || strOf(req.DecisionNote) != "ok" ||
		taskStatusOf(req) != "running" {
		t.Fatalf("(status, decided_by, decision_note, task_status) 是 (%s, %s, %s, %s)，应为 (\"approved\", \"alice\", \"ok\", \"running\")",
			req.Status, strOf(req.DecidedBy), strOf(req.DecisionNote), taskStatusOf(req))
	}
	if !isoRe.MatchString(strOf(req.DecidedAt)) || req.RequestID != requestID {
		t.Fatalf("decided_at 符合 ISO8601 = %v、request_id 对得上 = %v，应都为 true",
			isoRe.MatchString(strOf(req.DecidedAt)), req.RequestID == requestID)
	}
	if st.status != "running" {
		t.Fatalf("任务状态是 %q，应为 \"running\"", st.status)
	}
	if st.leaseOwner.String() != r.worker || st.fencing != r.token {
		t.Fatalf("租约主人对得上 = %v、fencing_token 是 %d（应为 %d）", st.leaseOwner.String() == r.worker, st.fencing, r.token)
	}
	if load != 1 {
		t.Fatalf("工位负载是 %d，应为 1", load)
	}
	if got := eventTypeNames(events); !slices.Equal(got, []string{
		"approval.requested", "task.waiting_human", "approval.granted", "task.approved"}) {
		t.Fatalf("事件类型是 %v，应为 [approval.requested task.waiting_human approval.granted task.approved]", got)
	}
	var actors []string
	for _, e := range events[2:] {
		actors = append(actors, e.actor)
	}
	if !slices.Equal(actors, []string{"alice", "alice"}) {
		t.Fatalf("后两条事件的 actor 是 %v，应为 [alice alice]", actors)
	}
	auto, isBool := field(t, events[2].payload, "auto").(bool)
	if !isBool || auto || fieldText(t, events[2].payload, "note") != "ok" {
		t.Fatalf("approval.granted 的 auto 是 %s、note 是 %q，应为 (False, \"ok\")",
			pyShow(field(t, events[2].payload, "auto")), fieldText(t, events[2].payload, "note"))
	}
}

// 拒绝进 dead_letter（终态），租约释放、旧 token 失效。
func TestDecideRejectDeadLettersTheTask(t *testing.T) {
	d := newDB(t)
	r := pending(d)
	requestID := soleRequestID(d)

	var req *ApprovalRequest
	var st taskFullRow
	var load int64
	var events []taskEvent
	d.tx(func(tx pgx.Tx) {
		req = mustDecide(d, tx, DecideInput{RequestID: requestID, Approver: "alice", Approve: false, Note: "target not allowed"})
		st = getTask(d, tx, r.task) // SELECT *：task_state 不带 lease_expires_at
		load = workerLoad(d, tx, r.worker)
		events = taskEvents(d, tx, r.task)
		// 拒绝后旧 token 上报进度 → FencingConflict（写在会话里，会话照常提交）
		err := lease.ReportProgress(d.ctx, tx, fencedAt(r.task, r.worker, r.token), map[string]any{}, nil)
		expectFencing(t, err)
	})

	if req.Status != "rejected" || strOf(req.DecidedBy) != "alice" || strOf(req.DecisionNote) != "target not allowed" ||
		taskStatusOf(req) != "dead_letter" {
		t.Fatalf("(status, decided_by, decision_note, task_status) 是 (%s, %s, %s, %s)，应为 (\"rejected\", \"alice\", \"target not allowed\", \"dead_letter\")",
			req.Status, strOf(req.DecidedBy), strOf(req.DecisionNote), taskStatusOf(req))
	}
	if st.status != "dead_letter" {
		t.Fatalf("任务状态是 %q，应为 \"dead_letter\"", st.status)
	}
	if strOf(st.errText) != "rejected by alice: target not allowed" {
		t.Fatalf("任务的 error 是 %q，应为 \"rejected by alice: target not allowed\"", strOf(st.errText))
	}
	if st.leaseOwner.Valid || st.leaseExpiresAt.Valid {
		t.Fatalf("lease_owner 是 NULL = %v、lease_expires_at 是 NULL = %v，应都为 true：拒绝后租约释放",
			!st.leaseOwner.Valid, !st.leaseExpiresAt.Valid)
	}
	if st.fencing != r.token+1 {
		t.Fatalf("fencing_token 是 %d，应为 %d：拒绝后旧 token 从此失效", st.fencing, r.token+1)
	}
	if load != 0 {
		t.Fatalf("工位负载是 %d，应为 0", load)
	}
	if got := eventTypeNames(events); !slices.Equal(got, []string{
		"approval.requested", "task.waiting_human", "approval.rejected", "task.rejected"}) {
		t.Fatalf("事件类型是 %v，应为 [approval.requested task.waiting_human approval.rejected task.rejected]", got)
	}
}

func TestDecideRejectWithoutNoteHasNoDanglingSeparator(t *testing.T) {
	d := newDB(t)
	r := pending(d)
	requestID := soleRequestID(d)

	var req *ApprovalRequest
	d.tx(func(tx pgx.Tx) {
		req = mustDecide(d, tx, DecideInput{RequestID: requestID, Approver: "bob", Approve: false})
		if st := taskState(d, tx, r.task); strOf(st.errText) != "rejected by bob" {
			t.Fatalf("任务的 error 是 %q，应为 \"rejected by bob\"", strOf(st.errText))
		}
	})
	if req.DecisionNote != nil || req.Status != "rejected" {
		t.Fatalf("decision_note 是 %s、status 是 %s，应为 (None, \"rejected\")", strOf(req.DecisionNote), req.Status)
	}
}

// 对非 pending 请求再决 → 409，状态与审计都不变。
func TestDecideDecidingTwiceConflicts(t *testing.T) {
	d := newDB(t)
	r := pending(d)
	requestID := soleRequestID(d)

	d.tx(func(tx pgx.Tx) {
		mustDecide(d, tx, DecideInput{RequestID: requestID, Approver: "alice", Approve: true})
	})
	var row *storedRequest
	var st taskStateRow
	var types []string
	d.tx(func(tx pgx.Tx) {
		_, err := d.svc.Decide(d.ctx, tx, DecideInput{RequestID: requestID, Approver: "mallory", Approve: false, Note: "x"})
		e := expectCode(t, err, "approval_not_pending", 409)
		if !maps.Equal(e.Details, map[string]any{"request_id": requestID, "status": "approved"}) {
			t.Fatalf("Conflict.details 是 %v，应为 {request_id: 这条请求, status: approved}", e.Details)
		}
		// 会话没被污染：同一事务里照常读
		row = readRequestRow(d, tx, requestID)
		st = taskState(d, tx, r.task)
		types = eventTypes(d, tx, r.task)
	})
	if row.status != "approved" || strOf(row.decidedBy) != "alice" {
		t.Fatalf("请求行 (status, decided_by) 是 (%s, %s)，应为 (\"approved\", \"alice\")", row.status, strOf(row.decidedBy))
	}
	if st.status != "running" {
		t.Fatalf("任务状态是 %q，应为 \"running\"", st.status)
	}
	granted := 0
	for _, typ := range types {
		if typ == "approval.granted" {
			granted++
		}
	}
	if granted != 1 || slices.Contains(types, "approval.rejected") {
		t.Fatalf("事件类型是 %v：approval.granted 应恰好 1 条、不应有 approval.rejected", types)
	}
}

// 自动拒绝过的请求不能再决。申请原文是保密的单元测试夹具（injectedText），失败信息不输出它。
func TestDecideDecidingAnAutoRejectedRequestConflicts(t *testing.T) {
	d := newDB(t)
	r := runningTask(d, 1)
	req := askQuiet(d, r, askOpts{action: "publish", target: "registry/ohpcd", reason: injectedText})
	if req.Status != "auto_rejected" {
		t.Fatalf("req.status 是 %s，应为 \"auto_rejected\"", req.Status)
	}

	d.tx(func(tx pgx.Tx) {
		_, err := d.svc.Decide(d.ctx, tx, DecideInput{RequestID: req.RequestID, Approver: "alice", Approve: true})
		e := expectConflict(t, err)
		if got := e.Details["status"]; got != "auto_rejected" {
			t.Fatalf("Conflict.details[\"status\"] 是 %v，应为 \"auto_rejected\"", got)
		}
		if st := taskState(d, tx, r.task); st.status != "dead_letter" {
			t.Fatalf("任务状态是 %q，应为 \"dead_letter\"", st.status)
		}
	})
}

func TestDecideUnknownRequestIsNotFound(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		_, err := d.svc.Decide(d.ctx, tx, DecideInput{RequestID: d.newID(), Approver: "alice", Approve: true})
		expectNotFound(t, err)
	})
}

// 任务在等待期间换了主人，批准旧请求 → FencingConflict，新主不受影响。
func TestDecideDecideAfterTheLeaseMovedOnIsFencingConflict(t *testing.T) {
	d := newDB(t)
	old := pending(d)
	newOwner := handTaskToNewWorker(d, old)
	requestID := soleRequestID(d)

	d.tx(func(tx pgx.Tx) {
		_, err := d.svc.Decide(d.ctx, tx, DecideInput{RequestID: requestID, Approver: "alice", Approve: true})
		expectFencing(t, err)
	})
	d.tx(func(tx pgx.Tx) {
		st := taskState(d, tx, old.task)
		row := readRequestRow(d, tx, requestID)
		if st.status != "running" || st.leaseOwner.String() != newOwner.worker {
			t.Fatalf("任务状态是 %q、租约主人对得上 = %v，应为 (\"running\", true)", st.status,
				st.leaseOwner.String() == newOwner.worker)
		}
		if row.status != "pending" {
			t.Fatalf("请求行 status 是 %s，应为 \"pending\"：没人改过的请求原样留着", row.status)
		}
		if slices.Contains(eventTypes(d, tx, old.task), "approval.granted") {
			t.Fatalf("任务链上不该有 approval.granted")
		}
	})
}

// 任务被强制取消（预算熔断 / 宽限期兜底）：请求还在队列里（task_status 可见 dead_letter），再决是 409；
// 任务终结时由调用方作废没人审的请求。
func TestDecideDecideAfterTheTaskWasForceCancelledIsFencingConflict(t *testing.T) {
	d := newDB(t)
	r := pending(d)
	var requestID string
	d.tx(func(tx pgx.Tx) {
		requestID = firstRequestID(d, tx)
		_, err := lease.Cancel(d.ctx, tx, r.task, "cancelled_by_user", true)
		d.must(err)
	})
	var item *ApprovalRequest
	d.tx(func(tx pgx.Tx) {
		_, err := d.svc.Decide(d.ctx, tx, DecideInput{RequestID: requestID, Approver: "alice", Approve: true})
		expectFencing(t, err)
		item, err = d.svc.Get(d.ctx, tx, requestID)
		d.must(err)
	})
	if item.Status != "pending" || taskStatusOf(item) != "dead_letter" {
		t.Fatalf("(status, task_status) 是 (%s, %s)，应为 (\"pending\", \"dead_letter\")", item.Status, taskStatusOf(item))
	}
	// 任务终结时由调用方作废没人审的请求
	d.tx(func(tx pgx.Tx) {
		if _, err := d.svc.CancelForTask(d.ctx, tx, r.task); err != nil {
			d.must(err)
		}
		var err error
		item, err = d.svc.Get(d.ctx, tx, requestID)
		d.must(err)
	})
	if item.Status != "cancelled" || strOf(item.DecidedBy) != "system" {
		t.Fatalf("(status, decided_by) 是 (%s, %s)，应为 (\"cancelled\", \"system\")", item.Status, strOf(item.DecidedBy))
	}
}

// 请求取消还在等人工审批的任务：审批请求先留着（工位按取消收尾、上报之后任务才终结），任务终结时没人审的请求作废。
func TestDecideCancelRequestKeepsTheApprovalUntilTheTaskEnds(t *testing.T) {
	d := newDB(t)
	r := pending(d)
	var requestID string
	d.tx(func(tx pgx.Tx) {
		requestID = firstRequestID(d, tx)
		final, err := lease.Cancel(d.ctx, tx, r.task, "cancelled_by_user", false)
		d.must(err)
		if final != lease.CancelRequested {
			t.Fatalf("等人工审批的任务被请求取消应返回 %s，得到 %s", lease.CancelRequested, final)
		}
	})
	var item *ApprovalRequest
	d.tx(func(tx pgx.Tx) {
		var err error
		item, err = d.svc.Get(d.ctx, tx, requestID)
		d.must(err)
	})
	if item.Status != "pending" || taskStatusOf(item) != "waiting_human" {
		t.Fatalf("(status, task_status) 是 (%s, %s)，应为 (\"pending\", \"waiting_human\")：审批请求先留着", item.Status, taskStatusOf(item))
	}
	// 工位上报（等待审批时被取消）：任务按取消终结，请求随之作废
	d.tx(func(tx pgx.Tx) {
		d.must(lease.FinishCancelled(d.ctx, tx, fencedAt(r.task, r.worker, r.token), "cancelled_by_user"))
		if _, err := d.svc.CancelForTask(d.ctx, tx, r.task); err != nil {
			d.must(err)
		}
		var err error
		item, err = d.svc.Get(d.ctx, tx, requestID)
		d.must(err)
	})
	if item.Status != "cancelled" || taskStatusOf(item) != "dead_letter" {
		t.Fatalf("(status, task_status) 是 (%s, %s)，应为 (\"cancelled\", \"dead_letter\")", item.Status, taskStatusOf(item))
	}
}

// 两路并发审批（一批准一拒绝）：恰好一个成功、另一个 Conflict。各并发自己开事务（decideAlone），结果经
// channel 回到测试 goroutine 再分流。
func TestDecideConcurrentDecidesExactlyOneWins(t *testing.T) {
	d, cancel := newDB(t).withTimeout(time.Minute)
	defer cancel()
	r := pending(d)
	requestID := soleRequestID(d)

	type attempt struct {
		kind string // "ok" / "conflict" / "other"（other：既没成功也不是 Conflict）
		req  *ApprovalRequest
		err  error
	}
	results := gather(2, func(i int) attempt {
		req, err := decideAlone(d, DecideInput{RequestID: requestID, Approver: "alice", Approve: i == 0, Note: "n"})
		out := attempt{kind: "other", req: req, err: err}
		switch {
		case err == nil && req != nil:
			out.kind = "ok"
		case isConflict(err):
			out.kind = "conflict"
		}
		return out
	})
	var ok []*ApprovalRequest
	conflicts := 0
	var others []string
	for _, x := range results {
		switch x.kind {
		case "ok":
			ok = append(ok, x.req)
		case "conflict":
			conflicts++
		default:
			others = append(others, faultRepr(x.err))
		}
	}
	if len(ok) != 1 || conflicts != 1 || len(others) != 0 {
		t.Fatalf("2 路并发：成功 %d 个、Conflict %d 个、其余 %d 个（%v），应为 (1, 1, 0)",
			len(ok), conflicts, len(others), others)
	}

	var row *storedRequest
	var st taskStateRow
	var types []string
	d.tx(func(tx pgx.Tx) {
		row = readRequestRow(d, tx, requestID)
		st = taskState(d, tx, r.task)
		types = eventTypes(d, tx, r.task)
	})
	winner := ok[0]
	if row.status != winner.Status || strOf(row.decidedBy) != "alice" {
		t.Fatalf("请求行 (status, decided_by) 是 (%s, %s)，应为 (%s, \"alice\")", row.status, strOf(row.decidedBy), winner.Status)
	}
	wantStatus := "dead_letter"
	if winner.Status == "approved" {
		wantStatus = "running"
	}
	if st.status != wantStatus {
		t.Fatalf("任务状态是 %q，赢家的是 %s，应为 %q", st.status, winner.Status, wantStatus)
	}
	if len(types) != 4 {
		t.Fatalf("任务链上有 %d 条事件，应为 4：只有赢家那一对审计事件入链", len(types))
	}
}

// 非法入参在碰库之前就被拒，同一会话接着读照常，请求与任务原样。
func TestDecideInvalidInputIsRejectedBeforeTouchingTheDatabase(t *testing.T) {
	d := newDB(t)
	for _, c := range []struct {
		name  string
		given func(in *DecideInput)
	}{
		{"request_id 不是 UUID", func(in *DecideInput) { in.RequestID = "nope" }},
		{"approver 全是空白", func(in *DecideInput) { in.Approver = "  " }},
		{"approver 是 None", func(in *DecideInput) { in.Approver = None }},
		{"approve 是数字", func(in *DecideInput) { in.Approve = 1 }},
		{"approve 是字符串", func(in *DecideInput) { in.Approve = "yes" }},
		{"note 超长", func(in *DecideInput) { in.Note = strings.Repeat("x", MaxNoteLen+1) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := d.forCase(t)
			r := pending(e)
			requestID := soleRequestID(e)
			in := DecideInput{RequestID: requestID, Approver: "alice", Approve: true}
			c.given(&in)
			e.tx(func(tx pgx.Tx) {
				_, err := e.svc.Decide(e.ctx, tx, in)
				expectValidation(t, err)
				if row := readRequestRow(e, tx, requestID); row.status != "pending" {
					t.Fatalf("请求行 status 是 %s，应为 \"pending\"", row.status)
				}
			})
			e.tx(func(tx pgx.Tx) {
				if st := taskState(e, tx, r.task); st.status != "waiting_human" {
					t.Fatalf("任务状态是 %q，应为 \"waiting_human\"", st.status)
				}
			})
		})
	}
}
