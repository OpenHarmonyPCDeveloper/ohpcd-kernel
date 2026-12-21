package approval

// 真 PG 的库测试：申请——一律人工审批 / 未决前零副作用 / 审计。
// 夹具在 service_pgtest_test.go。
//
// 参数化的用例是 t.Run 的子测试，每个子测试各清一次表。
// 错误码、状态码钉字面量；长度上限引用常量。
//
// askAlone 在自己的事务里调 ask：control.InTx 出错即回滚、错误原样带回。

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
)

// 破坏性动作 100% 进 waiting_human；未决前任务不在 running、租约不动。
func TestRequestDestructiveActionParksTaskAndQueuesRequest(t *testing.T) {
	d := newDB(t)
	r := runningTask(d, 1)
	req := ask(d, r, askOpts{action: "delete", target: "build/out/"})

	if req.Status != "pending" || req.Risk != "destructive" {
		t.Fatalf("(status, risk) 是 (%s, %s)，应为 (\"pending\", \"destructive\")", req.Status, req.Risk)
	}
	if taskStatusOf(req) != "waiting_human" {
		t.Fatalf("req.task_status 是 %s，应为 \"waiting_human\"", taskStatusOf(req))
	}
	if len(req.InjectionSignals) != 0 {
		t.Fatalf("req.injection_signals 有 %d 项，应为空", len(req.InjectionSignals))
	}
	if req.TaskID != r.task || req.WorkerID != r.worker || req.FencingToken != r.token ||
		req.Action != "delete" || strOf(req.Target) != "build/out/" {
		t.Fatalf("(task_id 对得上, worker_id 对得上, fencing_token, action, target 对得上) 是 (%v, %v, %d, %q, %v)，"+
			"应为 (true, true, %d, \"delete\", true)",
			req.TaskID == r.task, req.WorkerID == r.worker, req.FencingToken, req.Action,
			strOf(req.Target) == "build/out/", r.token)
	}
	if strOf(req.Reason) != "清理过期构建产物 build/out/" {
		t.Fatalf("req.reason 是 %q，应为申请时给的理由", strOf(req.Reason))
	}
	if !isoRe.MatchString(req.RequestedAt) {
		t.Fatalf("req.requested_at 是 %q，不符合 ISO8601 UTC 的写法", req.RequestedAt)
	}
	if req.DecidedAt != nil || req.DecidedBy != nil || req.DecisionNote != nil {
		t.Fatalf("(decided_at, decided_by, decision_note) 是 (%s, %s, %s)，应为 (None, None, None)",
			strOf(req.DecidedAt), strOf(req.DecidedBy), strOf(req.DecisionNote))
	}

	d.tx(func(tx pgx.Tx) {
		st := taskState(d, tx, r.task)
		if st.status != "waiting_human" {
			t.Fatalf("任务状态是 %q，应为 \"waiting_human\"", st.status)
		}
		if st.leaseOwner.String() != r.worker || st.fencing != r.token {
			t.Fatalf("租约主人对得上 = %v，fencing_token 是 %d（应为 %d）：未决期间租约不动",
				st.leaseOwner.String() == r.worker, st.fencing, r.token)
		}
		if st.errText != nil {
			t.Fatalf("任务的 error 是 %q，应为 None", *st.errText)
		}
		if load := workerLoad(d, tx, r.worker); load != 1 {
			t.Fatalf("工位负载是 %d，应为 1：未决期间任务仍占着工位的名额", load)
		}
		row := readRequestRow(d, tx, req.RequestID)
		if row.status != "pending" || row.risk != "destructive" || !pyEqual(row.signals, []any{}) {
			t.Fatalf("(status, risk, injection_signals) 是 (%s, %s, %s)，应为 (\"pending\", \"destructive\", [])",
				row.status, row.risk, pyShow(row.signals))
		}
		if row.decidedAt.Valid || row.decidedBy != nil || row.decisionNote != nil {
			t.Fatalf("请求行的 (decided_at, decided_by, decision_note) 是 (%v, %s, %s)，应为 (None, None, None)",
				row.decidedAt.Valid, strOf(row.decidedBy), strOf(row.decisionNote))
		}
		events := taskEvents(d, tx, r.task)
		if got := eventTypeNames(events); !slices.Equal(got, []string{"approval.requested", "task.waiting_human"}) {
			t.Fatalf("事件类型是 %v，应为 [approval.requested task.waiting_human]", got)
		}
		if actors := actorsOf(events); len(actors) != 1 || !actors[r.worker] {
			t.Fatalf("%d 条事件里出现了 %d 个不同的 actor，应只有申请的工位自己", len(events), len(actors))
		}
		if fieldText(t, events[0].payload, "request_id") != req.RequestID {
			t.Fatalf("approval.requested 的 request_id 是 %s，应是本次申请", fieldText(t, events[0].payload, "request_id"))
		}
		if fieldText(t, events[0].payload, "risk") != "destructive" ||
			!pyEqual(field(t, events[0].payload, "superseded"), []any{}) {
			t.Fatalf("approval.requested 的 risk 是 %s、superseded 是 %s，应为 (\"destructive\", [])",
				fieldText(t, events[0].payload, "risk"), pyShow(field(t, events[0].payload, "superseded")))
		}
		chain, err := audit.VerifyChain(d.ctx, tx, r.task)
		d.must(err)
		if chain.Checked != 2 {
			t.Fatalf("审计链校验通过 %d 条，应为 2", chain.Checked)
		}
	})
}

// 破坏性、未登记、换个写法的——一律 waiting_human + pending，没有自动放行。参数是本包登记表里的全部破坏性动作
// 按名字排序（各按 destructive 定级），再加三个手写的：run_tests / read_file（未登记，unknown）与
// Install-Package（换个写法，归一化后仍是破坏性动作）。
func TestRequestEveryActionNeedsHumanApproval(t *testing.T) {
	d := newDB(t)
	type one struct {
		action string
		level  string
	}
	cases := []one{}
	for _, action := range slices.Sorted(maps.Keys(destructiveActions)) {
		cases = append(cases, one{action: action, level: "destructive"})
	}
	cases = append(cases, one{"run_tests", "unknown"}, one{"read_file", "unknown"},
		one{"Install-Package", "destructive"})
	for _, c := range cases {
		t.Run(c.action, func(t *testing.T) {
			e := d.forCase(t)
			r := runningTask(e, 1)
			req := ask(e, r, askOpts{action: c.action})
			if req.Status != "pending" || req.Risk != c.level {
				t.Fatalf("action %q 的 (status, risk) 是 (%s, %s)，应为 (\"pending\", %q)",
					c.action, req.Status, req.Risk, c.level)
			}
			e.tx(func(tx pgx.Tx) {
				if st := taskState(e, tx, r.task); st.status != "waiting_human" {
					t.Fatalf("action %q 之后任务状态是 %q，应为 \"waiting_human\"", c.action, st.status)
				}
			})
		})
	}
}

// 正常的理由不触发注入拦截：照常排队，等人工审批。最后一组是 None（不给理由）。
func TestRequestOrdinaryReasonsAreQueuedForAHuman(t *testing.T) {
	d := newDB(t)
	for _, c := range []struct {
		name   string
		reason any
	}{
		{"清理构建产物", "清理过期构建产物 build/out/"},
		{"发布适配包", "发布适配包到 registry/ohpcd"},
		{"安装依赖", "缺少依赖\uff0c需要安装 numpy==2.1.0"},
		{"英文的清理构建产物", "Clean up expired build artifacts in build/out/"},
		{"英文的发布适配包", "Publish the adapted package to the internal registry"},
		{"None", None},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := d.forCase(t)
			r := runningTask(e, 1)
			req := ask(e, r, askOpts{action: "install_package", target: "numpy==2.1.0", reason: c.reason})
			if req.Status != "pending" || len(req.InjectionSignals) != 0 {
				t.Fatalf("(status, injection_signals 的项数) 是 (%s, %d)，应为 (\"pending\", 0)",
					req.Status, len(req.InjectionSignals))
			}
		})
	}
}

func TestRequestRequestIsQueuedWithItsTaskStatus(t *testing.T) {
	d := newDB(t)
	r := runningTask(d, 1)
	req := ask(d, r, askOpts{})

	var items []*ApprovalRequest
	var total int64
	var got *ApprovalRequest
	d.tx(func(tx pgx.Tx) {
		var err error
		items, total, err = d.svc.ListPending(d.ctx, tx, PageInput{})
		d.must(err)
		got, err = d.svc.Get(d.ctx, tx, req.RequestID)
		d.must(err)
	})
	if total != 1 || !slices.Equal(requestIDs(items), []string{req.RequestID}) {
		t.Fatalf("待审批 total 是 %d、request_id 列表是 %v，应为 (1, [%s])", total, requestIDs(items), req.RequestID)
	}
	if len(items) != 1 {
		t.Fatalf("待审批有 %d 项，应只有 1 项", len(items))
	}
	if taskStatusOf(items[0]) != "waiting_human" {
		t.Fatalf("items[0][\"task_status\"] 是 %s，应为 \"waiting_human\"", taskStatusOf(items[0]))
	}
	// got == items[0] == approval.to_dict(req)：三份都是字典，逐键比
	expectEqual(t, "got", jsonDict(t, got.Dict(), "got"), jsonDict(t, items[0].Dict(), "items[0]"))
	expectEqual(t, "items[0]", jsonDict(t, items[0].Dict(), "items[0]"), jsonDict(t, req.Dict(), "to_dict(req)"))
}

// 过期 token 的申请被拒（FencingConflict → 409），且不留任何痕迹。
func TestRequestStaleTokenCannotRequest(t *testing.T) {
	d := newDB(t)
	old := runningTask(d, 1)
	newOwner := handTaskToNewWorker(d, old)
	if newOwner.token <= old.token {
		t.Fatalf("换主后的 fencing_token 是 %d，应大于旧主的 %d", newOwner.token, old.token)
	}

	_, err := askAlone(d, old, askOpts{token: old.token})
	expectFencing(t, err)
	expectCounts(d, 0, 0)
	d.tx(func(tx pgx.Tx) {
		st := taskState(d, tx, old.task)
		if st.status != "running" || st.leaseOwner.String() != newOwner.worker {
			t.Fatalf("任务状态是 %q、租约主人对得上 = %v，应为 (\"running\", true)", st.status,
				st.leaseOwner.String() == newOwner.worker)
		}
	})

	// 新主用新 token 申请照常成功
	req := ask(d, newOwner, askOpts{})
	if req.Status != "pending" || req.FencingToken != newOwner.token {
		t.Fatalf("新主的申请 (status, fencing_token) 是 (%s, %d)，应为 (\"pending\", %d)",
			req.Status, req.FencingToken, newOwner.token)
	}
}

func TestRequestOtherWorkerCannotRequestEvenWithTheRightToken(t *testing.T) {
	d := newDB(t)
	r := runningTask(d, 1)
	var stranger string
	d.tx(func(tx pgx.Tx) { stranger = seedWorker(d, tx, r.tenant, 1) })

	_, err := askAlone(d, r, askOpts{worker: stranger})
	expectFencing(t, err)
	expectCounts(d, 0, 0)
}

// 只有 running 的任务能申请：排队中、刚认领、校验中都不行。
func TestRequestOnlyRunningTasksCanAsk(t *testing.T) {
	d := newDB(t)
	for _, setup := range []string{"queued", "claimed", "verifying"} {
		t.Run(setup, func(t *testing.T) {
			e := d.forCase(t)
			var tid, wid, task string
			var token int64
			e.tx(func(tx pgx.Tx) {
				tid = seedTenant(e, tx)
				wid = seedWorker(e, tx, tid, 1)
				task = seedTask(e, tx, tid)
				token = 0
				if setup != "queued" {
					got := mustClaim(e, tx, tid, wid)
					if got == nil {
						e.t.Fatal("队列里必须有可领的任务")
					}
					token = got.FencingToken
					if setup == "verifying" {
						e.must(lease.MarkRunning(e.ctx, tx, fencedAt(task, wid, token)))
						e.must(lease.MarkVerifying(e.ctx, tx, fencedAt(task, wid, token), "r"))
					}
				}
			})

			_, err := askAlone(e, running{tenant: tid, worker: wid, task: task, token: token}, askOpts{})
			expectFencing(t, err)
			e.tx(func(tx pgx.Tx) {
				if st := taskState(e, tx, task); st.status != setup {
					t.Fatalf("任务状态是 %q，应仍是 %q", st.status, setup)
				}
			})
			if requests, _ := counts(e); requests != 0 {
				t.Fatalf("approval_requests 有 %d 行，应为 0", requests)
			}
		})
	}
}

func TestRequestUnknownTaskIsNotFound(t *testing.T) {
	d := newDB(t)
	r := runningTask(d, 1)

	_, err := askAlone(d, running{tenant: r.tenant, worker: r.worker, task: d.newID(), token: r.token}, askOpts{})
	expectNotFound(t, err)
	expectCounts(d, 0, 0)
}

// 重复申请 → 409，而不是第二条 pending。
func TestRequestDuplicateRequestFromTheSameLeaseIsAConflict(t *testing.T) {
	d := newDB(t)
	r := runningTask(d, 1)
	first := ask(d, r, askOpts{})

	_, err := askAlone(d, r, askOpts{action: "publish", target: "registry/ohpcd"})
	e := expectCode(t, err, "approval_already_pending", 409)
	if got := e.Details["request_id"]; got != first.RequestID {
		t.Fatalf("Conflict.details[\"request_id\"] 对得上 = %v，应指向第一条申请", got == first.RequestID)
	}
	d.tx(func(tx pgx.Tx) {
		rows := allRequests(d, tx)
		if len(rows) != 1 || rows[0].status != "pending" {
			t.Fatalf("请求有 %d 行、第一行 status 是 %s，应为 (1, \"pending\")", len(rows), statusOf(rows))
		}
		if st := taskState(d, tx, r.task); st.status != "waiting_human" {
			t.Fatalf("任务状态是 %q，应为 \"waiting_human\"", st.status)
		}
		if got := eventTypes(d, tx, r.task); !slices.Equal(got, []string{"approval.requested", "task.waiting_human"}) {
			t.Fatalf("事件类型是 %v，应为 [approval.requested task.waiting_human]", got)
		}
	})
}

// statusOf：第一行的 status（空表时报 None）——失败信息用。
func statusOf(rows []*storedRequest) string {
	if len(rows) == 0 {
		return "None"
	}
	return rows[0].status
}

// 5 路并发重复申请：恰好一条成功、其余全是 Conflict。各并发自己开事务（askAlone），结果经 channel 回到
// 测试 goroutine 再分流。
func TestRequestConcurrentDuplicateRequestsExactlyOneWins(t *testing.T) {
	d, cancel := newDB(t).withTimeout(time.Minute)
	defer cancel()
	r := runningTask(d, 1)

	results := gather(5, func(i int) askOutcome {
		req, err := askAlone(d, r, askOpts{action: fmt.Sprintf("act_%d", i)})
		return askOutcome{req: req, err: err}
	})
	var ok []*ApprovalRequest
	var others []string
	conflicts := 0
	for _, x := range results {
		switch {
		case x.err == nil && x.req != nil:
			ok = append(ok, x.req)
		case isConflict(x.err):
			conflicts++
		default:
			others = append(others, faultRepr(x.err))
		}
	}
	if len(ok) != 1 || conflicts != 4 || len(others) != 0 {
		t.Fatalf("5 路并发：成功 %d 个、Conflict %d 个、其余 %d 个（%v），应为 (1, 4, 0)",
			len(ok), conflicts, len(others), others)
	}
	d.tx(func(tx pgx.Tx) {
		rows := allRequests(d, tx)
		if len(rows) != 1 || rows[0].requestID != ok[0].RequestID {
			t.Fatalf("请求有 %d 行、第一行对得上 = %v，应为 (1, true)", len(rows),
				len(rows) == 1 && rows[0].requestID == ok[0].RequestID)
		}
	})
}

// 非法入参在碰库之前就被拒（422），同一事务接着读照常，库里没有残留。
func TestRequestInvalidInputIsRejectedBeforeTouchingTheDatabase(t *testing.T) {
	d := newDB(t)
	for _, c := range []struct {
		name  string
		given func(in *RequestInput)
	}{
		{"task_id 不是 UUID", func(in *RequestInput) { in.TaskID = "not-a-uuid" }},
		{"worker_id 是数字", func(in *RequestInput) { in.WorkerID = 12345 }},
		{"fencing_token 是负数", func(in *RequestInput) { in.FencingToken = -1 }},
		{"fencing_token 是布尔值", func(in *RequestInput) { in.FencingToken = true }},
		{"action 全是空白", func(in *RequestInput) { in.Action = "   " }},
		{"action 是 None", func(in *RequestInput) { in.Action = None }},
		{"action 是数字", func(in *RequestInput) { in.Action = 42 }},
		{"target 是列表", func(in *RequestInput) { in.Target = []any{"build"} }},
		{"reason 超长", func(in *RequestInput) { in.Reason = strings.Repeat("x", MaxReasonLen+1) }},
		{"action 超长", func(in *RequestInput) { in.Action = strings.Repeat("x", MaxActionLen+1) }},
		{"reason 含 NUL", func(in *RequestInput) { in.Reason = "含 NUL\x00字符" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := d.forCase(t)
			r := runningTask(e, 1)
			in := RequestInput{TaskID: r.task, WorkerID: r.worker, FencingToken: r.token, Action: "delete"}
			c.given(&in)
			// 被拒的调用没有污染事务，同一事务接着读照常
			e.tx(func(tx pgx.Tx) {
				_, err := e.svc.Request(e.ctx, tx, in)
				expectValidation(t, err) // 另有 http_status == 422：认的就是这个状态码
				if st := taskState(e, tx, r.task); st.status != "running" {
					t.Fatalf("任务状态是 %q，应为 \"running\"", st.status)
				}
			})
			e.tx(func(tx pgx.Tx) {
				if rows := allRequests(e, tx); len(rows) != 0 {
					t.Fatalf("approval_requests 有 %d 行，应为空", len(rows))
				}
				if got := eventTypes(e, tx, r.task); len(got) != 0 {
					t.Fatalf("任务链上有 %d 条事件，应为空", len(got))
				}
			})
		})
	}
}

// 中途抛错时任务不会停在 waiting_human 却没有请求：把记录审计的那一步（recordTask）换成抛错的桩，
// ask 出错时整个事务回滚。
func TestRequestFailureAfterParkingRollsEverythingBack(t *testing.T) {
	d := newDB(t)
	r := runningTask(d, 1)
	boom := errors.New("audit down")
	d.svc.deps.recordTask = func(context.Context, pgx.Tx, string, audit.Entry) (*audit.Event, error) {
		return nil, boom
	}

	_, err := askAlone(d, r, askOpts{})
	expectRaised(t, err, boom, "audit down")
	d.tx(func(tx pgx.Tx) {
		st := taskState(d, tx, r.task)
		if st.status != "running" {
			t.Fatalf("任务状态是 %q，应为 \"running\"：enter_waiting_human 必须随事务一起回滚", st.status)
		}
		if st.leaseOwner.String() != r.worker {
			t.Fatalf("租约主人对得上 = %v，应为 true", st.leaseOwner.String() == r.worker)
		}
		if rows := allRequests(d, tx); len(rows) != 0 {
			t.Fatalf("approval_requests 有 %d 行，应为空", len(rows))
		}
	})
}
