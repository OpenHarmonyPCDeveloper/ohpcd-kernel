package verifier

// 独立进程形态（commit 可调用）与隔离——单个任务的异常不拖垮整轮。
//
// commit 形态下每个任务的证据另开事务写完即提交，调用方的事务只用来读清单。所以这一组的夹具先提交，
// 再开一个事务跑一轮——独立进程的真实用法就是这样（任务早已由控制面提交）。

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/storage"
)

// ─────────────────────────────────────────────────────────────
// 独立进程形态（commit 可调用）
// ─────────────────────────────────────────────────────────────

// controlPlaneSeen：控制面在收到结论的那一刻，从它自己的连接里看到的东西。
type controlPlaneSeen struct {
	rowsAtSubmit   []int
	statusAtSubmit []string
	eventsAtSubmit [][]string
	submissions    []*VerdictSubmission
}

// controlPlane：模拟控制面的 /internal/verifications：用**另一个连接**读库，
// 再按结论推进状态。
func controlPlane(d *vDB, seen *controlPlaneSeen) CommitFunc {
	return func(ctx context.Context, submission *VerdictSubmission) error {
		d.t.Helper()
		err := control.InTx(ctx, d.pool, func(tx pgx.Tx) error {
			seen.rowsAtSubmit = append(seen.rowsAtSubmit, len(verificationsOf(d, tx, submission.TaskID)))
			seen.statusAtSubmit = append(seen.statusAtSubmit, colText(d.t, getTask(d, tx, submission.TaskID), "status"))
			seen.eventsAtSubmit = append(seen.eventsAtSubmit, eventTypes(eventsOf(d, tx, submission.TaskID)))
			if submission.Passed {
				return lease.Complete(ctx, tx, lease.Fenced{
					TaskID: submission.TaskID, WorkerID: submission.WorkerID, FencingToken: submission.FencingToken,
				})
			}
			_, err := lease.FailVerification(ctx, tx, lease.Failure{
				Fenced: lease.Fenced{
					TaskID: submission.TaskID, WorkerID: submission.WorkerID, FencingToken: submission.FencingToken,
				},
				Error:       colText(d.t, submission.Detail, "error"),
				MaxAttempts: 3,
				DeadlineAt:  nil,
				Attempts:    submission.Attempts,
			})
			return err
		})
		if err != nil {
			return err
		}
		seen.submissions = append(seen.submissions, submission)
		return nil
	}
}

func TestEvidenceIsCommittedBeforeTheVerdictIsSubmitted(t *testing.T) {
	db := newDB(t)
	store := newStore(t)
	db.svc = &Service{Pool: db.pool}
	var (
		task  string
		token int64
		ref   string
		wid   string
	)
	db.tx(func(tx pgx.Tx) {
		tid := seedTenant(db, tx)
		wid = seedWorker(db, tx, tid, 0)
		task, token, ref = makeVerifying(db, tx, tid, wid, store, verifyingSpec{payload: payloadWith(), summary: goodSummary()})
	})

	seen := &controlPlaneSeen{}
	var stats Stats
	db.tx(func(tx pgx.Tx) {
		var err error
		stats, err = db.svc.RunOnce(db.ctx, tx, store, pyVerifier, controlPlane(db, seen))
		db.must(err)
	})
	expectStats(t, "stats", stats, 1, 1, 0, 0)

	db.tx(func(tx pgx.Tx) {
		expectEq(t, `task_state(s, task)["status"]`, col(t, getTask(db, tx, task), "status"), "completed") // 控制面（另一连接）已推进
	})
	if len(seen.rowsAtSubmit) != 1 || seen.rowsAtSubmit[0] != 1 {
		t.Fatalf("提交结论时证据应已对别的连接可见（1 行），看到 %v", seen.rowsAtSubmit)
	}
	if len(seen.statusAtSubmit) != 1 || seen.statusAtSubmit[0] != "verifying" {
		t.Fatalf("推进状态是控制面的事，验收器只交结论；提交时的状态是 %v", seen.statusAtSubmit)
	}
	if len(seen.eventsAtSubmit) != 1 || strings.Join(seen.eventsAtSubmit[0], ",") != "verification.passed" {
		t.Fatalf("提交时任务链上应只有 verification.passed，看到 %v", seen.eventsAtSubmit)
	}
	if len(seen.submissions) != 1 {
		t.Fatalf("控制面应收到 1 份结论，收到 %d 份", len(seen.submissions))
	}
	sub := seen.submissions[0]
	expectEq(t, "sub.task_id", sub.TaskID, task)
	expectEq(t, "sub.worker_id", sub.WorkerID, wid)
	expectEq(t, "sub.fencing_token", sub.FencingToken, token)
	expectEq(t, "sub.passed", sub.Passed, true)
	expectEq(t, "sub.attempts", sub.Attempts, int64(0))
	expectEq(t, "sub.ruleset_version", sub.RulesetVersion, "m0-1")
	expectEq(t, `sub.detail["result_ref"]`, colText(t, sub.Detail, "result_ref"), ref)
	expectNames(t, `[c["name"] for c in sub.detail["checks"]]`, checkNamesOf(t, sub.Detail), allRuleNames)
}

func TestFailedVerdictGoesThroughFailVerification(t *testing.T) {
	db := newDB(t)
	store := newStore(t)
	db.svc = &Service{Pool: db.pool}
	var (
		task  string
		token int64
		wid   string
	)
	seen := &controlPlaneSeen{}
	db.tx(func(tx pgx.Tx) {
		tid := seedTenant(db, tx)
		wid = seedWorker(db, tx, tid, 0)
		task, token, _ = makeVerifying(db, tx, tid, wid, store, verifyingSpec{payload: payloadWith(), summary: liarSummary()})
	})
	db.tx(func(tx pgx.Tx) {
		stats, err := db.svc.RunOnce(db.ctx, tx, store, pyVerifier, controlPlane(db, seen))
		db.must(err)
		if stats.Failed != 1 {
			t.Fatalf("stats[\"failed\"] 是 %d，应为 1", stats.Failed)
		}
	})
	if len(seen.submissions) != 1 {
		t.Fatalf("控制面应收到 1 份结论，收到 %d 份", len(seen.submissions))
	}
	sub := seen.submissions[0]
	expectEq(t, "sub.passed", sub.Passed, false)
	expectEq(t, `sub.detail["error"]`, colText(t, sub.Detail, "error"), "verification failed: assertion")
	expectEq(t, "sub.worker_id", sub.WorkerID, wid)
	expectEq(t, "sub.fencing_token", sub.FencingToken, token)
	expectEq(t, "sub.attempts", sub.Attempts, int64(0))

	db.tx(func(tx pgx.Tx) {
		st := getTask(db, tx, task)
		expectEq(t, `st["status"]`, col(t, st, "status"), "queued")
		expectEq(t, `st["attempts"]`, col(t, st, "attempts"), int64(1))
		expectEq(t, `st["error"]`, col(t, st, "error"), "verification failed: assertion")
	})
}

func TestRejectedSubmissionLeavesEvidenceAndTaskUntouched(t *testing.T) {
	// 控制面 409（租约已易主）：结论没被采纳，但证据已入库；任务留在 verifying。
	db := newDB(t)
	store := newStore(t)
	db.svc = &Service{Pool: db.pool}
	var (
		task  string
		token int64
	)
	db.tx(func(tx pgx.Tx) {
		tid := seedTenant(db, tx)
		wid := seedWorker(db, tx, tid, 0)
		task, token, _ = makeVerifying(db, tx, tid, wid, store, verifyingSpec{payload: payloadWith(), summary: goodSummary()})
	})
	reject := func(context.Context, *VerdictSubmission) error {
		return domain.NewError(409, "fencing_conflict", "lease lost")
	}
	var stats Stats
	db.tx(func(tx pgx.Tx) {
		var err error
		stats, err = db.svc.RunOnce(db.ctx, tx, store, pyVerifier, reject)
		db.must(err)
	})
	expectStats(t, "stats", stats, 1, 0, 0, 1)

	db.tx(func(tx pgx.Tx) {
		st := getTask(db, tx, task)
		rows := verificationsOf(db, tx, task)
		events := eventsOf(db, tx, task)
		chainOK(db, tx, task)
		expectEq(t, `st["status"]`, col(t, st, "status"), "verifying")
		expectEq(t, `st["fencing_token"]`, col(t, st, "fencing_token"), token)
		if len(rows) != 1 || !colBool(t, rows[0], "passed") {
			t.Fatalf("已形成的结论照样入库留档：应有 1 行通过的 evidence，得到 %d 行", len(rows))
		}
		expectTypes(t, events, "verification.passed", "verification.failed")
		expectEq(t, `events[1]["payload"]["reason"]`, col(t, events[1].Payload, "reason"), "not_applied")
		if text := colText(t, events[1].Payload, "error"); !strings.HasSuffix(text, "lease lost") {
			t.Fatalf("留痕的 error 应以 lease lost 结尾，得到 %q", text)
		}
	})
}

func TestSingleProcessModeLeavesTheTransactionToTheCaller(t *testing.T) {
	// commit=nil：run_once 不替调用方提交——调用方回滚，就什么都没发生。
	db := newDB(t)
	store := newStore(t)
	var task string
	db.tx(func(tx pgx.Tx) {
		tid := seedTenant(db, tx)
		wid := seedWorker(db, tx, tid, 0)
		task, _, _ = makeVerifying(db, tx, tid, wid, store, verifyingSpec{payload: payloadWith(), summary: goodSummary()})
	})
	bare := db.shared().Begin()
	stats, err := db.svc.RunOnce(db.ctx, bare.Tx, store, pyVerifier, nil)
	db.must(err)
	if stats.Passed != 1 {
		t.Fatalf("stats[\"passed\"] 是 %d，应为 1", stats.Passed)
	}
	expectEq(t, `task_state(bare, task)["status"]`, col(t, getTask(db, bare.Tx, task), "status"), "completed") // 事务内可见
	bare.Rollback()

	db.tx(func(tx pgx.Tx) {
		expectEq(t, `task_state(s, task)["status"]`, col(t, getTask(db, tx, task), "status"), "verifying")
		if rows := verificationsOf(db, tx, task); len(rows) != 0 {
			t.Fatalf("调用方回滚后不应留下验收证据，得到 %d 行", len(rows))
		}
		if events := eventsOf(db, tx, task); len(events) != 0 {
			t.Fatalf("调用方回滚后不应留下事件，得到 %d 条：%v", len(events), eventTypes(events))
		}
	})
}

// ─────────────────────────────────────────────────────────────
// 隔离——单个任务的异常不拖垮整轮
// ─────────────────────────────────────────────────────────────

// flakyStore：某个引用一读就炸（模拟磁盘故障）；其余照常。
type flakyStore struct {
	real   *storage.ArtifactStore
	badRef string
}

func (f *flakyStore) Get(ref string) ([]byte, error) {
	if ref == f.badRef {
		return nil, errors.New("disk on fire")
	}
	return f.real.Get(ref)
}

// pair：一对 verifying 任务——租户、工位，以及两个任务各自的 (任务号, 令牌, 产物引用)。
type pair struct {
	tid, wid string

	first       string
	token1      int64
	ref1        string
	second      string
	secondToken int64
	secondRef   string
}

// makePair：工位并发上限 2，两个 verifying 任务：first 是要出岔子的那个（firstArtifact 可为 nil）。
func makePair(d *vDB, tx pgx.Tx, store *storage.ArtifactStore, firstArtifact []byte, firstOverrides []any) pair {
	d.t.Helper()
	var p pair
	p.tid = seedTenant(d, tx)
	p.wid = seedWorker(d, tx, p.tid, 2)
	p.first, p.token1, p.ref1 = makeVerifying(d, tx, p.tid, p.wid, store, verifyingSpec{
		payload: payloadWith(firstOverrides...), summary: goodSummary(), artifact: firstArtifact,
	})
	p.second, p.secondToken, p.secondRef = makeVerifying(d, tx, p.tid, p.wid, store, verifyingSpec{
		payload: payloadWith(), summary: goodSummary(),
	})
	return p
}

// assertSecondCompleted：second 照常完成；
// held = 工位仍持有的任务数（出岔子的 first 还在 verifying，租约没放）。
func assertSecondCompleted(d *vDB, tx pgx.Tx, p pair, held int64) {
	d.t.Helper()
	expectEq(d.t, `task_state(s, second[0])["status"]`, col(d.t, getTask(d, tx, p.second), "status"), "completed")
	expectEq(d.t, `(await get_worker(s, wid))["running_tasks"]`, col(d.t, getWorker(d, tx, p.wid), "running_tasks"), held)
	chainOK(d, tx, p.second)
}

// errorOnly：first 的留痕只有一条 verification.failed（reason=error）。
func errorOnly(t *testing.T, ev []chainEvent) {
	t.Helper()
	expectTypes(t, ev, "verification.failed")
	expectEq(t, `ev[0]["payload"]["reason"]`, col(t, ev[0].Payload, "reason"), "error")
}

func TestBrokenArtifactReadDoesNotBlockTheNextTask(t *testing.T) {
	db := newDB(t)
	store := newStore(t)
	var p pair
	db.tx(func(tx pgx.Tx) { p = makePair(db, tx, store, artifactBytes, nil) })
	var stats Stats
	db.tx(func(tx pgx.Tx) {
		var err error
		stats, err = db.svc.RunOnce(db.ctx, tx, &flakyStore{real: store, badRef: p.ref1}, pyVerifier, nil)
		db.must(err)
	})
	expectStats(t, "stats", stats, 2, 1, 0, 1)
	db.tx(func(tx pgx.Tx) {
		st := getTask(db, tx, p.first)
		ev := eventsOf(db, tx, p.first)
		chainOK(db, tx, p.first)
		rows := verificationsOf(db, tx, p.first)
		// 验收器自己的故障：任务留在 verifying、attempts 不动、不留半截证据
		expectEq(t, `st["status"]`, col(t, st, "status"), "verifying")
		expectEq(t, `st["attempts"]`, col(t, st, "attempts"), int64(0))
		expectEq(t, `st["fencing_token"]`, col(t, st, "fencing_token"), p.token1)
		if len(rows) != 0 {
			t.Fatalf("读不出产物的任务不应留下证据，得到 %d 行", len(rows))
		}
		errorOnly(t, ev)
		if text := colText(t, ev[0].Payload, "error"); !strings.Contains(text, "disk on fire") {
			t.Fatalf("留痕的 error 应写明故障，得到 %q", text)
		}
		assertSecondCompleted(db, tx, p, 1)
	})
}

func TestFencingConflictKeepsEvidenceAndContinues(t *testing.T) {
	// 租约在验收中途易主：证据保留，状态不动，留痕后继续处理下一个。
	db := newDB(t)
	store := newStore(t)
	var p pair
	db.tx(func(tx pgx.Tx) { p = makePair(db, tx, store, artifactBytes, nil) })
	db.svc.Complete = func(ctx context.Context, tx pgx.Tx, f lease.Fenced) error {
		if f.TaskID == p.first {
			return lease.FencingConflict("lease lost")
		}
		return lease.Complete(ctx, tx, f)
	}
	var stats Stats
	db.tx(func(tx pgx.Tx) {
		var err error
		stats, err = db.svc.RunOnce(db.ctx, tx, store, pyVerifier, nil)
		db.must(err)
	})
	expectStats(t, "stats", stats, 2, 1, 0, 1)
	db.tx(func(tx pgx.Tx) {
		st := getTask(db, tx, p.first)
		rows := verificationsOf(db, tx, p.first)
		ev := eventsOf(db, tx, p.first)
		expectEq(t, `st["status"]`, col(t, st, "status"), "verifying")
		expectEq(t, `st["fencing_token"]`, col(t, st, "fencing_token"), p.token1)
		if len(rows) != 1 || !colBool(t, rows[0], "passed") {
			t.Fatalf("结论已形成，证据照留：应有 1 行通过的 evidence，得到 %d 行", len(rows))
		}
		expectTypes(t, ev, "verification.passed", "verification.failed")
		expectEq(t, `ev[1]["payload"]["reason"]`, col(t, ev[1].Payload, "reason"), "not_applied")
		if text := colText(t, ev[1].Payload, "error"); !strings.HasSuffix(text, "lease lost") {
			t.Fatalf("留痕的 error 应以 lease lost 结尾，得到 %q", text)
		}
		assertSecondCompleted(db, tx, p, 1)
	})
}

func TestDbErrorInsideASavepointDoesNotPoisonTheRound(t *testing.T) {
	// 真正的 PG 报错（NaN 不是合法 JSON）：只回滚这一个任务的保存点，事务照常可用。
	db := newDB(t)
	store := newStore(t)
	poison := []byte(`{"poison": true}`)
	var p pair
	db.tx(func(tx pgx.Tx) {
		p = makePair(db, tx, store, poison, []any{"artifact", od("required", true)})
	})
	db.svc.Evaluate = func(acceptance any, artifact []byte, resultSummary, cost any) (*Verdict, error) {
		if string(artifact) == string(poison) {
			bad := Check{Name: "format", Passed: true, Detail: od("size", i(int64(len(artifact))), "oops", math.NaN())}
			return &Verdict{Passed: true, Checks: []Check{bad}}, nil
		}
		return Evaluate(acceptance, artifact, resultSummary, cost)
	}
	var stats Stats
	db.tx(func(tx pgx.Tx) {
		var err error
		stats, err = db.svc.RunOnce(db.ctx, tx, store, pyVerifier, nil)
		db.must(err)
	})
	expectStats(t, "stats", stats, 2, 1, 0, 1)
	db.tx(func(tx pgx.Tx) {
		st := getTask(db, tx, p.first)
		rows := verificationsOf(db, tx, p.first)
		ev := eventsOf(db, tx, p.first)
		chainOK(db, tx, p.first)
		expectEq(t, `st["status"]`, col(t, st, "status"), "verifying")
		expectEq(t, `st["attempts"]`, col(t, st, "attempts"), int64(0))
		expectEq(t, `st["fencing_token"]`, col(t, st, "fencing_token"), p.token1)
		if len(rows) != 0 {
			t.Fatalf("保存点回滚：非法的证据一行都不留，得到 %d 行", len(rows))
		}
		errorOnly(t, ev)
		assertSecondCompleted(db, tx, p, 1)
	})
}

func TestAuditRejectionOnOneTaskIsContained(t *testing.T) {
	// 审计拒绝某个任务的事件：同一保存点里的 verifications 行一起回滚，下一个任务照常。
	db := newDB(t)
	store := newStore(t)
	var p pair
	db.tx(func(tx pgx.Tx) { p = makePair(db, tx, store, artifactBytes, nil) })
	db.svc.RecordTask = func(ctx context.Context, tx pgx.Tx, taskID string, e audit.Entry) (*audit.Event, error) {
		if taskID == p.first && e.Type == audit.VerificationPassed {
			return nil, domain.NewError(422, audit.CodeSensitivePayload, "敏感键不得入审计链: $.token")
		}
		return audit.RecordTask(ctx, tx, taskID, e)
	}
	var stats Stats
	db.tx(func(tx pgx.Tx) {
		var err error
		stats, err = db.svc.RunOnce(db.ctx, tx, store, pyVerifier, nil)
		db.must(err)
	})
	expectStats(t, "stats", stats, 2, 1, 0, 1)
	db.tx(func(tx pgx.Tx) {
		st := getTask(db, tx, p.first)
		rows := verificationsOf(db, tx, p.first)
		ev := eventsOf(db, tx, p.first)
		chainOK(db, tx, p.first)
		expectEq(t, `st["status"]`, col(t, st, "status"), "verifying")
		expectEq(t, `st["attempts"]`, col(t, st, "attempts"), int64(0))
		if len(rows) != 0 {
			t.Fatalf("审计被拒时同一保存点里的证据应一起回滚，得到 %d 行", len(rows))
		}
		errorOnly(t, ev)
		assertSecondCompleted(db, tx, p, 1)
	})
}

func TestHostileReportValuesDoNotCrashTheVerifier(t *testing.T) {
	// 工位上报 1e300 的开销、NaN 的失败数：验收器自己不出错，不过的规则照常记下，证据进得了审计链。
	db := newDB(t)
	store := newStore(t)
	hostileCost := od("money", 1e300, "token_in", pow10(30), "token_out", 1e300)
	hostile := od("success", true, "tests", od("passed", 1e300, "failed", 0.5), "result", reportedPackages("numpy", "1.26.4"))
	var (
		task  string
		stats Stats
	)
	db.tx(func(tx pgx.Tx) {
		tid := seedTenant(db, tx)
		wid := seedWorker(db, tx, tid, 0)
		task, _, _ = makeVerifying(db, tx, tid, wid, store, verifyingSpec{
			payload: payloadWith(), summary: hostile, cost: hostileCost,
		})
		var err error
		stats, err = db.svc.RunOnce(db.ctx, tx, store, pyVerifier, nil)
		db.must(err)
		st := getTask(db, tx, task)
		v := verificationsOf(db, tx, task)[0]
		chainOK(db, tx, task)
		expectEq(t, `st["status"]`, col(t, st, "status"), "queued")
		expectNames(t, `failed_rules(v["detail"])`, failedRules(t, colDict(t, v, "detail")), []string{"test"})
	})
	expectStats(t, "stats", stats, 1, 0, 1, 0)
}
