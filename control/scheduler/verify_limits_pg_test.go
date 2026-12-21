package scheduler

// 验收时限与保留期清理（产物、任务级凭据）的连库用例：这几条都是 SQL 与状态推进
// 合在一起才算数的事——终结之后任务是什么状态、工位的并发位有没有还回去、任务链上记了什么，只有真库能回答。
// 不连库的部分（配置缺省值、统计口径、清理的节拍）在 loops_test.go。
//
// 没给连接串时整组跳过（pgtest.Open 自己 Skip）。

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/approval"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/storage"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// verifyDB：这几个用例用的库。与 newDB 的区别是不把租约 TTL 压到 1 秒：这里要的是「工位还在心跳、租约没有
// 过期，任务只是验收一直不出结论」。TTL 压短的话租约先过期，走的是回收重派，不是这里要看的路径。
func verifyDB(t *testing.T) *testDB {
	t.Helper()
	shared := pgtest.Open(t)
	shared.Reset(schedulerTables...)
	db := &testDB{t: t, ctx: shared.Ctx, pool: shared.Pool}
	db.wire()
	return db
}

// verifyingTask：一条停在验收中的任务，以及把它推到那里的租户、工位与栅栏令牌。
type verifyingTask struct {
	tenantID string
	workerID string
	taskID   string
	token    int64
}

// newVerifyingTask：提交 → 认领并开始 → 进入验收中。ref 为 nil 表示没有产物。
func newVerifyingTask(d *testDB, ref *string) verifyingTask {
	d.t.Helper()
	var v verifyingTask
	d.tx(func(tx pgx.Tx) {
		v.tenantID = seedTenant(d, tx)
		v.workerID = seedWorker(d, tx, v.tenantID, workerOpts{})
		mustSubmit(d, tx, SubmitInput{TenantID: v.tenantID, Payload: wishPayload()})
		v.taskID, v.token = claimAndStart(d, tx, v.tenantID, v.workerID)
		d.must(lease.MarkVerifyingRef(d.ctx, tx, fencedAt(v.taskID, v.workerID, v.token), ref))
	})
	return v
}

// keepLeased：把任务的租约续到 10 分钟后——工位还在心跳。dials 是对这一行的其他改动（等了多久之类）。
func keepLeased(d *testDB, taskID, dials string) {
	d.t.Helper()
	d.shared().ExecSQL("UPDATE tasks SET lease_expires_at = now() + interval '10 minutes'"+dials+
		" WHERE task_id = $1", mustUUID(d.t, taskID))
}

// vTaskRow：任务行上这几条用例关心的列。
type vTaskRow struct {
	status         string
	errText        string
	attempts       int
	infraFailures  int
	fencing        int64
	leaseOwner     *string
	cancelAsked    bool
	verifyingSince *time.Time
	expiredAt      *time.Time
}

func readTask(d *testDB, taskID string) vTaskRow {
	d.t.Helper()
	var (
		r       vTaskRow
		errText *string
	)
	d.tx(func(tx pgx.Tx) {
		d.must(tx.QueryRow(d.ctx, "SELECT status, error, attempts, infra_failures, fencing_token, lease_owner::text, "+
			"cancel_requested_at IS NOT NULL, verifying_since, artifact_expired_at FROM tasks WHERE task_id = $1",
			mustUUID(d.t, taskID)).Scan(&r.status, &errText, &r.attempts, &r.infraFailures, &r.fencing, &r.leaseOwner,
			&r.cancelAsked, &r.verifyingSince, &r.expiredAt))
	})
	if errText != nil {
		r.errText = *errText
	}
	return r
}

// workerLoad：工位此刻占着的并发位。
func workerLoad(d *testDB, workerID string) int {
	d.t.Helper()
	var n int
	d.tx(func(tx pgx.Tx) {
		d.must(tx.QueryRow(d.ctx, "SELECT running_tasks FROM workers WHERE worker_id = $1",
			mustUUID(d.t, workerID)).Scan(&n))
	})
	return n
}

// vEvent：任务链上的一条事件（载荷解成普通字典）。
type vEvent struct {
	eventType string
	actor     string
	payload   map[string]any
}

// lastEvent：任务链上最后一条事件。
func lastEvent(d *testDB, taskID string) vEvent {
	d.t.Helper()
	var (
		e       vEvent
		payload []byte
	)
	d.tx(func(tx pgx.Tx) {
		d.must(tx.QueryRow(d.ctx, "SELECT event_type, actor, payload FROM audit_events WHERE chain_id = $1 "+
			"ORDER BY seq DESC LIMIT 1", taskID).Scan(&e.eventType, &e.actor, &payload))
	})
	d.must(json.Unmarshal(payload, &e.payload))
	return e
}

// recordVerifierError：照验收器自己出错时的写法在任务链上记一条 verification.failed。带原因键的才是
// 「验收器出了错」；验收不过的结论事件不带这个键。
func recordVerifierError(d *testDB, taskID string, withReason bool) {
	d.t.Helper()
	d.tx(func(tx pgx.Tx) {
		detail := py.NewOD("verifier_id", "v-test", "ruleset_version", "test", "error", "boom")
		if withReason {
			detail.Set("reason", "error")
		}
		_, err := audit.RecordTask(d.ctx, tx, taskID, audit.Entry{Type: audit.VerificationFailed, Actor: "verifier:v-test", Payload: detail})
		d.must(err)
	})
}

// vLoops：验收时限两条都配上的循环，宽限期取装配时的缺省值（600 秒）——被请求取消的验收中任务要留给
// 验收时限这一步处理，不被「过了宽限期强制收回」那条先收走。任务按取消终结时要作废它名下的审批请求，
// 这一步与装配时一样接 approval 包的真函数（CancelForTask）。
func vLoops(d *testDB) *Loops {
	loops := newLoops(d)
	loops.CancelGraceSeconds = 600
	approvals := &approval.Service{}
	loops.CancelApprovals = func(ctx context.Context, tx pgx.Tx, taskID string) ([]string, error) {
		return approvals.CancelForTask(ctx, tx, taskID)
	}
	return loops
}

// ─────────────────────────────────────────────────────────────
// 验收超过时限
// ─────────────────────────────────────────────────────────────

// 工位一直在心跳、租约没有过期，但验收等的时间超过了时限：任务被显式终结为失败——不是重派，也不是走租约过期。
func TestVerifyLimits_PG_TimeoutEndsTheTaskAsFailed(t *testing.T) {
	d := verifyDB(t)
	v := newVerifyingTask(d, nil)
	// 等了 2 小时（时限 1 小时）；租约续到 10 分钟后，回收器碰不到它
	keepLeased(d, v.taskID, ", verifying_since = now() - interval '2 hours'")
	before := readTask(d, v.taskID)
	if before.status != "verifying" || workerLoad(d, v.workerID) != 1 {
		t.Fatalf("造数：任务应是 verifying、工位占 1 个并发位，得到 (%s, %d)", before.status, workerLoad(d, v.workerID))
	}

	loops := vLoops(d)
	loops.VerifyTimeoutSeconds, loops.VerifyMaxErrors = 3600, 5
	out, err := loops.Tick(d.ctx, false)
	d.must(err)

	after := readTask(d, v.taskID)
	if after.status != "dead_letter" || after.errText != "验收超时" {
		t.Errorf("超时之后任务是 (%s, %q)，应为 (dead_letter, 验收超时)", after.status, after.errText)
	}
	if after.leaseOwner != nil || after.fencing != before.fencing+1 {
		t.Errorf("超时之后任务应离开工位（无租约主人、栅栏令牌加一）：租约主人 %v，栅栏令牌 %d → %d",
			after.leaseOwner, before.fencing, after.fencing)
	}
	if after.attempts != before.attempts || after.infraFailures != before.infraFailures {
		t.Errorf("显式终结不消耗次数、不计基础设施失败：attempts %d → %d，infra_failures %d → %d",
			before.attempts, after.attempts, before.infraFailures, after.infraFailures)
	}
	if got := workerLoad(d, v.workerID); got != 0 {
		t.Errorf("终结之后工位的并发位应还回去：现在占 %d 个", got)
	}
	if out.Reaped != 0 || out.Requeued != 0 {
		t.Errorf("这一轮不该有回收与改派：reaped=%d requeued=%d", out.Reaped, out.Requeued)
	}
	e := lastEvent(d, v.taskID)
	if e.eventType != "task.dead_letter" || e.actor != "control" {
		t.Errorf("最后一条事件应是 control 记的 task.dead_letter，得到 %s / %s", e.actor, e.eventType)
	}
	if e.payload["reason"] != "verify_timeout" || e.payload["error"] != "验收超时" || e.payload["final_status"] != "dead_letter" {
		t.Errorf("终结事件的载荷应是 verify_timeout / 验收超时 / dead_letter，得到 %v", e.payload)
	}

	// 再来两轮：已经终结的任务不会被改派，任务链上也没有回收与重入队的事件
	for i := 0; i < 2; i++ {
		if _, err = loops.Tick(d.ctx, false); err != nil {
			t.Fatalf("第 %d 轮：%v", i+2, err)
		}
	}
	if again := readTask(d, v.taskID); again.status != "dead_letter" {
		t.Errorf("后面几轮之后任务变成 %s，应仍是 dead_letter", again.status)
	}
	for _, typ := range eventTypes(d, v.taskID) {
		if typ == "task.lease_expired" || typ == "task.requeued" {
			t.Errorf("验收超时终结的任务不该被回收或改派，任务链上有 %s", typ)
		}
	}
}

// 还没到时限的任务不动。
func TestVerifyLimits_PG_TaskWithinTheLimitIsLeftAlone(t *testing.T) {
	d := verifyDB(t)
	v := newVerifyingTask(d, nil)
	keepLeased(d, v.taskID, ", verifying_since = now() - interval '59 minutes'")

	loops := vLoops(d)
	loops.VerifyTimeoutSeconds, loops.VerifyMaxErrors = 3600, 5
	_, err := loops.Tick(d.ctx, false)
	d.must(err)
	if got := readTask(d, v.taskID); got.status != "verifying" || got.leaseOwner == nil {
		t.Errorf("等了 59 分钟（时限 1 小时）的任务应仍在验收中，得到 (%s, 租约主人 %v)", got.status, got.leaseOwner)
	}
}

// 两项都没配置（都是 0）：这一步什么都不做，等多久都还是验收中。
func TestVerifyLimits_PG_NothingConfiguredChangesNothing(t *testing.T) {
	d := verifyDB(t)
	v := newVerifyingTask(d, nil)
	keepLeased(d, v.taskID, ", verifying_since = now() - interval '2 hours'")

	_, err := vLoops(d).Tick(d.ctx, false)
	d.must(err)
	if got := readTask(d, v.taskID); got.status != "verifying" {
		t.Errorf("两项都没配置时任务应仍在验收中，得到 %s", got.status)
	}
}

// 没有「进入验收中」时间的任务：第一轮先补记为现在，不会因为等了多久无从得知就直接终结。
func TestVerifyLimits_PG_UnstampedTaskIsStampedNotEnded(t *testing.T) {
	d := verifyDB(t)
	v := newVerifyingTask(d, nil)
	keepLeased(d, v.taskID, ", verifying_since = NULL")

	loops := vLoops(d)
	loops.VerifyTimeoutSeconds = 3600
	_, err := loops.Tick(d.ctx, false)
	d.must(err)
	got := readTask(d, v.taskID)
	if got.status != "verifying" || got.verifyingSince == nil {
		t.Errorf("没有时间戳的验收中任务应被补记时间、继续等待，得到 (%s, verifying_since=%v)", got.status, got.verifyingSince)
	}
}

// 带截止时间、且截止时间已经过了的验收中任务：控制面不再代它续租（systemRenew 只续没过截止时间的），租约过期后
// 照旧由回收器处理——这是回收器的路径，不是验收时限这一步的终结：错误是截止时间那一句，事件由回收器写入。
// 没有截止时间的验收中任务每一轮都会被代续租，租约不会过期，只会由上面的验收时限终结。
func TestVerifyLimits_PG_ExpiredLeaseStillGoesToTheReaper(t *testing.T) {
	d := verifyDB(t)
	v := newVerifyingTask(d, nil)
	d.shared().ExecSQL("UPDATE tasks SET verifying_since = now() - interval '2 hours', "+
		"deadline_at = now() - interval '1 hour', lease_expires_at = now() - interval '1 minute' WHERE task_id = $1",
		mustUUID(t, v.taskID))

	loops := vLoops(d)
	loops.VerifyTimeoutSeconds, loops.VerifyMaxErrors = 3600, 5
	out, err := loops.Tick(d.ctx, false)
	d.must(err)
	if out.Reaped != 1 || out.Requeued != 0 || out.DeadLettered != 1 {
		t.Errorf("过了截止时间的验收中任务应由回收器回收并终结：reaped=%d requeued=%d dead_lettered=%d",
			out.Reaped, out.Requeued, out.DeadLettered)
	}
	if got := readTask(d, v.taskID); got.status != "dead_letter" || got.errText != "deadline_exceeded after lease expiry" {
		t.Errorf("应是回收器给的终结（截止时间已过），得到 (%s, %q)", got.status, got.errText)
	}
	if last := lastEvent(d, v.taskID); last.eventType != "task.dead_letter" || last.actor != "reaper" {
		t.Errorf("终结事件应由回收器写入，得到 (%s, %s)", last.eventType, last.actor)
	}
	if got := workerLoad(d, v.workerID); got != 0 {
		t.Errorf("终结之后工位的并发位应还回去：现在占 %d 个", got)
	}
}

// 验收器连续出错达到上限：同样是显式终结为失败。数的是这一轮进入验收中以来、带原因键的 verification.failed。
func TestVerifyLimits_PG_VerifierErrorsEndTheTask(t *testing.T) {
	d := verifyDB(t)
	v := newVerifyingTask(d, nil)
	keepLeased(d, v.taskID, "")
	loops := vLoops(d)
	loops.VerifyMaxErrors = 2 // 只看连续出错（时限不配）

	// 出错 1 次：没到上限
	recordVerifierError(d, v.taskID, true)
	_, err := loops.Tick(d.ctx, false)
	d.must(err)
	if got := readTask(d, v.taskID); got.status != "verifying" {
		t.Fatalf("出错 1 次（上限 2）就终结了：%s", got.status)
	}

	// 出错 2 次：到上限
	recordVerifierError(d, v.taskID, true)
	_, err = loops.Tick(d.ctx, false)
	d.must(err)
	after := readTask(d, v.taskID)
	if after.status != "dead_letter" || after.errText != "验收器连续出错" {
		t.Errorf("出错 2 次之后任务是 (%s, %q)，应为 (dead_letter, 验收器连续出错)", after.status, after.errText)
	}
	if after.leaseOwner != nil || workerLoad(d, v.workerID) != 0 {
		t.Errorf("终结之后任务应离开工位、并发位还回去：租约主人 %v，工位占 %d 个", after.leaseOwner, workerLoad(d, v.workerID))
	}
	e := lastEvent(d, v.taskID)
	if e.eventType != "task.dead_letter" || e.actor != "control" || e.payload["reason"] != "verifier_errors" {
		t.Errorf("最后一条事件应是 control 记的 task.dead_letter（verifier_errors），得到 %s / %s / %v",
			e.actor, e.eventType, e.payload["reason"])
	}
}

// 验收不过的结论事件不带原因键，不算验收器出错；进入验收中之前的出错事件也不算。
func TestVerifyLimits_PG_OnlyVerifierErrorsSinceVerifyingCount(t *testing.T) {
	d := verifyDB(t)
	v := newVerifyingTask(d, nil)
	keepLeased(d, v.taskID, "")
	loops := vLoops(d)
	loops.VerifyMaxErrors = 2

	// 验收不过的结论：3 条都不带原因键
	for i := 0; i < 3; i++ {
		recordVerifierError(d, v.taskID, false)
	}
	// 进入验收中之前的出错：时间拨到 1 小时前
	recordVerifierError(d, v.taskID, true)
	d.shared().ExecSQL("UPDATE audit_events SET created_at = created_at - interval '1 hour' "+
		"WHERE chain_id = $1 AND payload ? 'reason'", v.taskID)
	_, err := loops.Tick(d.ctx, false)
	d.must(err)
	if got := readTask(d, v.taskID); got.status != "verifying" {
		t.Errorf("验收不过的结论与进入验收中之前的出错都不该计入，任务应仍在验收中，得到 %s", got.status)
	}

	// 进入验收中之后的出错够了才终结
	recordVerifierError(d, v.taskID, true)
	recordVerifierError(d, v.taskID, true)
	_, err = loops.Tick(d.ctx, false)
	d.must(err)
	if got := readTask(d, v.taskID); got.status != "dead_letter" || got.errText != "验收器连续出错" {
		t.Errorf("进入验收中之后出错 2 次应终结，得到 (%s, %q)", got.status, got.errText)
	}
}

// 任务在验收中被请求过取消、又超过了时限（还在宽限期内）：按取消终结——与验收通过、验收不过时的处理一致。
func TestVerifyLimits_PG_TimeoutOnACancelledTaskEndsAsCancelled(t *testing.T) {
	d := verifyDB(t)
	v := newVerifyingTask(d, nil)
	keepLeased(d, v.taskID, ", verifying_since = now() - interval '2 hours', cancel_requested_at = now(), "+
		"cancel_reason = '用户取消'")
	loops := vLoops(d)
	loops.VerifyTimeoutSeconds = 3600
	_, err := loops.Tick(d.ctx, false)
	d.must(err)
	after := readTask(d, v.taskID)
	if after.status != "dead_letter" || after.errText != "用户取消" {
		t.Errorf("被请求取消的任务应按取消终结：得到 (%s, %q)", after.status, after.errText)
	}
	e := lastEvent(d, v.taskID)
	if e.eventType != "task.cancelled" || e.payload["reason"] != "verify_timeout" {
		t.Errorf("最后一条事件应是 task.cancelled（原因仍是 verify_timeout），得到 %s / %v", e.eventType, e.payload["reason"])
	}
	if got := workerLoad(d, v.workerID); got != 0 {
		t.Errorf("按取消终结之后工位的并发位应还回去：现在占 %d 个", got)
	}
}

// ─────────────────────────────────────────────────────────────
// 产物保留期
// ─────────────────────────────────────────────────────────────

const artifactFixture = "artifact-bytes"

// finishedWithArtifact：一条已经完成、带产物的任务。产物是真落盘的文件（内容是 artifactFixture）；ageDays > 0 时
// 把终结时间拨回去。返回任务编号与产物文件在磁盘上的路径。
func finishedWithArtifact(d *testDB, root string, ageDays float64) (taskID, path string) {
	d.t.Helper()
	store, err := storage.NewArtifactStore(root)
	d.must(err)
	var task verifyingTask
	d.tx(func(tx pgx.Tx) {
		task.tenantID = seedTenant(d, tx)
		task.workerID = seedWorker(d, tx, task.tenantID, workerOpts{})
		mustSubmit(d, tx, SubmitInput{TenantID: task.tenantID, Payload: wishPayload()})
		task.taskID, task.token = claimAndStart(d, tx, task.tenantID, task.workerID)
		stored, err := store.Put(task.taskID, []byte(artifactFixture), nil)
		d.must(err)
		d.must(lease.MarkVerifying(d.ctx, tx, fencedAt(task.taskID, task.workerID, task.token), stored.Ref))
		d.must(lease.Complete(d.ctx, tx, fencedAt(task.taskID, task.workerID, task.token)))
	})
	if ageDays > 0 {
		d.shared().ExecSQL("UPDATE tasks SET finished_at = now() - make_interval(days => $1) WHERE task_id = $2",
			ageDays, mustUUID(d.t, task.taskID))
	}
	ref, err := storage.RefFor(task.taskID)
	d.must(err)
	p, err := store.PathFor(ref)
	d.must(err)
	return task.taskID, p
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// 终结超过保留期的任务，产物被删、记下过期时间；没到期的产物原样留着。同一个任务目录里的作业日志不碰。
func TestRetention_PG_ExpiredArtifactIsRemovedAndTheFreshOneStays(t *testing.T) {
	d := verifyDB(t)
	root := t.TempDir()
	loops := newLoops(d)
	loops.ArtifactDir, loops.ArtifactRetentionDays = root, 30

	old, oldArtifact := finishedWithArtifact(d, root, 31)
	fresh, freshArtifact := finishedWithArtifact(d, root, 0)
	edge, edgeArtifact := finishedWithArtifact(d, root, 29.9)
	oldLog := brPlace(t, root, old, "job.log", nil)

	// 删了几个、共多少字节：包一层真函数数出来（日志里记的就是这两个数）
	var removed []int64
	loops.deps.removeArtifact = func(artifactDir, ref string) (int64, error) {
		n, err := (&Loops{}).removeArtifact(artifactDir, ref)
		removed = append(removed, n)
		return n, err
	}
	_, err := loops.Tick(d.ctx, false)
	d.must(err)

	if fileExists(oldArtifact) {
		t.Error("终结 31 天的任务的产物应被删除，文件还在")
	}
	if got := readTask(d, old); got.expiredAt == nil {
		t.Error("产物删掉之后应记下过期时间（artifact_expired_at），现在是空")
	}
	if !fileExists(freshArtifact) || readTask(d, fresh).expiredAt != nil {
		t.Error("刚完成的任务的产物应原样留着，也不记过期时间")
	}
	if !fileExists(edgeArtifact) || readTask(d, edge).expiredAt != nil {
		t.Error("终结 29.9 天的任务（保留期 30 天）的产物应原样留着")
	}
	if !fileExists(oldLog) {
		t.Error("产物清理不该动同一个任务目录里的作业日志（作业日志有自己的保留期）")
	}
	if len(removed) != 1 || removed[0] != int64(len(artifactFixture)) {
		t.Errorf("这一轮应只删 1 个产物、%d 字节，得到 %v", len(artifactFixture), removed)
	}

	// 紧接着的一轮不重复清理（每小时至多一次）
	loops.deps.removeArtifact = nil
	_, err = loops.Tick(d.ctx, false)
	d.must(err)
	if fileExists(oldArtifact) || !fileExists(freshArtifact) {
		t.Error("第二轮之后：已删的仍是删掉的状态，没到期的仍未删")
	}

	// 过了节拍再来一轮：已经删过并记了标记的那条不会再被选中，其余没到期的照旧
	loops.lastRetentionPrune = nil
	_, err = loops.Tick(d.ctx, false)
	d.must(err)
	if !fileExists(freshArtifact) || !fileExists(edgeArtifact) {
		t.Error("过了节拍的一轮不该删没到期的产物")
	}

	// 保留期配成 0：不清理
	loops.ArtifactRetentionDays = 0
	loops.lastRetentionPrune = nil
	late, lateArtifact := finishedWithArtifact(d, root, 400)
	_, err = loops.Tick(d.ctx, false)
	d.must(err)
	if !fileExists(lateArtifact) || readTask(d, late).expiredAt != nil {
		t.Error("保留期配成 0 时不该清理产物，也不记过期时间")
	}
}

// 文件已经不在、标记还没写（删文件与写标记之间进程退出）：下一轮把它补上标记，不报错。
func TestRetention_PG_MissingFileOnlyGetsTheMark(t *testing.T) {
	d := verifyDB(t)
	root := t.TempDir()
	loops := newLoops(d)
	loops.ArtifactDir, loops.ArtifactRetentionDays = root, 30

	old, oldArtifact := finishedWithArtifact(d, root, 31)
	d.must(os.Remove(oldArtifact))

	_, err := loops.Tick(d.ctx, false)
	d.must(err)
	if got := readTask(d, old); got.expiredAt == nil {
		t.Error("文件已不在的任务这一轮应补写过期时间")
	}
}

// ─────────────────────────────────────────────────────────────
// 任务级凭据的保留期
// ─────────────────────────────────────────────────────────────

// insertCredential：给任务插一条任务级凭据。offset 是到期时间相对现在的偏移（如 '-31 days'）。
func insertCredential(d *testDB, v verifyingTask, jti, offset, status string) {
	d.t.Helper()
	revoked := "NULL"
	if status == "revoked" {
		revoked = "now() - interval '40 days'"
	}
	d.shared().ExecSQL("INSERT INTO task_credentials (credential_id, task_id, worker_id, fencing_token, jti, "+
		"issued_at, expires_at, status, revoked_at, token_hash, issued_for) VALUES ($1, $2, $3, $4, $5, "+
		"now() - interval '40 days', now() + $6::interval, $7, "+revoked+", $8, 'claim')",
		mustUUID(d.t, d.newID()), mustUUID(d.t, v.taskID), mustUUID(d.t, v.workerID), v.token, jti, offset, status, "hash-"+jti)
}

func credentialJTIs(d *testDB, taskID string) []string {
	d.t.Helper()
	var out []string
	d.tx(func(tx pgx.Tx) {
		rows, err := tx.Query(d.ctx, "SELECT jti FROM task_credentials WHERE task_id = $1 ORDER BY jti",
			mustUUID(d.t, taskID))
		d.must(err)
		for rows.Next() {
			var jti string
			d.must(rows.Scan(&jti))
			out = append(out, jti)
		}
		d.must(rows.Err())
	})
	return out
}

// systemPruneEvents：系统链上全部 task_credentials.pruned 事件（按 seq 升序）。载荷是库内读回的 JSON 对象。
func systemPruneEvents(d *testDB) []vEvent {
	d.t.Helper()
	var out []vEvent
	d.tx(func(tx pgx.Tx) {
		rows, err := tx.Query(d.ctx, "SELECT event_type, actor, payload FROM audit_events "+
			"WHERE chain_id = 'system' AND event_type = $1 ORDER BY seq", audit.TaskCredentialsPruned)
		d.must(err)
		defer rows.Close()
		for rows.Next() {
			var (
				e       vEvent
				payload []byte
			)
			d.must(rows.Scan(&e.eventType, &e.actor, &payload))
			d.must(json.Unmarshal(payload, &e.payload))
			out = append(out, e)
		}
		d.must(rows.Err())
	})
	return out
}

// wantPruneEvent：核对一条 task_credentials.pruned 事件——系统链、写入方 control、只记删了多少行 / 截止时间 /
// 保留期，截止时间与「现在减去保留期」相差不到一分钟；正文里不出现任何一条凭据的签发编号或令牌摘要。
func wantPruneEvent(t *testing.T, e vEvent, deleted, retentionDays int, secrets ...string) {
	t.Helper()
	if e.actor != "control" {
		t.Errorf("事件的写入方应是 control，得到 %q", e.actor)
	}
	if len(e.payload) != 3 {
		t.Errorf("载荷应只有 3 个键（行数、截止时间、保留期），得到 %v", e.payload)
	}
	if n, ok := e.payload["deleted"].(float64); !ok || int(n) != deleted {
		t.Errorf("载荷里的行数应是 %d，得到 %v", deleted, e.payload["deleted"])
	}
	if n, ok := e.payload["retention_days"].(float64); !ok || int(n) != retentionDays {
		t.Errorf("载荷里的保留期应是 %d，得到 %v", retentionDays, e.payload["retention_days"])
	}
	text, _ := e.payload["expires_before"].(string)
	cutoff, err := time.Parse(time.RFC3339, text)
	if err != nil {
		t.Errorf("载荷里的截止时间应是带时区的 ISO 文本，得到 %q", text)
	} else if diff := time.Since(cutoff) - time.Duration(retentionDays)*24*time.Hour; diff < -time.Minute || diff > time.Minute {
		t.Errorf("截止时间应与「现在减去 %d 天」相差不到一分钟，实际相差 %s", retentionDays, diff)
	}
	raw, _ := json.Marshal(e.payload)
	for _, s := range secrets {
		if s != "" && strings.Contains(string(raw), s) {
			t.Errorf("审计事件的载荷里出现了凭据的标识或摘要：%q", s)
		}
	}
}

// 已吊销的、到期超过 30 天的凭据被删；到期不到 30 天的、还没到期的都留着。每一轮有上限，最早到期的先删。
// 每删掉行，系统链上记一条 task_credentials.pruned（只记行数、截止时间、保留期）；没删就不记。
func TestRetention_PG_TaskCredentialsPastTheirTimeArePruned(t *testing.T) {
	d := verifyDB(t)
	v := newVerifyingTask(d, nil)
	loops := newLoops(d)

	insertCredential(d, v, "a-expired-long-ago", "-31 days", "active")   // 到期超过 30 天、没吊销：删
	insertCredential(d, v, "b-expired-recently", "-5 days", "active")    // 到期 5 天（不到 30 天）：留
	insertCredential(d, v, "c-revoked-still-valid", "5 days", "revoked") // 已吊销、还没到期：删
	insertCredential(d, v, "d-still-valid", "5 days", "active")          // 没到期、没吊销：留

	if got := credentialJTIs(d, v.taskID); len(got) != 4 {
		t.Fatalf("造数：应有 4 条凭据，得到 %d 条", len(got))
	}
	eventsBefore := len(systemPruneEvents(d))

	// 每一轮有上限：上限 1 时只删一条——最早到期的那条（到期 31 天前的）
	deleted, err := loops.pruneTaskCredentials(d.ctx, d.pool, 30, 1)
	d.must(err)
	if deleted != 1 {
		t.Errorf("上限 1 的一轮应删 1 行，得到 %d", deleted)
	}
	if got := credentialJTIs(d, v.taskID); len(got) != 3 || got[0] != "b-expired-recently" {
		t.Errorf("上限 1 的一轮之后应剩 3 条，且到期最早的那条已删，得到 %v", got)
	}
	events := systemPruneEvents(d)
	if n := len(events) - eventsBefore; n != 1 {
		t.Fatalf("删了行的一轮应在系统链上记 1 条事件，实际新增 %d 条", n)
	}
	wantPruneEvent(t, events[len(events)-1], 1, 30,
		"a-expired-long-ago", "b-expired-recently", "c-revoked-still-valid", "d-still-valid", "hash-")

	// 再来一轮把剩下那条该删的删掉
	deleted, err = loops.pruneTaskCredentials(d.ctx, d.pool, 30, 500)
	d.must(err)
	if deleted != 1 {
		t.Errorf("第二轮应再删 1 行，得到 %d", deleted)
	}
	if got := credentialJTIs(d, v.taskID); len(got) != 2 {
		t.Errorf("两轮之后应剩 2 条（到期 5 天的与没到期的），得到 %v", got)
	}
	events = systemPruneEvents(d)
	if n := len(events) - eventsBefore; n != 2 {
		t.Errorf("两轮各删了行，系统链上应有 2 条事件，实际新增 %d 条", n)
	} else {
		wantPruneEvent(t, events[len(events)-1], 1, 30, "hash-")
	}

	// 没有可删的了：不删，也不记事件
	deleted, err = loops.pruneTaskCredentials(d.ctx, d.pool, 30, 500)
	d.must(err)
	if deleted != 0 {
		t.Errorf("没有可删的时应删 0 行，得到 %d", deleted)
	}
	if n := len(systemPruneEvents(d)) - eventsBefore; n != 2 {
		t.Errorf("没删掉行的一轮不应再记事件，实际新增 %d 条", n)
	}
}

// 保留期跟着配置走：同一条到期 10 天的记录，保留期 7 天时删、30 天时留；截止时间也随之变。
func TestRetention_PG_CredentialRetentionFollowsTheSetting(t *testing.T) {
	d := verifyDB(t)
	v := newVerifyingTask(d, nil)
	loops := newLoops(d)
	insertCredential(d, v, "ten-days-ago", "-10 days", "active")
	insertCredential(d, v, "five-days-ago", "-5 days", "active")

	deleted, err := loops.pruneTaskCredentials(d.ctx, d.pool, 7, 500)
	d.must(err)
	if deleted != 1 || len(credentialJTIs(d, v.taskID)) != 1 {
		t.Fatalf("保留期 7 天时应只删到期 10 天的那条：删了 %d 行，剩 %v", deleted, credentialJTIs(d, v.taskID))
	}
	events := systemPruneEvents(d)
	if len(events) == 0 {
		t.Fatal("删了行却没有在系统链上记事件")
	}
	wantPruneEvent(t, events[len(events)-1], 1, 7, "hash-")

	deleted, err = loops.pruneTaskCredentials(d.ctx, d.pool, 30, 500)
	d.must(err)
	if deleted != 0 {
		t.Errorf("到期 5 天的记录在保留期 30 天时不该删，删了 %d 行", deleted)
	}
	deleted, err = loops.pruneTaskCredentials(d.ctx, d.pool, 3, 500)
	d.must(err)
	if deleted != 1 || len(credentialJTIs(d, v.taskID)) != 0 {
		t.Errorf("保留期 3 天时应删掉到期 5 天的那条：删了 %d 行，剩 %v", deleted, credentialJTIs(d, v.taskID))
	}
}

// 审计写不进去：这一轮的删除整体回滚，记录还在，下一轮再删（不会出现「删了却没有审计」）。
func TestRetention_PG_PruneRollsBackWhenTheAuditWriteFails(t *testing.T) {
	d := verifyDB(t)
	v := newVerifyingTask(d, nil)
	loops := newLoops(d)
	insertCredential(d, v, "kept-when-audit-fails", "5 days", "revoked")
	eventsBefore := len(systemPruneEvents(d))

	loops.deps.recordSystem = func(context.Context, pgx.Tx, audit.Entry) (*audit.Event, error) {
		return nil, errors.New("audit unavailable")
	}
	if _, err := loops.pruneTaskCredentials(d.ctx, d.pool, 30, 500); err == nil {
		t.Fatal("审计写不进去时清理应当报错")
	}
	if got := credentialJTIs(d, v.taskID); len(got) != 1 {
		t.Errorf("审计写不进去时删除应回滚，记录应还在，实际剩 %v", got)
	}
	if n := len(systemPruneEvents(d)) - eventsBefore; n != 0 {
		t.Errorf("回滚的那一轮不应留下审计事件，实际新增 %d 条", n)
	}

	// 审计恢复之后下一轮把它删掉并记上事件
	loops.deps.recordSystem = nil
	deleted, err := loops.pruneTaskCredentials(d.ctx, d.pool, 30, 500)
	d.must(err)
	if deleted != 1 || len(credentialJTIs(d, v.taskID)) != 0 {
		t.Errorf("审计恢复后应删掉那条记录：删了 %d 行，剩 %v", deleted, credentialJTIs(d, v.taskID))
	}
	if n := len(systemPruneEvents(d)) - eventsBefore; n != 1 {
		t.Errorf("审计恢复后删了行应记 1 条事件，实际新增 %d 条", n)
	}
}

// 经由周期循环：保留期配成 0、或任务级凭据的总开关关闭，都不清理；两个都打开才清理并记事件。
func TestRetention_PG_TickPrunesTaskCredentials(t *testing.T) {
	d := verifyDB(t)
	v := newVerifyingTask(d, nil)
	insertCredential(d, v, "via-tick", "5 days", "revoked")
	eventsBefore := len(systemPruneEvents(d))

	// 配成 0：周期循环不碰任务级凭据，也不记事件
	loops := newLoops(d)
	loops.TaskCredentialEnforce = true
	loops.CredentialRetentionDays = 0
	_, err := loops.Tick(d.ctx, false)
	d.must(err)
	if got := credentialJTIs(d, v.taskID); len(got) != 1 {
		t.Errorf("保留期配成 0 时不该清理任务级凭据，剩 %d 条", len(got))
	}
	if n := len(systemPruneEvents(d)) - eventsBefore; n != 0 {
		t.Errorf("保留期配成 0 时不应有清理事件，实际新增 %d 条", n)
	}

	// 配了保留期、但任务级凭据的总开关关着：同样不清理
	loops.CredentialRetentionDays = 30
	loops.TaskCredentialEnforce = false
	loops.lastRetentionPrune = nil
	_, err = loops.Tick(d.ctx, false)
	d.must(err)
	if got := credentialJTIs(d, v.taskID); len(got) != 1 {
		t.Errorf("总开关关闭时不该清理任务级凭据，剩 %d 条", len(got))
	}
	if n := len(systemPruneEvents(d)) - eventsBefore; n != 0 {
		t.Errorf("总开关关闭时不应有清理事件，实际新增 %d 条", n)
	}

	// 保留期（配置项 task_credential_retention_days，缺省 30）与总开关都打开：已吊销的那条被删，并记一条事件
	loops.TaskCredentialEnforce = true
	loops.lastRetentionPrune = nil
	_, err = loops.Tick(d.ctx, false)
	d.must(err)
	if got := credentialJTIs(d, v.taskID); len(got) != 0 {
		t.Errorf("周期循环应删掉已吊销的凭据，还剩 %d 条", len(got))
	}
	events := systemPruneEvents(d)
	if n := len(events) - eventsBefore; n != 1 {
		t.Errorf("周期循环删了行应在系统链上记 1 条事件，实际新增 %d 条", n)
	} else {
		wantPruneEvent(t, events[len(events)-1], 1, 30, "via-tick", "hash-")
	}
}
