package credential

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
)

// 按任务的短期凭据（Runner 协议 1.3）连库的部分：签发、校验、换新、吊销与审计。走 HTTP 的整条链路（认领应答、
// 14 个任务级接口、反向用例的错误码）在 api 包的 task_credential_pgtest_test.go。
//
// 这里签出来的令牌只是测试夹具：断言的都只是性质（库里存的是摘要、审计里没有明文），不把令牌值写进任何输出。
// 断言错误码与事件类型时写的是字面量（同本包别的连库测试），不引用被测包的常量。

const (
	tcIssued   = "task_credential.issued"
	tcRevoked  = "task_credential.revoked"
	tcRejected = "task_credential.rejected"

	tcMismatch = "task_credential_mismatch"
	tcFencing  = "fencing_conflict"
)

// ─────────────────────────────────────────────────────────────
// 夹具
// ─────────────────────────────────────────────────────────────

// tcRow：task_credentials 的一行（读表取证，不经过被测包）。
type tcRow struct {
	taskID, workerID, jti, status, issuedFor, tokenHash string
	fencing                                             int64
	issuedAt, expiresAt                                 time.Time
	revokedAt                                           pgtype.Timestamptz
	revokeReason                                        pgtype.Text
}

func (r tcRow) reason() string {
	if !r.revokeReason.Valid {
		return ""
	}
	return r.revokeReason.String
}

// tcRowsOf：一个任务名下全部任务级凭据，按签发时间、签发编号排序。
func tcRowsOf(d *testDB, tx pgx.Tx, taskID string) []tcRow {
	d.t.Helper()
	rows, err := tx.Query(d.ctx, "SELECT task_id, worker_id, jti, fencing_token, issued_at, expires_at, status, "+
		"revoked_at, revoke_reason, token_hash, issued_for FROM task_credentials WHERE task_id = $1 "+
		"ORDER BY issued_at, jti", mustUUID(d, taskID))
	d.must(err)
	defer rows.Close()
	var out []tcRow
	for rows.Next() {
		var r tcRow
		d.must(rows.Scan(&r.taskID, &r.workerID, &r.jti, &r.fencing, &r.issuedAt, &r.expiresAt, &r.status,
			&r.revokedAt, &r.revokeReason, &r.tokenHash, &r.issuedFor))
		out = append(out, r)
	}
	d.must(rows.Err())
	return out
}

// tcRowOf：按签发编号取唯一的一行。
func tcRowOf(d *testDB, tx pgx.Tx, jti string) tcRow {
	d.t.Helper()
	var r tcRow
	d.must(tx.QueryRow(d.ctx, "SELECT task_id, worker_id, jti, fencing_token, issued_at, expires_at, status, "+
		"revoked_at, revoke_reason, token_hash, issued_for FROM task_credentials WHERE jti = $1", jti).
		Scan(&r.taskID, &r.workerID, &r.jti, &r.fencing, &r.issuedAt, &r.expiresAt, &r.status,
			&r.revokedAt, &r.revokeReason, &r.tokenHash, &r.issuedFor))
	return r
}

// tcFlow：租户 + 凭票据注册的工位 + 已被它认领的一个任务，以及那张认领时下发的任务级凭据。
type tcFlow struct {
	tenantID string
	worker   regWorker
	taskID   string
	fencing  int64
	cred     *TaskCredential
}

func (f *tcFlow) fenced() lease.Fenced {
	return lease.Fenced{TaskID: f.taskID, WorkerID: f.worker.workerID, FencingToken: f.fencing}
}

// claimedFlow：租户 + 工位 + 已认领的任务（还没签任务级凭据）。
func claimedFlow(d *testDB) *tcFlow {
	d.t.Helper()
	var f tcFlow
	tenantID, _, rw := registeredOnly(d, "h1")
	f.tenantID, f.worker = tenantID, rw
	var got claimedTask
	d.tx(func(tx pgx.Tx) {
		f.taskID = scopedTask(d, tx, tenantID, []string{})
		got, _ = claimTask(d, tx, tenantID, rw.workerID)
	})
	if got.taskID != f.taskID {
		d.t.Fatalf("队列交回来的任务不是刚造的那个")
	}
	f.fencing = got.fencingToken
	return &f
}

// tryIssue：另开一个事务签一张任务级凭据（错误原样带回并回滚）。
func tryIssue(d *testDB, taskID, workerID string, fencing int64, issuedFor string) (*TaskCredential, error) {
	d.t.Helper()
	var c *TaskCredential
	err := d.inTx(func(tx pgx.Tx) error {
		var err error
		c, err = d.cred.IssueTaskCredential(d.ctx, tx, taskID, workerID, fencing, issuedFor)
		return err
	})
	return c, err
}

// issuedFlow：claimedFlow 之后签一张认领时下发的凭据。
func issuedFlow(d *testDB) *tcFlow {
	d.t.Helper()
	f := claimedFlow(d)
	c, err := tryIssue(d, f.taskID, f.worker.workerID, f.fencing, "claim")
	if err != nil {
		d.t.Fatalf("IssueTaskCredential：%s", faultRepr(err))
	}
	if c == nil || c.Token == "" || c.JTI == "" {
		d.t.Fatalf("IssueTaskCredential 没有给出凭据")
	}
	f.cred = c
	return f
}

// authTask：另开一个事务做认证（同 renewWith 的写法：错误原样带回并回滚）。
func authTask(d *testDB, token string) (*TaskIdentity, *TaskRejection, error) {
	d.t.Helper()
	var identity *TaskIdentity
	var rejection *TaskRejection
	err := d.inTx(func(tx pgx.Tx) error {
		var err error
		identity, rejection, err = d.cred.AuthenticateTask(d.ctx, tx, token)
		return err
	})
	return identity, rejection, err
}

// eventsOfKind：一条链上某一类事件，按序号排序。
func eventsOfKind(events []eventRow, kind string) []eventRow {
	var out []eventRow
	for _, e := range events {
		if e.eventType == kind {
			out = append(out, e)
		}
	}
	return out
}

// revokedEventOf：任务链上一张凭据的 task_credential.revoked 事件。
func revokedEventOf(d *testDB, tx pgx.Tx, taskID, jti string) eventRow {
	d.t.Helper()
	for _, e := range eventsOf(d, tx, taskID) {
		if e.eventType == tcRevoked && e.keyText(d.t, "jti") == jti {
			return e
		}
	}
	d.t.Fatalf("任务 %s 的链上没有签发编号以 %s 开头那张凭据的 %s 事件", taskID, jti[:8], tcRevoked)
	return eventRow{}
}

// expectRevoked：一张凭据此刻已经作废——库里是已吊销、原因对得上、吊销时间是应用时钟的现在；任务链上有一条
// 原因相同的吊销事件；拿它认证是 401 auth_token_revoked。
func expectRevoked(d *testDB, f *tcFlow, jti, reason string) {
	d.t.Helper()
	d.tx(func(tx pgx.Tx) {
		row := tcRowOf(d, tx, jti)
		if row.status != "revoked" || !row.revokedAt.Valid {
			d.t.Fatalf("凭据行 status = %s、revoked_at = %v，应为 revoked 与一个时间", row.status, row.revokedAt)
		}
		if row.reason() != reason {
			d.t.Fatalf("吊销原因 = %q，应为 %q", row.reason(), reason)
		}
		if !row.revokedAt.Time.Equal(d.now()) {
			d.t.Fatalf("吊销时间 = %s，应为应用时钟的 %s", row.revokedAt.Time.UTC().Format(time.RFC3339),
				d.now().Format(time.RFC3339))
		}
		event := revokedEventOf(d, tx, f.taskID, jti)
		if event.actor != "system" || event.keyText(d.t, "reason") != reason {
			d.t.Fatalf("吊销事件 actor = %q、reason = %q，应为 system / %q", event.actor, event.keyText(d.t, "reason"), reason)
		}
	})
	if f.cred != nil && f.cred.JTI == jti {
		_, rejection, err := authTask(d, f.cred.Token)
		expect401(d.t, err, pyErrRevoked)
		if rejection == nil || rejection.Reason != pyErrRevoked {
			d.t.Fatalf("已吊销凭据的拒绝原因 = %+v，应为 %s", rejection, pyErrRevoked)
		}
	}
}

// ─────────────────────────────────────────────────────────────
// 表结构
// ─────────────────────────────────────────────────────────────

// 表存在、列齐全；签发编号唯一；按任务、按工位吊销用的两个索引在；状态与签发起因各只认两种取值。
func TestTaskCredentialSchema(t *testing.T) {
	d := newDB(t)
	var columns, indexes []string
	d.tx(func(tx pgx.Tx) {
		columns = columnTexts(d, tx, "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' "+
			"AND table_name = 'task_credentials' ORDER BY ordinal_position")
		indexes = columnTexts(d, tx, "SELECT indexname FROM pg_indexes WHERE schemaname = 'public' "+
			"AND tablename = 'task_credentials' ORDER BY 1")
	})
	wantColumns := []string{
		"credential_id", "task_id", "worker_id", "fencing_token", "jti", "issued_at", "expires_at", "status",
		"revoked_at", "revoke_reason", "token_hash", "issued_for",
	}
	if !slices.Equal(columns, wantColumns) {
		d.t.Fatalf("task_credentials 的列 = %v，应为 %v", columns, wantColumns)
	}
	wantIndexes := []string{
		"idx_task_credentials_jti", "idx_task_credentials_task", "idx_task_credentials_worker", "task_credentials_pkey",
	}
	if !slices.Equal(indexes, wantIndexes) {
		d.t.Fatalf("task_credentials 的索引 = %v，应为 %v", indexes, wantIndexes)
	}
	// 状态、签发起因各只认两种取值
	// 除了被测的那一列，其余各列都给合法的值：数据库先查非空，再查取值范围
	const insert = "INSERT INTO task_credentials (credential_id, task_id, worker_id, fencing_token, jti, issued_at, " +
		"expires_at, status, token_hash, issued_for) VALUES (gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), 1, " +
		"'x', now(), now() + interval '1 hour', %s, 'h', %s)"
	for name, sql := range map[string]string{
		"status 写 bogus":     fmt.Sprintf(insert, "'bogus'", "'claim'"),
		"issued_for 写 bogus": fmt.Sprintf(insert, "'active'", "'bogus'"),
	} {
		err := d.execExpectErr(sql)
		if err == nil || !strings.Contains(pgtest.Redact(err.Error()), "violates check constraint") {
			d.t.Errorf("%s：数据库应当拒绝（撞 CHECK），得到 %v", name, err)
		}
	}
	// 同一个签发编号只能登记一次
	f := issuedFlow(d)
	err := d.execExpectErr("INSERT INTO task_credentials (credential_id, task_id, worker_id, fencing_token, jti, issued_at, "+
		"expires_at, status, token_hash, issued_for) VALUES (gen_random_uuid(), $1, $2, $3, $4, now(), "+
		"now() + interval '1 hour', 'active', 'h', 'claim')",
		mustUUID(d, f.taskID), mustUUID(d, f.worker.workerID), f.fencing, f.cred.JTI)
	if err == nil || !strings.Contains(pgtest.Redact(err.Error()), "duplicate key value violates unique constraint") {
		d.t.Fatalf("同一个签发编号登记两次：数据库应当拒绝（唯一索引），得到 %v", err)
	}
}

// ─────────────────────────────────────────────────────────────
// 签发
// ─────────────────────────────────────────────────────────────

// 签发：令牌里的声明、库里的那一行（只有摘要）、任务链上的签发事件；任何表里都没有令牌明文。
func TestTaskCredentialIssueStoresOnlyADigestAndAudits(t *testing.T) {
	d := newDB(t)
	f := issuedFlow(d)
	token := f.cred.Token

	// 令牌里的声明（独立验签，不经过被测包的 Verify）
	claims := d.claimsOf(token, "task")
	for key, want := range map[string]string{
		"wid": f.worker.workerID, "tid": f.tenantID, "task": f.taskID, "jti": f.cred.JTI,
	} {
		if got := claimText(t, claims, key); got != want {
			t.Errorf("载荷 %s = %s，应为 %s", key, got, want)
		}
	}
	if got := claimInt(t, claims, "fence"); got != f.fencing {
		t.Errorf("载荷 fence = %d，应为 %d", got, f.fencing)
	}
	iat, exp := claimInt(t, claims, "iat"), claimInt(t, claims, "exp")
	if iat != d.now().Unix() || exp-iat != 24*60*60 {
		t.Errorf("载荷 iat / exp = %d / %d，应为 %d / 再过 24 小时", iat, exp, d.now().Unix())
	}
	if !f.cred.ExpiresAt.Equal(d.now().Add(24 * time.Hour)) {
		t.Errorf("签发结果的到期时间 = %s，应为 %s", f.cred.ExpiresAt, d.now().Add(24*time.Hour))
	}

	now := d.now()
	d.tx(func(tx pgx.Tx) {
		rows := tcRowsOf(d, tx, f.taskID)
		if len(rows) != 1 {
			t.Fatalf("任务名下有 %d 张凭据，应为 1 张", len(rows))
		}
		row := rows[0]
		switch {
		case row.jti != f.cred.JTI || row.taskID != f.taskID || row.workerID != f.worker.workerID || row.fencing != f.fencing:
			t.Errorf("凭据行记的任务 / 工位 / 代数 / 签发编号与签发时不一致")
		case row.status != "active" || row.issuedFor != "claim":
			t.Errorf("凭据行 status / issued_for = %s / %s，应为 active / claim", row.status, row.issuedFor)
		case row.revokedAt.Valid || row.revokeReason.Valid:
			t.Errorf("刚签发的凭据就有了吊销时间或原因：%v / %v", row.revokedAt, row.revokeReason)
		case row.tokenHash != refSHA256Hex(token):
			t.Errorf("库里的令牌摘要不是令牌的 sha256")
		case !row.issuedAt.Equal(now) || !row.expiresAt.Equal(now.Add(24*time.Hour)):
			t.Errorf("凭据行的签发 / 到期时间 = %s / %s，应为 %s / 24 小时后", row.issuedAt, row.expiresAt, now)
		}
		// 明文不落库：凭证、审计、任务、工位、租约各表逐行看
		for _, table := range []string{
			"task_credentials", "worker_credentials", "credential_grants", "audit_events", "audit_chains",
			"tasks", "workers", "leases",
		} {
			for _, text := range rowsText(d, tx, table) {
				if strings.Contains(text, token) {
					t.Errorf("%s 表里出现了令牌明文", table)
				}
			}
		}
		// 审计：任务链上一条签发事件，只记标识、时间与原因
		events := eventsOf(d, tx, f.taskID)
		issued := eventsOfKind(events, tcIssued)
		if len(issued) != 1 {
			t.Fatalf("任务链上签发事件 %d 条，应为 1 条：%v", len(issued), eventTypes(events))
		}
		event := issued[0]
		for _, c := range []struct{ key, want string }{
			{"task_id", f.taskID}, {"worker_id", f.worker.workerID}, {"jti", f.cred.JTI}, {"issued_for", "claim"},
			{"issued_at", now.Format("2006-01-02T15:04:05+00:00")},
			{"expires_at", now.Add(24 * time.Hour).Format("2006-01-02T15:04:05+00:00")},
		} {
			if got := event.keyText(t, c.key); got != c.want {
				t.Errorf("签发事件的 %s = %s，应为 %s", c.key, got, c.want)
			}
		}
		if event.actor != "system" {
			t.Errorf("签发事件的 actor = %s，应为 system", event.actor)
		}
		if strings.Contains(event.text(), token) {
			t.Errorf("签发事件里出现了令牌明文")
		}
		// 签发事件只记在任务链上
		if n := len(eventsOfKind(eventsOf(d, tx, f.worker.workerID), tcIssued)); n != 0 {
			t.Errorf("工位链上出现了 %d 条签发事件", n)
		}
		verifyChainOK(d, tx, f.taskID, int64(len(events)))
	})
}

// 签发的前提：任务此刻由这台工位、这一代持有。不满足时 409 credential_task_not_claimed，不落记录、不记审计。
func TestTaskCredentialIssueRequiresTheTaskToBeHeld(t *testing.T) {
	d := newDB(t)
	notHeld := func(t *testing.T, f *tcFlow, taskID, workerID string, fencing int64) {
		t.Helper()
		_, err := tryIssue(d, taskID, workerID, fencing, "claim")
		expectCode(t, err, pyErrTaskNotClaimed, 409)
		d.tx(func(tx pgx.Tx) {
			if n := countOf(d, tx, "task_credentials"); n != 0 {
				t.Errorf("被拒绝的签发还是落了 %d 条记录", n)
			}
			if n := len(eventsOfKind(eventsOf(d, tx, taskID), tcIssued)); n != 0 {
				t.Errorf("被拒绝的签发还是记了 %d 条审计", n)
			}
		})
	}
	t.Run("任务不存在", func(t *testing.T) {
		c := d.forCase(t)
		f := claimedFlow(c)
		notHeld(t, f, c.newID(), f.worker.workerID, f.fencing)
	})
	t.Run("任务还没被认领", func(t *testing.T) {
		c := d.forCase(t)
		tenantID, _, rw := registeredOnly(c, "h1")
		var queued string
		c.tx(func(tx pgx.Tx) { queued = scopedTask(c, tx, tenantID, []string{}) })
		notHeld(t, &tcFlow{worker: rw}, queued, rw.workerID, 0)
	})
	t.Run("栅栏代数不对", func(t *testing.T) {
		c := d.forCase(t)
		f := claimedFlow(c)
		notHeld(t, f, f.taskID, f.worker.workerID, f.fencing+1)
	})
	t.Run("任务是别的工位的", func(t *testing.T) {
		c := d.forCase(t)
		f := claimedFlow(c)
		var (
			held   claimedTask
			ok     bool
			queued string
		)
		c.tx(func(tx pgx.Tx) {
			other := register(c, tx, newTicket(c, tx, f.tenantID, 1), "h2")
			queued = scopedTask(c, tx, f.tenantID, []string{})
			held, ok = claimTask(c, tx, f.tenantID, other.workerID)
		})
		if !ok || held.taskID != queued || held.taskID == f.taskID {
			t.Fatalf("夹具：另一台工位应领到另一个任务")
		}
		notHeld(t, f, held.taskID, f.worker.workerID, held.fencingToken)
	})
	t.Run("任务已经交还工位", func(t *testing.T) {
		c := d.forCase(t)
		f := claimedFlow(c)
		c.tx(func(tx pgx.Tx) {
			markRunning(c, tx, f.taskID, f.worker.workerID, f.fencing)
			c.must(lease.Park(c.ctx, tx, f.fenced(), pgtest.SampleParked, nil))
		})
		notHeld(t, f, f.taskID, f.worker.workerID, f.fencing)
	})
	t.Run("任务在执行中被直接终结", func(t *testing.T) {
		c := d.forCase(t)
		f := claimedFlow(c)
		c.tx(func(tx pgx.Tx) {
			markRunning(c, tx, f.taskID, f.worker.workerID, f.fencing)
			c.must(lease.RejectRunning(c.ctx, tx, f.fenced(), "疑似提示词注入"))
		})
		notHeld(t, f, f.taskID, f.worker.workerID, f.fencing)
	})
	t.Run("签发起因不认识", func(t *testing.T) {
		c := d.forCase(t)
		f := claimedFlow(c)
		_, err := tryIssue(c, f.taskID, f.worker.workerID, f.fencing, "heartbeat")
		if err == nil {
			t.Fatalf("签发起因写 heartbeat：应当报错")
		}
		if _, ok := domain.AsError(err); ok {
			t.Fatalf("签发起因写 heartbeat：应当是编程错误，不是应答给客户端的错误，得到 %s", faultRepr(err))
		}
	})
}

// 到期时间：有截止时间取「截止 + 1 小时」与「签发 + 上限」里较早的；没有截止时间是「签发 + 上限」；
// 上限可以配置；截止时间早就过了也不是一签出来就过期。令牌里的 exp、库里的到期时间与签发结果是同一个时刻。
func TestTaskCredentialExpiryFollowsTheDeadlineAndTheCap(t *testing.T) {
	d := newDB(t)
	day, hour, minute := 24*time.Hour, time.Hour, time.Minute
	for _, c := range []struct {
		name         string
		deadline     time.Duration // 0 = 没有截止时间
		ttl          time.Duration // 0 = 缺省 24 小时
		want         time.Duration // 与 wantDeadline 二者取一
		wantDeadline bool          // 到期时间 = 截止时间 + 1 小时
	}{
		{name: "没有截止时间", want: day},
		{name: "截止时间在上限之内", deadline: 2 * hour, wantDeadline: true},
		{name: "截止时间晚于上限", deadline: 72 * hour, want: day},
		{name: "上限配置得更短", deadline: 10 * hour, ttl: 6 * hour, want: 6 * hour},
		{name: "截止时间压着更短的上限", deadline: 4 * hour, ttl: 6 * hour, wantDeadline: true},
		{name: "截止时间已经过了", deadline: -2 * hour, want: minute},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := d.forCase(t)
			f := claimedFlow(db)
			db.cred.TaskCredentialTTL = c.ttl
			if c.deadline != 0 {
				db.execSQL("UPDATE tasks SET deadline_at = $1 WHERE task_id = $2", db.now().Add(c.deadline),
					mustUUID(db, f.taskID))
			}
			want := db.now().Add(c.want)
			if c.wantDeadline {
				want = db.now().Add(c.deadline).Add(hour)
			}
			issued, err := tryIssue(db, f.taskID, f.worker.workerID, f.fencing, "claim")
			expectNoFault(t, err)
			if !issued.ExpiresAt.Equal(want) {
				t.Fatalf("到期时间 = %s，应为 %s", issued.ExpiresAt, want)
			}
			if exp := claimInt(t, db.claimsOf(issued.Token, "task"), "exp"); exp != want.Unix() {
				t.Fatalf("令牌里的 exp = %d，应为 %d", exp, want.Unix())
			}
			db.tx(func(tx pgx.Tx) {
				if row := tcRowOf(db, tx, issued.JTI); !row.expiresAt.Equal(want) {
					t.Fatalf("库里的到期时间 = %s，应为 %s", row.expiresAt, want)
				}
			})
		})
	}
}

// ─────────────────────────────────────────────────────────────
// 校验
// ─────────────────────────────────────────────────────────────

// 校验通过：带出这张凭据的身份——工位、租户、任务、代数、签发编号、到期时间，以及工位登记的协议版本。
// 同一个任务换新之后有两张同时有效，各自都能认证。
func TestTaskCredentialAuthenticateReturnsTheIdentity(t *testing.T) {
	d := newDB(t)
	f := issuedFlow(d)
	// 工位登记的是协议 1.3：一并带出（接口层据此决定工位令牌还能不能用在任务级接口上）
	d.execSQL("UPDATE workers SET protocol_minor = 13 WHERE worker_id = $1", mustUUID(d, f.worker.workerID))
	identity, rejection, err := authTask(d, f.cred.Token)
	expectNoFault(t, err)
	if identity == nil || rejection != nil {
		t.Fatalf("认证结果 = %v / %v，应为身份与 nil", identity, rejection)
	}
	want := &TaskIdentity{
		Worker:    WorkerIdentity{WorkerID: f.worker.workerID, TenantID: f.tenantID, JTI: f.cred.JTI, ProtocolMinor: 13},
		TaskID:    f.taskID,
		Fencing:   f.fencing,
		JTI:       f.cred.JTI,
		ExpiresAt: d.now().Add(24 * time.Hour),
	}
	want.Worker.ExpiresAt = want.ExpiresAt
	// 到期时间是同一个时刻即可：从库里读回来的带的是数据库会话的时区
	got, expect := *identity, *want
	got.ExpiresAt, got.Worker.ExpiresAt = got.ExpiresAt.UTC(), got.Worker.ExpiresAt.UTC()
	expect.ExpiresAt, expect.Worker.ExpiresAt = expect.ExpiresAt.UTC(), expect.Worker.ExpiresAt.UTC()
	if got != expect {
		t.Fatalf("认证带出的身份与签发时不一致：\n得到 %+v\n应为 %+v", got, expect)
	}
	// 签发起因 renew 的第二张：两张都有效，身份相同
	renewed, err := tryIssue(d, f.taskID, f.worker.workerID, f.fencing, "renew")
	expectNoFault(t, err)
	for name, token := range map[string]string{"认领时下发的": f.cred.Token, "换新的": renewed.Token} {
		if got, _, err := authTask(d, token); err != nil {
			t.Errorf("%s那张认证：%s", name, faultRepr(err))
		} else if got.TaskID != f.taskID || got.Fencing != f.fencing {
			t.Errorf("%s那张认证带出的任务 / 代数不对", name)
		}
	}
}

// 第 1 步（签名、类型、没有过期）不过的凭据：401 auth_invalid_token，并且不产生可记审计的拒绝——
// 签名都没过，载荷里的工位是冒充的，没有可信的归属。工位令牌与临时令牌当任务级凭据用也是这一类。
// 这些应答的文案是统一的 TaskCredentialInvalidMessage：不能从应答里看出是签名不对还是记录不存在（见下一个用例）。
func TestTaskCredentialAuthenticateRejectsTokensThatFailVerification(t *testing.T) {
	d := newDB(t)
	f := issuedFlow(d)
	payloadB64, signature, _ := strings.Cut(f.cred.Token, ".")
	payload, err := B64URLDecode(payloadB64)
	if err != nil {
		t.Fatalf("夹具：载荷段解不开")
	}
	// 改载荷、留着原签名
	altered := func(from, to string) string {
		text := strings.Replace(string(payload), from, to, 1)
		if text == string(payload) {
			t.Fatalf("夹具：载荷里找不到 %q", from)
		}
		return B64URLEncode([]byte(text)) + "." + signature
	}
	now := d.now().Unix()
	forged, err := Sign(TaskClaims(f.worker.workerID, f.tenantID, f.taskID, f.fencing, f.cred.JTI, now, now+3600),
		"another-signing-key", TaskTyp)
	if err != nil {
		t.Fatalf("夹具：签不出测试用的令牌")
	}
	scoped, err := Sign(ScopedClaims(f.worker.workerID, f.tenantID, f.taskID, d.newID(), "npm_token", "jti-scoped", now, now+3600),
		pgJWTSecret, ScopedTyp)
	if err != nil {
		t.Fatalf("夹具：签不出测试用的临时令牌")
	}
	for name, token := range map[string]string{
		"别的密钥签的":      forged,
		"载荷里的任务编号被改了": altered(f.taskID, d.newID()),
		"载荷里的工位编号被改了": altered(f.worker.workerID, d.newID()),
		"载荷里的栅栏代数被改了": altered(`"fence":`+strconv.FormatInt(f.fencing, 10), `"fence":`+strconv.FormatInt(f.fencing+1, 10)),
		"载荷里的签发编号被改了": altered(`"jti":"`+f.cred.JTI+`"`, `"jti":"`+d.newID()+`"`),
		"工位令牌":        f.worker.token,
		"临时令牌":        scoped,
		"不是令牌":        "not-a-token",
	} {
		identity, rejection, err := authTask(d, token)
		if identity != nil {
			t.Errorf("%s：认证竟然通过了", name)
		}
		fault := expect401(t, err, pyErrInvalid)
		if rejection != nil {
			t.Errorf("%s：第 1 步不过却带出了可记审计的拒绝（%+v）", name, *rejection)
		}
		if fault.Message != TaskCredentialInvalidMessage {
			t.Errorf("%s：验不了的凭据应答应是统一的一句，得到 %q", name, fault.Message)
		}
	}
	d.tx(func(tx pgx.Tx) {
		if n := len(eventsOfKind(eventsOf(d, tx, f.worker.workerID), tcRejected)); n != 0 {
			t.Errorf("签名都不过的凭据在工位链上留下了 %d 条拒绝事件", n)
		}
	})
}

// 第 2、3 步：记录不在库里、已吊销、库里已过期是 401；任务已经不在这台工位手上、代数变了是 409 fencing_conflict。
// 这两类拒绝都带出可记审计的原因。记录不在库里的凭据签名是对的，但它的应答与签名不对的凭据逐字相同
// （message 非空的用例盯住这一点）。
func TestTaskCredentialAuthenticateChecksTheRecordAndTheTask(t *testing.T) {
	d := newDB(t)
	for _, c := range []struct {
		name    string
		act     func(d *testDB, f *tcFlow)
		status  int
		code    string
		reason  string // 空 = 不带出拒绝（第 1 步就不过）
		message string // 非空 = 应答文案必须与它逐字相同
	}{
		{name: "记录不在库里", code: pyErrInvalid, reason: pyErrInvalid, status: 401, message: TaskCredentialInvalidMessage,
			act: func(d *testDB, f *tcFlow) {
				d.execSQL("DELETE FROM task_credentials WHERE jti = $1", f.cred.JTI)
			}},
		{name: "记录已被吊销", code: pyErrRevoked, reason: pyErrRevoked, status: 401,
			act: func(d *testDB, f *tcFlow) {
				err := d.inTx(func(tx pgx.Tx) error {
					_, err := d.cred.RevokeTaskCredentials(d.ctx, tx, f.taskID, "failed")
					return err
				})
				expectNoFault(t, err)
			}},
		{name: "库里的到期时间已过", code: pyErrExpired, reason: pyErrExpired, status: 401,
			act: func(d *testDB, f *tcFlow) {
				d.execSQL("UPDATE task_credentials SET expires_at = $1 WHERE jti = $2", d.now().Add(-time.Second), f.cred.JTI)
			}},
		{name: "令牌自己的到期时间已过", code: pyErrExpired, status: 401,
			act: func(d *testDB, f *tcFlow) { d.clock.advance(24 * time.Hour) }},
		{name: "任务已经离开工位", code: tcFencing, reason: tcFencing, status: 409,
			act: func(d *testDB, f *tcFlow) {
				d.tx(func(tx pgx.Tx) {
					markRunning(d, tx, f.taskID, f.worker.workerID, f.fencing)
					markVerifying(d, tx, f.taskID, f.worker.workerID, f.fencing, "ref")
					completeTask(d, tx, f.taskID, f.worker.workerID, f.fencing)
				})
			}},
		{name: "任务在执行中被直接终结", code: tcFencing, reason: tcFencing, status: 409,
			act: func(d *testDB, f *tcFlow) {
				d.tx(func(tx pgx.Tx) {
					markRunning(d, tx, f.taskID, f.worker.workerID, f.fencing)
					d.must(lease.RejectRunning(d.ctx, tx, f.fenced(), "疑似提示词注入"))
				})
			}},
		{name: "栅栏代数变了", code: tcFencing, reason: tcFencing, status: 409,
			act: func(d *testDB, f *tcFlow) {
				d.execSQL("UPDATE tasks SET fencing_token = fencing_token + 1 WHERE task_id = $1", mustUUID(d, f.taskID))
			}},
		{name: "工位被挪到了别的租户", code: pyErrInvalid, reason: pyErrInvalid, status: 401, message: TaskCredentialInvalidMessage,
			act: func(d *testDB, f *tcFlow) {
				var other string
				d.tx(func(tx pgx.Tx) { other = seedTenant(d, tx) })
				d.execSQL("UPDATE workers SET tenant_id = $1 WHERE worker_id = $2", mustUUID(d, other), mustUUID(d, f.worker.workerID))
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := d.forCase(t)
			f := issuedFlow(d)
			c.act(d, f)
			identity, rejection, err := authTask(d, f.cred.Token)
			if identity != nil {
				t.Fatalf("认证竟然通过了")
			}
			fault := expectCode(t, err, c.code, c.status)
			if c.message != "" && fault.Message != c.message {
				t.Errorf("应答文案是 %q，应为 %q（与签名不对的凭据逐字相同）", fault.Message, c.message)
			}
			if c.reason == "" {
				if rejection != nil {
					t.Fatalf("第 1 步不过却带出了拒绝（%+v）", *rejection)
				}
				return
			}
			if rejection == nil || rejection.Reason != c.reason {
				t.Fatalf("拒绝原因 = %+v，应为 %s", rejection, c.reason)
			}
			if rejection.WorkerID != f.worker.workerID || rejection.TaskID != f.taskID || rejection.JTI != f.cred.JTI {
				t.Fatalf("拒绝里记的工位 / 任务 / 签发编号与凭据里的不一致：%+v", *rejection)
			}
		})
	}
}

// ─────────────────────────────────────────────────────────────
// 吊销时机
// ─────────────────────────────────────────────────────────────

// 任务离开工位的每一种方式之后，库里的记录都已吊销、原因对得上、任务链上有吊销事件；再吊销一次是空操作。
// 这里的「动作」照搬调用点：先推进任务（lease 的真函数），再调 RevokeForTask / RevokeTaskCredentials。
func TestTaskCredentialRevokedWhenTheTaskLeavesTheWorker(t *testing.T) {
	d := newDB(t)
	type step struct {
		name   string
		reason string
		act    func(d *testDB, tx pgx.Tx, f *tcFlow)
	}
	for _, c := range []step{
		{"上报结果", "result_reported", func(d *testDB, tx pgx.Tx, f *tcFlow) {
			markRunning(d, tx, f.taskID, f.worker.workerID, f.fencing)
			markVerifying(d, tx, f.taskID, f.worker.workerID, f.fencing, "ref")
			_, err := d.cred.RevokeForTask(d.ctx, tx, f.taskID, "result_reported")
			d.must(err)
		}},
		{"上报失败", "failed", func(d *testDB, tx pgx.Tx, f *tcFlow) {
			markRunning(d, tx, f.taskID, f.worker.workerID, f.fencing)
			in := lease.Failure{Fenced: f.fenced(), Error: "boom"}
			if _, err := lease.MarkFailed(d.ctx, tx, in); err != nil {
				d.must(err)
			}
			_, err := d.cred.RevokeForTask(d.ctx, tx, f.taskID, "failed")
			d.must(err)
		}},
		{"被取消", "cancelled", func(d *testDB, tx pgx.Tx, f *tcFlow) {
			markRunning(d, tx, f.taskID, f.worker.workerID, f.fencing)
			_, err := lease.Cancel(d.ctx, tx, f.taskID, "cancelled_by_user", true)
			d.must(err)
			_, err = d.cred.RevokeForTask(d.ctx, tx, f.taskID, "cancelled")
			d.must(err)
		}},
		{"校验通过", "verified", func(d *testDB, tx pgx.Tx, f *tcFlow) {
			markRunning(d, tx, f.taskID, f.worker.workerID, f.fencing)
			markVerifying(d, tx, f.taskID, f.worker.workerID, f.fencing, "ref")
			completeTask(d, tx, f.taskID, f.worker.workerID, f.fencing)
			_, err := d.cred.RevokeForTask(d.ctx, tx, f.taskID, "verified")
			d.must(err)
		}},
		{"租约过期", "lease_expired", func(d *testDB, tx pgx.Tx, f *tcFlow) {
			markRunning(d, tx, f.taskID, f.worker.workerID, f.fencing)
			_, err := tx.Exec(d.ctx, "UPDATE tasks SET lease_expires_at = now() - interval '1 second' WHERE task_id = $1",
				mustUUID(d, f.taskID))
			d.must(err)
			reaped, err := lease.ReapExpired(d.ctx, tx)
			d.must(err)
			if len(reaped) != 1 || reaped[0].TaskID != f.taskID {
				d.t.Fatalf("reaper 应回收这一个任务，得到 %v", reaped)
			}
			_, err = d.cred.RevokeForTask(d.ctx, tx, f.taskID, "lease_expired")
			d.must(err)
		}},
		{"提问或申请审批被拒", "approval_rejected", func(d *testDB, tx pgx.Tx, f *tcFlow) {
			markRunning(d, tx, f.taskID, f.worker.workerID, f.fencing)
			d.must(lease.Park(d.ctx, tx, f.fenced(), pgtest.SampleParked, nil))
			_, err := d.cred.RevokeForTask(d.ctx, tx, f.taskID, "approval_rejected")
			d.must(err)
		}},
		{"交还工位后按状态吊销", pgtest.SampleParked, func(d *testDB, tx pgx.Tx, f *tcFlow) {
			markRunning(d, tx, f.taskID, f.worker.workerID, f.fencing)
			d.must(lease.Park(d.ctx, tx, f.fenced(), pgtest.SampleParked, nil))
			_, err := d.cred.RevokeTaskCredentials(d.ctx, tx, f.taskID, pgtest.SampleParked)
			d.must(err)
		}},
		{"交还工位后按原因吊销", "result_reported", func(d *testDB, tx pgx.Tx, f *tcFlow) {
			markRunning(d, tx, f.taskID, f.worker.workerID, f.fencing)
			d.must(lease.Park(d.ctx, tx, f.fenced(), pgtest.SampleParked, nil))
			_, err := d.cred.RevokeForTask(d.ctx, tx, f.taskID, "result_reported")
			d.must(err)
		}},
		{"执行中被直接终结", "approval_rejected", func(d *testDB, tx pgx.Tx, f *tcFlow) {
			markRunning(d, tx, f.taskID, f.worker.workerID, f.fencing)
			d.must(lease.RejectRunning(d.ctx, tx, f.fenced(), "疑似提示词注入"))
			_, err := d.cred.RevokeForTask(d.ctx, tx, f.taskID, "approval_rejected")
			d.must(err)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := d.forCase(t)
			f := issuedFlow(d)
			var before int
			d.tx(func(tx pgx.Tx) {
				c.act(d, tx, f)
				before = len(eventsOfKind(eventsOf(d, tx, f.taskID), tcRevoked))
			})
			if before != 1 {
				t.Fatalf("任务链上吊销事件 %d 条，应为 1 条", before)
			}
			expectRevoked(d, f, f.cred.JTI, c.reason)
			// 再吊销一次：没有可吊销的，不报错、不多记
			if err := d.inTx(func(tx pgx.Tx) error {
				_, err := d.cred.RevokeForTask(d.ctx, tx, f.taskID, c.reason)
				return err
			}); err != nil {
				t.Fatalf("重复吊销：%s", faultRepr(err))
			}
			d.tx(func(tx pgx.Tx) {
				if n := len(eventsOfKind(eventsOf(d, tx, f.taskID), tcRevoked)); n != 1 {
					t.Fatalf("重复吊销之后吊销事件 %d 条，应仍是 1 条", n)
				}
			})
		})
	}
}

// 重新认领：上一轮的任务级凭据在 IssueForClaim 里被作废（原因 superseded_by_reclaim），新一轮拿到的是另一张。
// 认领路径原本就会调用 IssueForClaim（签发临时令牌的那一步），所以调用点不用改。
func TestTaskCredentialSupersededWhenTheTaskIsReclaimed(t *testing.T) {
	d := newDB(t)
	f := issuedFlow(d)
	old := f.cred
	newFencing := f.fencing + 2 // reaper 一次、认领一次，各加 1；下面以认领实际拿到的为准
	d.tx(func(tx pgx.Tx) {
		// 租约过期：reaper 收回（栅栏代数 +1），调度循环把任务重新排队
		markRunning(d, tx, f.taskID, f.worker.workerID, f.fencing)
		_, err := tx.Exec(d.ctx, "UPDATE tasks SET lease_expires_at = now() - interval '1 second' WHERE task_id = $1",
			mustUUID(d, f.taskID))
		d.must(err)
		reaped, err := lease.ReapExpired(d.ctx, tx)
		d.must(err)
		if len(reaped) != 1 || reaped[0].TaskID != f.taskID {
			d.t.Fatalf("reaper 应回收这一个任务，得到 %v", reaped)
		}
		status, err := lease.RequeueAfterExpiry(d.ctx, tx, f.taskID)
		d.must(err)
		if status != "queued" {
			d.t.Fatalf("过期任务重新排队后的状态 = %s", status)
		}
		_, err = tx.Exec(d.ctx, "UPDATE tasks SET next_retry_at = NULL WHERE task_id = $1", mustUUID(d, f.taskID))
		d.must(err)
		// 同一台工位重新认领：新的一代
		got, ok := claimTask(d, tx, f.tenantID, f.worker.workerID)
		if !ok || got.taskID != f.taskID || got.fencingToken <= f.fencing {
			d.t.Fatalf("重新认领应拿到同一个任务、新的代数")
		}
		newFencing = got.fencingToken
		grants, err := d.cred.IssueForClaim(d.ctx, tx, got.taskID, f.worker.workerID, f.tenantID, []string{}, lease.LeaseTTL)
		d.must(err)
		if len(grants) != 0 {
			d.t.Fatalf("任务没有声明 scope，不应签发临时令牌，得到 %d 张", len(grants))
		}
	})
	expectRevoked(d, f, old.JTI, "superseded_by_reclaim")
	// 新一代的凭据照常签发；旧的那张已经用过，不能用
	renewed, err := tryIssue(d, f.taskID, f.worker.workerID, newFencing, "claim")
	expectNoFault(t, err)
	if renewed.JTI == old.JTI {
		t.Fatalf("新一轮签出的凭据与上一轮是同一张")
	}
	if _, _, err := authTask(d, renewed.Token); err != nil {
		t.Fatalf("新一轮的凭据认证：%s", faultRepr(err))
	}
	d.tx(func(tx pgx.Tx) {
		rows := tcRowsOf(d, tx, f.taskID)
		// 两张凭据的签发时间是测试时钟的同一个时刻，tcRowsOf 按签发时间加随机编号排序，先后不固定：按状态各找一张
		var revoked, active *tcRow
		for i := range rows {
			switch rows[i].status {
			case "revoked":
				revoked = &rows[i]
			case "active":
				active = &rows[i]
			}
		}
		if len(rows) != 2 || revoked == nil || active == nil || revoked.jti != old.JTI || active.fencing != newFencing {
			t.Fatalf("两轮的凭据行应为「上一轮已吊销、这一轮有效、代数 +1」")
		}
		if n := len(eventsOfKind(eventsOf(d, tx, f.taskID), tcIssued)); n != 2 {
			t.Fatalf("任务链上签发事件 %d 条，应为 2 条", n)
		}
	})
}

// 管理员吊销工位：这张工位名下的任务级凭据全部作废，原因是管理员填的那一个；工位令牌同时作废。
func TestTaskCredentialRevokedWithTheWorker(t *testing.T) {
	d := newDB(t)
	f := issuedFlow(d)
	reason := "工位失联，管理员吊销"
	err := d.inTx(func(tx pgx.Tx) error {
		_, err := d.cred.RevokeWorker(d.ctx, tx, f.worker.workerID, reason)
		return err
	})
	expectNoFault(t, err)
	expectRevoked(d, f, f.cred.JTI, reason)
	d.tx(func(tx pgx.Tx) {
		// 工位链上的 credential.revoked_worker 带上了任务级凭据的签发编号（只记标识）
		var events []eventRow
		for _, e := range eventsOf(d, tx, f.worker.workerID) {
			if e.eventType == "credential.revoked_worker" {
				events = append(events, e)
			}
		}
		if len(events) != 1 {
			t.Fatalf("工位链上 credential.revoked_worker 事件 %d 条，应为 1 条", len(events))
		}
		if got := fmt.Sprint(events[0].key(t, "task_credential_jtis")); got != "["+f.cred.JTI+"]" {
			t.Fatalf("credential.revoked_worker 的 task_credential_jtis = %s，应只含这一张凭据的签发编号", got)
		}
		if got := events[0].keyText(t, "reason"); got != reason {
			t.Fatalf("credential.revoked_worker 的 reason = %q，应为 %q", got, reason)
		}
	})
	// 工位令牌同时也作废了
	err = d.inTx(func(tx pgx.Tx) error {
		_, err := d.cred.AuthenticateWorker(d.ctx, tx, f.worker.token)
		return err
	})
	expect401(t, err, pyErrRevoked)
}

// ─────────────────────────────────────────────────────────────
// 拒绝审计
// ─────────────────────────────────────────────────────────────

// 同一张凭据、同一个原因的拒绝只记第一次（记在凭据里那个工位的工位链上）；原因不同照常记；
// 只记标识：接口路径、原因、任务、工位、签发编号。工位编号不是 UUID 时没有链可记，不报错。
func TestTaskCredentialRejectionIsAuditedOncePerReason(t *testing.T) {
	d := newDB(t)
	f := issuedFlow(d)
	const path = "/v1/runners/tasks/{task_id}/start"
	note := func(r TaskRejection) (bool, error) {
		var recorded bool
		err := d.inTx(func(tx pgx.Tx) error {
			var err error
			recorded, err = d.cred.NoteTaskCredentialRejected(d.ctx, tx, r, path)
			return err
		})
		return recorded, err
	}
	first := TaskRejection{Reason: tcFencing, WorkerID: f.worker.workerID, TaskID: f.taskID, JTI: f.cred.JTI}
	for i := 0; i < 3; i++ {
		recorded, err := note(first)
		expectNoFault(t, err)
		if recorded != (i == 0) {
			t.Fatalf("同一凭据同一原因的第 %d 次拒绝：记了 = %v", i+1, recorded)
		}
	}
	another := first
	another.Reason = pyErrRevoked
	if recorded, err := note(another); err != nil || !recorded {
		t.Fatalf("同一凭据换一个原因：记了 = %v（%v），应为 true", recorded, err)
	}
	if recorded, err := note(TaskRejection{Reason: tcMismatch, WorkerID: "not-a-uuid", JTI: "jti-x"}); err != nil || recorded {
		t.Fatalf("工位编号不是 UUID：记了 = %v（%v），应为 false 且不报错", recorded, err)
	}

	d.tx(func(tx pgx.Tx) {
		events := eventsOf(d, tx, f.worker.workerID)
		var rejected []eventRow
		for _, e := range events {
			if e.eventType == tcRejected {
				rejected = append(rejected, e)
			}
		}
		if len(rejected) != 2 {
			t.Fatalf("工位链上拒绝事件 %d 条，应为 2 条：%v", len(rejected), eventTypes(events))
		}
		for i, reason := range []string{tcFencing, pyErrRevoked} {
			e := rejected[i]
			for key, want := range map[string]string{
				"path": path, "reason": reason, "task_id": f.taskID, "worker_id": f.worker.workerID, "jti": f.cred.JTI,
			} {
				if got := e.keyText(t, key); got != want {
					t.Errorf("拒绝事件的 %s = %s，应为 %s", key, got, want)
				}
			}
			if e.actor != "system" {
				t.Errorf("拒绝事件的 actor = %s，应为 system", e.actor)
			}
			if strings.Contains(e.text(), f.cred.Token) {
				t.Errorf("拒绝事件里出现了令牌明文")
			}
		}
		// 拒绝不记在任务链上；链本身可校验
		if n := len(eventsOfKind(eventsOf(d, tx, f.taskID), tcRejected)); n != 0 {
			t.Errorf("任务链上出现了 %d 条拒绝事件", n)
		}
		verifyChainOK(d, tx, f.worker.workerID, int64(len(events)))
	})
}

// ─────────────────────────────────────────────────────────────
// 换新
// ─────────────────────────────────────────────────────────────

// 换新：剩余有效期不足三分之一时才换；刚换过不换；旧的那张到自己的到期时间为止一直能用，新的也能用；
// 这台工位手上还没有凭据时（例如开关在任务执行途中打开）补发一张。
func TestTaskCredentialRenewedWhenAThirdRemains(t *testing.T) {
	d := newDB(t)
	d.cred.TaskCredentialTTL = 3 * time.Hour // 一张凭据 3 小时：剩余不足 1 小时才换新
	f := claimedFlow(d)
	renew := func() (*TaskCredential, error) {
		d.t.Helper()
		var c *TaskCredential
		err := d.inTx(func(tx pgx.Tx) error {
			var err error
			c, err = d.cred.RenewTaskCredential(d.ctx, tx, f.taskID, f.worker.workerID, f.fencing)
			return err
		})
		return c, err
	}
	// 认领时没有下发：第一次心跳补发一张
	first, err := renew()
	expectNoFault(t, err)
	if first == nil {
		t.Fatalf("手上没有凭据时心跳应补发一张")
	}
	d.tx(func(tx pgx.Tx) {
		if row := tcRowOf(d, tx, first.JTI); row.issuedFor != "renew" || row.status != "active" {
			t.Fatalf("补发的凭据行 = %s / %s，应为 renew / active", row.issuedFor, row.status)
		}
		e := eventsOfKind(eventsOf(d, tx, f.taskID), tcIssued)
		if len(e) != 1 {
			t.Fatalf("任务链上签发事件 %d 条，应为 1 条", len(e))
		}
	})
	// 刚换过、以及剩余恰好三分之一：不换
	for _, wait := range []time.Duration{0, 2 * time.Hour} {
		d.clock.advance(wait)
		if again, err := renew(); err != nil || again != nil {
			t.Fatalf("剩余有效期还够时换新 = %v（%v），应为不换", again != nil, err)
		}
	}
	// 剩余不足三分之一：换一张新的，旧的不作废
	d.clock.advance(time.Second)
	second, err := renew()
	expectNoFault(t, err)
	if second == nil || second.JTI == first.JTI {
		t.Fatalf("剩余不足三分之一时应换一张新的凭据")
	}
	d.tx(func(tx pgx.Tx) {
		rows := tcRowsOf(d, tx, f.taskID)
		if len(rows) != 2 || rows[0].status != "active" || rows[1].status != "active" || rows[1].issuedFor != "renew" {
			t.Fatalf("换新之后应有两张都有效的凭据（第二张的签发起因是 renew）")
		}
		if n := len(eventsOfKind(eventsOf(d, tx, f.taskID), tcIssued)); n != 2 {
			t.Fatalf("任务链上签发事件 %d 条，应为 2 条", n)
		}
	})
	for name, token := range map[string]string{"旧的": first.Token, "新的": second.Token} {
		if identity, _, err := authTask(d, token); err != nil || identity == nil {
			t.Errorf("%s凭据在旧的到期之前认证：%s", name, faultRepr(err))
		}
	}
	// 过了旧的到期时间：旧的不能再用，新的照常
	d.clock.advance(2 * time.Hour)
	if _, rejection, err := authTask(d, first.Token); true {
		expect401(t, err, pyErrExpired)
		if rejection != nil {
			t.Fatalf("令牌自己过期却带出了拒绝（%+v）", *rejection)
		}
	}
	if identity, _, err := authTask(d, second.Token); err != nil || identity == nil {
		t.Fatalf("新的凭据认证：%s", faultRepr(err))
	}
	// 任务已经不在工位手上：换新与签发同一个前提
	d.tx(func(tx pgx.Tx) {
		markRunning(d, tx, f.taskID, f.worker.workerID, f.fencing)
		markVerifying(d, tx, f.taskID, f.worker.workerID, f.fencing, "ref")
		completeTask(d, tx, f.taskID, f.worker.workerID, f.fencing)
	})
	// 换新与签发同一个前提：先核对任务是否仍在工位手上——不在就 409，不论此刻用不用得着换
	if c, err := renew(); err == nil || c != nil {
		t.Fatalf("任务已离开工位时换新 = %v（%v），应被拒绝", c != nil, err)
	} else {
		expectCode(t, err, pyErrTaskNotClaimed, 409)
	}
}
