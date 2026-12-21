package credential

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// 工位令牌续期：只认仍有效的令牌；链有上限；旧令牌只活一个宽限期。
// 上限的部署配置（OHPCD_CONTROL_WORKER_TOKEN_MAX_LINEAGE_DAYS）在这里就是被测服务的 MaxLineageDays，
// 缺省值是 30 天。

func TestWorkerTokenRenewRenewReturnsFreshTokenAndKeepsLineage(t *testing.T) {
	d := newDB(t)
	_, ticket, rw := registeredOnly(d, "h1")
	var before, after, newRow credRow
	var ident *WorkerIdentity
	var issued *IssuedToken
	var events []eventRow
	var used int
	d.tx(func(tx pgx.Tx) {
		var err error
		before = credRowOf(d, tx, claimText(t, d.claimsOf(rw.token, "worker"), "jti"))
		ident, err = d.cred.AuthenticateWorker(d.ctx, tx, rw.token)
		expectNoFault(t, err)
		issued, err = d.cred.RenewWorkerToken(d.ctx, tx, *ident)
		expectNoFault(t, err)
		after = credRowOf(d, tx, ident.JTI)
		newRow = credRowOf(d, tx, issued.JTI)
		events = eventsOf(d, tx, rw.workerID)
		verifyChainOK(d, tx, rw.workerID, 2)
		used = usedOf(d, tx, ticket.TicketID)
	})
	if issued.Token == rw.token || issued.JTI == ident.JTI {
		t.Fatal("续期必须给出一枚新令牌")
	}
	if !issued.ExpiresAt.After(d.now().Add(23 * time.Hour)) {
		t.Fatalf("新令牌 %s 就到期，应当在 23 小时之后", issued.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if newRow.revokedAt.Valid {
		t.Fatalf("新令牌不该被吊销，revoked_at = %s", newRow.revokedAt.Time.UTC().Format(time.RFC3339))
	}
	if !newRow.lineageSince.Equal(before.lineageSince) {
		t.Fatal("续期继承血统起点")
	}
	if after.revokedAt.Valid {
		t.Fatal("出示的那枚不作废，只缩短")
	}
	now := d.now()
	if lo, hi := now.Add(9*time.Minute), now.Add(10*time.Minute+time.Second); after.expiresAt.Before(lo) || after.expiresAt.After(hi) {
		t.Fatalf("出示的那枚应只剩一个宽限期：expires_at = %s，应在 [%s, %s]",
			after.expiresAt.UTC().Format(time.RFC3339), lo.Format(time.RFC3339), hi.Format(time.RFC3339))
	}
	if used != 1 {
		t.Fatalf("续期不消耗票据：used_count = %d", used)
	}
	if got, want := eventTypes(events), []string{"worker.registered", "worker.token_renewed"}; !slices.Equal(got, want) {
		t.Fatalf("工位链的事件是 %v，应为 %v", got, want)
	}
	ev := events[len(events)-1]
	if ev.actor != "worker:"+rw.workerID {
		t.Fatalf("续期事件的 actor 是 %q", ev.actor)
	}
	if ev.keyText(t, "from_jti") != ident.JTI || ev.keyText(t, "to_jti") != issued.JTI {
		t.Fatalf("续期事件的 from / to jti 不对：%s", ev.payload)
	}
	if got := canon(t, ev.key(t, "revoked_jtis")); got != "[]" {
		t.Fatalf("续期事件的 revoked_jtis 是 %s，应为 []", got)
	}
	if strings.Contains(ev.payload, rw.token) || strings.Contains(ev.payload, issued.Token) {
		t.Fatal("续期事件的载荷里出现了令牌")
	}
	// 跨事务仍然认得新令牌
	fresh, err := d.authWorker(issued.Token)
	expectNoFault(t, err)
	if fresh.JTI != issued.JTI || !fresh.ExpiresAt.Equal(issued.ExpiresAt) {
		t.Fatalf("认证出来的新令牌是 (%s, %s)，应为 (%s, %s)",
			fresh.JTI, fresh.ExpiresAt.UTC().Format(time.RFC3339), issued.JTI, issued.ExpiresAt.UTC().Format(time.RFC3339))
	}
}

func TestWorkerTokenRenewChainCanBeRenewedRepeatedlyUntilTheCap(t *testing.T) {
	d := newDB(t)
	// 上限按部署配置；这里钉 7 天，让下面「8 天前」确实超限（配置里可能把它设成别的值）
	d.cred.MaxLineageDays = 7
	tenantID, _, rw := registeredOnly(d, "h1")
	first, err := renewWith(d, rw.token)
	expectNoFault(t, err)
	second, err := renewWith(d, first.Token)
	expectNoFault(t, err)
	d.tx(func(tx pgx.Tx) {
		rows, err := tx.Query(d.ctx, "SELECT jti, lineage_since FROM worker_credentials ORDER BY issued_at, jti")
		d.must(err)
		defer rows.Close()
		var lineages []time.Time
		for rows.Next() {
			var jti string
			var lineage time.Time
			d.must(rows.Scan(&jti, &lineage))
			lineages = append(lineages, lineage)
		}
		d.must(rows.Err())
		if len(lineages) != 3 {
			t.Fatalf("续期两轮后应当有 3 行凭证，得到 %d", len(lineages))
		}
		for _, lineage := range lineages[1:] {
			if !lineage.Equal(lineages[0]) {
				t.Fatalf("同一链的 lineage_since 应当相同：%v", lineages)
			}
		}
		verifyChainOK(d, tx, rw.workerID, 3)
	})
	// 离血统起点超过上限：拒绝续期，只能重新注册；不产生新行、不写审计
	d.exec("UPDATE worker_credentials SET lineage_since = now() - interval '8 days'")
	d.tx(func(tx pgx.Tx) {
		ident, err := d.cred.AuthenticateWorker(d.ctx, tx, second.Token)
		expectNoFault(t, err)
		_, err = d.cred.RenewWorkerToken(d.ctx, tx, *ident)
		expect401(t, err, pyErrLineageExpired)
	})
	d.tx(func(tx pgx.Tx) {
		if n := countOf(d, tx, "worker_credentials"); n != 3 {
			t.Fatalf("被拒的续期不产生新行：worker_credentials 有 %d 行，应为 3", n)
		}
		if n := len(eventsOf(d, tx, rw.workerID)); n != 3 {
			t.Fatalf("被拒的续期不写审计：工位链有 %d 条事件，应为 3", n)
		}
	})
	// 重新注册（凭票据）开启新的血统；旧链的令牌按注册语义不受影响
	var again regWorker
	var row credRow
	d.tx(func(tx pgx.Tx) {
		ticket2 := newTicket(d, tx, tenantID, 1)
		again = register(d, tx, ticket2, "h1")
		row = credRowOf(d, tx, claimText(t, d.claimsOf(again.token, "worker"), "jti"))
	})
	if again.workerID != rw.workerID {
		t.Fatalf("同主机名重新注册应当复用工位 %s，得到 %s", rw.workerID, again.workerID)
	}
	if !row.lineageSince.After(d.now().Add(-5 * time.Minute)) {
		t.Fatalf("重新注册应当开启新的血统：lineage_since = %s", row.lineageSince.UTC().Format(time.RFC3339))
	}
}

func TestWorkerTokenRenewLineageCapFollowsSettingsAndZeroMeansNoCap(t *testing.T) {
	d := newDB(t)
	// 缺省 30 天：31 天前起头的链拒续
	_, _, rw := registeredOnly(d, "h1")
	d.exec("UPDATE worker_credentials SET lineage_since = now() - interval '31 days'")
	_, err := renewWith(d, rw.token)
	expect401(t, err, pyErrLineageExpired)
	// 0 = 不封顶：同一枚令牌照样能续，新令牌继承原起点（不偷偷开新链）
	d.cred.MaxLineageDays = 0
	issued, err := renewWith(d, rw.token)
	expectNoFault(t, err)
	d.tx(func(tx pgx.Tx) {
		row := credRowOf(d, tx, issued.JTI)
		if !row.lineageSince.Before(d.now().Add(-30 * 24 * time.Hour)) {
			t.Fatalf("不封顶时新令牌应继承 31 天前的起点，得到 %s", row.lineageSince.UTC().Format(time.RFC3339))
		}
	})
}

func TestWorkerTokenRenewRevokesEveryOtherLiveTokenOfThisWorkerOnly(t *testing.T) {
	d := newDB(t)
	tenantID, _, a := registeredOnly(d, "h1")
	var b, other, bAgain regWorker
	d.tx(func(tx pgx.Tx) {
		ticketB := newTicket(d, tx, tenantID, 3)
		b = register(d, tx, ticketB, "h2")
		other = register(d, tx, ticketB, "h3")
		bAgain = register(d, tx, ticketB, "h2")
		_, err := d.cred.AuthenticateWorker(d.ctx, tx, b.token)
		expectNoFault(t, err)
		_, err = d.cred.AuthenticateWorker(d.ctx, tx, bAgain.token)
		expectNoFault(t, err)
	})
	bJti := claimText(t, d.claimsOf(b.token, "worker"), "jti")
	bAgainJti := claimText(t, d.claimsOf(bAgain.token, "worker"), "jti")
	if b.workerID != bAgain.workerID || b.workerID == a.workerID || b.workerID == other.workerID {
		t.Fatalf("夹具：h2 的两次注册应是同一工位，且与 h1 / h3 都不同：%s / %s / %s / %s",
			a.workerID, b.workerID, other.workerID, bAgain.workerID)
	}
	issued, err := renewWith(d, b.token)
	expectNoFault(t, err)
	var staleErr error
	var events []eventRow
	d.tx(func(tx pgx.Tx) {
		_, staleErr = d.cred.AuthenticateWorker(d.ctx, tx, bAgain.token)
		// 出示的这枚仍在宽限期内；新令牌可用；别的工位不受影响
		for _, token := range []string{b.token, issued.Token, a.token, other.token} {
			_, err := d.cred.AuthenticateWorker(d.ctx, tx, token)
			expectNoFault(t, err)
		}
		events = eventsOf(d, tx, b.workerID)
	})
	expect401(t, staleErr, pyErrRevoked)
	last := events[len(events)-1]
	if last.keyText(t, "from_jti") != bJti {
		t.Fatalf("续期事件的 from_jti 是 %s，应为 %s", last.keyText(t, "from_jti"), bJti)
	}
	if got, want := canon(t, last.key(t, "revoked_jtis")), canon(t, []string{bAgainJti}); got != want {
		t.Fatalf("续期事件的 revoked_jtis 是 %s，应为 %s", got, want)
	}
}

func TestWorkerTokenRenewExpiredTokenCannotRenew(t *testing.T) {
	d := newDB(t)
	_, _, rw := registeredOnly(d, "h1")
	d.tx(func(tx pgx.Tx) {
		ident, err := d.cred.AuthenticateWorker(d.ctx, tx, rw.token)
		expectNoFault(t, err)
		_, err = tx.Exec(d.ctx, "UPDATE worker_credentials SET expires_at = now() - interval '1 hour'")
		d.must(err)
		_, err = d.cred.RenewWorkerToken(d.ctx, tx, *ident)
		expect401(t, err, pyErrExpired)
		if n := countOf(d, tx, "worker_credentials"); n != 1 {
			t.Fatalf("被拒的续期不产生新行：worker_credentials 有 %d 行，应为 1", n)
		}
	})
}

// 认证与续期不在一个事务里：中间被吊销了，续期必须自己查出来。
func TestWorkerTokenRenewRevokedTokenCannotRenewEvenWithAStaleIdentity(t *testing.T) {
	d := newDB(t)
	_, _, rw := registeredOnly(d, "h1")
	var ident *WorkerIdentity
	d.tx(func(tx pgx.Tx) {
		var err error
		ident, err = d.cred.AuthenticateWorker(d.ctx, tx, rw.token)
		expectNoFault(t, err)
	})
	d.tx(func(tx pgx.Tx) {
		_, err := d.cred.RevokeWorker(d.ctx, tx, rw.workerID, "untrusted")
		expectNoFault(t, err)
	})
	d.tx(func(tx pgx.Tx) {
		_, err := d.cred.RenewWorkerToken(d.ctx, tx, *ident)
		expect401(t, err, pyErrRevoked)
		if n := countOf(d, tx, "worker_credentials"); n != 1 {
			t.Fatalf("被拒的续期不产生新行：worker_credentials 有 %d 行，应为 1", n)
		}
	})
}

func TestWorkerTokenRenewRenewInputValidation(t *testing.T) {
	d := newDB(t)
	_, _, rw := registeredOnly(d, "h1")
	d.tx(func(tx pgx.Tx) {
		ident, err := d.cred.AuthenticateWorker(d.ctx, tx, rw.token)
		expectNoFault(t, err)
		// replace(ident, worker_id="nope")
		bad := *ident
		bad.WorkerID = "nope"
		_, err = d.cred.RenewWorkerToken(d.ctx, tx, bad)
		expectValidation(t, err)
		// replace(ident, tenant_id="not-a-uuid")
		bad = *ident
		bad.TenantID = "not-a-uuid"
		_, err = d.cred.RenewWorkerToken(d.ctx, tx, bad)
		expectValidation(t, err)
		// replace(ident, jti="")
		bad = *ident
		bad.JTI = ""
		_, err = d.cred.RenewWorkerToken(d.ctx, tx, bad)
		expect401(t, err, pyErrInvalid)
		// replace(ident, jti="00" * 16)
		bad = *ident
		bad.JTI = strings.Repeat("00", 16)
		_, err = d.cred.RenewWorkerToken(d.ctx, tx, bad)
		expect401(t, err, pyErrInvalid)
	})
	d.tx(func(tx pgx.Tx) {
		if n := countOf(d, tx, "worker_credentials"); n != 1 {
			t.Fatalf("被拒的续期不产生新行：worker_credentials 有 %d 行，应为 1", n)
		}
	})
}

// 出示的令牌离到期不足一个宽限期：保持原到期时间，不会被续期「续命」。
func TestWorkerTokenRenewGraceNeverExtendsATokenThatExpiresSooner(t *testing.T) {
	d := newDB(t)
	_, _, rw := registeredOnly(d, "h1")
	soon := d.now().Add(2 * time.Minute)
	d.execSQL("UPDATE worker_credentials SET expires_at = $1", soon)
	_, err := renewWith(d, rw.token)
	expectNoFault(t, err)
	var row credRow
	d.tx(func(tx pgx.Tx) {
		row = credRowOf(d, tx, claimText(t, d.claimsOf(rw.token, "worker"), "jti"))
	})
	if !row.expiresAt.Equal(soon) {
		t.Fatalf("离到期不足一个宽限期的令牌不该被延长：expires_at = %s，应为 %s",
			row.expiresAt.UTC().Format(time.RFC3339), soon.Format(time.RFC3339))
	}
	if row.revokedAt.Valid {
		t.Fatal("出示的那枚不被吊销")
	}
}
