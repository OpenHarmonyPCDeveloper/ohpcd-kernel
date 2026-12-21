package credential

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// 工位令牌：验得回、过期 / 吊销 / 篡改一律 401。

// authWorker：另开一个事务认证一枚工位令牌，结果与错误原样带回。
func (d *testDB) authWorker(token string) (*WorkerIdentity, error) {
	d.t.Helper()
	var ident *WorkerIdentity
	var err error
	d.tx(func(tx pgx.Tx) {
		ident, err = d.cred.AuthenticateWorker(d.ctx, tx, token)
	})
	return ident, err
}

// Python：TestWorkerToken::test_revoked_token_is_401
func TestWorkerTokenRevokedTokenIs401(t *testing.T) {
	d := newDB(t)
	_, _, rw := registeredOnly(d, "h1")
	d.tx(func(tx pgx.Tx) {
		n, err := d.cred.RevokeWorker(d.ctx, tx, rw.workerID, "dead")
		expectNoFault(t, err)
		if n != 1 {
			t.Fatalf("revoke_worker 应当作废 1 枚，得到 %d", n)
		}
	})
	_, err := d.authWorker(rw.token)
	expect401(t, err, pyErrRevoked)
}

// Python：TestWorkerToken::test_db_expired_token_is_401
// 令牌自身的 exp 还没到，但 worker_credentials.expires_at 已过（比如被拨回去）。
func TestWorkerTokenDbExpiredTokenIs401(t *testing.T) {
	d := newDB(t)
	_, _, rw := registeredOnly(d, "h1")
	d.exec("UPDATE worker_credentials SET expires_at = now() - interval '1 hour'")
	_, err := d.authWorker(rw.token)
	expect401(t, err, pyErrExpired)
}

// Python：TestWorkerToken::test_token_expired_by_time
// 令牌里的 exp 过了（应用侧时钟，跨事务）：还没到库里的期限也是 401。
func TestWorkerTokenTokenExpiredByTime(t *testing.T) {
	d := newDB(t)
	tenantID, _, rw := registeredOnly(d, "h1")
	var short *IssuedToken
	var nowOK *WorkerIdentity
	d.tx(func(tx pgx.Tx) {
		var err error
		short, err = d.cred.IssueWorkerToken(d.ctx, tx, rw.workerID, tenantID, time.Second, nil)
		expectNoFault(t, err)
		nowOK, err = d.cred.AuthenticateWorker(d.ctx, tx, short.Token)
		expectNoFault(t, err)
	})
	if nowOK.JTI != short.JTI {
		t.Fatalf("刚签发的短令牌认证出来的 jti 是 %s，应为 %s", nowOK.JTI, short.JTI)
	}
	d.clock.advance(2 * time.Second)
	_, err := d.authWorker(short.Token)
	expect401(t, err, pyErrExpired)
	longLived, err := d.authWorker(rw.token)
	expectNoFault(t, err)
	if longLived.JTI == short.JTI {
		t.Fatal("同工位的长效令牌不受影响")
	}
}

// Python：TestWorkerToken::test_tampered_token_is_invalid（参数化 which：signature / payload / truncated / garbage）
func TestWorkerTokenTamperedTokenIsInvalid(t *testing.T) {
	db := newDB(t)
	cases := []struct {
		name   string
		broken func(token string) string
	}{
		{"signature", func(token string) string {
			payloadB64, sigB64, _ := strings.Cut(token, ".")
			return payloadB64 + "." + flipLast(sigB64)
		}},
		{"payload", func(token string) string {
			payloadB64, sigB64, _ := strings.Cut(token, ".")
			return flipLast(payloadB64) + "." + sigB64
		}},
		{"truncated", func(token string) string { return token[:len(token)-3] }},
		{"garbage", func(string) string { return "not.a.token" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := db.forCase(t)
			_, _, rw := registeredOnly(d, "h1")
			_, err := d.authWorker(c.broken(rw.token))
			expect401(t, err, pyErrInvalid)
		})
	}
}

// Python：TestWorkerToken::test_valid_signature_alone_is_not_enough
// 签名正确（用的是真密钥）但 jti 没登记：照样无效——认证靠的是签名 + 登记。
func TestWorkerTokenValidSignatureAloneIsNotEnough(t *testing.T) {
	d := newDB(t)
	tenantID, _, rw := registeredOnly(d, "h1")
	at := d.now().Unix()
	made := sign(t, WorkerClaims(rw.workerID, tenantID, strings.Repeat("00", 16), at, at+600), pgJWTSecret, "worker")
	_, err := d.authWorker(made)
	expect401(t, err, pyErrInvalid)
}

// Python：TestWorkerToken::test_token_signed_with_another_secret
func TestWorkerTokenTokenSignedWithAnotherSecret(t *testing.T) {
	d := newDB(t)
	tenantID, _, rw := registeredOnly(d, "h1")
	at := d.now().Unix()
	foreign := sign(t, WorkerClaims(rw.workerID, tenantID, claimText(t, d.claimsOf(rw.token, "worker"), "jti"), at, at+600),
		"a-completely-different-signing-secret-"+strings.Repeat("x", 20), "worker")
	_, err := d.authWorker(foreign)
	expect401(t, err, pyErrInvalid)
}

// Python：TestWorkerToken::test_scoped_token_is_not_a_worker_token
func TestWorkerTokenScopedTokenIsNotAWorkerToken(t *testing.T) {
	d := newDB(t)
	flow := setupScoped(d)
	_, err := d.authWorker(flow.grants[0].Token)
	expect401(t, err, pyErrInvalid)
}

// Python：TestWorkerToken::test_issue_worker_token_validation
func TestWorkerTokenIssueWorkerTokenValidation(t *testing.T) {
	d := newDB(t)
	tenantID, _, rw := registeredOnly(d, "h1")
	d.tx(func(tx pgx.Tx) {
		_, err := d.cred.IssueWorkerToken(d.ctx, tx, d.newID(), tenantID, WorkerTokenTTL, nil)
		expectNotFound(t, err)
		_, err = d.cred.IssueWorkerToken(d.ctx, tx, rw.workerID, d.newID(), WorkerTokenTTL, nil)
		expectNotFound(t, err)
		_, err = d.cred.IssueWorkerToken(d.ctx, tx, rw.workerID, tenantID, 0, nil)
		expectValidation(t, err)
		_, err = d.cred.IssueWorkerToken(d.ctx, tx, "nope", tenantID, WorkerTokenTTL, nil)
		expectValidation(t, err)
	})
}

// Python：TestWorkerToken::test_missing_signing_secret_is_a_server_error
// 没配 jwt_secret：500 credential_not_configured，不是让工位去换凭证的 401。
func TestWorkerTokenMissingSigningSecretIsAServerError(t *testing.T) {
	d := newDB(t)
	_, _, rw := registeredOnly(d, "h1")
	// monkeypatch.delenv("OHPCD_CONTROL_JWT_SECRET")：没配签名密钥的服务
	bare := d.newService("", pgEncKey, defaultLineageDays)
	d.tx(func(tx pgx.Tx) {
		_, err := bare.AuthenticateWorker(d.ctx, tx, rw.token)
		expectCode(t, err, pyErrNotConfigured, 500)
		if n := countOf(d, tx, "workers"); n != 1 {
			t.Fatalf("被拒之后会话仍然可用：workers 有 %d 行，应为 1", n)
		}
	})
}

// Python：TestRegister::test_register_returns_worker_token_that_authenticates
// 这一条有一半断言的是 registry 的返回值（isinstance(rw, RegisteredWorker)、heartbeat_interval_sec == 45）
// 与副作用（注册后票据用量 == 1）——那一半留给注册那一段；这里只移植凭证的那一半：票据密钥够长、
// 注册拿到的 worker_token 认得出完整的身份（有效期是 24 小时）、跨事务仍然认得、认证不多扣票据用量。
func TestRegisterRegisterReturnsWorkerTokenThatAuthenticates(t *testing.T) {
	d := newDB(t)
	var tenantID string
	var ticket *JoinTicket
	var rw regWorker
	var ident, again *WorkerIdentity
	d.tx(func(tx pgx.Tx) {
		tenantID = seedTenant(d, tx)
		ticket = newTicket(d, tx, tenantID, 1)
		if len(ticket.Secret) < 40 {
			t.Fatalf("票据密钥应当不少于 40 个字符，得到 %d", len(ticket.Secret))
		}
		rw = registerWithOS(d, tx, ticket, "build-01", "harmonyos")
		var err error
		ident, err = d.cred.AuthenticateWorker(d.ctx, tx, rw.token)
		expectNoFault(t, err)
		if !rw.expiresAt.After(d.now().Add(23 * time.Hour)) {
			t.Fatalf("worker_token 的有效期应当是 24 小时，却在 %s 就到期", rw.expiresAt.UTC().Format(time.RFC3339))
		}
	})
	want := WorkerIdentity{
		WorkerID: rw.workerID, TenantID: tenantID,
		JTI: claimText(t, d.claimsOf(rw.token, "worker"), "jti"), ExpiresAt: rw.expiresAt,
	}
	if !sameIdentity(*ident, want) {
		t.Fatalf("认证出来的身份应与注册结果逐项对上：worker 相同=%v tenant 相同=%v jti 相同=%v expires 相同=%v",
			ident.WorkerID == want.WorkerID, ident.TenantID == want.TenantID, ident.JTI == want.JTI,
			ident.ExpiresAt.Equal(want.ExpiresAt))
	}
	// 跨事务仍然认得；票据用量没有被认证多扣
	var used int
	d.tx(func(tx pgx.Tx) {
		var err error
		again, err = d.cred.AuthenticateWorker(d.ctx, tx, rw.token)
		expectNoFault(t, err)
		used = usedOf(d, tx, ticket.TicketID)
	})
	if !sameIdentity(*again, *ident) || used != 1 {
		t.Fatalf("跨事务应认得同一个身份，票据用量仍是 1：身份相同=%v used_count=%d",
			sameIdentity(*again, *ident), used)
	}
}

// sameIdentity：两个 WorkerIdentity 逐字段相等，其中时间比的是时刻。
// Go 的 time.Time 不能拿 == 比：签发结果是进程里算出来的（UTC、带单调钟读数），认证结果是库里读回来的
// （会话时区），同一个时刻用 == 并不相等。所以逐字段比，时间用 Equal。
func sameIdentity(a, b WorkerIdentity) bool {
	return a.WorkerID == b.WorkerID && a.TenantID == b.TenantID && a.JTI == b.JTI && a.ExpiresAt.Equal(b.ExpiresAt)
}

// Python：TestRegister::test_worker_credentials_row_stores_hash_not_token
// 这里只验凭证行；注册的返回值与副作用由 registry 包的测试验。
func TestRegisterWorkerCredentialsRowStoresHashNotToken(t *testing.T) {
	d := newDB(t)
	var tenantID string
	var rw regWorker
	var jti, tokenHash string
	var expiresAt time.Time
	var revokedAt pgtype.Timestamptz
	var dump []string
	d.tx(func(tx pgx.Tx) {
		tenantID = seedTenant(d, tx)
		ticket := newTicket(d, tx, tenantID, 1)
		rw = register(d, tx, ticket, "h1")
		d.must(tx.QueryRow(d.ctx, "SELECT jti, token_hash, expires_at, revoked_at FROM worker_credentials").
			Scan(&jti, &tokenHash, &expiresAt, &revokedAt))
		dump = rowsText(d, tx, "worker_credentials")
	})
	claims := d.claimsOf(rw.token, "worker")
	if jti != claimText(t, claims, "jti") {
		t.Fatalf("库里的 jti %s 与令牌载荷的 %s 不一致", jti, claimText(t, claims, "jti"))
	}
	if tokenHash != refSHA256Hex(rw.token) {
		t.Fatal("token_hash 不是令牌的 sha256")
	}
	if revokedAt.Valid {
		t.Fatalf("新签的令牌 revoked_at 应为空，得到 %s", revokedAt.Time.UTC())
	}
	if claimText(t, claims, "typ") != "worker" || claimText(t, claims, "wid") != rw.workerID {
		t.Fatalf("载荷 typ / wid 是 %s / %s", claimText(t, claims, "typ"), claimText(t, claims, "wid"))
	}
	if claimText(t, claims, "tid") != tenantID {
		t.Fatalf("载荷 tid 是 %s，应为 %s", claimText(t, claims, "tid"), tenantID)
	}
	exp := claimInt(t, claims, "exp")
	if exp != rw.expiresAt.Unix() || exp != expiresAt.Unix() {
		t.Fatalf("载荷 exp=%d，签发结果 %d，库里的 expires_at %d——三者应当是同一秒",
			exp, rw.expiresAt.Unix(), expiresAt.Unix())
	}
	if len(dump) != 1 {
		t.Fatalf("worker_credentials 应当正好一行，得到 %d 行", len(dump))
	}
	if strings.Contains(dump[0], rw.token) {
		t.Fatal("库里只存哈希，不存令牌")
	}
}
