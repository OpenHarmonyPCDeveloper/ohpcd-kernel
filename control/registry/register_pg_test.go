package registry

// 注册：拿到 worker_token 并能认证。注册走真函数 (*Service).RegisterWorker，
// 断言注册本身的返回值与副作用。
//
// RegisteredWorker.String() / GoString() 的文本形式不带令牌，由 golden 测试（golden_flows_test.go 的
// TestGoldenRegistryRegisteredWorker）断言。

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
)

func TestRegisterRegisterReturnsWorkerTokenThatAuthenticates(t *testing.T) {
	d := newDB(t)
	var tenantID string
	var ticket *credential.JoinTicket
	var rw *RegisteredWorker
	var ident, again *credential.WorkerIdentity
	var used int
	d.tx(func(tx pgx.Tx) {
		tenantID = seedTenant(d, tx)
		ticket = newTicket(d, tx, tenantID, 1, 0)
		// 票据密钥的长度照查
		if len(ticket.Secret) < 40 {
			t.Fatalf("票据密钥应当不少于 40 个字符，得到 %d", len(ticket.Secret))
		}
		rw = mustRegister(d, tx, ticket.Secret, "build-01", "os", "harmonyos")
		if rw.TenantID != tenantID {
			t.Fatalf("注册结果的 tenant_id 是 %s，应为 %s", rw.TenantID, tenantID)
		}
		if rw.HeartbeatIntervalSec != 45 {
			t.Fatalf("heartbeat_interval_sec = %d，应为 45", rw.HeartbeatIntervalSec)
		}
		if used = usedOf(d, tx, ticket.TicketID); used != 1 {
			t.Fatalf("注册之后票据用量 = %d，应为 1", used)
		}
		var err error
		ident, err = d.cred.AuthenticateWorker(d.ctx, tx, rw.WorkerToken)
		expectNoFault(t, err)
		if !rw.ExpiresAt.After(d.now().Add(23 * time.Hour)) {
			t.Fatalf("worker_token 的有效期应当是 24 小时，却在 %s 就到期", rw.ExpiresAt.UTC().Format(time.RFC3339))
		}
	})
	want := credential.WorkerIdentity{
		WorkerID: rw.WorkerID, TenantID: tenantID,
		JTI: claimText(t, d.claimsOf(rw.WorkerToken, "worker"), "jti"), ExpiresAt: rw.ExpiresAt,
	}
	if !sameIdentity(*ident, want) {
		t.Fatalf("认证出来的身份应与注册结果逐项对上：worker 相同=%v tenant 相同=%v jti 相同=%v expires 相同=%v",
			ident.WorkerID == want.WorkerID, ident.TenantID == want.TenantID, ident.JTI == want.JTI,
			ident.ExpiresAt.Equal(want.ExpiresAt))
	}
	// 跨事务仍然认得；票据用量没有被认证多扣
	d.tx(func(tx pgx.Tx) {
		var err error
		again, err = d.cred.AuthenticateWorker(d.ctx, tx, rw.WorkerToken)
		expectNoFault(t, err)
		used = usedOf(d, tx, ticket.TicketID)
	})
	if !sameIdentity(*again, *ident) {
		t.Fatalf("跨事务应认得同一个身份：首次 worker=%s jti=%s expires=%s，再次 worker=%s jti=%s expires=%s",
			ident.WorkerID, ident.JTI, ident.ExpiresAt.UTC().Format(time.RFC3339Nano),
			again.WorkerID, again.JTI, again.ExpiresAt.UTC().Format(time.RFC3339Nano))
	}
	if used != 1 {
		t.Fatalf("认证不得多扣票据用量：used_count = %d，应为 1", used)
	}
}

func TestRegisterWorkerRowReflectsRegistration(t *testing.T) {
	d := newDB(t)
	var tenantID string
	var rw *RegisteredWorker
	var w *Worker
	d.tx(func(tx pgx.Tx) {
		tenantID = seedTenant(d, tx)
		ticket := newTicket(d, tx, tenantID, 1, 0)
		rw = mustRegister(d, tx, ticket.Secret, "build-01",
			"os", "harmonyos", "capabilities", []any{" shell ", "hdc", "shell"}, "max_concurrent_tasks", 3,
			"version", "runner-protocol/1.0", "isolation_level", "degraded")
		var err error
		w, err = d.svc.GetWorker(d.ctx, tx, rw.WorkerID)
		expectNoFault(t, err)
	})
	if w.WorkerID != rw.WorkerID || w.TenantID != tenantID {
		t.Fatalf("工位行 (%s, %s) 与注册结果 (%s, %s) 对不上", w.WorkerID, w.TenantID, rw.WorkerID, tenantID)
	}
	if w.Hostname != "build-01" || w.OS != "harmonyos" {
		t.Fatalf("hostname / os 是 %q / %q，应为 build-01 / harmonyos", w.Hostname, w.OS)
	}
	if caps := stringList(t, w.Capabilities); !slices.Equal(caps, []string{"shell", "hdc"}) {
		t.Fatalf("capabilities = %v，应为 [shell hdc]——去空白、去重、保序", caps)
	}
	if w.MaxConcurrentTasks != 3 || w.RunningTasks != 0 {
		t.Fatalf("max_concurrent_tasks / running_tasks = %d / %d，应为 3 / 0", w.MaxConcurrentTasks, w.RunningTasks)
	}
	if !w.Available || w.Version != "runner-protocol/1.0" {
		t.Fatalf("available / version = %v / %q，应为 true / runner-protocol/1.0", w.Available, w.Version)
	}
	if w.IsolationLevel != "degraded" || !w.Online {
		t.Fatalf("isolation_level / online = %q / %v，应为 degraded / true", w.IsolationLevel, w.Online)
	}
	for _, ts := range []struct {
		name string
		at   *string
	}{{"registered_at", w.RegisteredAt}, {"last_heartbeat_at", w.LastHeartbeatAt}} {
		if text := isoText(t, ts.at, ts.name); !isoRe.MatchString(text) {
			t.Fatalf("%s = %q，不是 ISO8601 UTC、Z 结尾的写法", ts.name, text)
		}
	}
}

func TestRegisterWorkerCredentialsRowStoresHashNotToken(t *testing.T) {
	d := newDB(t)
	var tenantID string
	var rw *RegisteredWorker
	var jti, tokenHash string
	var expiresAt time.Time
	var revokedAt pgtype.Timestamptz
	var dump []string
	d.tx(func(tx pgx.Tx) {
		tenantID = seedTenant(d, tx)
		ticket := newTicket(d, tx, tenantID, 1, 0)
		rw = mustRegister(d, tx, ticket.Secret, "h1")
		d.must(tx.QueryRow(d.ctx, "SELECT jti, token_hash, expires_at, revoked_at FROM worker_credentials").
			Scan(&jti, &tokenHash, &expiresAt, &revokedAt))
		dump = rowsText(d, tx, "worker_credentials")
	})
	// 表里恰好这一行
	if len(dump) != 1 {
		t.Fatalf("worker_credentials 有 %d 行，应恰好 1 行", len(dump))
	}
	claims := d.claimsOf(rw.WorkerToken, "worker")
	if jti != claimText(t, claims, "jti") {
		t.Fatalf("库里的 jti %s 与令牌载荷的 %s 不一致", jti, claimText(t, claims, "jti"))
	}
	if tokenHash != refSHA256Hex(rw.WorkerToken) {
		t.Fatal("token_hash 不是令牌的 sha256")
	}
	if revokedAt.Valid {
		t.Fatalf("新签的令牌 revoked_at 应为空，得到 %s", revokedAt.Time.UTC())
	}
	if claimText(t, claims, "typ") != "worker" || claimText(t, claims, "wid") != rw.WorkerID {
		t.Fatalf("载荷 typ / wid 是 %s / %s", claimText(t, claims, "typ"), claimText(t, claims, "wid"))
	}
	if claimText(t, claims, "tid") != tenantID {
		t.Fatalf("载荷 tid 是 %s，应为 %s", claimText(t, claims, "tid"), tenantID)
	}
	exp := claimInt(t, claims, "exp")
	if exp != rw.ExpiresAt.Unix() || exp != expiresAt.Unix() {
		t.Fatalf("载荷 exp=%d，签发结果 %d，库里的 expires_at %d——三者应当是同一秒",
			exp, rw.ExpiresAt.Unix(), expiresAt.Unix())
	}
	// 库里只存哈希，不存令牌
	if strings.Contains(dump[0], rw.WorkerToken) {
		t.Fatal("库里只存哈希，不存令牌——worker_credentials 的行文本里出现了令牌")
	}
}

func TestRegisterAuditsWorkerRegisteredWithoutSecret(t *testing.T) {
	d := newDB(t)
	var tenantID string
	var ticket *credential.JoinTicket
	var rw *RegisteredWorker
	var events []eventRow
	var chain *audit.ChainVerifyResult
	d.tx(func(tx pgx.Tx) {
		tenantID = seedTenant(d, tx)
		ticket = newTicket(d, tx, tenantID, 1, 0)
		rw = mustRegister(d, tx, ticket.Secret, "build-01")
		events = eventsOf(d, tx, rw.WorkerID)
		var err error
		chain, err = audit.VerifyChain(d.ctx, tx, rw.WorkerID)
		d.must(err)
	})
	if !chain.OK || chain.Checked != 1 {
		t.Fatalf("工位链应校验通过且恰 1 条：ok=%v checked=%d（%s）", chain.OK, chain.Checked, chain.BrokenReason)
	}
	if types := eventTypes(events); !slices.Equal(types, []string{"worker.registered"}) {
		t.Fatalf("工位链上的事件类型 %v，应只有 worker.registered", types)
	}
	ev := events[0]
	if ev.actor != "system" {
		t.Fatalf("worker.registered 的 actor 是 %q，应为 system", ev.actor)
	}
	if ev.keyText(t, "hostname") != "build-01" || ev.keyText(t, "os") != "linux" {
		t.Fatalf("载荷 hostname / os 是 %q / %q，应为 build-01 / linux",
			ev.keyText(t, "hostname"), ev.keyText(t, "os"))
	}
	if ev.keyText(t, "tenant_id") != tenantID {
		t.Fatalf("载荷 tenant_id 是 %s，应为 %s", ev.keyText(t, "tenant_id"), tenantID)
	}
	if ev.keyText(t, "ticket_id") != ticket.TicketID {
		t.Fatalf("载荷 ticket_id 是 %s，应为 %s", ev.keyText(t, "ticket_id"), ticket.TicketID)
	}
	if ev.keyBool(t, "re_registered") {
		t.Fatal("首次注册的 re_registered 应为 false")
	}
	if ev.keyText(t, "jti") != claimText(t, d.claimsOf(rw.WorkerToken, "worker"), "jti") {
		t.Fatalf("载荷 jti 是 %s，与令牌的 jti 不一致", ev.keyText(t, "jti"))
	}
	// 票据密钥与令牌都不得出现
	rendered := ev.payload
	if strings.Contains(rendered, ticket.Secret) || strings.Contains(rendered, rw.WorkerToken) {
		t.Fatal("worker.registered 的载荷里出现了票据密钥或工位令牌")
	}
}

func TestRegisterReRegisterSameHostnameReusesWorkerRowAndResetsState(t *testing.T) {
	d := newDB(t)
	var ticket *credential.JoinTicket
	var first, second *RegisteredWorker
	var firstRegistered *string
	var w *Worker
	var events []eventRow
	var workerIDs []string
	var used int
	var oldJTI, newJTI string
	var chain *audit.ChainVerifyResult
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		// 重新登记只能用为这个主机名签发的票据：这张票据限定 build-01，可用 2 次
		ticket = newTicketFor(d, tx, tid, 2, 0, ticketHostname("build-01"))
		first = mustRegister(d, tx, ticket.Secret, "build-01")
		var fw *Worker
		var err error
		fw, err = d.svc.GetWorker(d.ctx, tx, first.WorkerID)
		expectNoFault(t, err)
		firstRegistered = fw.RegisteredAt
		// 模拟跑了一半：计数上来、被标记不可用、心跳是 1 小时前
		_, err = tx.Exec(d.ctx, "UPDATE workers SET running_tasks = 2, available = FALSE, "+
			"last_heartbeat_at = now() - interval '1 hour' WHERE worker_id = $1", mustUUID(d, first.WorkerID))
		d.must(err)
		fw, err = d.svc.GetWorker(d.ctx, tx, first.WorkerID)
		expectNoFault(t, err)
		if fw.Online {
			t.Fatal("心跳拨回 1 小时前之后 online 应为 false")
		}
		second = mustRegister(d, tx, ticket.Secret, "build-01", "capabilities", []any{"rust"},
			"max_concurrent_tasks", 1, "version", "runner-protocol/1.1", "isolation_level", "workspace")
		w, err = d.svc.GetWorker(d.ctx, tx, first.WorkerID)
		expectNoFault(t, err)
		events = eventsOf(d, tx, first.WorkerID)
		workerIDs = columnTexts(d, tx, "SELECT worker_id::text FROM workers")
		used = usedOf(d, tx, ticket.TicketID)
		// 重新登记之后旧令牌已作废：认证是 401 auth_token_revoked；新签的那一枚照常可用
		_, err = d.cred.AuthenticateWorker(d.ctx, tx, first.WorkerToken)
		expect401(t, err, credential.CodeTokenRevoked)
		newIdent, err := d.cred.AuthenticateWorker(d.ctx, tx, second.WorkerToken)
		expectNoFault(t, err)
		oldJTI = claimText(t, d.claimsOf(first.WorkerToken, credential.WorkerTyp), "jti")
		newJTI = newIdent.JTI
		chain, err = audit.VerifyChain(d.ctx, tx, first.WorkerID)
		d.must(err)
	})
	if second.WorkerID != first.WorkerID || len(workerIDs) != 1 {
		t.Fatalf("重新注册应复用原工位行：first=%s second=%s，workers 表 %d 行（%v）",
			first.WorkerID, second.WorkerID, len(workerIDs), workerIDs)
	}
	// 重新注册：归零、重新可领
	if w.RunningTasks != 0 || !w.Available {
		t.Fatalf("重新注册应归零、重新可领：running_tasks=%d available=%v", w.RunningTasks, w.Available)
	}
	if caps := stringList(t, w.Capabilities); !slices.Equal(caps, []string{"rust"}) || w.MaxConcurrentTasks != 1 {
		t.Fatalf("capabilities / max_concurrent_tasks = %v / %d，应为 [rust] / 1", caps, w.MaxConcurrentTasks)
	}
	if w.Version != "runner-protocol/1.1" || w.IsolationLevel != "workspace" {
		t.Fatalf("version / isolation_level = %q / %q，应为 runner-protocol/1.1 / workspace", w.Version, w.IsolationLevel)
	}
	// 保留首次注册时间
	if isoText(t, w.RegisteredAt, "registered_at") != isoText(t, firstRegistered, "registered_at") {
		t.Fatalf("重新注册应保留首次注册时间：首次 %s，现在 %s", *firstRegistered, *w.RegisteredAt)
	}
	// 重新注册即一次心跳
	if !w.Online {
		t.Fatal("重新注册即一次心跳，online 应为 true")
	}
	if used != 2 {
		t.Fatalf("两次注册之后票据用量 = %d，应为 2", used)
	}
	if !chain.OK || chain.Checked != 2 {
		t.Fatalf("工位链应校验通过且恰 2 条：ok=%v checked=%d（%s）", chain.OK, chain.Checked, chain.BrokenReason)
	}
	reRegistered := make([]bool, len(events))
	for i, e := range events {
		reRegistered[i] = e.keyBool(t, "re_registered")
	}
	if !slices.Equal(reRegistered, []bool{false, true}) {
		t.Fatalf("各事件的 re_registered = %v，应为 [false true]", reRegistered)
	}
	// 重新登记签出的令牌是另一枚（jti 不同）；审计载荷记着这次作废了 1 枚旧令牌
	if oldJTI == newJTI {
		t.Fatalf("重新注册签出的令牌 jti 应与旧令牌不同，两张都是 %s", oldJTI)
	}
	if n := events[0].keyInt(t, "revoked_tokens"); n != 0 {
		t.Fatalf("首次登记的 revoked_tokens = %d，应为 0", n)
	}
	if n := events[1].keyInt(t, "revoked_tokens"); n != 1 {
		t.Fatalf("重新登记的 revoked_tokens = %d，应为 1（旧令牌只有一枚）", n)
	}
}
