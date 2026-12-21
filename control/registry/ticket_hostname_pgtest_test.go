package registry

// 注册票据限定主机名、重新登记吊销旧令牌的连库用例。规矩见 RegisterWorker 的包说明。
// 经 HTTP 的那几条（403 的信封、旧令牌心跳 401、票据接口收 hostname）在 api 包的 secfix_pgtest_test.go。

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// ticketHostname：签发票据时限定的主机名。
func ticketHostname(s string) *string { return &s }

// keyInt：载荷里的一个整数键（revoked_tokens）。
func (r eventRow) keyInt(t *testing.T, name string) int64 {
	t.Helper()
	n, err := py.Int(r.key(t, name))
	if err != nil {
		t.Fatalf("%s 事件的载荷里 %q 不是整数：%s", r.eventType, name, r.payload)
	}
	return n
}

const hostnameMismatchMessage = "这台主机名已经有工位记录，需要用为这个主机名签发的票据"

// expectHostnameMismatch：被拒的登记——403 ticket_hostname_mismatch。文案对两种情况是同一句。
func expectHostnameMismatch(t *testing.T, err error) {
	t.Helper()
	fault := expectCode(t, err, CodeTicketHostnameMismatch, 403)
	if fault.Message != hostnameMismatchMessage {
		t.Fatalf("文案是 %q，应为 %q", fault.Message, hostnameMismatchMessage)
	}
}

// trace：库里与登记有关的痕迹——几张表的行数、每张票据的用量。被拒的登记前后必须一模一样。
func trace(d *testDB) string {
	var b strings.Builder
	d.tx(func(tx pgx.Tx) {
		for _, table := range []string{"workers", "worker_credentials", "audit_events", "audit_chains"} {
			fmt.Fprintf(&b, "%s=%d ", table, countOf(d, tx, table))
		}
		for _, row := range columnTexts(d, tx,
			"SELECT ticket_id::text || ':' || used_count::text FROM join_tickets ORDER BY ticket_id") {
			fmt.Fprintf(&b, "ticket[%s] ", row)
		}
	})
	return b.String()
}

// rejectedLeavesNoTrace：一次被拒的登记之后，库里的痕迹与之前一模一样。
func rejectedLeavesNoTrace(t *testing.T, d *testDB, before, what string) {
	t.Helper()
	if after := trace(d); after != before {
		t.Fatalf("%s留了痕迹：\n  之前 %s\n  之后 %s", what, before, after)
	}
}

// 限定了主机名的票据 + 别的主机名 → 403 ticket_hostname_mismatch，不留痕（工位表、令牌表、审计链、票据用量都不变）；
// 票据自己的主机名照常能登记。
func TestTicketHostname_BoundTicketRejectsOtherHostname(t *testing.T) {
	d := newDB(t)
	var ticket *credential.JoinTicket
	d.tx(func(tx pgx.Tx) {
		ticket = newTicketFor(d, tx, seedTenant(d, tx), 3, 0, ticketHostname("build-01"))
	})
	before := trace(d)
	d.tx(func(tx pgx.Tx) {
		_, err := register(d, tx, ticket.Secret, "build-02")
		expectHostnameMismatch(t, err)
	})
	rejectedLeavesNoTrace(t, d, before, "票据限定 build-01，却拿来登记 build-02：")
	d.tx(func(tx pgx.Tx) {
		mustRegister(d, tx, ticket.Secret, "build-01")
		if used := usedOf(d, tx, ticket.TicketID); used != 1 {
			t.Fatalf("票据用量 = %d，应为 1（被拒的那一次不扣）", used)
		}
	})
}

// 不限定的票据登记不了已有工位记录的主机名：403 ticket_hostname_mismatch，不留痕；同一张票据登记新主机名可以，
// 原有工位的令牌不受影响。
func TestTicketHostname_UnboundTicketCannotReRegister(t *testing.T) {
	d := newDB(t)
	var original *RegisteredWorker
	var again *credential.JoinTicket
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		original = mustRegister(d, tx, newTicket(d, tx, tid, 1, 0).Secret, "build-01")
		again = newTicket(d, tx, tid, 2, 0)
	})
	before := trace(d)
	d.tx(func(tx pgx.Tx) {
		_, err := register(d, tx, again.Secret, "build-01")
		expectHostnameMismatch(t, err)
	})
	rejectedLeavesNoTrace(t, d, before, "不限定的票据拿来重新登记 build-01：")
	d.tx(func(tx pgx.Tx) {
		other := mustRegister(d, tx, again.Secret, "build-02")
		if other.WorkerID == original.WorkerID {
			t.Fatalf("新主机名登记出了同一个工位 %s", other.WorkerID)
		}
		if _, err := d.cred.AuthenticateWorker(d.ctx, tx, original.WorkerToken); err != nil {
			t.Fatalf("别的工位登记不该影响原有工位的令牌：%s", faultRepr(err))
		}
	})
}

// 为已有工位记录的主机名签发的票据：重新登记成功，复用原 worker_id；此前签发的令牌全部作废（认证 401
// auth_token_revoked），只有最新的一枚可用；审计 worker.registered 的载荷记着每次作废了几枚。
func TestTicketHostname_BoundTicketReRegistersAndRevokesOldTokens(t *testing.T) {
	d := newDB(t)
	var open, bound *credential.JoinTicket
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		open = newTicket(d, tx, tid, 1, 0)
		bound = newTicketFor(d, tx, tid, 2, 0, ticketHostname("build-01"))
	})
	var first, second, third *RegisteredWorker
	d.tx(func(tx pgx.Tx) {
		first = mustRegister(d, tx, open.Secret, "build-01")
		second = mustRegister(d, tx, bound.Secret, "build-01")
		third = mustRegister(d, tx, bound.Secret, "build-01", "version", "runner-protocol/1.1")
	})
	if first.WorkerID != second.WorkerID || second.WorkerID != third.WorkerID {
		t.Fatalf("三次登记的 worker_id 是 %s / %s / %s，应为同一个", first.WorkerID, second.WorkerID, third.WorkerID)
	}
	var events []eventRow
	var chain *audit.ChainVerifyResult
	var revoked, issued int64
	d.tx(func(tx pgx.Tx) {
		for _, old := range []*RegisteredWorker{first, second} {
			// 旧令牌：认证 401 auth_token_revoked（expect401 对「居然还能认证」也会报）
			_, err := d.cred.AuthenticateWorker(d.ctx, tx, old.WorkerToken)
			expect401(t, err, credential.CodeTokenRevoked)
		}
		if _, err := d.cred.AuthenticateWorker(d.ctx, tx, third.WorkerToken); err != nil {
			t.Fatalf("最新签出的令牌应当可用：%s", faultRepr(err))
		}
		wid := mustUUID(d, first.WorkerID)
		d.must(tx.QueryRow(d.ctx, "SELECT count(*) FROM worker_credentials WHERE worker_id = $1", wid).Scan(&issued))
		d.must(tx.QueryRow(d.ctx,
			"SELECT count(*) FROM worker_credentials WHERE worker_id = $1 AND revoked_at IS NOT NULL", wid).Scan(&revoked))
		events = eventsOf(d, tx, first.WorkerID)
		var err error
		chain, err = audit.VerifyChain(d.ctx, tx, first.WorkerID)
		d.must(err)
	})
	if issued != 3 || revoked != 2 {
		t.Fatalf("签出 %d 枚令牌、作废 %d 枚，应为 3 / 2", issued, revoked)
	}
	if !chain.OK || chain.Checked != 3 {
		t.Fatalf("工位链应校验通过且恰 3 条：ok=%v checked=%d（%s）", chain.OK, chain.Checked, chain.BrokenReason)
	}
	var reRegistered []bool
	var revokedTokens []int64
	for _, e := range events {
		if e.eventType != audit.WorkerRegistered {
			t.Fatalf("工位链上出现了 %s 事件", e.eventType)
		}
		reRegistered = append(reRegistered, e.keyBool(t, "re_registered"))
		revokedTokens = append(revokedTokens, e.keyInt(t, "revoked_tokens"))
	}
	if !slices.Equal(reRegistered, []bool{false, true, true}) {
		t.Fatalf("各事件的 re_registered = %v，应为 [false true true]", reRegistered)
	}
	if !slices.Equal(revokedTokens, []int64{0, 1, 1}) {
		t.Fatalf("各事件的 revoked_tokens = %v，应为 [0 1 1]", revokedTokens)
	}
}

// 不限定的票据登记新主机名：可以；这是一次首次登记（re_registered 为 false，没有旧令牌可作废）。
func TestTicketHostname_UnboundTicketRegistersNewHostname(t *testing.T) {
	d := newDB(t)
	var registered *RegisteredWorker
	var events []eventRow
	d.tx(func(tx pgx.Tx) {
		registered = mustRegister(d, tx, newTicket(d, tx, seedTenant(d, tx), 5, 0).Secret, "fresh-host")
		events = eventsOf(d, tx, registered.WorkerID)
	})
	if len(events) != 1 || events[0].keyBool(t, "re_registered") || events[0].keyInt(t, "revoked_tokens") != 0 {
		t.Fatalf("新主机名的登记应只有一条 worker.registered（re_registered=false、revoked_tokens=0），实际 %d 条", len(events))
	}
}

// 签发时的校验：与登记时的主机名同一条规矩，只是上限是 253；不合法一律 422，并且发生在第一条 SQL 之前。
// 合法的写进 join_tickets.hostname；审计 ticket.created 的载荷里记着限定了哪个主机名（没限定是 null）。
func TestTicketHostname_IssuanceValidation(t *testing.T) {
	const (
		nonEmpty   = "hostname 必须是非空字符串（不含首尾空白）"
		tooLongMsg = "hostname 长度须 ≤ 253 且不能含控制字符"
	)
	var bound, open *credential.JoinTicket
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		for i, c := range []struct {
			hostname string
			message  string
		}{
			{"", nonEmpty},
			{" build-01", nonEmpty},
			{"build-01 ", nonEmpty},
			{"build\t01", tooLongMsg},
			{"build\n01", tooLongMsg},
			{strings.Repeat("h", 254), tooLongMsg},
			{strings.Repeat("主", 254), tooLongMsg},
		} {
			_, err := d.cred.CreateJoinTicket(d.ctx, tx, tid, 1, credential.DefaultTicketTTL, nil, nil, ticketHostname(c.hostname))
			fault := expectValidation(t, err)
			if fault.Message != c.message {
				t.Fatalf("第 %d 个主机名：文案是 %q，应为 %q", i+1, fault.Message, c.message)
			}
		}
		if n := countOf(d, tx, "join_tickets"); n != 0 {
			t.Fatalf("被拒的签发不该落库：join_tickets 有 %d 行", n)
		}
		if only := allEvents(d, tx); len(only) != 0 {
			t.Fatalf("被拒的签发不该留审计：%v", only)
		}
		// 按字符数计：253 个汉字也算合法，254 个不合法（上面最后一例）
		bound = newTicketFor(d, tx, tid, 1, 0, ticketHostname(strings.Repeat("主", 253)))
		open = newTicket(d, tx, tid, 1, 0)
	})
	var storedBound, storedOpen *string
	var systemEvents []eventRow
	d.tx(func(tx pgx.Tx) {
		d.must(tx.QueryRow(d.ctx, "SELECT hostname FROM join_tickets WHERE ticket_id = $1",
			mustUUID(d, bound.TicketID)).Scan(&storedBound))
		d.must(tx.QueryRow(d.ctx, "SELECT hostname FROM join_tickets WHERE ticket_id = $1",
			mustUUID(d, open.TicketID)).Scan(&storedOpen))
		systemEvents = eventsOf(d, tx, "system")
	})
	if storedBound == nil || len([]rune(*storedBound)) != 253 {
		t.Fatalf("限定 253 个字符的票据，库里记的是 %v", storedBound)
	}
	if storedOpen != nil {
		t.Fatalf("不限定的票据，库里的 hostname 是 %q，应为空", *storedOpen)
	}
	if len(systemEvents) != 2 {
		t.Fatalf("系统链上应有两条 ticket.created，实际 %d 条", len(systemEvents))
	}
	for i, e := range systemEvents {
		if e.eventType != audit.TicketCreated {
			t.Fatalf("系统链上第 %d 条是 %s，应为 ticket.created", i+1, e.eventType)
		}
	}
	if got := systemEvents[0].key(t, "hostname"); got != strings.Repeat("主", 253) {
		t.Fatalf("限定主机名的票据，审计载荷里的 hostname 是 %v", got)
	}
	if got := systemEvents[1].key(t, "hostname"); got != nil {
		t.Fatalf("不限定的票据，审计载荷里的 hostname 是 %v，应为 null", got)
	}
}
