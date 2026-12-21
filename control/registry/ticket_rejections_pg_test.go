package registry

// R1：票据不对 → 401 且不留痕。
// 移植自原实现的 TestTicketRejections 用例。

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
)

// Python：TestTicketRejections::test_wrong_secret（440）
func TestTicketRejectionsWrongSecret(t *testing.T) {
	d := newDB(t)
	var ticket *credential.JoinTicket
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		ticket = newTicket(d, tx, tid, 1, 0)
	})
	var err error
	d.tx(func(tx pgx.Tx) {
		_, err = register(d, tx, "not-the-secret", "h1")
	})
	// assert_401(info, "ticket_invalid")
	e := expect401(t, err, pyErrTicketInvalid)
	// assert ticket.secret not in str(info.value)——str(ControlError) 就是它的 message
	if strings.Contains(e.Message, ticket.Secret) {
		t.Fatal("ticket_invalid 的报错文案里出现了票据密钥")
	}
	assertNoRegistrationTrace(d, ticket.TicketID)
}

// Python：TestTicketRejections::test_expired_ticket（451）
// 过期判定跨事务：票据 1 秒过期，等一下再来注册。
func TestTicketRejectionsExpiredTicket(t *testing.T) {
	d := newDB(t)
	var ticket *credential.JoinTicket
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		ticket = newTicket(d, tx, tid, 1, time.Second)
	})
	d.clock.advance(2 * time.Second) // Python：await asyncio.sleep(1.2)
	var err error
	d.tx(func(tx pgx.Tx) {
		_, err = register(d, tx, ticket.Secret, "h1")
	})
	expect401(t, err, pyErrTicketExpired)
	assertNoRegistrationTrace(d, ticket.TicketID)
}

// Python：TestTicketRejections::test_expired_ticket_rejected_inside_one_transaction（463）
// C5：PG 的 now() 是事务开始时间，同一事务里等多久都不动。过期判定走应用侧时钟，所以**同一事务里**
// 签发后等 1.2 秒再来注册，照样是过期。
func TestTicketRejectionsExpiredTicketRejectedInsideOneTransaction(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		ticket := newTicket(d, tx, tid, 1, time.Second)
		d.clock.advance(2 * time.Second) // Python：await asyncio.sleep(1.2)
		_, err := register(d, tx, ticket.Secret, "h1")
		expect401(t, err, pyErrTicketExpired)
	})
}

// Python：TestTicketRejections::test_revoked_ticket（474）
func TestTicketRejectionsRevokedTicket(t *testing.T) {
	d := newDB(t)
	var ticket *credential.JoinTicket
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		ticket = newTicket(d, tx, tid, 1, 0)
	})
	d.execSQL("UPDATE join_tickets SET revoked_at = now() WHERE ticket_id = $1", mustUUID(d, ticket.TicketID))
	var err error
	d.tx(func(tx pgx.Tx) {
		_, err = register(d, tx, ticket.Secret, "h1")
	})
	expect401(t, err, pyErrTicketRevoked)
	assertNoRegistrationTrace(d, ticket.TicketID)
}

// Python：TestTicketRejections::test_exhausted_ticket（490）
func TestTicketRejectionsExhaustedTicket(t *testing.T) {
	d := newDB(t)
	var ticket *credential.JoinTicket
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		ticket = newTicket(d, tx, tid, 1, 0)
		mustRegister(d, tx, ticket.Secret, "a")
	})
	var err error
	d.tx(func(tx pgx.Tx) {
		_, err = register(d, tx, ticket.Secret, "b")
	})
	expect401(t, err, pyErrTicketExhausted)
	d.tx(func(tx pgx.Tx) {
		if n := countOf(d, tx, "workers"); n != 1 {
			t.Fatalf("第二次注册不得落库：workers 有 %d 行，应为 1", n)
		}
		if used := usedOf(d, tx, ticket.TicketID); used != 1 {
			t.Fatalf("票据用量 = %d，应为 1", used)
		}
	})
}

// Python：TestTicketRejections::test_empty_secret（503）
func TestTicketRejectionsEmptySecret(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		_, err := register(d, tx, "", "h1")
		expect401(t, err, pyErrTicketInvalid)
	})
}
