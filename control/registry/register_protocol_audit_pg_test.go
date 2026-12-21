package registry

// 工位登记与重新登记的审计事件记着协议版本：从 1.3 重新登记成 1.1，
// 工位链上两条 worker.registered 的 protocol_version 分别是 1.3 与 1.1。经 HTTP 的那一条在 api 包的
// register_protocol_pgtest_test.go；不连库的部分在 register_protocol_test.go。

import (
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

func TestRegisterAuditRecordsTheProtocolVersionOfEachRegistration(t *testing.T) {
	d := newDB(t)
	var (
		ticket   *credential.JoinTicket
		events   []eventRow
		minors   []string
		chain    *audit.ChainVerifyResult
		used     int
		worker   *RegisteredWorker
		rejected error
	)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		// 重新登记只能用为这个主机名签发的票据：限定 build-01，可用 4 次
		ticket = newTicketFor(d, tx, tid, 4, 0, ticketHostname("build-01"))
		// 首次登记成协议 1.3
		worker = mustRegister(d, tx, ticket.Secret, "build-01", "protocol_version", "1.3")
		// 重新登记成 1.1：同一个工位行
		again := mustRegister(d, tx, ticket.Secret, "build-01", "protocol_version", "1.1")
		if again.WorkerID != worker.WorkerID {
			t.Fatalf("重新登记换了一个工位：%s → %s", worker.WorkerID, again.WorkerID)
		}
		// 老工位不带 protocol_version：回到 1.0
		mustRegister(d, tx, ticket.Secret, "build-01")
		// 不认的版本（登记接受 1.0、1.1、1.2 与 1.3）：入参不合法，不留痕迹
		_, rejected = register(d, tx, ticket.Secret, "build-01", "protocol_version", "1.9")
		events = eventsOf(d, tx, worker.WorkerID)
		minors = columnTexts(d, tx, "SELECT protocol_minor::text FROM workers")
		var err error
		chain, err = audit.VerifyChain(d.ctx, tx, worker.WorkerID)
		d.must(err)
		used = usedOf(d, tx, ticket.TicketID)
	})
	// 工位链上三次登记各一条 worker.registered，协议版本依次是 1.3、1.1、1.0
	if types := eventTypes(events); !slices.Equal(types, []string{"worker.registered", "worker.registered", "worker.registered"}) {
		t.Fatalf("工位链上的事件类型 %v，应为三条 worker.registered", types)
	}
	versions := []string{events[0].keyText(t, "protocol_version"), events[1].keyText(t, "protocol_version"),
		events[2].keyText(t, "protocol_version")}
	if want := []string{domain.Protocol13, domain.Protocol11, domain.Protocol10}; !slices.Equal(versions, want) {
		t.Fatalf("各次登记记下的协议版本是 %v，应为 %v（从 1.3 重新登记成 1.1 的这一次要看得出来）", versions, want)
	}
	reRegistered := []bool{events[0].keyBool(t, "re_registered"), events[1].keyBool(t, "re_registered"),
		events[2].keyBool(t, "re_registered")}
	if !slices.Equal(reRegistered, []bool{false, true, true}) {
		t.Errorf("各次登记的 re_registered = %v，应为 [false true true]", reRegistered)
	}
	if !chain.OK || chain.Checked != 3 {
		t.Errorf("工位链应校验通过且恰 3 条：ok=%v checked=%d（%s）", chain.OK, chain.Checked, chain.BrokenReason)
	}
	// 工位行上的协议版本是最后一次登记的
	if !slices.Equal(minors, []string{"10"}) {
		t.Errorf("工位行上的协议次版本是 %v，最后一次登记没带 protocol_version，应为 [10]", minors)
	}
	// 被拒的那一次：422 的入参错误，票据没有多扣一次用量
	expectValidation(t, rejected)
	if used != 3 {
		t.Errorf("三次成功的登记之后票据用量 = %d，应为 3（被拒的那次不扣）", used)
	}
}
