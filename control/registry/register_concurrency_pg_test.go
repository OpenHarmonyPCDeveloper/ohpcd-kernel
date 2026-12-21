package registry

// R3 / R4：并发注册。
// 并发用例里的 goroutine 只把结果 / 错误带回主 goroutine，断言全在全部返回之后。

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// Python：TestConcurrentRegistration::test_multi_use_ticket_never_over_issued（590）
// R3：max_uses=3，8 个并发注册抢——恰好 3 个成功，used_count == 3。
func TestConcurrentRegistrationMultiUseTicketNeverOverIssued(t *testing.T) {
	d := newDB(t)
	d, cancel := d.withTimeout(time.Minute)
	defer cancel()

	var ticket *credential.JoinTicket
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		ticket = newTicket(d, tx, tid, 3, 0)
	})

	// Python 的 one(i)：成功回 ("ok", rw.worker_id)，ControlError 回 (exc.code, None)，别的异常原样抛出
	type attempt struct {
		code     string // "ok"，或被拒时的错误码
		workerID string // 成功时的 worker_id（被拒时为空，即 Python 的 None）
	}
	const rushers = 8
	attempts := make([]attempt, rushers)
	expectGatherOK(t, "注册", gather(rushers, func(i int) error {
		rw, err := registerAlone(d, ticket.Secret, fmt.Sprintf("h-%d", i))
		if err == nil {
			attempts[i] = attempt{code: "ok", workerID: rw.WorkerID}
			return nil
		}
		if e, ok := domain.AsError(err); ok { // except ControlError as exc
			attempts[i] = attempt{code: e.Code}
			return nil
		}
		return err
	}))

	var used, maxUses int
	var workers int64
	var chains []*audit.ChainVerifyResult
	d.tx(func(tx pgx.Tx) {
		d.must(tx.QueryRow(d.ctx, "SELECT used_count, max_uses FROM join_tickets WHERE ticket_id = $1",
			mustUUID(d, ticket.TicketID)).Scan(&used, &maxUses))
		workers = countOf(d, tx, "workers")
		for _, a := range attempts {
			if a.workerID != "" { // Python 的 if w：被拒的那几条没有 worker_id，不在 chains 里
				res, err := audit.VerifyChain(d.ctx, tx, a.workerID)
				d.must(err)
				chains = append(chains, res)
			}
		}
	})

	var ok, rejected []attempt
	for _, a := range attempts {
		if a.code == "ok" {
			ok = append(ok, a)
		} else {
			rejected = append(rejected, a)
		}
	}
	var okIDs, codes []string
	for _, a := range ok {
		okIDs = append(okIDs, a.workerID)
	}
	for _, a := range rejected {
		codes = append(codes, a.code)
	}
	// assert len(ok) == 3 and len({w for _, w in ok}) == 3
	if len(ok) != 3 || len(uniqued(okIDs)) != 3 {
		t.Fatalf("成功 %d 次、%d 个不同的工位，应为恰好 3 次、3 个工位", len(ok), len(uniqued(okIDs)))
	}
	// assert {code for code, _ in rejected} == {"ticket_exhausted"} and len(rejected) == 5
	if distinct := uniqued(codes); !slices.Equal(distinct, []string{pyErrTicketExhausted}) || len(rejected) != 5 {
		t.Fatalf("被拒 %d 次、错误码 %v，应为 5 次、且都是 %s", len(rejected), distinct, pyErrTicketExhausted)
	}
	// assert dict(row) == {"used_count": 3, "max_uses": 3} and workers == 3
	if used != 3 || maxUses != 3 || workers != 3 {
		t.Fatalf("票据 used_count / max_uses = %d / %d，workers %d 行，应为 3 / 3 / 3", used, maxUses, workers)
	}
	// assert all(c.ok and c.checked == 1 for c in chains), "每个注册成功的工位各一条审计"
	for i, c := range chains {
		if !c.OK || c.Checked != 1 {
			t.Fatalf("每个注册成功的工位各一条审计：第 %d 条链（%s）ok=%v checked=%d（%s）",
				i, c.ChainID, c.OK, c.Checked, c.BrokenReason)
		}
	}
}

// Python：TestConcurrentRegistration::test_same_hostname_concurrent_registrations_yield_one_row（620）
// R4：8 个并发注册同一个主机名，各用各的票据（互不共享行锁）——唯一把它们串行化的是 advisory 锁。
// workers 里只能有一行，且大家拿到同一个 worker_id。8 张票据都限定到这个主机名：
// 主机名已经有工位记录之后，重新登记只能用为它签发的票据。
func TestConcurrentRegistrationSameHostnameConcurrentRegistrationsYieldOneRow(t *testing.T) {
	d := newDB(t)
	d, cancel := d.withTimeout(time.Minute)
	defer cancel()

	var secrets []string
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		for range 8 {
			secrets = append(secrets, newTicketFor(d, tx, tid, 1, 0, ticketHostname("same-host")).Secret)
		}
	})

	workerIDs := make([]string, len(secrets))
	expectGatherOK(t, "注册", gather(len(secrets), func(i int) error {
		rw, err := registerAlone(d, secrets[i], "same-host")
		if err != nil {
			return err
		}
		workerIDs[i] = rw.WorkerID
		return nil
	}))

	var rows []string
	var events []eventRow
	var chain *audit.ChainVerifyResult
	d.tx(func(tx pgx.Tx) {
		rows = columnTexts(d, tx, "SELECT worker_id::text FROM workers")
		events = eventsOf(d, tx, workerIDs[0])
		var err error
		chain, err = audit.VerifyChain(d.ctx, tx, workerIDs[0])
		d.must(err)
	})
	// assert len(rows) == 1 and set(worker_ids) == {str(rows[0])}
	if len(rows) != 1 || len(uniqued(workerIDs)) != 1 || workerIDs[0] != rows[0] {
		t.Fatalf("workers 表 %d 行（%v）；8 个并发注册拿到的 worker_id %v——应只有一行、同一个 worker_id",
			len(rows), rows, uniqued(workerIDs))
	}
	// assert chain.ok and chain.checked == 8
	if !chain.OK || chain.Checked != 8 {
		t.Fatalf("工位链应校验通过且恰 8 条：ok=%v checked=%d（%s）", chain.OK, chain.Checked, chain.BrokenReason)
	}
	// assert [e["seq"] for e in events] == list(range(1, 9)), "审计链上 8 条连续事件"
	seqs := make([]int64, len(events))
	for i, e := range events {
		seqs[i] = e.seq
	}
	want := make([]int64, 8)
	for i := range want {
		want[i] = int64(i + 1)
	}
	if !slices.Equal(seqs, want) {
		t.Fatalf("审计链上事件的 seq %v，应为连续的 1..8", seqs)
	}
	// assert sum(e["payload"]["re_registered"] for e in events) == 7
	reRegistered := 0
	for _, e := range events {
		if e.keyBool(t, "re_registered") {
			reRegistered++
		}
	}
	if reRegistered != 7 {
		t.Fatalf("re_registered 的事件 %d 条，应为 7（8 次注册共用同一行）", reRegistered)
	}
}
