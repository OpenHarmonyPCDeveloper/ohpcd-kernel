package registry

// 工位的登记人与清理状态（协议 1.4）的连库测试：
//   - 登记时登记人取所用票据的签发人；重新登记（哪怕用的是别人签的票据）不改登记人；审计 worker.registered 的载荷里
//     带着登记人；没有经手人的票据（脚本经服务层签发）登记出来的工位没有登记人；
//   - 平台管理员补写登记人（AssignRegistrant）：用户名原样保存，传 nil 是清空，工位不存在 → 404；
//   - 工位级心跳带来的版本号与清理状态（SetWorkerRuntime）：没带的项不动，值没有变的行不重写；
//   - 一批工位的状态（WorkerStates）。

import (
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// ticketBy：以 by 的名义签一张可用两次的登记票据——签发人记在票据上。hostname 不为 nil 时票据限定只能登记这个主机名
// （主机名已经有工位记录时，重新登记必须用为它签发的票据）。
func ticketBy(d *testDB, tx pgx.Tx, tenantID, by string, hostname *string) *credential.JoinTicket {
	d.t.Helper()
	ticket, err := d.cred.CreateJoinTicket(d.ctx, tx, tenantID, 2, credential.DefaultTicketTTL, &by, nil, hostname)
	expectNoFault(d.t, err)
	return ticket
}

// stateOf：这台工位此刻的登记人与清理状态。
func stateOf(d *testDB, tx pgx.Tx, workerID string) WorkerState {
	d.t.Helper()
	state, err := WorkerStateOf(d.ctx, tx, workerID)
	expectNoFault(d.t, err)
	return state
}

// wantRegistrant：工位的登记人是不是 want（nil = 没有登记人）。
func wantRegistrant(t *testing.T, what string, state WorkerState, want *string) {
	t.Helper()
	if (state.RegisteredBy == nil) != (want == nil) || (want != nil && *state.RegisteredBy != *want) {
		t.Fatalf("%s：登记人应为 %v，实际 %v", what, want, state.RegisteredBy)
	}
}

// workerTuple：工位行此刻在表里的位置（ctid）：每改写一次换一个，用来断言「没有改写」。
func workerTuple(d *testDB, tx pgx.Tx, workerID string) string {
	d.t.Helper()
	rows := columnTexts(d, tx, "SELECT ctid::text FROM workers WHERE worker_id = $1", mustUUID(d, workerID))
	if len(rows) != 1 {
		d.t.Fatalf("库里找不到工位 %s", workerID)
	}
	return rows[0]
}

// workerVersion：工位行上此刻的版本号。
func workerVersion(d *testDB, tx pgx.Tx, workerID string) string {
	d.t.Helper()
	rows := columnTexts(d, tx, "SELECT version FROM workers WHERE worker_id = $1", mustUUID(d, workerID))
	if len(rows) != 1 {
		d.t.Fatalf("库里找不到工位 %s", workerID)
	}
	return rows[0]
}

func TestRegistrant_RegistrationRecordsTheTicketIssuerAndKeepsItOnReRegister(t *testing.T) {
	d := newDB(t)
	var tenantID string
	var first, again *RegisteredWorker
	d.tx(func(tx pgx.Tx) {
		tenantID = seedTenant(d, tx)
		// alice 签的票据登记的工位：登记人是 alice；新登记的工位不在清理
		first = mustRegister(d, tx, ticketBy(d, tx, tenantID, "alice", nil).Secret, "build-01")
		state := stateOf(d, tx, first.WorkerID)
		wantRegistrant(t, "alice 签的票据登记的工位", state, py.Strp("alice"))
		if state.Cleaning {
			t.Fatal("新登记的工位不应是清理未完成")
		}
		// 审计 worker.registered 的载荷里带着登记人
		events := eventsOf(d, tx, first.WorkerID)
		if len(events) != 1 || events[0].eventType != audit.WorkerRegistered {
			t.Fatalf("登记应在工位链上记一条 %s，实际 %v", audit.WorkerRegistered, eventTypes(events))
		}
		if got := events[0].keyText(t, "registered_by"); got != "alice" {
			t.Fatalf("worker.registered 的 registered_by = %q，应为 alice", got)
		}

		// 同一个主机名重新登记，这次用的是 bob 签的票据（为这个主机名签发的——主机名已有工位记录时只认这样的票据）：
		// 还是这台工位，登记人不变
		again = mustRegister(d, tx, ticketBy(d, tx, tenantID, "bob", py.Strp("build-01")).Secret, "build-01")
		if again.WorkerID != first.WorkerID {
			t.Fatalf("重新登记应是同一台工位：%s 与 %s", again.WorkerID, first.WorkerID)
		}
		wantRegistrant(t, "重新登记之后", stateOf(d, tx, first.WorkerID), py.Strp("alice"))
		events = eventsOf(d, tx, first.WorkerID)
		if len(events) != 2 || !events[1].keyBool(t, "re_registered") {
			t.Fatalf("重新登记应再记一条 worker.registered（re_registered=true），实际 %v", eventTypes(events))
		}
		if got := events[1].keyText(t, "registered_by"); got != "alice" {
			t.Fatalf("重新登记的 worker.registered 的 registered_by = %q，应还是 alice", got)
		}
	})
	// 没有经手人的票据（脚本经服务层签发）登记出来的工位：没有登记人
	d.tx(func(tx pgx.Tx) {
		plain := mustRegister(d, tx, newTicket(d, tx, tenantID, 1, 0).Secret, "build-02")
		wantRegistrant(t, "没有经手人的票据登记的工位", stateOf(d, tx, plain.WorkerID), nil)
	})
}

func TestRegistrant_PlatformAdminAssignsTheRegistrant(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tenantID := seedTenant(d, tx)
		w := mustRegister(d, tx, newTicket(d, tx, tenantID, 1, 0).Secret, "build-01")
		wantRegistrant(t, "补写之前", stateOf(d, tx, w.WorkerID), nil)
		// 补写：用户名原样保存（不分大小写地比较是调用方的事）
		expectNoFault(t, AssignRegistrant(d.ctx, tx, w.WorkerID, py.Strp("alice")))
		wantRegistrant(t, "补写之后", stateOf(d, tx, w.WorkerID), py.Strp("alice"))
		expectNoFault(t, AssignRegistrant(d.ctx, tx, w.WorkerID, py.Strp("Alice")))
		wantRegistrant(t, "改写大小写", stateOf(d, tx, w.WorkerID), py.Strp("Alice"))
		// 传 nil 是清空
		expectNoFault(t, AssignRegistrant(d.ctx, tx, w.WorkerID, nil))
		wantRegistrant(t, "清空之后", stateOf(d, tx, w.WorkerID), nil)
		// 补写不改工位的其它属性
		row, err := d.svc.GetWorker(d.ctx, tx, w.WorkerID)
		expectNoFault(t, err)
		if row.Hostname != "build-01" || row.Version != "runner-protocol/1.0" || row.IsolationLevel != "strong" {
			t.Fatalf("补写登记人不应改动工位的其它属性：%+v", row)
		}
		// 工位不存在 → 404
		expectNotFound(t, AssignRegistrant(d.ctx, tx, d.newID(), py.Strp("alice")))
	})
}

func TestRuntime_HeartbeatUpdatesVersionAndCleaning(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tenantID := seedTenant(d, tx)
		w := mustRegister(d, tx, newTicket(d, tx, tenantID, 1, 0).Secret, "build-01")
		if got := workerVersion(d, tx, w.WorkerID); got != "runner-protocol/1.0" {
			t.Fatalf("登记后的版本号 = %q，应为登记时写入的 runner-protocol/1.0", got)
		}
		before := workerTuple(d, tx, w.WorkerID)
		unchanged := false
		cleaning := true

		// 两项都没带（旧 Runner 的心跳）：不查库；带了的项值没有变：不重写这一行
		expectNoFault(t, SetWorkerRuntime(d.ctx, tx, w.WorkerID, nil, nil))
		expectNoFault(t, SetWorkerRuntime(d.ctx, tx, w.WorkerID, py.Strp("runner-protocol/1.0"), &unchanged))
		if got := workerTuple(d, tx, w.WorkerID); got != before {
			t.Fatalf("没有变化的更新不应改写工位行：ctid %s → %s", before, got)
		}
		// 只带版本号：版本号更新，清理状态不动
		expectNoFault(t, SetWorkerRuntime(d.ctx, tx, w.WorkerID, py.Strp("0.0.3"), nil))
		state := stateOf(d, tx, w.WorkerID)
		if got := workerVersion(d, tx, w.WorkerID); got != "0.0.3" || state.Cleaning {
			t.Fatalf("带了 runner_version 之后版本号应为 0.0.3、不在清理，实际 %q、清理 %v", got, state.Cleaning)
		}
		// 只带清理状态：标记为清理未完成，版本号不动
		expectNoFault(t, SetWorkerRuntime(d.ctx, tx, w.WorkerID, nil, &cleaning))
		state = stateOf(d, tx, w.WorkerID)
		if !state.Cleaning || workerVersion(d, tx, w.WorkerID) != "0.0.3" {
			t.Fatalf("带了 cleaning: true 之后工位应为清理未完成、版本号 0.0.3，实际清理 %v、版本号 %q",
				state.Cleaning, workerVersion(d, tx, w.WorkerID))
		}
		// 清干净了：心跳里带了版本号而不再带 cleaning，控制面按 false 更新
		expectNoFault(t, SetWorkerRuntime(d.ctx, tx, w.WorkerID, py.Strp("0.0.3"), &unchanged))
		if state = stateOf(d, tx, w.WorkerID); state.Cleaning {
			t.Fatal("按 false 更新之后工位应不在清理")
		}

		// 一批工位的状态：按编号查，一条语句查完；查不到的编号不在结果里；空表不查库
		other := mustRegister(d, tx, ticketBy(d, tx, tenantID, "alice", nil).Secret, "build-02")
		states, err := WorkerStates(d.ctx, tx, []string{w.WorkerID, other.WorkerID, d.newID()})
		expectNoFault(t, err)
		if len(states) != 2 {
			t.Fatalf("WorkerStates 应带回 2 台工位（查不到的不算），实际 %d 台", len(states))
		}
		wantRegistrant(t, "批量读出的 build-01", states[w.WorkerID], nil)
		wantRegistrant(t, "批量读出的 build-02", states[other.WorkerID], py.Strp("alice"))
		if states, err = WorkerStates(d.ctx, tx, nil); err != nil || states != nil {
			t.Fatalf("空表不应查库：得到 %v、%v", states, err)
		}
		// 工位不存在 → 404
		_, err = WorkerStateOf(d.ctx, tx, d.newID())
		expectNotFound(t, err)
	})
}
