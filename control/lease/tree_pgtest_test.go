package lease

// 任务树里认领续做任务的行锁范围，要连库核对。

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
)

// execOnly：只执行、不带回执行结果（造数用）。
func execOnly(ctx context.Context, tx pgx.Tx, sql string, args ...any) error {
	_, err := tx.Exec(ctx, sql, args...)
	return err
}

// installSample：按一个功能包登记的样子装配一遍——用的是内核的样例功能包（pgtest.SampleOwner：两个状态，一个停下
// 等待、一个可认领；认领的附加条件联两张样例表）。lease 的测试不能引用功能包的包；测试结束恢复成没有功能包登记的样子。
func installSample(t *testing.T) {
	t.Helper()
	if err := domain.RegisterStatuses(pgtest.SampleOwner, pgtest.SampleStatuses()); err != nil {
		t.Fatalf("登记样例功能包的任务状态失败：%v", err)
	}
	if err := RegisterClaimRule(ClaimRule{Owner: pgtest.SampleOwner, Condition: pgtest.SampleClaimCondition}); err != nil {
		t.Fatalf("登记样例功能包的认领规则失败：%v", err)
	}
	resetClaimRules(t)
}

// 认领一个可以续做的任务之后、事务还没有提交：任务树的行没有被锁住（另一个连接用 NOWAIT 锁得上），任务行锁着
// （NOWAIT 锁不上）。认领语句不联任务树的表（它只出现在登记的条件里），所以不给任务树的行加锁。
func TestSecfixClaimingAResumeTaskLocksTheTaskRowOnly(t *testing.T) {
	d := newSampleDB(t)
	installSample(t)
	tenant, worker, tree, resume := "", "", "", ""
	d.tx(func(tx pgx.Tx) {
		tenant = seedTenant(d, tx)
		worker = seedWorker(d, tx, tenant, workerOpts{maxConcurrent: 4})
		// 续做的任务要求协议 1.1，工位讲的也要是 1.1（造出来的工位缺省是 1.0，认领的闸门会把它挡住）
		d.must(execOnly(d.ctx, tx, "UPDATE workers SET protocol_minor = 11 WHERE worker_id = $1", mustUUID(t, worker)))
		root := seedTask(d, tx, tenant, taskOpts{})
		resume = seedTask(d, tx, tenant, taskOpts{payload: `{"xtest": {"resume": {"kind": "children", "children": []}}}`})
		tree = d.newID()
		d.must(execOnly(d.ctx, tx, "INSERT INTO xtest_task_trees (tree_id, tenant_id, root_task_id) VALUES ($1, $2, $3)",
			mustUUID(t, tree), mustUUID(t, tenant), mustUUID(t, root)))
		d.must(execOnly(d.ctx, tx, "INSERT INTO xtest_task_ext (task_id, tree_id, depth) VALUES ($1, $2, 0), ($3, $2, 1)",
			mustUUID(t, root), mustUUID(t, tree), mustUUID(t, resume)))
		d.must(execOnly(d.ctx, tx, "UPDATE tasks SET status = $1, title = '根任务' WHERE task_id = $2",
			pgtest.SampleParked, mustUUID(t, root)))
		d.must(execOnly(d.ctx, tx, "UPDATE tasks SET status = $1, min_protocol_minor = 11, "+
			"title = '等到了子任务的结果' WHERE task_id = $2", pgtest.SampleClaimable, mustUUID(t, resume)))
	})

	// 认领的事务先不提交
	m := d.shared().Begin()
	claimed, err := Claim(d.ctx, m.Tx, tenant, worker)
	d.must(err)
	expectClaimed(t, claimed, resume)
	if claimed.MinProtocolMinor != domain.ProtocolMin11 {
		t.Errorf("认领到的任务应带回它要求的最低协议次版本 %d，实际 %d", domain.ProtocolMin11, claimed.MinProtocolMinor)
	}
	// 任务树的行：现在锁得上
	_, err = d.pool.Exec(d.ctx, "SELECT 1 FROM xtest_task_trees WHERE tree_id = $1 FOR UPDATE NOWAIT", mustUUID(t, tree))
	if err != nil {
		t.Fatalf("认领续做任务的事务还没有提交，任务树的行不该被锁着，却锁不上：%v", err)
	}
	// 任务行：现在锁不上（认领的事务正锁着）
	_, err = d.pool.Exec(d.ctx, "SELECT 1 FROM tasks WHERE task_id = $1 FOR UPDATE NOWAIT", mustUUID(t, resume))
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("认领续做任务的事务里任务行应锁着（现在锁不上，55P03），实际是 %v", err)
	}
	m.Rollback()
}

// 取消一个等着续做的任务（登记为「可认领」）：它不持有租约，没有工位要等，直接终结——是否强制结果相同；终结之后
// 不能再被认领。按登记的类别判断时只认「停下等待」会漏掉这种任务：取消返回了结果，任务却还在，仍能被工位领走。
func TestCancelAResumeTaskEndsItAndItCannotBeClaimed(t *testing.T) {
	for _, force := range []bool{false, true} {
		d := newSampleDB(t)
		installSample(t)
		var tenant, worker, resume string
		d.tx(func(tx pgx.Tx) {
			tenant = seedTenant(d, tx)
			worker = seedWorker(d, tx, tenant, workerOpts{maxConcurrent: 4})
			d.must(execOnly(d.ctx, tx, "UPDATE workers SET protocol_minor = 11 WHERE worker_id = $1", mustUUID(t, worker)))
			resume = seedTask(d, tx, tenant, taskOpts{payload: `{"xtest": {"resume": {"kind": "children", "children": []}}}`})
			d.must(execOnly(d.ctx, tx, "UPDATE tasks SET status = $1, min_protocol_minor = 11 WHERE task_id = $2",
				pgtest.SampleClaimable, mustUUID(t, resume)))
		})
		// 取消之前它等着被认领（在一个回滚的事务里认领一次，任务原样留着）
		m := d.shared().Begin()
		claimed, err := Claim(d.ctx, m.Tx, tenant, worker)
		d.must(err)
		expectClaimed(t, claimed, resume)
		m.Rollback()

		d.tx(func(tx pgx.Tx) {
			final, err := Cancel(d.ctx, tx, resume, "cancelled", force)
			d.must(err)
			if final != domain.StatusDeadLetter {
				t.Errorf("force=%v：取消等着续做的任务，结果是 %s，应为 dead_letter", force, final)
			}
		})
		var status string
		d.tx(func(tx pgx.Tx) {
			d.must(tx.QueryRow(d.ctx, "SELECT status::text FROM tasks WHERE task_id = $1", mustUUID(t, resume)).Scan(&status))
		})
		if status != domain.StatusDeadLetter {
			t.Fatalf("force=%v：取消之后任务的状态是 %s，应为 dead_letter", force, status)
		}
		d.tx(func(tx pgx.Tx) {
			claimed, err := Claim(d.ctx, tx, tenant, worker)
			d.must(err)
			expectNoTask(t, claimed)
		})
	}
}

// 认领语句对数据库的核对：按登记生成的语句能做执行计划；条件里引用了不存在的表时报错，错误里带着数据库的原因。
// 没有登记的条件引用功能包的表时，只有内核的表的库上也能通过。
func TestValidateClaimAgainstTheDatabase(t *testing.T) {
	d := newSampleDB(t)
	installSample(t)
	d.tx(func(tx pgx.Tx) { d.must(ValidateClaim(d.ctx, tx)) })

	if err := RegisterClaimRule(ClaimRule{Owner: pgtest.SampleOwner,
		Condition: "NOT EXISTS (SELECT 1 FROM no_such_table n WHERE n.task_id = t.task_id)"}); err != nil {
		t.Fatalf("登记认领规则失败：%v", err)
	}
	// 数据库报错之后这个事务已经作废，不能再提交：用手动的事务，核对完回滚
	m := d.shared().Begin()
	err := ValidateClaim(d.ctx, m.Tx)
	m.Rollback()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42P01" {
		t.Fatalf("条件引用了不存在的表，核对应报数据库「表不存在」的错误（42P01），实际 %v", err)
	}
}
