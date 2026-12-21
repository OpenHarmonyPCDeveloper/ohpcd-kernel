package approval

// 真 PG 的库测试：approval_requests 的表结构。
// 夹具在 service_pgtest_test.go。
//
// 参数化的用例是 t.Run 的子测试，每个子测试各清一次表。

import (
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
)

// 待审队列靠一个只覆盖 pending 的部分索引：定义里必须带 WHERE 与 pending。这里用连接池直查系统目录
// （不开事务）。
func TestSchemaPartialPendingIndexExists(t *testing.T) {
	d := newDB(t)
	var definition string
	d.must(d.pool.QueryRow(d.ctx,
		"SELECT indexdef FROM pg_indexes WHERE indexname = 'idx_approval_pending'").Scan(&definition))
	if !strings.Contains(definition, "WHERE") || !strings.Contains(definition, "pending") {
		t.Fatalf("idx_approval_pending 的定义是 %s：是否含 WHERE = %v，是否含 pending = %v，应都为 true",
			definition, strings.Contains(definition, "WHERE"), strings.Contains(definition, "pending"))
	}
}

// status 与 risk 都有取值约束：没登记过的值写不进去。
func TestSchemaStatusAndRiskAreConstrained(t *testing.T) {
	d := newDB(t)
	for _, c := range []struct{ column, value string }{{"status", "'weird'"}, {"risk", "'high'"}} {
		t.Run(c.column, func(t *testing.T) {
			e := d.forCase(t)
			var task string
			e.tx(func(tx pgx.Tx) {
				tid := seedTenant(e, tx)
				task = seedTask(e, tx, tid)
			})
			// 这条语句被约束拒绝，数据库的报错原样带回；断言用的是子串查找。
			err := e.shared().ExecExpectErr(fmt.Sprintf(
				"INSERT INTO approval_requests (request_id, task_id, worker_id, fencing_token, action, %s) "+
					"VALUES (gen_random_uuid(), CAST($1 AS uuid), gen_random_uuid(), 1, 'delete', %s)",
				c.column, c.value), mustUUID(t, task))
			if !strings.Contains(err.Error(), "violates check constraint") {
				t.Fatalf("往 %s 写 %s 本该被 CHECK 约束拒绝，数据库的报错是：%s",
					c.column, c.value, pgtest.Redact(err.Error()))
			}
		})
	}
}

// 请求必须挂在一条真实存在的任务上（外键）。
func TestSchemaRequestRequiresAnExistingTask(t *testing.T) {
	d := newDB(t)
	// 这条语句被外键拒绝，数据库的报错原样带回
	err := d.shared().ExecExpectErr(
		"INSERT INTO approval_requests (request_id, task_id, worker_id, fencing_token, action) " +
			"VALUES (gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), 1, 'x')")
	if !strings.Contains(err.Error(), "violates foreign key constraint") {
		t.Fatalf("指向不存在的任务本该被外键拒绝，数据库的报错是：%s", pgtest.Redact(err.Error()))
	}
}
