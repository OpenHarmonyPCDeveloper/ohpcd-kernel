package credential

import (
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
)

// 表结构里只关凭证四张表的那几条。同一类里的 test_registry_os_kinds_match_the_pg_enum 断言的是 registry 的常量，留给注册那一段。

func TestSchemaCredentialTablesExist(t *testing.T) {
	d := newDB(t)
	var got []string
	d.tx(func(tx pgx.Tx) {
		got = columnTexts(d, tx, "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' "+
			"AND table_name IN ('join_tickets', 'worker_credentials', 'secrets', 'credential_grants') ORDER BY 1")
	})
	want := []string{"credential_grants", "join_tickets", "secrets", "worker_credentials"}
	if !slices.Equal(got, want) {
		t.Fatalf("凭证四张表是 %v，应为 %v", got, want)
	}
}

func TestSchemaGrantStatusIsConstrained(t *testing.T) {
	d := newDB(t)
	// 独立事务里执行一条库必须拒绝的语句
	err := d.execExpectErr("INSERT INTO credential_grants (grant_id, task_id, worker_id, label, jti, expires_at, status) " +
		"VALUES (gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), 'x', 'j', now() + interval '1 hour', 'bogus')")
	if msg := pgtest.Redact(err.Error()); !strings.Contains(msg, "violates check constraint") {
		t.Fatalf("status 写 bogus 应当撞上 CHECK，数据库给的是：%s", msg)
	}
}

// 服务层有 bug 也超发不了：CHECK (used_count <= max_uses) 是最后的兜底。
func TestSchemaTicketUsesCannotExceedMaxUsesAtTheDbLevel(t *testing.T) {
	d := newDB(t)
	var ticket *JoinTicket
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		ticket = newTicket(d, tx, tid, 1)
	})
	err := d.execExpectErr("UPDATE join_tickets SET used_count = 2 WHERE ticket_id = $1", mustUUID(d, ticket.TicketID))
	if msg := pgtest.Redact(err.Error()); !strings.Contains(msg, "violates check constraint") {
		t.Fatalf("used_count 超过 max_uses 应当撞上 CHECK，数据库给的是：%s", msg)
	}
}

func TestSchemaSecretHashHasAUniqueIndex(t *testing.T) {
	d := newDB(t)
	var names []string
	d.tx(func(tx pgx.Tx) {
		names = columnTexts(d, tx, "SELECT indexname FROM pg_indexes WHERE tablename = 'join_tickets'")
	})
	if !slices.Contains(names, "uq_join_tickets_secret_hash") {
		t.Fatalf("join_tickets 的索引里没有 uq_join_tickets_secret_hash：%v", names)
	}
}
