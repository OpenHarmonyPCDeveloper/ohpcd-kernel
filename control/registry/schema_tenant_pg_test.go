package registry

// 表结构里属于 registry 的一条，以及租户（ensure_tenant）。
// 并发用例里的 goroutine 只把结果 / 错误带回主 goroutine，断言全在 Wait 之后。

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// registry 的 OS_KINDS 与库里 os_kind 枚举逐项一致——两边谁改了都要在这里露馅。
func TestSchemaRegistryOsKindsMatchThePgEnum(t *testing.T) {
	d := newDB(t)
	var enum []string
	d.tx(func(tx pgx.Tx) {
		// enum_range 的元素是 os_kind 类型：转成 text 再读，不依赖驱动认不认得这个枚举
		enum = columnTexts(d, tx, "SELECT unnest(enum_range(NULL::os_kind))::text")
	})
	if !sameSet(OSKinds(), enum) {
		t.Fatalf("registry.OSKinds() = %v，PG 的 os_kind 枚举 = %v，应逐项一致", OSKinds(), enum)
	}
}

func TestEnsureTenantIdempotentAndDistinct(t *testing.T) {
	d := newDB(t)
	var a1, a2, b string
	var total int64
	d.tx(func(tx pgx.Tx) {
		var err error
		a1, err = d.svc.EnsureTenant(d.ctx, tx, "acme")
		expectNoFault(t, err)
		a2, err = d.svc.EnsureTenant(d.ctx, tx, "acme")
		expectNoFault(t, err)
		b, err = d.svc.EnsureTenant(d.ctx, tx, "other")
		expectNoFault(t, err)
		total = countOf(d, tx, "tenants")
	})
	// a1 == a2、a1 != b、total == 2
	if a1 != a2 {
		t.Fatalf("同名租户两次 ensure_tenant 得到不同的 id：%s 与 %s", a1, a2)
	}
	if a1 == b {
		t.Fatalf("不同名的租户拿到了同一个 id %s", a1)
	}
	if total != 2 {
		t.Fatalf("tenants 有 %d 行，应为 2", total)
	}
}

func TestEnsureTenantConcurrentEnsureTenantCreatesOneRow(t *testing.T) {
	d := newDB(t)
	d, cancel := d.withTimeout(time.Minute)
	defer cancel()

	ids := make([]string, 6)
	expectGatherOK(t, "ensure_tenant", gather(len(ids), func(i int) error {
		var err error
		ids[i], err = ensureTenantAlone(d, "race")
		return err
	}))
	var total int64
	d.tx(func(tx pgx.Tx) { total = countOf(d, tx, "tenants") })
	// 各个 id 相同、total == 1
	if distinct := uniqued(ids); len(distinct) != 1 {
		t.Fatalf("6 个并发 ensure_tenant 得到 %d 个不同的 id：%v", len(distinct), distinct)
	}
	if total != 1 {
		t.Fatalf("tenants 有 %d 行，应为 1", total)
	}
}

// 5 条坏名字各是一个子测试；None 与非字符串的类型由形参类型（string）挡住，这里不测。
func TestEnsureTenantRejectsBadNames(t *testing.T) {
	db := newDB(t)
	cases := []struct {
		name  string
		value string
	}{
		{"empty", ""},
		{"blank", "  "},
		{"padded", " x "},
		{"too_long", strings.Repeat("x", 129)},
		{"newline", "a\nb"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := db.forCase(t)
			d.tx(func(tx pgx.Tx) {
				_, err := d.svc.EnsureTenant(d.ctx, tx, c.value)
				// 期望 422（Validation）
				expectValidation(t, err)
				if n := countOf(d, tx, "tenants"); n != 0 {
					t.Fatalf("被拒的名字不该建行：tenants 有 %d 行", n)
				}
			})
		})
	}
}

// 配置里的默认租户在表里没有那一行时补建，并带上默认工位组；再调一次什么都不做。
func TestEnsureConfiguredTenantCreatesOnce(t *testing.T) {
	d := newDB(t)
	id := d.newID()
	var first, second bool
	var rows, groups int64
	d.tx(func(tx pgx.Tx) {
		var err error
		first, err = d.svc.EnsureConfiguredTenant(d.ctx, tx, id)
		expectNoFault(t, err)
		second, err = d.svc.EnsureConfiguredTenant(d.ctx, tx, id)
		expectNoFault(t, err)
		uid := mustUUID(d, id)
		d.must(tx.QueryRow(d.ctx, "SELECT COUNT(*) FROM tenants WHERE tenant_id = $1", uid).Scan(&rows))
		d.must(tx.QueryRow(d.ctx, "SELECT COUNT(*) FROM worker_groups WHERE tenant_id = $1", uid).Scan(&groups))
	})
	if !first || second {
		t.Fatalf("两次的结果是 (%t, %t)，应为第一次建、第二次不再建", first, second)
	}
	if rows != 1 || groups != 1 {
		t.Fatalf("默认租户有 %d 行、%d 个工位组，应为 1 行、1 个（默认组）", rows, groups)
	}
}

// 名字 default 已经被别的租户用了，就换一个名字建，不动原来那个租户。
func TestEnsureConfiguredTenantUsesAnotherNameWhenTaken(t *testing.T) {
	d := newDB(t)
	id := d.newID()
	var created bool
	var name string
	d.tx(func(tx pgx.Tx) {
		_, err := d.svc.EnsureTenant(d.ctx, tx, DefaultTenantName)
		expectNoFault(t, err)
		created, err = d.svc.EnsureConfiguredTenant(d.ctx, tx, id)
		expectNoFault(t, err)
		d.must(tx.QueryRow(d.ctx, "SELECT name FROM tenants WHERE tenant_id = $1", mustUUID(d, id)).Scan(&name))
	})
	if !created || name != DefaultTenantName+"-2" {
		t.Fatalf("建了 %t，名字是 %q；应为建了、名字 %q", created, name, DefaultTenantName+"-2")
	}
}

// 编号不是 UUID 时是 422，不写库。
func TestEnsureConfiguredTenantRejectsNonUUID(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		_, err := d.svc.EnsureConfiguredTenant(d.ctx, tx, "not-a-uuid")
		expectValidation(t, err)
		if n := countOf(d, tx, "tenants"); n != 0 {
			t.Fatalf("编号不对时不该建行：tenants 有 %d 行", n)
		}
	})
}
