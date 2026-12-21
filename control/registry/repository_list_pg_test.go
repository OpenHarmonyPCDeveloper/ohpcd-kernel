package registry

// 仓库列表。
// tenant_id / provider / q 过滤，(provider, full_name) 排序，
// limit 夹到 1..200、offset ≥ 0，total 是过滤后的总数（不受分页影响），空结果是 [] 不是 null。
//
// ListRepositoriesInput 的 Limit / Offset 用 nil 表示「没给」（缺省分页 50 / 0），所以这里要么不写、
// 要么写 intPtr(n)——缺省分页的用例在 list_default_test.go。

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// seededRepo：一条造好的仓库——键与登记结果都在。
type seededRepo struct {
	tenantID string
	repo     *Repository
}

// repoSet：一组造好的数据：两个租户的 id，加上按 (provider, full_name) 升序排好的 L1..Ln。
type repoSet struct {
	t1, t2 string
	rows   []seededRepo
}

// seedRepos：给一个租户登记几个仓库（provider, full_name 成对给），按登记顺序带回。
func seedRepos(d *testDB, tenantID string, keys ...[2]string) []seededRepo {
	d.t.Helper()
	var rows []seededRepo
	d.tx(func(tx pgx.Tx) {
		for _, key := range keys {
			rows = append(rows, seededRepo{tenantID: tenantID,
				repo: mustUpsert(d, tx, tenantID, key[0], key[1], "ingress")})
		}
	})
	return rows
}

// seedFive：五个仓库，两个租户、三个 provider。按 (provider, full_name) 升序记作 L1..L5：
//
//	L1 (t1, atomgit, alpha/one)   L2 (t1, atomgit, beta/two)   L3 (t1, gitee, gamma/three)
//	L4 (t2, github, delta/four)   L5 (t1, github, epsilon/five)
//
// 名字都拿首字母分先后，不依赖库的 collation 怎么排标点。
func seedFive(d *testDB) repoSet {
	d.t.Helper()
	var set repoSet
	d.tx(func(tx pgx.Tx) {
		set.t1 = seedTenant(d, tx)
		set.t2 = seedTenant(d, tx)
	})
	ofT1 := seedRepos(d, set.t1, [2]string{"atomgit", "alpha/one"}, [2]string{"atomgit", "beta/two"},
		[2]string{"gitee", "gamma/three"}, [2]string{"github", "epsilon/five"})
	ofT2 := seedRepos(d, set.t2, [2]string{"github", "delta/four"})
	set.rows = []seededRepo{ofT1[0], ofT1[1], ofT1[2], ofT2[0], ofT1[3]}
	return set
}

// pick：按 L 序号取那几行，当作期望值（pick(s, 0, 1) 即 L1、L2）。
func pick(s repoSet, indexes ...int) []Repository {
	out := make([]Repository, len(indexes))
	for i, n := range indexes {
		out[i] = *s.rows[n].repo
	}
	return out
}

// listOnce：开一个事务调一次 ListRepositories，不该报错；这一页与总数带回。
func listOnce(d *testDB, in ListRepositoriesInput) ([]Repository, int) {
	var items []Repository
	var total int
	d.tx(func(tx pgx.Tx) {
		var err error
		items, total, err = d.svc.ListRepositories(d.ctx, tx, in)
		expectNoFault(d.t, err)
	})
	return items, total
}

// expectPage：这一页应当正好是 want 那几行（整行形状都比；空页也得是 [] 而不是 null），总数是 wantTotal。
func expectPage(t *testing.T, items []Repository, total int, want []Repository, wantTotal int, what string) {
	t.Helper()
	if len(want) == 0 {
		if text := jsonTextOf(t, items, "仓库列表"); text != "[]" {
			t.Fatalf("%s：这一页应当是空的 []，得到 %s", what, text)
		}
	}
	if got, expect := repoJSONs(t, items), repoJSONs(t, want); !slices.Equal(got, expect) {
		t.Fatalf("%s：这一页是\n%s\n应为\n%s", what, strings.Join(got, "\n"), strings.Join(expect, "\n"))
	}
	if total != wantTotal {
		t.Fatalf("%s：total = %d，应为 %d", what, total, wantTotal)
	}
}

// headOf：最多前 3 个名字（报错文案用）。
func headOf(names []string) []string { return names[:min(3, len(names))] }

// 过滤：tenant_id 过滤、provider 过滤（去空白、转小写；空值 = 不限）、q 是 full_name 的前缀
// （大小写不敏感；可只给 owner），三者可叠加；total 是过滤后的总数。
func TestRepositoryListFiltersByTenantProviderAndQ(t *testing.T) {
	d := newDB(t)
	s := seedFive(d)
	cases := []struct {
		name     string
		tenant   any
		provider any
		q        string
		want     []int // 期望结果的 L 序号（升序）；nil = 空
	}{
		{"everything", nil, nil, "", []int{0, 1, 2, 3, 4}},
		{"tenant", s.t1, nil, "", []int{0, 1, 2, 4}},
		{"another-tenant", s.t2, nil, "", []int{3}},
		{"tenant-without-repositories", d.newID(), nil, "", nil},
		{"provider", nil, "atomgit", "", []int{0, 1}},
		{"provider-is-normalized", nil, " GitHub ", "", []int{3, 4}},
		{"provider-empty-is-no-filter", nil, "", "", []int{0, 1, 2, 3, 4}},
		{"provider-None-is-no-filter", nil, nil, "", []int{0, 1, 2, 3, 4}},
		{"tenant-and-provider", s.t1, "github", "", []int{4}},
		{"q", nil, nil, "ALPHA/", []int{0}},
		{"q-may-be-only-the-owner", nil, nil, "beta", []int{1}},
		{"q-with-tenant", s.t2, nil, "delta", []int{3}},
		{"q-with-tenant-that-has-no-match", s.t1, nil, "delta", nil},
		{"q-with-provider", nil, "gitee", "gamma", []int{2}},
		{"q-blank-is-no-filter", nil, nil, "   ", []int{0, 1, 2, 3, 4}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sub := *d // 列表不写库：各子测试共用同一份数据，只把 t 换成子测试的
			sub.t = t
			items, total := listOnce(&sub, ListRepositoriesInput{
				TenantID: c.tenant, Provider: c.provider, Q: c.q, Limit: intPtr(50),
			})
			expectPage(t, items, total, pick(s, c.want...), len(c.want), c.name)
		})
	}
}

// q 的下划线按字面匹配：full_name 里的下划线很常见（ohpcd_runner）。LIKE 里 _ 本是单字符通配，
// ListRepositories 用 ESCAPE 把 q 里的 _ 转义掉。下面这组里真正区分得出
// 「有没有 ESCAPE」的是头一条：q=ohpcd_runner 不得把 Q4 的 ohpcd-runner/c 匹配进来（没有 ESCAPE 的话
// ohpcd_runner% 会把连字符当成 _ 吃掉）。其余几条钉的是另一半：q 里的下划线不替任何字符，
// q 里没有下划线时也匹配不到带下划线的行。
//
// 数据集（按 provider, full_name 升序记作 Q1..Q4）：
//
//	Q1 (t1, atomgit, ohpcd_runner/a)   Q2 (t1, atomgit, ohpcdrunner-b/a)
//	Q3 (t1, gitee, ohpcd_runner/b)     Q4 (t2, github, ohpcd-runner/c)
func TestRepositoryListQMatchesUnderscoreLiterally(t *testing.T) {
	d := newDB(t)
	var t1, t2 string
	d.tx(func(tx pgx.Tx) {
		t1 = seedTenant(d, tx)
		t2 = seedTenant(d, tx)
	})
	ofT1 := seedRepos(d, t1, [2]string{"atomgit", "ohpcd_runner/a"}, [2]string{"atomgit", "ohpcdrunner-b/a"},
		[2]string{"gitee", "ohpcd_runner/b"})
	ofT2 := seedRepos(d, t2, [2]string{"github", "ohpcd-runner/c"})
	s := repoSet{t1: t1, t2: t2, rows: []seededRepo{ofT1[0], ofT1[1], ofT1[2], ofT2[0]}}

	cases := []struct {
		name string
		q    string
		want []int // 期望结果的 Q 序号（升序）；nil = 空
	}{
		{"underscore-is-literal", "ohpcd_runner", []int{0, 2}}, // 不含 Q4 的 ohpcd-runner/c
		{"upper", "OHPCD_RUNNER", []int{0, 2}},
		{"padded-mixed-case", "  OHPCD_RunnER  ", []int{0, 2}},
		{"without-the-underscore", "ohpcdrunner", []int{1}}, // 不含 Q1 / Q3
		{"owner-with-underscore-and-slash", "ohpcd_runner/", []int{0, 2}},
		{"dash-is-literal-too", "ohpcd-runner", []int{3}}, // 不含 Q1 / Q3
		{"no-match", "zzz", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sub := *d // 列表不写库：各子测试共用同一份数据，只把 t 换成子测试的
			sub.t = t
			items, total := listOnce(&sub, ListRepositoriesInput{Q: c.q, Limit: intPtr(50)})
			expectPage(t, items, total, pick(s, c.want...), len(c.want), c.name)
		})
	}
}

// 分页：limit / offset 按 (provider, full_name) 升序翻页；limit < 1 夹到 1，offset < 0 夹到 0；
// total 是过滤后的总数，分页不影响它。
func TestRepositoryListPaginatesAndClampsLimitAndOffset(t *testing.T) {
	d := newDB(t)
	s := seedFive(d)
	cases := []struct {
		name   string
		limit  int
		offset int
		want   []int // 期望结果的 L 序号（升序）；nil = 空
	}{
		{"page-1", 2, 0, []int{0, 1}},
		{"page-2", 2, 2, []int{2, 3}},
		{"last-page", 2, 4, []int{4}},
		{"past-the-end", 2, 6, nil},
		{"limit-0-is-clamped-to-1", 0, 0, []int{0}},
		{"limit-negative-is-clamped-to-1", -5, 0, []int{0}},
		{"offset-negative-is-clamped-to-0", 50, -3, []int{0, 1, 2, 3, 4}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sub := *d // 列表不写库：各子测试共用同一份数据，只把 t 换成子测试的
			sub.t = t
			items, total := listOnce(&sub, ListRepositoriesInput{Limit: intPtr(c.limit), Offset: intPtr(c.offset)})
			expectPage(t, items, total, pick(s, c.want...), 5, c.name) // 翻到哪儿 total 都是 5
		})
	}
}

// limit 上限 200。
func TestRepositoryListLimitIsCappedAt200(t *testing.T) {
	d := newDB(t)
	const bulk = 205
	var tenantID string
	d.tx(func(tx pgx.Tx) {
		tenantID = seedTenant(d, tx)
		// 直接写表造 205 行（不走被测函数，省掉 205 条审计事件）；名字里的编号零填充，字典序就是编号序
		for i := range bulk {
			_, err := tx.Exec(d.ctx, "INSERT INTO repositories (repo_id, tenant_id, provider, full_name) "+
				"VALUES ($1, $2, $3, $4)", mustUUID(d, d.newID()), mustUUID(d, tenantID), "atomgit",
				fmt.Sprintf("owner/repo-%03d", i))
			d.must(err)
		}
	})
	// numbered：编号 from 起的 n 个名字（这一页的期望值）
	numbered := func(from, n int) []string {
		out := make([]string, n)
		for i := range n {
			out[i] = fmt.Sprintf("owner/repo-%03d", from+i)
		}
		return out
	}
	// limit=500：夹到 200；total 仍是过滤后的总数
	items, total := listOnce(d, ListRepositoriesInput{Limit: intPtr(500)})
	if len(items) != 200 || total != bulk {
		t.Fatalf("limit=500 得到 %d 行、total %d，应为 200 行（上限）、total %d", len(items), total, bulk)
	}
	if names := repoNames(items); !slices.Equal(names, numbered(0, 200)) {
		t.Fatalf("limit=500 的那一页开头是 %v，应从 %v 起（按 full_name 升序）", headOf(names), numbered(0, 3))
	}
	// 末页：翻到 200 之后只剩 5 行
	items, total = listOnce(d, ListRepositoriesInput{Limit: intPtr(500), Offset: intPtr(200)})
	if names := repoNames(items); !slices.Equal(names, numbered(200, 5)) || total != bulk {
		t.Fatalf("offset=200 得到 %d 行（%v）、total %d，应为最后 5 行（从 %v 起）、total %d",
			len(names), headOf(names), total, numbered(200, 3), bulk)
	}
	// 中间一页 + 按租户过滤：total 不受分页影响
	items, total = listOnce(d, ListRepositoriesInput{TenantID: tenantID, Limit: intPtr(100), Offset: intPtr(100)})
	if names := repoNames(items); !slices.Equal(names, numbered(100, 100)) || total != bulk {
		t.Fatalf("limit=100 / offset=100 得到 %d 行（%v）、total %d，应为 100 行（从 %v 起）、total %d",
			len(names), headOf(names), total, numbered(100, 3), bulk)
	}
}

// 空结果：空库的列表是 []，不是 null；过滤之后什么都不剩也是 []。
func TestRepositoryListEmptyIsAnEmptyListNotNull(t *testing.T) {
	d := newDB(t)
	items, total := listOnce(d, ListRepositoriesInput{Limit: intPtr(50)})
	expectPage(t, items, total, nil, 0, "空库")
	var tid string
	d.tx(func(tx pgx.Tx) {
		tid = seedTenant(d, tx)
		mustUpsert(d, tx, tid, "atomgit", "alpha/one", "ingress")
	})
	items, total = listOnce(d, ListRepositoriesInput{TenantID: tid, Q: "zzz", Limit: intPtr(50)})
	expectPage(t, items, total, nil, 0, "过滤之后没有匹配")
}

// 非法入参：tenant_id 不是 UUID、provider 不成形、q 带了不允许的字符或太长 → 422。
func TestRepositoryListRejectsBadFilters(t *testing.T) {
	d := newDB(t)
	cases := []struct {
		name     string
		tenant   any
		provider any
		q        string
		message  string
	}{
		{"tenant-not-a-uuid", "not-a-uuid", nil, "", pyMsgBadTenantUUID},
		{"tenant-empty", "", nil, "", pyMsgBadTenantUUID},
		{"tenant-int", 123, nil, "", pyMsgBadTenantUUID},
		{"provider-inner-space", nil, "atom git", "", pyMsgBadProvider},
		{"provider-blank", nil, "   ", "", pyMsgBadProvider},
		{"provider-int", nil, 123, "", pyMsgBadProvider},
		{"provider-leading-dash", nil, "-atomgit", "", pyMsgBadProvider},
		{"provider-too-long", nil, strings.Repeat("a", 33), "", pyMsgBadProvider},
		{"q-inner-space", nil, nil, "ohpcd runner", pyMsgBadQ},
		{"q-question-mark", nil, nil, "ohpcd-runner?", pyMsgBadQ},
		{"q-percent-is-not-a-wildcard", nil, nil, "ohpcd%runner", pyMsgBadQ},
		{"q-too-long", nil, nil, strings.Repeat("a", 201), pyMsgBadQ},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sub := *d // 只换 t：这几条都在第一条 SQL 之前被拒，不碰数据
			sub.t = t
			var err error
			sub.tx(func(tx pgx.Tx) {
				_, _, err = sub.svc.ListRepositories(sub.ctx, tx, ListRepositoriesInput{
					TenantID: c.tenant, Provider: c.provider, Q: c.q, Limit: intPtr(50),
				})
				expectValidationMsg(t, err, c.message)
			})
		})
	}
}
