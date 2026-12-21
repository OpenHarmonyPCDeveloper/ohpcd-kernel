package registry

// 缺省分页：limit 缺省 50、offset 缺省 0。
//
// ListRepositoriesInput 用 nil 表示「没给」。给了就照给——limit=0 夹到 1，
// 不是「用缺省」。SQL 实参这一层由金样 flows.list_repositories 第一行（全缺省）钉着，这里钉的是真库上的结果。

import (
	"fmt"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
)

// intPtr：ListRepositoriesInput 的 Limit / Offset——nil 表示「没给」，所以是指针。
func intPtr(n int) *int { return &n }

func TestRepositoryListDefaultsFollowPython(t *testing.T) {
	d := newDB(t)
	const bulk = 52
	d.tx(func(tx pgx.Tx) {
		tenantID := seedTenant(d, tx)
		// 直接写表造 52 行（不走被测函数，省掉审计事件）；名字里的编号零填充，字典序就是编号序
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
	// 什么都不给：缺省是 50 行——不是把零值夹出来的 1 行
	items, total := listOnce(d, ListRepositoriesInput{})
	if names := repoNames(items); !slices.Equal(names, numbered(0, 50)) || total != bulk {
		t.Fatalf("全缺省得到 %d 行（开头 %v）、total %d，应为 50 行（从 %v 起）、total %d",
			len(names), headOf(names), total, numbered(0, 3), bulk)
	}
	// 只给 offset：limit 仍是缺省的 50
	items, total = listOnce(d, ListRepositoriesInput{Offset: intPtr(2)})
	if names := repoNames(items); !slices.Equal(names, numbered(2, 50)) || total != bulk {
		t.Fatalf("只给 offset=2 得到 %d 行（开头 %v）、total %d，应为 50 行（从 %v 起）、total %d",
			len(names), headOf(names), total, numbered(2, 3), bulk)
	}
	// 显式给 0：是「给了 0」，夹到 1；负 offset 夹到 0
	items, _ = listOnce(d, ListRepositoriesInput{Limit: intPtr(0), Offset: intPtr(-3)})
	if names := repoNames(items); !slices.Equal(names, numbered(0, 1)) {
		t.Fatalf("limit=0 / offset=-3 得到 %d 行（%v），应为 1 行（%v）", len(names), names, numbered(0, 1))
	}
}
