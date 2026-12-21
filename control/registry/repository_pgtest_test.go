package registry

// 仓库登记库测试共用的辅助（repository_upsert_pg_test.go / repository_list_pg_test.go）。

import (
	"maps"
	"testing"

	"github.com/jackc/pgx/v5"
)

// 几条入参文案，原样钉住：
const (
	pyMsgBadTenantUUID = "tenant_id 必须是 UUID"
	pyMsgBadRepoUUID   = "repo_id 必须是 UUID"
	pyMsgBadProvider   = "provider 必须是小写字母数字（atomgit / github / gitee …）"
	pyMsgBadFullName   = "full_name 必须是 owner/repo 形式（只含字母、数字、. _ -）"
	pyMsgBadQ          = "q 只能含字母、数字和 . _ - /"
)

// mustUpsert：登记一个仓库，必须成功。actor 是必填的位置参数——每次显式给。
func mustUpsert(d *testDB, tx pgx.Tx, tenantID, provider, fullName any, actor string) *Repository {
	d.t.Helper()
	repo, err := d.svc.UpsertRepository(d.ctx, tx, tenantID, provider, fullName, actor)
	expectNoFault(d.t, err)
	return repo
}

// expectValidationMsg：错误类别与文案一起对。
func expectValidationMsg(t *testing.T, err error, message string) {
	t.Helper()
	e := expectValidation(t, err)
	if e.Message != message {
		t.Fatalf("Validation 的文案是 %q，应为 %q", e.Message, message)
	}
}

// countsOf：几张表各自的行数。
func countsOf(d *testDB, tx pgx.Tx, tables ...string) map[string]int64 {
	d.t.Helper()
	out := make(map[string]int64, len(tables))
	for _, table := range tables {
		out[table] = countOf(d, tx, table)
	}
	return out
}

// repoIDs：[r["repo_id"] for r in items]。
func repoIDs(items []Repository) []string {
	out := make([]string, len(items))
	for i, r := range items {
		out[i] = r.RepoID
	}
	return out
}

// repoNames：[r["full_name"] for r in items]。
func repoNames(items []Repository) []string {
	out := make([]string, len(items))
	for i, r := range items {
		out[i] = r.FullName
	}
	return out
}

// repoJSONs：各项的 JSON 文本——比较整行形状用（repo_id / tenant_id / provider / full_name / created_at）。
func repoJSONs(t *testing.T, items []Repository) []string {
	t.Helper()
	out := make([]string, len(items))
	for i := range items {
		out[i] = repoJSON(t, items[i])
	}
	return out
}

// emptyRepoTables：仓库表与审计都还没有任何东西。
func emptyRepoTables() map[string]int64 {
	return map[string]int64{"repositories": 0, "audit_events": 0, "audit_chains": 0}
}

// expectRepoTables：仓库表、审计事件、审计链三张表的行数必须与 want 逐项相等。
func expectRepoTables(d *testDB, tx pgx.Tx, want map[string]int64, what string) {
	d.t.Helper()
	if counts := countsOf(d, tx, "repositories", "audit_events", "audit_chains"); !maps.Equal(counts, want) {
		d.t.Fatalf("%s：repositories / audit_events / audit_chains 的行数是 %v，应为 %v", what, counts, want)
	}
}
