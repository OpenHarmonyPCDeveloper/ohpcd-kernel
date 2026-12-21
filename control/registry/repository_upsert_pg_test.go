package registry

// 仓库登记（CI 接入：tasks.repo_id / runs.repo_id 的来源）的库测试；
// 被测的是真函数 (*Service).UpsertRepository / (*Service).GetRepository（列表在 repository_list_pg_test.go）。

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
)

// 首次登记——插入一行，系统链多一条 repository.registered（actor、载荷里的 repo_id / provider /
// full_name 对得上，链可验）；返回形状是 repo_id / tenant_id / provider / full_name / created_at
// （ISO8601 UTC、Z 结尾）。
func TestRepositoryUpsertFirstRegistrationInsertsOneRowAndAudits(t *testing.T) {
	d := newDB(t)
	var tenantID string
	var repo, again *Repository
	var stored struct {
		tenantID, provider, fullName string
		createdAt                    pgtype.Timestamptz
	}
	var events []eventRow
	d.tx(func(tx pgx.Tx) {
		tenantID = seedTenant(d, tx)
		expectRepoTables(d, tx, emptyRepoTables(), "登记之前")
		repo = mustUpsert(d, tx, tenantID, "atomgit", "openharmonyos/applications_settings", "ingress")
		expectRepoTables(d, tx, map[string]int64{"repositories": 1, "audit_events": 1, "audit_chains": 1},
			"首次登记之后")
		events = eventsOf(d, tx, "system")
		d.must(tx.QueryRow(d.ctx, "SELECT tenant_id::text, provider, full_name, created_at FROM repositories "+
			"WHERE repo_id = $1", mustUUID(d, repo.RepoID)).
			Scan(&stored.tenantID, &stored.provider, &stored.fullName, &stored.createdAt))
		var err error
		again, err = d.svc.GetRepository(d.ctx, tx, repo.RepoID)
		expectNoFault(t, err)
		// 链可验：系统链上就这一条
		verifyChainOK(d, tx, "system", 1)
	})
	// 审计事件：类型、actor、载荷
	if types := eventTypes(events); !slices.Equal(types, []string{"repository.registered"}) {
		t.Fatalf("系统链上的事件类型 %v，应只有 repository.registered", types)
	}
	ev := events[0]
	if ev.actor != "ingress" {
		t.Fatalf("repository.registered 的 actor 是 %q，应为 ingress", ev.actor)
	}
	if ev.keyText(t, "repo_id") != repo.RepoID || ev.keyText(t, "provider") != repo.Provider ||
		ev.keyText(t, "full_name") != repo.FullName {
		t.Fatalf("repository.registered 的载荷是 %s，应与登记结果 (%s, %s, %s) 对得上",
			ev.payload, repo.RepoID, repo.Provider, repo.FullName)
	}
	// 返回的键与值
	if repo.TenantID != tenantID || repo.Provider != "atomgit" || repo.FullName != "openharmonyos/applications_settings" {
		t.Fatalf("登记结果是 (%s, %s, %s)，应为 (%s, atomgit, openharmonyos/applications_settings)",
			repo.TenantID, repo.Provider, repo.FullName, tenantID)
	}
	obj := jsonObject(t, repoJSON(t, *repo))
	if want := []string{"repo_id", "tenant_id", "provider", "full_name", "created_at"}; !slices.Equal(obj.Keys, want) {
		t.Fatalf("Repository 的键是 %v，应为 %v", obj.Keys, want)
	}
	createdAt := fieldText(t, obj, "created_at")
	if !isoRe.MatchString(createdAt) {
		t.Fatalf("created_at = %q，不是 ISO8601 UTC、Z 结尾的写法", createdAt)
	}
	parsed, err := time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		t.Fatalf("created_at = %q 解析不出来：%v", createdAt, err)
	}
	// 库里的那一行与返回值是同一行
	if stored.tenantID != repo.TenantID || stored.provider != repo.Provider || stored.fullName != repo.FullName {
		t.Fatalf("库里的行 (%s, %s, %s) 与返回值 (%s, %s, %s) 对不上",
			stored.tenantID, stored.provider, stored.fullName, repo.TenantID, repo.Provider, repo.FullName)
	}
	if !parsed.Equal(stored.createdAt.Time) {
		t.Fatalf("返回的 created_at %s 与库里的 %s 不是同一时刻",
			createdAt, stored.createdAt.Time.UTC().Format(time.RFC3339Nano))
	}
	// 登记的结果与之后按 repo_id 读出来的是同一行
	if text, want := repoJSON(t, *again), repoJSON(t, *repo); text != want {
		t.Fatalf("GetRepository(%s) 读出 %s，与登记结果 %s 不一致", repo.RepoID, text, want)
	}
}

// 幂等——同 (租户, provider, full_name) 再登记返回同一个 repo_id（已有同键的行就返回它），表里仍是一行，不多审计事件。
func TestRepositoryUpsertIsIdempotentOnTheSameKey(t *testing.T) {
	d := newDB(t)
	var first, second, third *Repository
	var events []eventRow
	var rows int64
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		first = mustUpsert(d, tx, tid, "atomgit", "openharmonyos/applications_settings", "ingress")
		second = mustUpsert(d, tx, tid, "atomgit", "openharmonyos/applications_settings", "ingress")
	})
	// 换一个事务、换一个 actor 再登记：幂等不靠事务里的任何缓存，也不看 actor
	d.tx(func(tx pgx.Tx) {
		third = mustUpsert(d, tx, first.TenantID, "atomgit", "openharmonyos/applications_settings", "system")
		rows = countOf(d, tx, "repositories")
		events = eventsOf(d, tx, "system")
	})
	if second.RepoID != first.RepoID || third.RepoID != first.RepoID {
		t.Fatalf("同键登记三次应返回同一个 repo_id，得到 %s / %s / %s", first.RepoID, second.RepoID, third.RepoID)
	}
	if text, want := repoJSON(t, *third), repoJSON(t, *first); text != want {
		t.Fatalf("重复登记返回 %s，与首次的 %s 不一致（created_at 应当还是首次登记的时间）", text, want)
	}
	if rows != 1 {
		t.Fatalf("repositories 有 %d 行，应为 1", rows)
	}
	if len(events) != 1 {
		t.Fatalf("同键登记三次之后系统链上有 %d 条事件，应仍只有首次那一条", len(events))
	}
}

// 归一化——provider 与 full_name 都是去首尾空白、转小写之后才是键：
// " AtomGit " / "OpenHarmonyPCDeveloper/Ohpcd-Webhook-Runner-Test" 与全小写的写法登记成同一行，
// 库里存的是小写。
func TestRepositoryUpsertNormalizesProviderAndFullName(t *testing.T) {
	d := newDB(t)
	const provider, fullName = "atomgit", "openharmonypcdeveloper/ohpcd-webhook-runner-test"
	var padded, lower *Repository
	var stored []string
	var events []eventRow
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		padded = mustUpsert(d, tx, tid, " AtomGit ", "OpenHarmonyPCDeveloper/Ohpcd-Webhook-Runner-Test", "ingress")
		lower = mustUpsert(d, tx, tid, provider, fullName, "ingress")
		stored = columnTexts(d, tx, "SELECT provider || '/' || full_name FROM repositories")
		expectRepoTables(d, tx, map[string]int64{"repositories": 1, "audit_events": 1, "audit_chains": 1},
			"两种写法各登记一次之后")
		events = eventsOf(d, tx, "system")
	})
	if lower.RepoID != padded.RepoID {
		t.Fatalf("带空白 / 大小的写法登记成 %s，小写写法登记成 %s——应当是同一行", padded.RepoID, lower.RepoID)
	}
	if padded.Provider != provider || padded.FullName != fullName {
		t.Fatalf("登记结果是 (%s, %s)，应为归一化之后的 (%s, %s)", padded.Provider, padded.FullName, provider, fullName)
	}
	if want := []string{provider + "/" + fullName}; !slices.Equal(stored, want) {
		t.Fatalf("库里存的是 %v，应为 %v（存小写）", stored, want)
	}
	if len(events) != 1 {
		t.Fatalf("系统链上有 %d 条事件，应只有 1 条（归一化之后是同一个键）", len(events))
	}
	if ev := events[0]; ev.keyText(t, "provider") != provider || ev.keyText(t, "full_name") != fullName {
		t.Fatalf("审计载荷记的是 %s，应当是归一化之后的 (%s, %s)", ev.payload, provider, fullName)
	}
}

// 不同租户 / 不同 provider 是不同的行（同租户 + provider + full_name 只有一行）；full_name 支持 group/subgroup/repo。
func TestRepositoryUpsertDistinctKeysAreDistinctRows(t *testing.T) {
	d := newDB(t)
	var t1, t2 string
	var registered [4]*Repository
	var ids []string
	var rows, events int64
	d.tx(func(tx pgx.Tx) {
		t1 = seedTenant(d, tx)
		t2 = seedTenant(d, tx)
		registered[0] = mustUpsert(d, tx, t1, "atomgit", "owner/repo", "ingress")
		registered[1] = mustUpsert(d, tx, t2, "atomgit", "owner/repo", "ingress")          // 不同租户
		registered[2] = mustUpsert(d, tx, t1, "gitee", "owner/repo", "ingress")            // 不同 provider
		registered[3] = mustUpsert(d, tx, t1, "atomgit", "group/subgroup/repo", "ingress") // 多级 group
		rows = countOf(d, tx, "repositories")
		events = countOf(d, tx, "audit_events")
		verifyChainOK(d, tx, "system", 4)
	})
	for _, r := range registered {
		ids = append(ids, r.RepoID)
	}
	if distinct := uniqued(ids); len(distinct) != 4 {
		t.Fatalf("四次登记得到 %d 个不同的 repo_id（%v），应为 4 个", len(distinct), distinct)
	}
	if rows != 4 || events != 4 {
		t.Fatalf("repositories %d 行、审计事件 %d 条，应为 4 行、4 条", rows, events)
	}
	// 每一行按 repo_id 读回来，键各是各的；多级 group 的 full_name 原样保留
	want := [4][3]string{
		{t1, "atomgit", "owner/repo"},
		{t2, "atomgit", "owner/repo"},
		{t1, "gitee", "owner/repo"},
		{t1, "atomgit", "group/subgroup/repo"},
	}
	d.tx(func(tx pgx.Tx) {
		for i, w := range want {
			got, err := d.svc.GetRepository(d.ctx, tx, ids[i])
			expectNoFault(t, err)
			if got.TenantID != w[0] || got.Provider != w[1] || got.FullName != w[2] {
				t.Fatalf("第 %d 个仓库按 repo_id 读回 (%s, %s, %s)，应为 (%s, %s, %s)",
					i, got.TenantID, got.Provider, got.FullName, w[0], w[1], w[2])
			}
		}
	})
}

// 租户不存在 → 422 validation_error，表里无行、无审计事件。
func TestRepositoryUpsertUnknownTenantIs422AndLeavesNoTrace(t *testing.T) {
	d := newDB(t)
	missing := d.newID()
	var err error
	d.tx(func(tx pgx.Tx) {
		_, err = d.svc.UpsertRepository(d.ctx, tx, missing, "atomgit", "owner/repo", "ingress")
		expectRepoTables(d, tx, emptyRepoTables(), "租户不存在被拒之后")
	})
	expectValidationMsg(t, err, "tenant_id 不存在: "+missing)
}

// tenant_id 不是 UUID → 422，不留痕。入参是 any：None / 123 这些写法也在用例里。
func TestRepositoryUpsertRejectsBadTenantIDs(t *testing.T) {
	db := newDB(t)
	cases := []struct {
		name   string
		tenant any
	}{
		{"not-a-uuid", "not-a-uuid"},
		{"empty", ""},
		{"None", nil},
		{"int", 123},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := db.forCase(t)
			d.tx(func(tx pgx.Tx) {
				seedTenant(d, tx) // 库里有租户：被拒的原因只能是 tenant_id 本身不合法
				_, err := d.svc.UpsertRepository(d.ctx, tx, c.tenant, "atomgit", "owner/repo", "ingress")
				expectValidationMsg(t, err, pyMsgBadTenantUUID)
				expectRepoTables(d, tx, emptyRepoTables(), "tenant_id 不合法被拒之后")
			})
		})
	}
}

// provider / full_name 不成形 → 422，不留痕。
func TestRepositoryUpsertRejectsBadProviderAndFullName(t *testing.T) {
	db := newDB(t)
	cases := []struct {
		name     string
		provider any
		fullName any
		message  string
	}{
		{"provider-inner-space", "atom git", "owner/repo", pyMsgBadProvider},
		{"provider-empty", "", "owner/repo", pyMsgBadProvider},
		{"provider-blank", "   ", "owner/repo", pyMsgBadProvider},
		{"provider-None", nil, "owner/repo", pyMsgBadProvider},
		{"provider-int", 123, "owner/repo", pyMsgBadProvider},
		{"provider-leading-dash", "-atomgit", "owner/repo", pyMsgBadProvider},
		{"provider-dot", "atom.git", "owner/repo", pyMsgBadProvider},
		{"provider-too-long", strings.Repeat("a", 33), "owner/repo", pyMsgBadProvider},
		{"full_name-no-slash", "atomgit", "owner", pyMsgBadFullName},
		{"full_name-empty-segment", "atomgit", "owner//repo", pyMsgBadFullName},
		{"full_name-trailing-slash", "atomgit", "owner/repo/", pyMsgBadFullName},
		{"full_name-leading-slash", "atomgit", "/owner/repo", pyMsgBadFullName},
		{"full_name-inner-space", "atomgit", "owner/repo name", pyMsgBadFullName},
		{"full_name-empty", "atomgit", "", pyMsgBadFullName},
		{"full_name-None", "atomgit", nil, pyMsgBadFullName},
		{"full_name-int", "atomgit", 123, pyMsgBadFullName},
		{"full_name-too-long", "atomgit", "owner/" + strings.Repeat("a", 195), pyMsgBadFullName},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := db.forCase(t)
			d.tx(func(tx pgx.Tx) {
				tid := seedTenant(d, tx)
				_, err := d.svc.UpsertRepository(d.ctx, tx, tid, c.provider, c.fullName, "ingress")
				expectValidationMsg(t, err, c.message)
				expectRepoTables(d, tx, emptyRepoTables(), "键不合法被拒之后")
			})
		})
	}
}

// 上限是「≤」——provider 正好 32 个字符、full_name 正好 200 个字符都收。
func TestRepositoryUpsertAcceptsMaxLengths(t *testing.T) {
	d := newDB(t)
	const provider = "abcdefghijklmnopqrstuvwxyz012345" // 32 个字符
	fullName := "owner/" + strings.Repeat("a", 194)     // 200 个字符
	if len(provider) != MaxProviderChars || len(fullName) != MaxFullNameChars {
		t.Fatalf("夹具有误：provider %d 个字符、full_name %d 个字符", len(provider), len(fullName))
	}
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		repo := mustUpsert(d, tx, tid, provider, fullName, "ingress")
		if repo.Provider != provider || repo.FullName != fullName {
			t.Fatalf("登记结果是 (%s, %s)，应为 (%s, %s)", repo.Provider, repo.FullName, provider, fullName)
		}
	})
}

// 校验顺序——tenant_id → provider → full_name → 才查租户在不在；
// 任何一条不合法都在第一条 SQL 之前（租户根本不存在时也一样）。
func TestRepositoryUpsertValidatesFieldsBeforeTheTenantLookup(t *testing.T) {
	d := newDB(t)
	missing := d.newID()
	d.tx(func(tx pgx.Tx) {
		_, err := d.svc.UpsertRepository(d.ctx, tx, missing, "atom git", "no-slash", "ingress")
		expectValidationMsg(t, err, pyMsgBadProvider)
		_, err = d.svc.UpsertRepository(d.ctx, tx, missing, "atomgit", "no-slash", "ingress")
		expectValidationMsg(t, err, pyMsgBadFullName)
		_, err = d.svc.UpsertRepository(d.ctx, tx, "not-a-uuid", "atom git", "no-slash", "ingress")
		expectValidationMsg(t, err, pyMsgBadTenantUUID)
		expectRepoTables(d, tx, emptyRepoTables(), "入参不合法被拒之后")
	})
}

// insertSignalTx：给事务包一层——执行到「INSERT INTO repositories」那一条语句之前先发信号（关掉 inserting），
// 让测试知道并发登记的输家已经走到唯一约束跟前。其余调用原样转发。只给下面那条并发裁决的用例用。
type insertSignalTx struct {
	pgx.Tx
	inserting chan<- struct{}
	announced bool
}

func (x *insertSignalTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if !x.announced && strings.Contains(sql, "INSERT INTO repositories") {
		x.announced = true
		close(x.inserting)
	}
	return x.Tx.Exec(ctx, sql, args...)
}

// 并发：两个同键请求并发时由表上的唯一约束裁决——输家取赢家的行。
//
// 事务 A（赢家）绕开被测函数、用裸 SQL 插入同键的行但不提交；事务 B（输家，另一条连接）走
// UpsertRepository——它查不到 A 的行，INSERT 撞上 A 没提交的唯一键而等待；A 提交之后 B 应当拿到 A 的那一行：
// 不报错、不多审计事件。两条连接各自独立，每一步等待都有超时兜底。
func TestRepositoryUpsertConcurrentLoserTakesTheWinnersRow(t *testing.T) {
	d := newDB(t)
	d, cancel := d.withTimeout(time.Minute)
	defer cancel()

	var tenantID string
	d.tx(func(tx pgx.Tx) { tenantID = seedTenant(d, tx) })
	const provider, fullName = "atomgit", "openharmonyos/applications_settings"

	// 事务 A（赢家）：行已经在库里，但对 B 还不可见
	winnerID := d.newID()
	holder := d.shared().Begin()
	_, err := holder.Tx.Exec(d.ctx, "INSERT INTO repositories (repo_id, tenant_id, provider, full_name) "+
		"VALUES ($1, $2, $3, $4)", mustUUID(d, winnerID), mustUUID(d, tenantID), provider, fullName)
	d.must(err)

	// 事务 B（输家）：另一条连接上走被测函数。goroutine 里只收结果，断言留给下面
	type outcome struct {
		repo *Repository
		err  error
	}
	inserting := make(chan struct{})
	done := make(chan outcome, 1)
	go func() {
		var out outcome
		out.err = control.InTx(d.ctx, d.pool, func(tx pgx.Tx) error {
			var inner error
			out.repo, inner = d.svc.UpsertRepository(d.ctx,
				&insertSignalTx{Tx: tx, inserting: inserting}, tenantID, provider, fullName, "ingress")
			return inner
		})
		done <- out
	}()

	// B 走到了 INSERT
	select {
	case <-inserting:
	case out := <-done:
		t.Fatalf("输家还没走到 INSERT 就结束了：%s", faultRepr(out.err))
	case <-time.After(30 * time.Second):
		t.Fatal("等了 30 秒，输家还没走到 INSERT")
	}
	// A 不提交，B 就卡在唯一约束上
	select {
	case out := <-done:
		t.Fatalf("赢家还没提交，输家不该先结束：%s", faultRepr(out.err))
	case <-time.After(300 * time.Millisecond):
	}
	// A 提交：B 的 INSERT 报唯一键冲突 → 回滚保存点 → 回头取赢家的行
	holder.Commit()
	var out outcome
	select {
	case out = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("赢家提交 30 秒之后输家仍然没有返回——它没有被唯一约束唤醒")
	}
	expectNoFault(t, out.err)
	if out.repo == nil {
		t.Fatal("输家没有报错，却也没有拿到仓库")
	}
	if out.repo.RepoID != winnerID {
		t.Fatalf("输家拿到的是 %s，应为赢家插入的 %s", out.repo.RepoID, winnerID)
	}
	d.tx(func(tx pgx.Tx) {
		// 输家不记审计；赢家是裸 SQL，也不记——所以整条审计链上什么都没有
		expectRepoTables(d, tx, map[string]int64{"repositories": 1, "audit_events": 0, "audit_chains": 0}, "并发裁决之后")
		stored := columnTexts(d, tx, "SELECT repo_id::text FROM repositories WHERE tenant_id = $1 "+
			"AND provider = $2 AND full_name = $3", mustUUID(d, tenantID), provider, fullName)
		if !slices.Equal(stored, []string{winnerID}) {
			t.Fatalf("同键的行是 %v，应只有赢家的 %s", stored, winnerID)
		}
	})
}

// GetRepository——查到的是登记的那一行；UUID 给大写写法也查得到（入参按规范写法解析）。
func TestRepositoryGetReturnsTheRegisteredRow(t *testing.T) {
	d := newDB(t)
	var repo, got, upper *Repository
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		repo = mustUpsert(d, tx, tid, "github", "openharmony/sig_application", "ingress")
		var err error
		got, err = d.svc.GetRepository(d.ctx, tx, repo.RepoID)
		expectNoFault(t, err)
		upper, err = d.svc.GetRepository(d.ctx, tx, strings.ToUpper(repo.RepoID))
		expectNoFault(t, err)
	})
	if text, want := repoJSON(t, *got), repoJSON(t, *repo); text != want {
		t.Fatalf("GetRepository(%s) 读出 %s，与登记结果 %s 不一致", repo.RepoID, text, want)
	}
	if upper.RepoID != repo.RepoID {
		t.Fatalf("用大写写法 %s 查到的是 %s，应为同一行 %s", strings.ToUpper(repo.RepoID), upper.RepoID, repo.RepoID)
	}
}

// GetRepository——不存在 404 not_found；不是 UUID 422。
func TestRepositoryGetUnknownIs404AndBadIDIs422(t *testing.T) {
	d := newDB(t)
	var missing string
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		mustUpsert(d, tx, tid, "github", "openharmony/sig_application", "ingress")
		missing = d.newID()
		_, err := d.svc.GetRepository(d.ctx, tx, missing)
		e := expectNotFound(t, err)
		if e.Message != "repository not found: "+missing {
			t.Fatalf("404 的文案是 %q，应为 %q", e.Message, "repository not found: "+missing)
		}
		for _, bad := range []any{"not-a-uuid", "", nil, 123} {
			_, err = d.svc.GetRepository(d.ctx, tx, bad)
			expectValidationMsg(t, err, pyMsgBadRepoUUID)
		}
	})
}
