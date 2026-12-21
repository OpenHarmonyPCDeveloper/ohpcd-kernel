package credential

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
)

// 认领后拿 scoped token；scoped token 的有效性。

// authScoped：另开一个事务认证一枚 scoped 令牌，结果与错误原样带回。
func (d *testDB) authScoped(token string) (*ScopedIdentity, error) {
	d.t.Helper()
	var ident *ScopedIdentity
	var err error
	d.tx(func(tx pgx.Tx) {
		ident, err = d.cred.AuthenticateScoped(d.ctx, tx, token)
	})
	return ident, err
}

// grantLite：credential_grants 的一行里测试读的那几列。
type grantLite struct {
	grantID, taskID, workerID control.UUID
	jti, status, label        string
	revokedAt                 pgtype.Timestamptz
}

// labelsOf：各枚凭据的 label。
func labelsOf(grants []ScopedGrant) []string {
	out := make([]string, len(grants))
	for i, g := range grants {
		out[i] = g.Label
	}
	return out
}

// Python：TestScopedGrants::test_issues_for_existing_labels_and_records_missing
func TestScopedGrantsIssuesForExistingLabelsAndRecordsMissing(t *testing.T) {
	d := newDB(t)
	var rw regWorker
	var task string
	var got claimedTask
	var grants []ScopedGrant
	var events []eventRow
	var rows []string
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		_, err := d.cred.PutSecret(d.ctx, tx, tid, pgLabel, pgPlaintext, nil, nil)
		expectNoFault(t, err)
		ticket := newTicket(d, tx, tid, 1)
		rw = register(d, tx, ticket, "h1")
		task = scopedTask(d, tx, tid, []string{pgLabel, "ghost_token"})
		got, grants = claimAndIssue(d, tx, tid, rw.workerID, []string{pgLabel, "ghost_token"}, 0)
		events = eventsOf(d, tx, task)
		q, err := tx.Query(d.ctx, "SELECT label, status FROM credential_grants")
		d.must(err)
		defer q.Close()
		for q.Next() {
			var label, status string
			d.must(q.Scan(&label, &status))
			rows = append(rows, canon(t, []any{label, status}))
		}
		d.must(q.Err())
		verifyChainOK(d, tx, task, 2)
	})
	if got.taskID != task || len(grants) != 1 || grants[0].Label != pgLabel {
		t.Fatalf("应当只给 %s 颁一张 %s 的令牌：认领到 %s，%v", task, pgLabel, got.taskID, labelsOf(grants))
	}
	if want := []string{canon(t, []any{pgLabel, "active"})}; !slices.Equal(rows, want) {
		t.Fatalf("credential_grants 是 %v，应为 %v", rows, want)
	}
	// [(e["event_type"], e["payload"]["label"]) for e in events]
	var pairs []string
	for _, e := range events {
		pairs = append(pairs, canon(t, []any{e.eventType, e.key(t, "label")}))
	}
	if want := []string{
		canon(t, []any{"credential.issued", pgLabel}), canon(t, []any{"credential.missing", "ghost_token"}),
	}; !slices.Equal(pairs, want) {
		t.Fatalf("任务链的事件是 %v，应为 %v", pairs, want)
	}
	if events[0].actor != "system" {
		t.Fatalf("credential.issued 的 actor 是 %q", events[0].actor)
	}
	if want := map[string]any{
		"grant_id": grants[0].GrantID, "label": pgLabel, "task_id": task, "worker_id": rw.workerID,
	}; canonText(t, events[0].payload) != canon(t, want) {
		t.Fatalf("credential.issued 的载荷是 %s，应为 %s", events[0].payload, canon(t, want))
	}
	if want := map[string]any{"task_id": task, "label": "ghost_token"}; canonText(t, events[1].payload) != canon(t, want) {
		t.Fatalf("credential.missing 的载荷是 %s，应为 %s", events[1].payload, canon(t, want))
	}
	rendered := renderEvents(events)
	if strings.Contains(rendered, pgPlaintext) || strings.Contains(rendered, grants[0].Token) {
		t.Fatal("任务链的审计事件里出现了明文或令牌")
	}
}

// Python：TestScopedGrants::test_grant_row_and_token_claims
func TestScopedGrantsGrantRowAndTokenClaims(t *testing.T) {
	d := newDB(t)
	flow := setupScoped(d)
	grant := flow.grants[0]
	claims := d.claimsOf(grant.Token, "scoped")
	var row grantLite
	var dump []string
	d.tx(func(tx pgx.Tx) {
		d.must(tx.QueryRow(d.ctx,
			"SELECT grant_id, jti, status, revoked_at, task_id, worker_id, label FROM credential_grants").
			Scan(&row.grantID, &row.jti, &row.status, &row.revokedAt, &row.taskID, &row.workerID, &row.label))
		if n := countOf(d, tx, "credential_grants"); n != 1 {
			t.Fatalf("credential_grants 应当正好一行，得到 %d", n)
		}
		dump = rowsText(d, tx, "credential_grants")
	})
	want := ScopedClaims(flow.worker.workerID, flow.tenantID, flow.taskID, grant.GrantID, pgLabel,
		claimText(t, claims, "jti"), claimInt(t, claims, "iat"), claimInt(t, claims, "exp"))
	if canon(t, claims) != canon(t, want) {
		t.Fatalf("令牌载荷是 %s，应为 %s", canon(t, claims), canon(t, want))
	}
	exp := claimInt(t, claims, "exp")
	if exp != grant.ExpiresAt.Unix() || exp != claimInt(t, claims, "iat")+300 {
		t.Fatalf("exp=%d、grant.expires_at=%d、iat+300=%d 应当相等——ttl 对齐租约（lease.LEASE_TTL = 5 分钟）",
			exp, grant.ExpiresAt.Unix(), claimInt(t, claims, "iat")+300)
	}
	if row.grantID.String() != grant.GrantID || row.jti != claimText(t, claims, "jti") {
		t.Fatal("grant 行的 grant_id / jti 与令牌对不上")
	}
	if row.status != "active" || row.revokedAt.Valid {
		t.Fatalf("新 grant 的 status = %q，revoked_at 已填 = %v", row.status, row.revokedAt.Valid)
	}
	if row.taskID.String() != flow.taskID {
		t.Fatalf("grant 行的 task_id 是 %s，应为 %s", row.taskID.String(), flow.taskID)
	}
	if row.workerID.String() != flow.worker.workerID || row.label != pgLabel {
		t.Fatalf("grant 行的 worker_id / label 是 %s / %q", row.workerID.String(), row.label)
	}
	if strings.Contains(dump[0], grant.Token) {
		t.Fatal("库里不存 scoped 令牌本身")
	}
}

// Python：TestScopedGrants::test_requires_the_task_to_be_claimed_by_this_worker
func TestScopedGrantsRequiresTheTaskToBeClaimedByThisWorker(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		_, err := d.cred.PutSecret(d.ctx, tx, tid, pgLabel, pgPlaintext, nil, nil)
		expectNoFault(t, err)
		ticket := newTicket(d, tx, tid, 1)
		rw := register(d, tx, ticket, "h1")
		other := seedWorker(d, tx, tid)
		task := scopedTask(d, tx, tid, []string{pgLabel})
		_, unclaimed := d.cred.IssueForClaim(d.ctx, tx, task, rw.workerID, tid, []string{pgLabel}, lease.LeaseTTL)
		got, ok := claimTask(d, tx, tid, other)
		if !ok || got.taskID != task {
			t.Fatalf("另一个工位应当领到刚造的任务：ok=%v task=%s", ok, got.taskID)
		}
		_, notOwner := d.cred.IssueForClaim(d.ctx, tx, task, rw.workerID, tid, []string{pgLabel}, lease.LeaseTTL)
		grants := countOf(d, tx, "credential_grants")
		taskEvents := eventsOf(d, tx, task)
		expectCode(t, unclaimed, pyErrTaskNotClaimed, 409)
		expectCode(t, notOwner, pyErrTaskNotClaimed, 409)
		if grants != 0 || len(taskEvents) != 0 {
			t.Fatalf("任务链上不该有任何凭证事件：grant %d 条，事件 %d 条", grants, len(taskEvents))
		}
	})
}

// Python：TestScopedGrants::test_rejects_labels_outside_the_task_scope
// 工位只能拿到任务声明过的凭证——调用方传错也拿不到更多。
func TestScopedGrantsRejectsLabelsOutsideTheTaskScope(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		// 先 LABEL 再 OTHER_LABEL
		for _, pair := range [][2]string{{pgLabel, pgPlaintext}, {pgOtherLabel, pgOtherPlaintext}} {
			_, err := d.cred.PutSecret(d.ctx, tx, tid, pair[0], pair[1], nil, nil)
			expectNoFault(t, err)
		}
		ticket := newTicket(d, tx, tid, 1)
		rw := register(d, tx, ticket, "h1")
		scopedTask(d, tx, tid, []string{pgLabel})
		got, ok := claimTask(d, tx, tid, rw.workerID)
		if !ok {
			t.Fatal("队列里必须有可领的任务")
		}
		_, err := d.cred.IssueForClaim(d.ctx, tx, got.taskID, rw.workerID, tid, []string{pgLabel, pgOtherLabel}, lease.LeaseTTL)
		expectValidation(t, err)
		grants := countOf(d, tx, "credential_grants")
		taskEvents := eventsOf(d, tx, got.taskID)
		if grants != 0 || len(taskEvents) != 0 {
			t.Fatalf("越界的标签一条都不签，也不记 missing / issued：grant %d 条，事件 %d 条", grants, len(taskEvents))
		}
	})
}

// Python：TestScopedGrants::test_label_of_another_tenant_counts_as_missing
func TestScopedGrantsLabelOfAnotherTenantCountsAsMissing(t *testing.T) {
	d := newDB(t)
	var rw regWorker
	var t2, task string
	var got claimedTask
	var grants []ScopedGrant
	var events []eventRow
	var rows int64
	d.tx(func(tx pgx.Tx) {
		t1 := seedTenant(d, tx)
		_, err := d.cred.PutSecret(d.ctx, tx, t1, pgLabel, pgPlaintext, nil, nil)
		expectNoFault(t, err)
		t2 = seedTenant(d, tx)
		ticket := newTicket(d, tx, t2, 1)
		rw = register(d, tx, ticket, "h1")
		task = scopedTask(d, tx, t2, []string{pgLabel})
	})
	d.tx(func(tx pgx.Tx) {
		got, grants = claimAndIssue(d, tx, t2, rw.workerID, []string{pgLabel}, 0)
		events = eventsOf(d, tx, task)
		rows = countOf(d, tx, "credential_grants")
	})
	if got.taskID != task || len(grants) != 0 || rows != 0 {
		t.Fatalf("别的租户的 label 不颁令牌：认领到 %s，grant %d 张，行数 %d", got.taskID, len(grants), rows)
	}
	var pairs []string
	for _, e := range events {
		pairs = append(pairs, canon(t, []any{e.eventType, e.key(t, "label")}))
	}
	if want := []string{canon(t, []any{"credential.missing", pgLabel})}; !slices.Equal(pairs, want) {
		t.Fatalf("任务链的事件是 %v，应为 %v", pairs, want)
	}
}

// Python：TestScopedGrants::test_empty_scope_issues_nothing_and_writes_no_events
func TestScopedGrantsEmptyScopeIssuesNothingAndWritesNoEvents(t *testing.T) {
	d := newDB(t)
	var task string
	var got claimedTask
	var grants []ScopedGrant
	var taskEvents []eventRow
	var rows int64
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		ticket := newTicket(d, tx, tid, 1)
		rw := register(d, tx, ticket, "h1")
		task = scopedTask(d, tx, tid, []string{})
		got, grants = claimAndIssue(d, tx, tid, rw.workerID, []string{}, 0)
		taskEvents = eventsOf(d, tx, task)
		rows = countOf(d, tx, "credential_grants")
	})
	if got.taskID != task || len(grants) != 0 || len(taskEvents) != 0 || rows != 0 {
		t.Fatalf("空 scope 什么都不签：认领到 %s，grant %d 张，事件 %d 条，行数 %d",
			got.taskID, len(grants), len(taskEvents), rows)
	}
}

// Python：TestScopedGrants::test_unknown_task_or_other_tenant_is_not_found
// 传字符串而不是数组（credentials_scope=LABEL）的情形在 Go 里由签名类型保证（[]string），无法表达。
func TestScopedGrantsUnknownTaskOrOtherTenantIsNotFound(t *testing.T) {
	d := newDB(t)
	flow := setupScoped(d)
	d.tx(func(tx pgx.Tx) {
		_, err := d.cred.IssueForClaim(d.ctx, tx, d.newID(), flow.worker.workerID, flow.tenantID, []string{}, lease.LeaseTTL)
		expectNotFound(t, err)
		_, err = d.cred.IssueForClaim(d.ctx, tx, flow.taskID, flow.worker.workerID, d.newID(), []string{}, lease.LeaseTTL)
		expectNotFound(t, err)
		_, err = d.cred.IssueForClaim(d.ctx, tx, flow.taskID, flow.worker.workerID, flow.tenantID, []string{pgLabel}, 0)
		expectValidation(t, err)
	})
}

// Python：TestScopedGrants::test_scope_none_uses_the_task_declared_scope
// credentials_scope=None：直接用任务自己声明的 scope（按声明顺序）——API 层不必再读一次任务行，也不可能传错。
func TestScopedGrantsScopeNoneUsesTheTaskDeclaredScope(t *testing.T) {
	d := newDB(t)
	var grants []ScopedGrant
	resolved := map[string]string{}
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		// 先 LABEL 再 OTHER_LABEL
		for _, pair := range [][2]string{{pgLabel, pgPlaintext}, {pgOtherLabel, pgOtherPlaintext}} {
			_, err := d.cred.PutSecret(d.ctx, tx, tid, pair[0], pair[1], nil, nil)
			expectNoFault(t, err)
		}
		ticket := newTicket(d, tx, tid, 1)
		rw := register(d, tx, ticket, "h1")
		scopedTask(d, tx, tid, []string{pgOtherLabel, pgLabel})
		got, ok := claimTask(d, tx, tid, rw.workerID)
		if !ok {
			t.Fatal("队列里必须有可领的任务")
		}
		var err error
		grants, err = d.cred.IssueForClaim(d.ctx, tx, got.taskID, rw.workerID, tid, nil, lease.LeaseTTL)
		expectNoFault(t, err)
		for _, grant := range grants {
			ident, err := d.cred.AuthenticateScoped(d.ctx, tx, grant.Token)
			expectNoFault(t, err)
			plaintext, err := d.cred.ResolveSecret(d.ctx, tx, *ident)
			expectNoFault(t, err)
			resolved[grant.Label] = plaintext
		}
	})
	if want := []string{pgOtherLabel, pgLabel}; !slices.Equal(labelsOf(grants), want) {
		t.Fatalf("grant 的顺序是 %v，应为 %v（按任务声明的顺序）", labelsOf(grants), want)
	}
	// resolved == {OTHER_LABEL: OTHER_PLAINTEXT, LABEL: PLAINTEXT}——失败信息只点名 label，不打印明文
	want := map[string]string{pgOtherLabel: pgOtherPlaintext, pgLabel: pgPlaintext}
	if !maps.Equal(resolved, want) {
		var wrong []string
		for label, plaintext := range want {
			if resolved[label] != plaintext {
				wrong = append(wrong, label)
			}
		}
		t.Fatalf("换回的明文与存进去的对不上的 label：%v（共换回 %d 个）", wrong, len(resolved))
	}
}

// Python：TestScopedGrants::test_re_issue_supersedes_previous_grants
// 同一任务再次签发（重派 / 退避重领之后）：上一轮的 grant 立即作废。
func TestScopedGrantsReIssueSupersedesPreviousGrants(t *testing.T) {
	d := newDB(t)
	flow := setupScoped(d)
	old := flow.grants[0]
	var newGrants []ScopedGrant
	var statuses []string
	var events []eventRow
	var staleErr error
	var ident *ScopedIdentity
	d.tx(func(tx pgx.Tx) {
		var err error
		newGrants, err = d.cred.IssueForClaim(d.ctx, tx, flow.taskID, flow.worker.workerID, flow.tenantID,
			[]string{pgLabel}, lease.LeaseTTL)
		expectNoFault(t, err)
		statuses = grantStatuses(d, tx)
		events = eventsOf(d, tx, flow.taskID)
		_, staleErr = d.cred.AuthenticateScoped(d.ctx, tx, old.Token)
		ident, err = d.cred.AuthenticateScoped(d.ctx, tx, newGrants[0].Token)
		expectNoFault(t, err)
	})
	if len(newGrants) != 1 || newGrants[0].GrantID == old.GrantID {
		t.Fatalf("重新签发应当给一张新 grant：得到 %d 张", len(newGrants))
	}
	expect401(t, staleErr, pyErrRevoked)
	if want := []string{canon(t, []any{"active", nil}), canon(t, []any{"revoked", Superseded})}; !slices.Equal(statuses, want) {
		t.Fatalf("grant 的 (status, revoke_reason) 是 %v，应为 %v", statuses, want)
	}
	if want := []string{"credential.issued", "credential.revoked", "credential.issued"}; !slices.Equal(eventTypes(events), want) {
		t.Fatalf("任务链的事件是 %v，应为 %v", eventTypes(events), want)
	}
	if want := map[string]any{
		"task_id": flow.taskID, "reason": Superseded, "grant_ids": []string{old.GrantID}, "count": 1,
	}; canonText(t, events[1].payload) != canon(t, want) {
		t.Fatalf("credential.revoked 的载荷是 %s，应为 %s", events[1].payload, canon(t, want))
	}
	if ident.GrantID != newGrants[0].GrantID {
		t.Fatal("新令牌认证出来的应当是新 grant")
	}
}

// Python：TestScopedGrants::test_scoped_token_expired_by_time
func TestScopedGrantsScopedTokenExpiredByTime(t *testing.T) {
	d := newDB(t)
	var grants []ScopedGrant
	var ident *ScopedIdentity
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		_, err := d.cred.PutSecret(d.ctx, tx, tid, pgLabel, pgPlaintext, nil, nil)
		expectNoFault(t, err)
		ticket := newTicket(d, tx, tid, 1)
		rw := register(d, tx, ticket, "h1")
		scopedTask(d, tx, tid, []string{pgLabel})
		_, grants = claimAndIssue(d, tx, tid, rw.workerID, []string{pgLabel}, time.Second)
		ident, err = d.cred.AuthenticateScoped(d.ctx, tx, grants[0].Token)
		expectNoFault(t, err)
		plaintext, err := d.cred.ResolveSecret(d.ctx, tx, *ident)
		expectNoFault(t, err)
		if plaintext != pgPlaintext {
			t.Fatalf("换回的明文不对（长度 %d）", len(plaintext))
		}
	})
	d.clock.advance(2 * time.Second)
	d.tx(func(tx pgx.Tx) {
		_, err := d.cred.AuthenticateScoped(d.ctx, tx, grants[0].Token)
		expect401(t, err, pyErrExpired)
		_, err = d.cred.ResolveSecret(d.ctx, tx, *ident)
		expect401(t, err, pyErrExpired)
	})
}

// Python：TestScopedGrants::test_scoped_token_db_expired
func TestScopedGrantsScopedTokenDbExpired(t *testing.T) {
	d := newDB(t)
	flow := setupScoped(d)
	d.exec("UPDATE credential_grants SET expires_at = now() - interval '1 hour'")
	_, err := d.authScoped(flow.grants[0].Token)
	expect401(t, err, pyErrExpired)
}

// Python：TestScopedGrants::test_tampered_scoped_token_is_invalid（参数化 which；这里的 garbage 是空串）
func TestScopedGrantsTamperedScopedTokenIsInvalid(t *testing.T) {
	db := newDB(t)
	cases := []struct {
		name   string
		broken func(token string) string
	}{
		{"signature", func(token string) string {
			payloadB64, sigB64, _ := strings.Cut(token, ".")
			return payloadB64 + "." + flipLast(sigB64)
		}},
		{"payload", func(token string) string {
			payloadB64, sigB64, _ := strings.Cut(token, ".")
			return flipLast(payloadB64) + "." + sigB64
		}},
		{"truncated", func(token string) string { return token[:len(token)-3] }},
		{"garbage", func(string) string { return "" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := db.forCase(t)
			flow := setupScoped(d)
			_, err := d.authScoped(c.broken(flow.grants[0].Token))
			expect401(t, err, pyErrInvalid)
		})
	}
}

// Python：TestScopedGrants::test_forged_scoped_token_with_unknown_grant_is_invalid
// 签名正确（真密钥）、字段齐全，但 grant_id 没登记。
func TestScopedGrantsForgedScopedTokenWithUnknownGrantIsInvalid(t *testing.T) {
	d := newDB(t)
	flow := setupScoped(d)
	at := d.now().Unix()
	made := sign(t, ScopedClaims(flow.worker.workerID, flow.tenantID, flow.taskID, d.newID(), pgLabel,
		strings.Repeat("00", 16), at, at+300), pgJWTSecret, "scoped")
	_, err := d.authScoped(made)
	expect401(t, err, pyErrInvalid)
}

// Python：TestScopedGrants::test_mismatched_signed_claims_do_not_match_the_grant
// grant 登记的是 A 任务，令牌里却签着另一个任务 id：签名合法也对不上登记。
func TestScopedGrantsMismatchedSignedClaimsDoNotMatchTheGrant(t *testing.T) {
	d := newDB(t)
	flow := setupScoped(d)
	real := d.claimsOf(flow.grants[0].Token, "scoped")
	at := d.now().Unix()
	made := sign(t, ScopedClaims(flow.worker.workerID, flow.tenantID, d.newID(), claimText(t, real, "gid"), pgLabel,
		claimText(t, real, "jti"), at, at+300), pgJWTSecret, "scoped")
	_, err := d.authScoped(made)
	expect401(t, err, pyErrInvalid)
}

// Python：TestScopedGrants::test_forged_token_with_other_tenant_is_invalid
// 签名合法、grant / 任务 / jti 都是真的，只有 tid 是别的租户：令牌、grant、任务必须对同一个租户负责。
func TestScopedGrantsForgedTokenWithOtherTenantIsInvalid(t *testing.T) {
	d := newDB(t)
	flow := setupScoped(d)
	real := d.claimsOf(flow.grants[0].Token, "scoped")
	at := d.now().Unix()
	made := sign(t, ScopedClaims(flow.worker.workerID, d.newID(), flow.taskID, claimText(t, real, "gid"), pgLabel,
		claimText(t, real, "jti"), at, at+300), pgJWTSecret, "scoped")
	d.tx(func(tx pgx.Tx) {
		good, err := d.cred.AuthenticateScoped(d.ctx, tx, flow.grants[0].Token)
		expectNoFault(t, err)
		if good.GrantID != claimText(t, real, "gid") {
			t.Fatal("正牌令牌照常可用")
		}
		_, err = d.cred.AuthenticateScoped(d.ctx, tx, made)
		expect401(t, err, pyErrInvalid)
	})
}

// Python：TestScopedGrants::test_task_outside_leased_state_invalidates_without_explicit_revoke（参数化 status）
// C3：即使没人调 revoke_for_task，任务一离开持有租约的状态，scoped 令牌就失效。
func TestScopedGrantsTaskOutsideLeasedStateInvalidatesWithoutExplicitRevoke(t *testing.T) {
	db := newDB(t)
	for _, status := range []string{"queued", "completed", "dead_letter", "lease_expired"} {
		t.Run(status, func(t *testing.T) {
			d := db.forCase(t)
			flow := setupScoped(d)
			var ident *ScopedIdentity
			d.tx(func(tx pgx.Tx) {
				var err error
				ident, err = d.cred.AuthenticateScoped(d.ctx, tx, flow.grants[0].Token)
				expectNoFault(t, err)
			})
			d.execSQL("UPDATE tasks SET status = CAST(CAST($1 AS text) AS task_status), lease_owner = NULL "+
				"WHERE task_id = $2", status, mustUUID(d, flow.taskID))
			d.tx(func(tx pgx.Tx) {
				_, err := d.cred.AuthenticateScoped(d.ctx, tx, flow.grants[0].Token)
				expect401(t, err, pyErrRevoked)
				_, err = d.cred.ResolveSecret(d.ctx, tx, *ident)
				expect401(t, err, pyErrRevoked)
			})
		})
	}
}
