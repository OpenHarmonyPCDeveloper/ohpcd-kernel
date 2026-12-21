package credential

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
)

// 吊销，以及一项总验收：明文与令牌只在该在的地方出现。

func TestRevocationRevokeForTaskInvalidatesAndIsIdempotent(t *testing.T) {
	d := newDB(t)
	flow := setupScopedWith(d, []string{pgLabel, pgOtherLabel}, nil)
	var identities []*ScopedIdentity
	d.tx(func(tx pgx.Tx) {
		for _, g := range flow.grants {
			ident, err := d.cred.AuthenticateScoped(d.ctx, tx, g.Token)
			expectNoFault(t, err)
			identities = append(identities, ident)
		}
		plaintext, err := d.cred.ResolveSecret(d.ctx, tx, *identities[0])
		expectNoFault(t, err)
		if plaintext != pgPlaintext {
			t.Fatalf("换回的明文不对（长度 %d）", len(plaintext))
		}
	})
	var events, after []eventRow
	var rows []string
	var verified bool
	d.tx(func(tx pgx.Tx) {
		n, err := d.cred.RevokeForTask(d.ctx, tx, flow.taskID, "done")
		expectNoFault(t, err)
		if n != 2 {
			t.Fatalf("revoke_for_task 应当吊销 2 条，得到 %d", n)
		}
		for _, grant := range flow.grants {
			_, err := d.cred.AuthenticateScoped(d.ctx, tx, grant.Token)
			expect401(t, err, pyErrRevoked)
		}
		for _, ident := range identities {
			_, err := d.cred.ResolveSecret(d.ctx, tx, *ident)
			expect401(t, err, pyErrRevoked)
		}
		events = eventsOf(d, tx, flow.taskID)
		rows = grantStatuses(d, tx)
		verified = chainOK(d, tx, flow.taskID)
	})
	d.tx(func(tx pgx.Tx) {
		n, err := d.cred.RevokeForTask(d.ctx, tx, flow.taskID, "again")
		expectNoFault(t, err)
		if n != 0 {
			t.Fatalf("第二次吊销应当是 0，得到 %d", n)
		}
		n, err = d.cred.RevokeForTask(d.ctx, tx, d.newID(), "x")
		expectNoFault(t, err)
		if n != 0 {
			t.Fatalf("吊销一个不存在的任务应当是 0，得到 %d", n)
		}
		after = eventsOf(d, tx, flow.taskID)
	})
	revoked := canon(t, []any{"revoked", "done"})
	if want := []string{revoked, revoked}; !slices.Equal(rows, want) {
		t.Fatalf("grant 的 (status, revoke_reason) 是 %v，应为 %v", rows, want)
	}
	if want := []string{"credential.issued", "credential.issued", "credential.used", "credential.revoked"}; !slices.Equal(eventTypes(events), want) {
		t.Fatalf("任务链的事件是 %v，应为 %v", eventTypes(events), want)
	}
	ids := make([]string, 0, len(flow.grants))
	for _, g := range flow.grants {
		ids = append(ids, g.GrantID)
	}
	slices.Sort(ids)
	if want := map[string]any{"task_id": flow.taskID, "reason": "done", "grant_ids": ids, "count": 2}; canonText(t, events[len(events)-1].payload) != canon(t, want) {
		t.Fatalf("credential.revoked 的载荷是 %s，应为 %s", events[len(events)-1].payload, canon(t, want))
	}
	if !verified {
		t.Fatal("吊销之后任务链仍应当校验通过")
	}
	if renderEvents(after) != renderEvents(events) {
		t.Fatal("幂等：第二次调用不写审计")
	}
}

// 主场景：认领 → 换明文 → 上报 → 验收通过（终态）→ 吊销 → 401。
func TestRevocationFullLeaseFlowToCompletedThenScopedTokenIs401(t *testing.T) {
	d := newDB(t)
	flow := setupScoped(d)
	grant := flow.grants[0]
	var gone error
	var events []eventRow
	var verified bool
	d.tx(func(tx pgx.Tx) {
		markRunning(d, tx, flow.taskID, flow.worker.workerID, flow.fencing)
		ident, err := d.cred.AuthenticateScoped(d.ctx, tx, grant.Token)
		expectNoFault(t, err)
		plaintext, err := d.cred.ResolveSecret(d.ctx, tx, *ident)
		expectNoFault(t, err)
		if plaintext != pgPlaintext {
			t.Fatalf("换回的明文不对（长度 %d）", len(plaintext))
		}
		markVerifying(d, tx, flow.taskID, flow.worker.workerID, flow.fencing, "artifacts/a/1")
		// 验收期间租约仍归工位（ADR-002）：scoped 令牌照常可用
		plaintext, err = d.cred.ResolveSecret(d.ctx, tx, *ident)
		expectNoFault(t, err)
		if plaintext != pgPlaintext {
			t.Fatalf("verifying 期间换回的明文不对（长度 %d）", len(plaintext))
		}
		completeTask(d, tx, flow.taskID, flow.worker.workerID, flow.fencing)
		// 终态本身就让 scoped 令牌失效；调用方再调 revoke_for_task 把 grant 落成 revoked
		_, gone = d.cred.AuthenticateScoped(d.ctx, tx, grant.Token)
		n, err := d.cred.RevokeForTask(d.ctx, tx, flow.taskID, "completed")
		expectNoFault(t, err)
		if n != 1 {
			t.Fatalf("revoke_for_task 应当吊销 1 条，得到 %d", n)
		}
		events = eventsOf(d, tx, flow.taskID)
		verified = chainOK(d, tx, flow.taskID)
	})
	expect401(t, gone, pyErrRevoked)
	if !verified {
		t.Fatal("任务链应当校验通过")
	}
	if want := []string{"credential.issued", "credential.used", "credential.used", "credential.revoked"}; !slices.Equal(eventTypes(events), want) {
		t.Fatalf("任务链的事件是 %v，应为 %v", eventTypes(events), want)
	}
	_, err := d.authScoped(grant.Token)
	expect401(t, err, pyErrRevoked)
}

func TestRevocationRevokeWorkerKillsTokensAndGrants(t *testing.T) {
	d := newDB(t)
	flow := setupScoped(d)
	var ident *ScopedIdentity
	d.tx(func(tx pgx.Tx) {
		var err error
		ident, err = d.cred.AuthenticateScoped(d.ctx, tx, flow.grants[0].Token)
		expectNoFault(t, err)
	})
	var workerGone, scopedGone, resolveGone error
	var revoked int
	var creds []pgtype.Timestamptz
	var grants []string
	var taskEvents, workerEvents []eventRow
	var taskChain, workerChain bool
	d.tx(func(tx pgx.Tx) {
		var err error
		revoked, err = d.cred.RevokeWorker(d.ctx, tx, flow.worker.workerID, "compromised")
		expectNoFault(t, err)
		_, workerGone = d.cred.AuthenticateWorker(d.ctx, tx, flow.worker.token)
		_, scopedGone = d.cred.AuthenticateScoped(d.ctx, tx, flow.grants[0].Token)
		_, resolveGone = d.cred.ResolveSecret(d.ctx, tx, *ident)
		rows, err := tx.Query(d.ctx, "SELECT revoked_at FROM worker_credentials")
		d.must(err)
		defer rows.Close()
		for rows.Next() {
			var at pgtype.Timestamptz
			d.must(rows.Scan(&at))
			creds = append(creds, at)
		}
		d.must(rows.Err())
		grants = grantStatuses(d, tx)
		taskEvents = eventsOf(d, tx, flow.taskID)
		workerEvents = eventsOf(d, tx, flow.worker.workerID)
		taskChain = chainOK(d, tx, flow.taskID)
		workerChain = chainOK(d, tx, flow.worker.workerID)
	})
	if revoked != 2 {
		t.Fatalf("revoke_worker 应当作废 1 张 worker_token + 1 个 grant = 2，得到 %d", revoked)
	}
	for _, err := range []error{workerGone, scopedGone, resolveGone} {
		expect401(t, err, pyErrRevoked)
	}
	if len(creds) != 1 || !creds[0].Valid {
		t.Fatalf("工位令牌应被吊销：worker_credentials 有 %d 行，revoked_at 已填 = %v", len(creds), len(creds) == 1 && creds[0].Valid)
	}
	if want := []string{canon(t, []any{"revoked", "compromised"})}; !slices.Equal(grants, want) {
		t.Fatalf("grant 的 (status, revoke_reason) 是 %v，应为 %v", grants, want)
	}
	if want := []string{"credential.issued", "credential.revoked"}; !slices.Equal(eventTypes(taskEvents), want) {
		t.Fatalf("任务链的事件是 %v，应为 %v", eventTypes(taskEvents), want)
	}
	if want := map[string]any{
		"task_id": flow.taskID, "reason": "compromised", "grant_ids": []string{flow.grants[0].GrantID}, "count": 1,
	}; canonText(t, taskEvents[1].payload) != canon(t, want) {
		t.Fatalf("credential.revoked 的载荷是 %s，应为 %s", taskEvents[1].payload, canon(t, want))
	}
	if want := []string{"worker.registered", "credential.revoked_worker"}; !slices.Equal(eventTypes(workerEvents), want) {
		t.Fatalf("工位链的事件是 %v，应为 %v", eventTypes(workerEvents), want)
	}
	if want := map[string]any{
		"worker_id": flow.worker.workerID, "reason": "compromised",
		"worker_token_jtis": []string{claimText(t, d.claimsOf(flow.worker.token, "worker"), "jti")},
		"grant_ids":         []string{flow.grants[0].GrantID}, "count": 2,
	}; canonText(t, workerEvents[1].payload) != canon(t, want) {
		t.Fatalf("credential.revoked_worker 的载荷是 %s，应为 %s", workerEvents[1].payload, canon(t, want))
	}
	if !taskChain || !workerChain {
		t.Fatalf("两条链都应当校验通过：任务链 %v，工位链 %v", taskChain, workerChain)
	}
}

// reason 是 string，零值 "" 走同一条校验。
func TestRevocationRevokeWorkerOnUnknownWorkerIsZeroAndSilent(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		unknown := d.newID()
		n, err := d.cred.RevokeWorker(d.ctx, tx, unknown, "x")
		expectNoFault(t, err)
		if n != 0 {
			t.Fatalf("吊销一个不存在的工位应当是 0，得到 %d", n)
		}
		if count := countOf(d, tx, "audit_events"); count != 0 {
			t.Fatalf("吊销一个不存在的工位不写审计：audit_events 有 %d 行", count)
		}
		_, err = d.cred.RevokeWorker(d.ctx, tx, unknown, "")
		expectValidation(t, err)
		_, err = d.cred.RevokeWorker(d.ctx, tx, "nope", "x")
		expectValidation(t, err)
		_, err = d.cred.RevokeForTask(d.ctx, tx, "nope", "x")
		expectValidation(t, err)
		_, err = d.cred.RevokeForTask(d.ctx, tx, d.newID(), "")
		expectValidation(t, err)
	})
}

func TestNoPlaintextAnywhereFullFlowLeaksNothingIntoTasksOrAuditOrTables(t *testing.T) {
	d := newDB(t)
	var tenantID, task string
	var ticket *JoinTicket
	var rw regWorker
	d.tx(func(tx pgx.Tx) {
		tenantID = seedTenant(d, tx)
		// 先 LABEL 再 OTHER_LABEL（系统链上两条 credential.stored 的先后随之确定）
		for _, pair := range [][2]string{{pgLabel, pgPlaintext}, {pgOtherLabel, pgOtherPlaintext}} {
			_, err := d.cred.PutSecret(d.ctx, tx, tenantID, pair[0], pair[1], nil, nil)
			expectNoFault(t, err)
		}
		ticket = newTicket(d, tx, tenantID, 1)
		rw = register(d, tx, ticket, "h1")
		task = scopedTask(d, tx, tenantID, []string{pgLabel, pgOtherLabel})
	})
	var grants []ScopedGrant
	d.tx(func(tx pgx.Tx) {
		got, ok := claimTask(d, tx, tenantID, rw.workerID)
		if !ok {
			t.Fatal("队列里必须有可领的任务")
		}
		var err error
		grants, err = d.cred.IssueForClaim(d.ctx, tx, got.taskID, rw.workerID, tenantID,
			[]string{pgLabel, pgOtherLabel}, lease.LeaseTTL)
		expectNoFault(t, err)
		markRunning(d, tx, task, rw.workerID, got.fencingToken)
		for _, grant := range grants {
			ident, err := d.cred.AuthenticateScoped(d.ctx, tx, grant.Token)
			expectNoFault(t, err)
			_, err = d.cred.ResolveSecret(d.ctx, tx, *ident)
			expectNoFault(t, err)
		}
		markVerifying(d, tx, task, rw.workerID, got.fencingToken, "artifacts/a/1")
		completeTask(d, tx, task, rw.workerID, got.fencingToken)
		_, err = d.cred.RevokeForTask(d.ctx, tx, task, "completed")
		expectNoFault(t, err)
		_, err = d.cred.RevokeWorker(d.ctx, tx, rw.workerID, "decommissioned")
		expectNoFault(t, err)
	})
	// secrets_that_must_not_leak：名字只用于失败信息——明文与令牌本身不打印
	mustNotLeak := []struct{ name, value string }{
		{"PLAINTEXT", pgPlaintext}, {"OTHER_PLAINTEXT", pgOtherPlaintext},
		{"ticket.secret", ticket.Secret}, {"rw.worker_token", rw.token},
	}
	for i, g := range grants {
		mustNotLeak = append(mustNotLeak, struct{ name, value string }{fmt.Sprintf("grant[%d].token", i), g.Token})
	}
	if len(mustNotLeak) != 6 {
		t.Fatalf("不该泄漏的秘密应当是 6 个，得到 %d", len(mustNotLeak))
	}
	var dumps map[string][]string
	var auditText, taskText string
	var ciphertexts [][]byte
	var eventCount int64
	d.tx(func(tx pgx.Tx) {
		dumps = map[string][]string{}
		for _, table := range []string{
			"audit_events", "audit_chains", "tasks", "join_tickets",
			"worker_credentials", "credential_grants", "secrets", "leases",
		} {
			dumps[table] = rowsText(d, tx, table)
		}
		auditText = scalarText(d, tx, "SELECT string_agg(payload::text || actor || event_type, ' ') FROM audit_events")
		taskText = scalarText(d, tx, "SELECT payload::text || credentials_scope::text || coalesce(error, '') FROM tasks")
		rows, err := tx.Query(d.ctx, "SELECT ciphertext FROM secrets")
		d.must(err)
		defer rows.Close()
		for rows.Next() {
			var blob []byte
			d.must(rows.Scan(&blob))
			ciphertexts = append(ciphertexts, blob)
		}
		d.must(rows.Err())
		eventCount = countOf(d, tx, "audit_events")
	})
	// 任务链 issued×2 + used×2 + revoked；工位链 registered + revoked_worker；
	// 系统链 stored×2（两次入库）+ ticket.created（签发票据）
	if eventCount != 10 {
		t.Fatalf("audit_events 有 %d 行，应为 10（任务链 5 + 工位链 2 + 系统链 3）", eventCount)
	}
	if len(dumps["secrets"]) == 0 || len(ciphertexts) != 2 {
		t.Fatalf("secrets 应当有 2 份密文：行的文本形态 %d 条，密文 %d 段", len(dumps["secrets"]), len(ciphertexts))
	}
	for _, secret := range mustNotLeak {
		if strings.Contains(auditText, secret.value) {
			t.Fatalf("%s 出现在审计事件里", secret.name)
		}
		if strings.Contains(taskText, secret.value) {
			t.Fatalf("%s 出现在 tasks 表里", secret.name)
		}
		for table, rows := range dumps {
			for _, row := range rows {
				if strings.Contains(row, secret.value) {
					t.Fatalf("%s 出现在表 %s 里", secret.name, table)
				}
			}
		}
	}
	// 密文直接 Scan 进 []byte，类型由扫描目标保证
	for i, blob := range ciphertexts {
		if bytes.Contains(blob, []byte(pgPlaintext)) || bytes.Contains(blob, []byte(pgOtherPlaintext)) {
			t.Fatalf("第 %d 段密文的字节里出现了明文", i)
		}
	}
}
