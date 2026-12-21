package credential

import (
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// resolve_secret：换回明文并入审计（C1）。
// 移植自原实现的 TestResolveSecret 用例。

// Python：TestResolveSecret::test_returns_plaintext_and_audits_each_use
func TestResolveSecretReturnsPlaintextAndAuditsEachUse(t *testing.T) {
	d := newDB(t)
	flow := setupScoped(d)
	grant := flow.grants[0]
	var ident *ScopedIdentity
	var events []eventRow
	d.tx(func(tx pgx.Tx) {
		var err error
		ident, err = d.cred.AuthenticateScoped(d.ctx, tx, grant.Token)
		expectNoFault(t, err)
		for i := 1; i <= 2; i++ {
			plaintext, err := d.cred.ResolveSecret(d.ctx, tx, *ident)
			expectNoFault(t, err)
			if plaintext != pgPlaintext {
				t.Fatalf("第 %d 次换回的明文不对（长度 %d）", i, len(plaintext))
			}
		}
		events = eventsOf(d, tx, flow.taskID)
		verifyChainOK(d, tx, flow.taskID, 3)
	})
	want := ScopedIdentity{
		TaskID: flow.taskID, WorkerID: flow.worker.workerID, GrantID: grant.GrantID, Label: pgLabel,
		JTI: claimText(t, d.claimsOf(grant.Token, "scoped"), "jti"),
	}
	if *ident != want {
		t.Fatalf("认证出来的身份是 %+v，应为 %+v", *ident, want)
	}
	if want := []string{"credential.issued", "credential.used", "credential.used"}; !slices.Equal(eventTypes(events), want) {
		t.Fatalf("任务链的事件是 %v，应为 %v", eventTypes(events), want)
	}
	if events[1].actor != flow.worker.workerID {
		t.Fatalf("谁换的明文，谁当 actor：actor 是 %q", events[1].actor)
	}
	if want := map[string]any{
		"task_id": flow.taskID, "grant_id": grant.GrantID, "label": pgLabel, "worker_id": flow.worker.workerID,
	}; canonText(t, events[1].payload) != canon(t, want) {
		t.Fatalf("credential.used 的载荷是 %s，应为 %s", events[1].payload, canon(t, want))
	}
	rendered := renderEvents(events)
	if strings.Contains(rendered, pgPlaintext) || strings.Contains(rendered, grant.Token) {
		t.Fatal("任务链的审计事件里出现了明文或令牌")
	}
}

// Python：TestResolveSecret::test_each_label_resolves_to_its_own_secret
func TestResolveSecretEachLabelResolvesToItsOwnSecret(t *testing.T) {
	d := newDB(t)
	flow := setupScopedWith(d, []string{pgLabel, pgOtherLabel},
		map[string]string{pgLabel: pgPlaintext, pgOtherLabel: pgOtherPlaintext})
	if want := []string{pgLabel, pgOtherLabel}; !slices.Equal(labelsOf(flow.grants), want) {
		t.Fatalf("grant 的 label 是 %v，应为 %v", labelsOf(flow.grants), want)
	}
	expected := map[string]string{pgLabel: pgPlaintext, pgOtherLabel: pgOtherPlaintext}
	d.tx(func(tx pgx.Tx) {
		for _, grant := range flow.grants {
			ident, err := d.cred.AuthenticateScoped(d.ctx, tx, grant.Token)
			expectNoFault(t, err)
			if ident.Label != grant.Label {
				t.Fatalf("认证出来的 label 是 %q，令牌是 %q 的", ident.Label, grant.Label)
			}
			plaintext, err := d.cred.ResolveSecret(d.ctx, tx, *ident)
			expectNoFault(t, err)
			if plaintext != expected[grant.Label] {
				t.Fatalf("label %s 换回的明文不对（长度 %d）", grant.Label, len(plaintext))
			}
		}
	})
}

// Python：TestResolveSecret::test_rejects_fabricated_identity
// ScopedIdentity 不是凭证本身：字段对不上登记，照样换不到明文。
func TestResolveSecretRejectsFabricatedIdentity(t *testing.T) {
	d := newDB(t)
	flow := setupScoped(d)
	grant := flow.grants[0]
	real := d.claimsOf(grant.Token, "scoped")
	good := ScopedIdentity{
		TaskID: flow.taskID, WorkerID: flow.worker.workerID, GrantID: grant.GrantID, Label: pgLabel,
		JTI: claimText(t, real, "jti"),
	}
	var events []eventRow
	d.tx(func(tx pgx.Tx) {
		// replace(good, ...)：以 good 为底只改一个字段
		replaced := func(mutate func(id *ScopedIdentity)) ScopedIdentity {
			bad := good
			mutate(&bad)
			return bad
		}
		for _, bad := range []ScopedIdentity{
			replaced(func(id *ScopedIdentity) { id.JTI = strings.Repeat("ff", 16) }), // jti 不对
			replaced(func(id *ScopedIdentity) { id.WorkerID = d.newID() }),           // worker 不对
			replaced(func(id *ScopedIdentity) { id.Label = pgOtherLabel }),           // label 不对
			replaced(func(id *ScopedIdentity) { id.GrantID = d.newID() }),            // grant 不存在
		} {
			_, err := d.cred.ResolveSecret(d.ctx, tx, bad)
			expect401(t, err, pyErrInvalid)
		}
		// Python 的 identity=grant.token（字符串）与 identity=None 在 Go 里传不进 ScopedIdentity 这个参数类型；
		// 最接近的入参是 grant_id 字段不是 UUID 的 identity——同样在入参校验这一步被拒
		_, err := d.cred.ResolveSecret(d.ctx, tx, ScopedIdentity{GrantID: grant.Token})
		expectValidation(t, err)
		_, err = d.cred.ResolveSecret(d.ctx, tx, ScopedIdentity{})
		expectValidation(t, err)
		events = eventsOf(d, tx, flow.taskID)
	})
	if want := []string{"credential.issued"}; !slices.Equal(eventTypes(events), want) {
		t.Fatalf("一次都没换成，也一条 credential.used 都没记：事件是 %v", eventTypes(events))
	}
}

// Python：TestResolveSecret::test_secret_deleted_after_grant_is_not_found
func TestResolveSecretSecretDeletedAfterGrantIsNotFound(t *testing.T) {
	d := newDB(t)
	flow := setupScoped(d)
	var ident *ScopedIdentity
	d.tx(func(tx pgx.Tx) {
		var err error
		ident, err = d.cred.AuthenticateScoped(d.ctx, tx, flow.grants[0].Token)
		expectNoFault(t, err)
	})
	d.exec("DELETE FROM secrets")
	d.tx(func(tx pgx.Tx) {
		_, err := d.cred.ResolveSecret(d.ctx, tx, *ident)
		expectNotFound(t, err)
	})
}

// Python：TestResolveSecret::test_corrupted_ciphertext_is_a_server_error
func TestResolveSecretCorruptedCiphertextIsAServerError(t *testing.T) {
	d := newDB(t)
	flow := setupScoped(d)
	var ident *ScopedIdentity
	d.tx(func(tx pgx.Tx) {
		var err error
		ident, err = d.cred.AuthenticateScoped(d.ctx, tx, flow.grants[0].Token)
		expectNoFault(t, err)
	})
	// 改动密文的最后一个字节（GCM tag）
	d.exec("UPDATE secrets SET ciphertext = set_byte(ciphertext, octet_length(ciphertext) - 1, " +
		"get_byte(ciphertext, octet_length(ciphertext) - 1) # 1)")
	var fault *domain.Error
	var events []eventRow
	d.tx(func(tx pgx.Tx) {
		fault = expectCryptoError(t, func() error {
			_, err := d.cred.ResolveSecret(d.ctx, tx, *ident)
			return err
		})
		events = eventsOf(d, tx, flow.taskID)
	})
	if strings.Contains(fault.Error(), pgPlaintext) {
		t.Fatal("错误的文本里出现了明文")
	}
	if want := []string{"credential.issued"}; !slices.Equal(eventTypes(events), want) {
		t.Fatalf("没换成就没有 credential.used：事件是 %v", eventTypes(events))
	}
}

// Python：TestResolveSecret::test_missing_encryption_key_is_a_server_error
func TestResolveSecretMissingEncryptionKeyIsAServerError(t *testing.T) {
	d := newDB(t)
	flow := setupScoped(d)
	var ident *ScopedIdentity
	d.tx(func(tx pgx.Tx) {
		var err error
		ident, err = d.cred.AuthenticateScoped(d.ctx, tx, flow.grants[0].Token)
		expectNoFault(t, err)
	})
	// monkeypatch.delenv("OHPCD_CONTROL_CREDENTIAL_ENCRYPTION_KEY")：没配加密主密钥的服务
	bare := d.newService(pgJWTSecret, "", defaultLineageDays)
	d.tx(func(tx pgx.Tx) {
		_, err := bare.ResolveSecret(d.ctx, tx, *ident)
		expectCode(t, err, pyErrNotConfigured, 500)
	})
}
