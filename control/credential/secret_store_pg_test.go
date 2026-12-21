package credential

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
)

// 凭证库（C1）。移植自原实现的 TestSecretStore 用例。

// refKeyID：crypto.key_id_of(ENC_KEY)——Python 测试就是拿它当期望值（主密钥的指纹，不是密钥本身）。
func refKeyID(t *testing.T) string {
	t.Helper()
	id, err := KeyIDOf(pgEncKey)
	if err != nil {
		t.Fatalf("key_id_of：%v", err)
	}
	return id
}

// secretRow：secrets 表的一行里 Python 测试读的那几列。
type secretRow struct {
	secretID    control.UUID
	label       string
	description pgtype.Text
	updatedBy   pgtype.Text
	keyID       string
	ciphertext  []byte
	iv          []byte
}

// Python：TestSecretStore::test_stores_only_ciphertext
func TestSecretStoreStoresOnlyCiphertext(t *testing.T) {
	d := newDB(t)
	var secretID string
	var row secretRow
	var dump []string
	var rawCT, rawIV string
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		var err error
		secretID, err = d.cred.PutSecret(d.ctx, tx, tid, pgLabel, pgPlaintext, textPtr("npm"), textPtr("alice"))
		expectNoFault(t, err)
		d.must(tx.QueryRow(d.ctx, "SELECT secret_id, label, description, updated_by, key_id, ciphertext, iv FROM secrets").
			Scan(&row.secretID, &row.label, &row.description, &row.updatedBy, &row.keyID, &row.ciphertext, &row.iv))
		if n := countOf(d, tx, "secrets"); n != 1 {
			t.Fatalf("secrets 应当正好一行，得到 %d", n)
		}
		dump = rowsText(d, tx, "secrets")
		d.must(tx.QueryRow(d.ctx, "SELECT encode(ciphertext, 'escape'), encode(iv, 'escape') FROM secrets").
			Scan(&rawCT, &rawIV))
	})
	if len(dump) != 1 || row.secretID.String() != secretID {
		t.Fatalf("secrets 的那一行（%d 行，secret_id %s）与 put_secret 返回的 %s 对不上",
			len(dump), row.secretID.String(), secretID)
	}
	if row.label != pgLabel || row.description.String != "npm" {
		t.Fatalf("label / description 是 %q / %q", row.label, row.description.String)
	}
	if row.updatedBy.String != "alice" || row.keyID != refKeyID(t) {
		t.Fatalf("updated_by 是 %q，key_id 是 %q", row.updatedBy.String, row.keyID)
	}
	if len(row.iv) != 12 || len(row.ciphertext) != len(pgPlaintext)+16 {
		t.Fatalf("iv 长 %d（应为 12），ciphertext 长 %d（应为明文 %d + 16）",
			len(row.iv), len(row.ciphertext), len(pgPlaintext))
	}
	for name, rendered := range map[string]string{
		"secrets 行的文本形态": dump[0], "encode(ciphertext)": rawCT, "encode(iv)": rawIV,
		"ciphertext": string(row.ciphertext), "iv": string(row.iv),
	} {
		if strings.Contains(rendered, pgPlaintext) {
			t.Fatalf("secrets 表里只有密文：%s里出现了明文", name)
		}
	}
	if bytes.Contains(row.ciphertext, []byte(pgPlaintext)) {
		t.Fatal("secrets 表里只有密文：ciphertext 的字节里出现了明文")
	}
}

// Python：TestSecretStore::test_rotation_keeps_secret_id_and_refreshes_ciphertext
func TestSecretStoreRotationKeepsSecretIDAndRefreshesCiphertext(t *testing.T) {
	d := newDB(t)
	var first, second string
	var before, after struct {
		ciphertext  []byte
		iv          []byte
		description pgtype.Text
		updatedBy   pgtype.Text
	}
	var total int64
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		const read = "SELECT ciphertext, iv, description, updated_by FROM secrets"
		var err error
		first, err = d.cred.PutSecret(d.ctx, tx, tid, pgLabel, pgPlaintext, textPtr("npm"), nil)
		expectNoFault(t, err)
		d.must(tx.QueryRow(d.ctx, read).Scan(&before.ciphertext, &before.iv, &before.description, &before.updatedBy))
		second, err = d.cred.PutSecret(d.ctx, tx, tid, pgLabel, pgOtherPlaintext, nil, textPtr("bob"))
		expectNoFault(t, err)
		d.must(tx.QueryRow(d.ctx, read).Scan(&after.ciphertext, &after.iv, &after.description, &after.updatedBy))
		total = countOf(d, tx, "secrets")
	})
	if first != second {
		t.Fatal("轮换不换 secret_id")
	}
	if total != 1 {
		t.Fatalf("轮换后 secrets 有 %d 行，应为 1", total)
	}
	if bytes.Equal(before.ciphertext, after.ciphertext) {
		t.Fatal("轮换后密文应当变")
	}
	if bytes.Equal(before.iv, after.iv) {
		t.Fatal("每次加密新 iv")
	}
	if after.description.String != "npm" {
		t.Fatalf("description 传 None 时保留原描述，得到 %q", after.description.String)
	}
	if after.updatedBy.String != "bob" {
		t.Fatalf("updated_by 是 %q，应为 bob", after.updatedBy.String)
	}
}

// Python：TestSecretStore::test_same_label_in_two_tenants_are_two_secrets
func TestSecretStoreSameLabelInTwoTenantsAreTwoSecrets(t *testing.T) {
	d := newDB(t)
	var a, b string
	var total int64
	d.tx(func(tx pgx.Tx) {
		t1 := seedTenant(d, tx)
		t2 := seedTenant(d, tx)
		var err error
		a, err = d.cred.PutSecret(d.ctx, tx, t1, pgLabel, pgPlaintext, nil, nil)
		expectNoFault(t, err)
		b, err = d.cred.PutSecret(d.ctx, tx, t2, pgLabel, pgOtherPlaintext, nil, nil)
		expectNoFault(t, err)
		total = countOf(d, tx, "secrets")
	})
	if a == b || total != 2 {
		t.Fatalf("两个租户的同名 label 应是两份凭证：id 相同=%v，行数 %d", a == b, total)
	}
}

// Python：TestSecretStore::test_rejects_bad_input（参数化 kw，共 11 条）
// Go 的签名把 label / plaintext 定型成 string：label=None、label=123、plaintext=None、plaintext=123 这 4 条
// 在 Go 里连编译都过不了（由类型保证），其余 7 条逐条对应。
func TestSecretStoreRejectsBadInput(t *testing.T) {
	db := newDB(t)
	cases := []struct {
		name        string
		label       string
		plaintext   string
		description *string
		updatedBy   *string
	}{
		{"label-empty", "", pgPlaintext, nil, nil},
		{"label-spaces", " x ", pgPlaintext, nil, nil},
		{"label-too-long", strings.Repeat("x", 129), pgPlaintext, nil, nil},
		{"plaintext-empty", pgLabel, "", nil, nil},
		{"too-long", pgLabel, strings.Repeat("x", 65537), nil, nil},
		{"description-empty", pgLabel, pgPlaintext, textPtr(""), nil},
		{"updated_by-newline", pgLabel, pgPlaintext, nil, textPtr("a\nb")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := db.forCase(t)
			d.tx(func(tx pgx.Tx) {
				// tenant_id 是一个不存在的租户：入参校验必须先于查租户
				_, err := d.cred.PutSecret(d.ctx, tx, d.newID(), c.label, c.plaintext, c.description, c.updatedBy)
				if _, ok := isValidation(err); !ok {
					t.Fatalf("%s：应为 Validation（422），得到 %s", c.name, faultRepr(err))
				}
				if n := countOf(d, tx, "secrets"); n != 0 {
					t.Fatalf("%s：被拒的写入不留行：secrets 有 %d 行", c.name, n)
				}
			})
		})
	}
}

// Python：TestSecretStore::test_unknown_tenant_is_not_found
func TestSecretStoreUnknownTenantIsNotFound(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		_, err := d.cred.PutSecret(d.ctx, tx, d.newID(), pgLabel, pgPlaintext, nil, nil)
		expectNotFound(t, err)
		_, err = d.cred.PutSecret(d.ctx, tx, "nope", pgLabel, pgPlaintext, nil, nil)
		expectValidation(t, err)
	})
}

// Python：TestSecretStore::test_missing_encryption_key_is_a_server_error
func TestSecretStoreMissingEncryptionKeyIsAServerError(t *testing.T) {
	d := newDB(t)
	var tenantID string
	d.tx(func(tx pgx.Tx) { tenantID = seedTenant(d, tx) })
	// monkeypatch.delenv("OHPCD_CONTROL_CREDENTIAL_ENCRYPTION_KEY")：没配加密主密钥的服务
	bare := d.newService(pgJWTSecret, "", defaultLineageDays)
	d.tx(func(tx pgx.Tx) {
		_, err := bare.PutSecret(d.ctx, tx, tenantID, pgLabel, pgPlaintext, nil, nil)
		expectCode(t, err, pyErrNotConfigured, 500)
		if n := countOf(d, tx, "secrets"); n != 0 {
			t.Fatalf("配置缺失在碰库之前就暴露：secrets 有 %d 行", n)
		}
	})
}

// Python：TestSecretStore::test_join_ticket_validation
// Python 的 kw 里 max_uses=True、max_uses="2"、ttl=60（整数）这三条在 Go 里由签名的类型保证
// （int / time.Duration，连编译都过不了）；其余四条逐条对应。
func TestSecretStoreJoinTicketValidation(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		cases := []struct {
			name string
			call func() error
		}{
			{"max_uses=0", func() error {
				_, err := d.cred.CreateJoinTicket(d.ctx, tx, tid, 0, DefaultTicketTTL, nil, nil, nil)
				return err
			}},
			{"max_uses=-1", func() error {
				_, err := d.cred.CreateJoinTicket(d.ctx, tx, tid, -1, DefaultTicketTTL, nil, nil, nil)
				return err
			}},
			{"ttl=0", func() error {
				_, err := d.cred.CreateJoinTicket(d.ctx, tx, tid, 1, 0, nil, nil, nil)
				return err
			}},
			{`created_by=""`, func() error {
				_, err := d.cred.CreateJoinTicket(d.ctx, tx, tid, 1, DefaultTicketTTL, textPtr(""), nil, nil)
				return err
			}},
		}
		for _, c := range cases {
			err := c.call()
			if _, ok := isValidation(err); !ok {
				t.Fatalf("%s：应为 Validation（422），得到 %s", c.name, faultRepr(err))
			}
		}
		_, err := d.cred.CreateJoinTicket(d.ctx, tx, d.newID(), 1, DefaultTicketTTL, nil, nil, nil)
		expectNotFound(t, err)
		if n := countOf(d, tx, "join_tickets"); n != 0 {
			t.Fatalf("被拒的签发不留行：join_tickets 有 %d 行", n)
		}
	})
}

// ticketRow：join_tickets 表的一行里 Python 测试读的那几列。
type ticketRow struct {
	ticketID  control.UUID
	maxUses   int
	usedCount int
	revokedAt pgtype.Timestamptz
	createdBy pgtype.Text
	hash      string
	expiresAt time.Time
}

// Python：TestSecretStore::test_join_ticket_stores_only_the_hash
func TestSecretStoreJoinTicketStoresOnlyTheHash(t *testing.T) {
	d := newDB(t)
	var ticket *JoinTicket
	var row ticketRow
	var dump []string
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		var err error
		ticket, err = d.cred.CreateJoinTicket(d.ctx, tx, tid, 3, 2*time.Minute, textPtr("alice"), nil, nil)
		expectNoFault(t, err)
		d.must(tx.QueryRow(d.ctx,
			"SELECT ticket_id, max_uses, used_count, revoked_at, created_by, secret_hash, expires_at FROM join_tickets").
			Scan(&row.ticketID, &row.maxUses, &row.usedCount, &row.revokedAt, &row.createdBy, &row.hash, &row.expiresAt))
		if n := countOf(d, tx, "join_tickets"); n != 1 {
			t.Fatalf("join_tickets 应当正好一行，得到 %d", n)
		}
		dump = rowsText(d, tx, "join_tickets")
	})
	if row.ticketID.String() != ticket.TicketID || row.maxUses != 3 {
		t.Fatalf("ticket_id / max_uses 是 %s / %d", row.ticketID.String(), row.maxUses)
	}
	if row.usedCount != 0 || row.revokedAt.Valid {
		t.Fatalf("新票据 used_count = %d，revoked_at 已填 = %v", row.usedCount, row.revokedAt.Valid)
	}
	if row.createdBy.String != "alice" {
		t.Fatalf("created_by 是 %q", row.createdBy.String)
	}
	if row.hash != refSHA256Hex(ticket.Secret) {
		t.Fatal("secret_hash 不是 sha256(secret)")
	}
	if strings.Contains(dump[0], ticket.Secret) {
		t.Fatal("库里只有 sha256(secret)")
	}
	if !ticket.ExpiresAt.Equal(row.expiresAt) {
		t.Fatalf("ticket.expires_at %s 与库里的 %s 不一致",
			ticket.ExpiresAt.UTC().Format(time.RFC3339), row.expiresAt.UTC().Format(time.RFC3339))
	}
}
