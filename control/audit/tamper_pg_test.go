package audit

import (
	"testing"

	"github.com/jackc/pgx/v5"
)

// 篡改检出（场景 2）。每条 4 事件的链上做一种篡改；broken_at_seq 是第一条对不上的事件。

func fourEventChain(d *testDB) string {
	chain := newChainID()
	d.tx(func(tx pgx.Tx) { recordChain(d, tx, chain, "task", 4) })
	return chain
}

func TestPGTamperDetection_EachTamperIsPinpointed(t *testing.T) {
	cases := []struct {
		name, sql, reason string
		seq, checked      int64
	}{
		{"seq2 payload 被改",
			`UPDATE audit_events SET payload = payload || '{"i": 999}'::jsonb WHERE chain_id = $1 AND seq = 2`,
			"payload_digest_mismatch", 2, 1},
		{"seq2 actor 被改",
			"UPDATE audit_events SET actor = 'mallory' WHERE chain_id = $1 AND seq = 2",
			"entry_hash_mismatch", 2, 1},
		{"seq2 entry_hash 被改",
			"UPDATE audit_events SET entry_hash = repeat('f', 64) WHERE chain_id = $1 AND seq = 2",
			"entry_hash_mismatch", 2, 1},
		{"seq2 被删",
			"DELETE FROM audit_events WHERE chain_id = $1 AND seq = 2",
			"seq_gap", 3, 1},
		{"seq4 payload 被改",
			`UPDATE audit_events SET payload = payload || '{"i": 999}'::jsonb WHERE chain_id = $1 AND seq = 4`,
			"payload_digest_mismatch", 4, 3},
		{"seq1 actor 被改",
			"UPDATE audit_events SET actor = 'mallory' WHERE chain_id = $1 AND seq = 1",
			"entry_hash_mismatch", 1, 0},
		{"seq1 prev_hash 被改",
			"UPDATE audit_events SET prev_hash = repeat('0', 64) WHERE chain_id = $1 AND seq = 1",
			"bad_genesis", 1, 0},
		{"seq2 created_at 被改",
			"UPDATE audit_events SET created_at = created_at + interval '1 second' WHERE chain_id = $1 AND seq = 2",
			"created_at_mismatch", 2, 1},
		{"seq2 event_type 被改",
			"UPDATE audit_events SET event_type = 'task.failed' WHERE chain_id = $1 AND seq = 2",
			"entry_hash_mismatch", 2, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newDB(t)
			chain := fourEventChain(d)
			d.tx(func(tx pgx.Tx) { verifyOK(d, tx, chain, 4) }) // 篡改前必须是通过的
			d.execSQL(c.sql, chain)
			d.tx(func(tx pgx.Tx) { verifyBroken(d, tx, chain, c.checked, c.seq, c.reason) })
		})
	}
}

// 事件被截、链头还停在前面：校验通过到截断处，断在第一条缺失的事件上。
func TestPGTamperDetection_DeletingTailWithHeadLeftBehind(t *testing.T) {
	d := newDB(t)
	chain := fourEventChain(d)
	d.execSQL("DELETE FROM audit_events WHERE chain_id = $1 AND seq = 4", chain)
	d.tx(func(tx pgx.Tx) { verifyBroken(d, tx, chain, 3, 4, "head_mismatch") })
}

// 链头被拨回：四条事件都自洽，断在第一条超出链头的事件上。
func TestPGTamperDetection_HeadRewoundOnly(t *testing.T) {
	d := newDB(t)
	chain := fourEventChain(d)
	d.execSQL("UPDATE audit_chains SET last_seq = 2, last_entry_hash = "+
		"(SELECT entry_hash FROM audit_events WHERE chain_id = $1 AND seq = 2) WHERE chain_id = $1", chain)
	d.tx(func(tx pgx.Tx) { verifyBroken(d, tx, chain, 4, 3, "head_mismatch") })
}

// 只换了链头哈希：seq 对得上、哈希对不上，断在链头（最后一条事件的 seq）。
func TestPGTamperDetection_HeadHashReplacedOnly(t *testing.T) {
	d := newDB(t)
	chain := fourEventChain(d)
	d.execSQL("UPDATE audit_chains SET last_entry_hash = repeat('a', 64) WHERE chain_id = $1", chain)
	d.tx(func(tx pgx.Tx) { verifyBroken(d, tx, chain, 4, 4, "head_mismatch") })
}

func TestPGTamperDetection_AllEventsDeletedWithHeadLeft(t *testing.T) {
	d := newDB(t)
	chain := fourEventChain(d)
	d.execSQL("DELETE FROM audit_events WHERE chain_id = $1", chain)
	d.tx(func(tx pgx.Tx) { verifyBroken(d, tx, chain, 0, 1, "head_mismatch") })
}
