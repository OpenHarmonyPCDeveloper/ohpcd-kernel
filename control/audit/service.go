package audit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// Now：当前时间（Record / CreateAnchor 的缺省时钟），微秒精度——库里的 TIMESTAMPTZ 列也只存到微秒。
// 测试里换成固定时钟。
var Now = func() time.Time { return time.Now().Truncate(time.Microsecond) }

// epoch：首锚的 window_start。
var epoch = time.Unix(0, 0).UTC()

// Entry：一条待入链的事件。At 为零值时取 Now()（测试里注入确定的时间）。
type Entry struct {
	Type    string // 事件名：events.go 的常量
	Actor   string
	Payload any // nil → {}；对象用 map[string]any 或 *py.OD
	At      time.Time
}

// Event：入库后的一条事件。
//
// Payload 在 Record 的返回值里是调用方传入的对象（nil → 空字典）；ListEvents 里是库内读回的 JSONB
// （*py.OD，键序是 PG 的输出顺序）。
type Event struct {
	ChainID       string
	Seq           int64
	EventType     string
	Actor         string
	Payload       any
	PayloadDigest string
	PrevHash      string
	EntryHash     string
	CreatedAt     string // ISO8601 UTC，Z 结尾；与进哈希的字符串逐字节相同
}

// ChainVerifyResult：整链校验的结果。Checked 是重算并通过的事件数（失败时是断点之前的条数）；
// BrokenAtSeq 是出问题的位置，BrokenReason 是「原因码: 细节」。
type ChainVerifyResult struct {
	ChainID      string
	OK           bool
	Checked      int64
	BrokenAtSeq  *int64
	BrokenReason string
}

// AnchorResult：一个 Merkle 锚。PrevAnchorHash 首锚为 nil（算 anchor_hash 时用 GenesisHash 占位）。
type AnchorResult struct {
	AnchorID       string
	WindowStart    string
	WindowEnd      string
	ChainCount     int64
	MerkleRoot     string
	PrevAnchorHash *string
	AnchorHash     string
	CreatedAt      string
}

// AnchorVerifyResult：一个锚的核对结果；不通过时 Reason 是第一处问题。
type AnchorVerifyResult struct {
	AnchorID string
	OK       bool
	Reason   string
}

// EventPage / AnchorPage：列表的分页结果，Total 供 API 信封的 items/total/limit/offset。
type EventPage struct {
	Items []Event // 页内按 seq 升序
	Total int64   // 该链事件总数
}

type AnchorPage struct {
	Items []AnchorResult // 最新在前
	Total int64
}

// ─────────────────────────────────────────────────────────────
// 写入：追加事件
// ─────────────────────────────────────────────────────────────

// ensureChain：链行不存在就插一行 genesis（last_seq=0，链尾=GenesisHash）；已存在则无事发生。
// 不用「先 SELECT 再 INSERT」：两个并发首写会双双看到不存在，其中一个撞主键。
var ensureChain = control.MustCompile(
	"INSERT INTO audit_chains (chain_id, chain_kind, last_seq, last_entry_hash) " +
		"VALUES (:chain_id, :chain_kind, 0, :genesis) " +
		"ON CONFLICT (chain_id) DO NOTHING")

// lockChain：同一链的追加在这里排队（不变量 A5）：行锁持有到调用方 commit / rollback。
// 读到的一定是已提交的最新链头——READ COMMITTED 下等锁后会重新取行的新版本。
var lockChainStmt = control.MustCompile(
	"SELECT chain_kind, last_seq, last_entry_hash FROM audit_chains " +
		"WHERE chain_id = :chain_id FOR UPDATE")

// insertEvent：payload 直接写规范 JSON 文本：JSONB 只做规范化存储，不参与 hash。
var insertEvent = control.MustCompile(
	"INSERT INTO audit_events (chain_id, seq, event_type, actor, payload, payload_digest, " +
		"prev_hash, entry_hash, created_at, created_at_iso) VALUES " +
		"(:chain_id, :seq, :event_type, :actor, CAST(:payload AS jsonb), :payload_digest, " +
		":prev_hash, :entry_hash, :created_at, :created_at_iso)")

// advanceChain：链头推进到刚写入的事件（不变量 A2）。updated_at 取事件时间而不是 now()：
// 它表示「链尾事件何时发生」，now() 是事务开始时间，两者在长事务里会差很多。
var advanceChain = control.MustCompile(
	"UPDATE audit_chains SET last_seq = :seq, last_entry_hash = :entry_hash, " +
		"updated_at = :created_at WHERE chain_id = :chain_id")

// Record 往链上追加一条事件，返回入库后的完整事件。调用方负责 commit / rollback。
//
// 有意先校验、后碰库：入参与 payload 的任何问题都在数据库访问之前返回，被拒的调用在库里不留痕迹
// （包括新建链的 genesis 行）。入参不合法统一返回 422：和 payload 校验一样，这些都是调用方传错了，不是服务端故障。
func Record(ctx context.Context, tx pgx.Tx, chainID, chainKind string, e Entry) (*Event, error) {
	if !chainKinds[chainKind] {
		return nil, domain.NewError(422, CodeInvalidChainKind, "unknown chain_kind: "+py.ReprStr(chainKind))
	}
	if chainID == "" {
		return nil, domain.NewError(422, CodeInvalidChainID, "chain_id must not be empty")
	}
	if !KnownEventType(e.Type) {
		return nil, domain.NewError(422, CodeUnknownEventType, "unknown audit event type: "+py.ReprStr(e.Type))
	}
	if py.Strip(e.Actor) == "" {
		return nil, domain.NewError(422, CodeInvalidActor, "actor must be a non-empty string")
	}

	payload := e.Payload
	switch p := payload.(type) {
	case nil:
		payload = map[string]any{}
	case *py.OD:
		if p == nil {
			payload = map[string]any{}
		}
	}
	canonical, err := CanonicalPayload(payload)
	if err != nil {
		return nil, err
	}
	digest := domain.DigestOfCanonical(canonical)
	at := e.At
	if at.IsZero() {
		at = Now()
	}
	// 只留微秒：created_at 列存到微秒，进哈希的 created_at_iso 也按微秒写——两边必须是同一个时刻
	at = at.Truncate(time.Microsecond)
	createdAtISO := domain.ISOExactMicro(at)

	if err := exec(ctx, tx, ensureChain, map[string]any{
		"chain_id": chainID, "chain_kind": chainKind, "genesis": domain.GenesisHash,
	}); err != nil {
		return nil, err
	}
	kind, lastSeq, prevHash, err := lockChain(ctx, tx, chainID)
	if errors.Is(err, pgx.ErrNoRows) {
		// ensureChain 刚跑过，查不到只能是链行被人删了——不该发生，不让它静默
		return nil, domain.NewError(500, CodeChainHeadMissing, "audit chain row missing: "+chainID)
	}
	if err != nil {
		return nil, err
	}
	if kind != chainKind {
		// 同一个 chain_id 不能既当任务链又当系统链——否则两种事件会混进一条链
		return nil, domain.NewError(409, CodeChainKindMismatch,
			fmt.Sprintf("chain %s is %s, not %s", chainID, py.ReprStr(kind), py.ReprStr(chainKind)))
	}

	seq := lastSeq + 1
	hashed := domain.EntryHash(prevHash, digest, e.Actor, e.Type, seq, createdAtISO)
	if err := exec(ctx, tx, insertEvent, map[string]any{
		"chain_id": chainID, "seq": seq, "event_type": e.Type, "actor": e.Actor, "payload": canonical,
		"payload_digest": digest, "prev_hash": prevHash, "entry_hash": hashed,
		"created_at": at, "created_at_iso": createdAtISO,
	}); err != nil {
		return nil, err
	}
	if err := exec(ctx, tx, advanceChain, map[string]any{
		"chain_id": chainID, "seq": seq, "entry_hash": hashed, "created_at": at,
	}); err != nil {
		return nil, err
	}
	return &Event{
		ChainID: chainID, Seq: seq, EventType: e.Type, Actor: e.Actor, Payload: payload,
		PayloadDigest: digest, PrevHash: prevHash, EntryHash: hashed, CreatedAt: createdAtISO,
	}, nil
}

// RecordTask：任务链（chain_kind='task'，chain_id=str(task_id)）。
func RecordTask(ctx context.Context, tx pgx.Tx, taskID string, e Entry) (*Event, error) {
	return Record(ctx, tx, taskID, "task", e)
}

// RecordWorker：工位链（chain_kind='worker'，chain_id=str(worker_id)）。
func RecordWorker(ctx context.Context, tx pgx.Tx, workerID string, e Entry) (*Event, error) {
	return Record(ctx, tx, workerID, "worker", e)
}

// SystemActor：系统链的事件、建锚记的 actor。
const SystemActor = "system"

// RecordSystem：系统链（chain_id='system'）。
//
// actor 留空照样被 422 拒掉（actor must be a non-empty string）：要记在系统名下就自己写
// Actor: SystemActor，不在这里悄悄改写：审计归属错了要当场报出来，不能默认落到 system 名下。
func RecordSystem(ctx context.Context, tx pgx.Tx, e Entry) (*Event, error) {
	return Record(ctx, tx, SystemChainID, "system", e)
}

// RecordRun：run 链（chain_kind='run'，chain_id='run:<run_id>'）：一次 workflow 执行的生命周期。
func RecordRun(ctx context.Context, tx pgx.Tx, runID string, e Entry) (*Event, error) {
	return Record(ctx, tx, "run:"+runID, "run", e)
}

func exec(ctx context.Context, tx pgx.Tx, stmt *control.Stmt, args map[string]any) error {
	values, err := stmt.Args(args)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, stmt.SQL, values...)
	return err
}

func lockChain(ctx context.Context, tx pgx.Tx, chainID string) (kind string, lastSeq int64, lastHash string, err error) {
	values, err := lockChainStmt.Args(map[string]any{"chain_id": chainID})
	if err != nil {
		return "", 0, "", err
	}
	err = tx.QueryRow(ctx, lockChainStmt.SQL, values...).Scan(&kind, &lastSeq, &lastHash)
	return kind, lastSeq, lastHash, err
}

// ─────────────────────────────────────────────────────────────
// 校验：整链
// ─────────────────────────────────────────────────────────────

// chainWithEvents：链头与事件在**同一条语句**里取：READ COMMITTED 下每条语句一个快照，分成两条
// 读的话，中间若有并发追加提交，就会读到「旧链头 + 新事件」而误报 head_mismatch。
// LEFT JOIN：链行存在但一条事件都没有时也能返回一行（链头列非空、事件列全空）。
var chainWithEvents = control.MustCompile(
	"SELECT e.seq, e.event_type, e.actor, e.payload, e.payload_digest, e.prev_hash, " +
		"e.entry_hash, e.created_at, e.created_at_iso, " +
		"h.last_seq, h.last_entry_hash " +
		"FROM audit_chains h LEFT JOIN audit_events e ON e.chain_id = h.chain_id " +
		"WHERE h.chain_id = :chain_id " +
		"ORDER BY e.seq")

type chainRow struct {
	seq, lastSeq                        *int64
	eventType, actor, payload, digest   *string
	prev, entry, createdAtISO, lastHash *string
	createdAt                           *time.Time
}

// VerifyChain 按 seq 升序重算每条事件，核对 prev_hash 串联与 payload 摘要，最后核对链头。
//
// 遇到第一个问题就停：BrokenAtSeq 是出问题的那条（删一条时，是它后面那条排不上号的位置）。
// 链不存在返回 404 NotFound。
func VerifyChain(ctx context.Context, tx pgx.Tx, chainID string) (*ChainVerifyResult, error) {
	values, err := chainWithEvents.Args(map[string]any{"chain_id": chainID})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, chainWithEvents.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []chainRow
	for rows.Next() {
		var r chainRow
		if err := rows.Scan(&r.seq, &r.eventType, &r.actor, &r.payload, &r.digest, &r.prev, &r.entry,
			&r.createdAt, &r.createdAtISO, &r.lastSeq, &r.lastHash); err != nil {
			return nil, err
		}
		list = append(list, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, domain.NotFound("audit chain not found: " + chainID)
	}
	lastSeq, lastEntryHash := *list[0].lastSeq, *list[0].lastHash

	var expected int64 = 1
	var prevEntryHash *string
	checked := int64(0)
	for _, r := range list {
		if r.seq == nil { // 链行在、事件一条都没有
			break
		}
		fault := domain.EntryFault(r.hashEntry(), expected, prevEntryHash)
		if fault != "" {
			return &ChainVerifyResult{ChainID: chainID, OK: false, Checked: checked, BrokenAtSeq: r.seq,
				BrokenReason: fault}, nil
		}
		prevEntryHash = r.entry
		expected++
		checked++
	}

	// 链头必须恰好指向最后一条事件。三种偏差各报在第一个「对不上」的位置：
	//   事件被截（链头在前）→ 第一条缺失的事件；链头被拨回（事件在前）→ 第一条
	//   超出链头的事件；seq 对但哈希不对 → 断在链头，即最后一条事件的 seq。
	var brokenAt int64
	switch {
	case lastSeq > checked:
		brokenAt = checked + 1
	case lastSeq < checked:
		brokenAt = lastSeq + 1
	default:
		brokenAt = lastSeq
	}
	if lastSeq != checked || !sameText(prevEntryHash, lastEntryHash) {
		return &ChainVerifyResult{ChainID: chainID, OK: false, Checked: checked, BrokenAtSeq: &brokenAt,
			BrokenReason: fmt.Sprintf("head_mismatch: 链头 seq=%d，实际校验通过的事件到 seq=%d", lastSeq, checked)}, nil
	}
	return &ChainVerifyResult{ChainID: chainID, OK: true, Checked: checked}, nil
}

// hashEntry：库内读回的一行 → 校验用的事件列。Payload 是 JSONB 解码后的值（数字保留原文、键序照 PG 的输出）。
func (r *chainRow) hashEntry() *domain.HashEntry {
	e := &domain.HashEntry{
		Seq: *r.seq, PayloadDigest: *r.digest, PrevHash: *r.prev, EntryHash: *r.entry,
		CreatedAtISO: *r.createdAtISO,
	}
	if r.eventType != nil {
		e.EventType, e.Actor = *r.eventType, *r.actor
	}
	if r.payload != nil {
		e.Payload, _ = py.DecodeJSONOrdered([]byte(*r.payload))
	}
	if r.createdAt != nil {
		e.CreatedAt = *r.createdAt
	}
	return e
}

func sameText(p *string, s string) bool { return p != nil && *p == s }

// ─────────────────────────────────────────────────────────────
// 锚：周期 Merkle 快照
// ─────────────────────────────────────────────────────────────

// lockAnchor：事务级 advisory 锁——同一时刻只允许一个 CreateAnchor。没有它，两个并发锚会取到
// 同一个「上一个锚」，锚链分叉。Record 不受影响——它只锁各自链行，不碰这把锁。
var lockAnchor = control.MustCompile(
	"SELECT pg_advisory_xact_lock(hashtext('ohpcd_control.audit.create_anchor'))")

// lastAnchor：「上一个锚」按 anchor_seq 取（IDENTITY 单调递增），不按 created_at——应用时钟回拨
// 不该改变锚链的顺序。
var lastAnchor = control.MustCompile(
	"SELECT anchor_hash, window_end FROM audit_anchors ORDER BY anchor_seq DESC LIMIT 1")

// allChainHeads：所有链的当前链尾就是叶子（规格书：取所有 chain 的 last_entry_hash）。
// 不加行锁：链头只会前进，任何已提交的链尾都是历史上真实存在的事件；正在提交中的追加要么整体可见、
// 要么整体不可见，不会读到半条。
var allChainHeads = control.MustCompile(
	"SELECT chain_id, last_seq, last_entry_hash FROM audit_chains ORDER BY chain_id")

var insertAnchor = control.MustCompile(
	"INSERT INTO audit_anchors (anchor_id, window_start, window_end, chain_count, " +
		"merkle_root, prev_anchor_hash, anchor_hash, created_at, created_at_iso) VALUES " +
		"(:anchor_id, :window_start, :window_end, :chain_count, :merkle_root, " +
		":prev_anchor_hash, :anchor_hash, :created_at, :created_at_iso)")

var insertLeaf = control.MustCompile(
	"INSERT INTO audit_anchor_leaves (anchor_id, chain_id, entry_hash, seq) VALUES " +
		"(:anchor_id, :chain_id, :entry_hash, :seq)")

type chainHead struct {
	chainID  string
	lastSeq  int64
	lastHash string
}

// CreateAnchor 给所有链的当前链尾拍一张 Merkle 快照，返回锚；调用方负责 commit。
//
// 窗口 = (上一个锚的 window_end, 本锚时间]，首锚从 Unix 纪元起；只作信息用途，叶子不受窗口过滤。
// 锚本身再往系统链记一条 anchor.created——这一条在快照之后写入，所以不会、也不可能被它自己的锚覆盖。
// at 为零值时取 Now()。
func CreateAnchor(ctx context.Context, tx pgx.Tx, at time.Time) (*AnchorResult, error) {
	if err := exec(ctx, tx, lockAnchor, nil); err != nil {
		return nil, err
	}
	var prevHash pgtype.Text
	var prevEnd pgtype.Timestamptz
	if err := tx.QueryRow(ctx, lastAnchor.SQL).Scan(&prevHash, &prevEnd); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	heads, err := queryChainHeads(ctx, tx)
	if err != nil {
		return nil, err
	}

	if at.IsZero() {
		at = Now()
	}
	at = at.Truncate(time.Microsecond)
	createdAtISO := domain.ISOExactMicro(at)
	windowStart := epoch
	if prevEnd.Valid {
		windowStart = prevEnd.Time
	}

	leaves := make([]string, len(heads))
	for i, h := range heads {
		leaves[i] = h.lastHash
	}
	root := domain.MerkleRoot(leaves)
	hashed := domain.AnchorHash(root, prevHash.String, createdAtISO)
	anchorID, err := control.NewUUID4()
	if err != nil {
		return nil, err
	}
	if err := exec(ctx, tx, insertAnchor, map[string]any{
		"anchor_id": anchorID, "window_start": windowStart, "window_end": at, "chain_count": len(heads),
		"merkle_root": root, "prev_anchor_hash": prevHash, "anchor_hash": hashed,
		"created_at": at, "created_at_iso": createdAtISO,
	}); err != nil {
		return nil, err
	}
	// 没有链就不写叶子
	for _, h := range heads {
		if err := exec(ctx, tx, insertLeaf, map[string]any{
			"anchor_id": anchorID, "chain_id": h.chainID, "entry_hash": h.lastHash, "seq": h.lastSeq,
		}); err != nil {
			return nil, err
		}
	}
	var prevAny any
	if prevHash.Valid {
		prevAny = prevHash.String
	}
	if _, err := RecordSystem(ctx, tx, Entry{
		Type: AnchorCreated, Actor: SystemActor, At: at,
		Payload: map[string]any{
			"anchor_id": anchorID.String(), "chain_count": len(heads),
			"merkle_root": root, "prev_anchor_hash": prevAny,
		},
	}); err != nil {
		return nil, err
	}
	var prevPtr *string
	if prevHash.Valid {
		prevPtr = &prevHash.String
	}
	return &AnchorResult{
		AnchorID: anchorID.String(), WindowStart: domain.ISOExactMicro(windowStart), WindowEnd: createdAtISO,
		ChainCount: int64(len(heads)), MerkleRoot: root, PrevAnchorHash: prevPtr, AnchorHash: hashed,
		CreatedAt: createdAtISO,
	}, nil
}

func queryChainHeads(ctx context.Context, tx pgx.Tx) ([]chainHead, error) {
	rows, err := tx.Query(ctx, allChainHeads.SQL)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var heads []chainHead
	for rows.Next() {
		var h chainHead
		if err := rows.Scan(&h.chainID, &h.lastSeq, &h.lastHash); err != nil {
			return nil, err
		}
		heads = append(heads, h)
	}
	return heads, rows.Err()
}

var anchorByID = control.MustCompile(
	"SELECT anchor_id, window_start, window_end, chain_count, merkle_root, " +
		"prev_anchor_hash, anchor_hash, created_at, created_at_iso, anchor_seq " +
		"FROM audit_anchors WHERE anchor_id = :anchor_id")

// anchorLeaves：一条语句取回「叶子 + 它对应的事件 + 它所在链的当前链头」，列名与 LeafFault 对齐。
var anchorLeaves = control.MustCompile(
	"SELECT l.chain_id, l.seq, l.entry_hash, " +
		"e.entry_hash AS stored_entry_hash, e.prev_hash, e.payload, e.payload_digest, " +
		"e.actor, e.event_type, e.created_at, e.created_at_iso, " +
		"c.last_seq, c.last_entry_hash " +
		"FROM audit_anchor_leaves l " +
		"LEFT JOIN audit_events e ON e.chain_id = l.chain_id AND e.seq = l.seq " +
		"LEFT JOIN audit_chains c ON c.chain_id = l.chain_id " +
		"WHERE l.anchor_id = :anchor_id")

var prevAnchor = control.MustCompile(
	"SELECT anchor_hash FROM audit_anchors WHERE anchor_seq < :anchor_seq " +
		"ORDER BY anchor_seq DESC LIMIT 1")

type anchorRow struct {
	windowStart, windowEnd               pgtype.Timestamptz
	chainCount                           int32
	merkleRoot, anchorHash, createdAtISO string
	prevAnchorHash                       pgtype.Text
	createdAt                            pgtype.Timestamptz
	anchorSeq                            int64
}

type leafRow struct {
	chainID, entryHash                       string
	seq                                      int64
	storedEntryHash, prev, payload, digest   *string
	actor, eventType, createdAtISO, lastHash *string
	createdAt                                *time.Time
	lastSeq                                  *int64
}

// VerifyAnchor 核对一个锚。五道检查全过才算 ok，否则 Reason 给出第一处问题。
//
//  1. 用叶子重算 merkle_root == 存储；
//  2. 用 (merkle_root, prev_anchor_hash, created_at_iso) 重算 anchor_hash == 存储；
//  3. chain_count == 叶子数；
//  4. 锚链串联：按 anchor_seq 的上一个锚的 anchor_hash == 本锚的 prev_anchor_hash（首锚的 prev 必须为空）
//     ——中间删掉一个锚会在这里暴露；
//  5. 每条叶子仍对得上库里的那条事件，且该事件自身未被改、链头未被改。
//
// 注意 1–2 只证明「锚行自洽」：有写库权限的人可以整行重算。锚的信任根必须是发布在数据库之外的 anchor_hash。
// 锚不存在返回 404 NotFound。
func VerifyAnchor(ctx context.Context, tx pgx.Tx, anchorID control.UUID) (*AnchorVerifyResult, error) {
	var a anchorRow
	var id control.UUID
	values, err := anchorByID.Args(map[string]any{"anchor_id": anchorID})
	if err != nil {
		return nil, err
	}
	err = tx.QueryRow(ctx, anchorByID.SQL, values...).Scan(&id, &a.windowStart, &a.windowEnd, &a.chainCount,
		&a.merkleRoot, &a.prevAnchorHash, &a.anchorHash, &a.createdAt, &a.createdAtISO, &a.anchorSeq)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.NotFound("audit anchor not found: " + anchorID.String())
	}
	if err != nil {
		return nil, err
	}
	aid := id.String()

	leaves, err := queryLeaves(ctx, tx, anchorID)
	if err != nil {
		return nil, err
	}
	hashes := make([]string, len(leaves))
	for i, leaf := range leaves {
		hashes[i] = leaf.entryHash
	}
	root := domain.MerkleRoot(hashes)
	switch {
	case root != a.merkleRoot:
		return &AnchorVerifyResult{AnchorID: aid, Reason: "merkle_root_mismatch: 叶子重算的根与存储值不符"}, nil
	case domain.AnchorHash(root, a.prevAnchorHash.String, a.createdAtISO) != a.anchorHash:
		return &AnchorVerifyResult{AnchorID: aid, Reason: "anchor_hash_mismatch: 按存储字段重算的锚哈希不符"}, nil
	case int64(a.chainCount) != int64(len(leaves)):
		return &AnchorVerifyResult{AnchorID: aid, Reason: fmt.Sprintf(
			"chain_count_mismatch: 记录 %d，叶子 %d", a.chainCount, len(leaves))}, nil
	}
	var expectedPrev pgtype.Text
	values, err = prevAnchor.Args(map[string]any{"anchor_seq": a.anchorSeq})
	if err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, prevAnchor.SQL, values...).Scan(&expectedPrev); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if a.prevAnchorHash != expectedPrev {
		return &AnchorVerifyResult{AnchorID: aid,
			Reason: "prev_anchor_link_mismatch: 上一个锚的 anchor_hash 与本锚的 prev 不符"}, nil
	}
	for i := range leaves {
		if fault := domain.LeafFault(leaves[i].leafEntry()); fault != "" {
			return &AnchorVerifyResult{AnchorID: aid, Reason: fault}, nil
		}
	}
	return &AnchorVerifyResult{AnchorID: aid, OK: true}, nil
}

func queryLeaves(ctx context.Context, tx pgx.Tx, anchorID control.UUID) ([]leafRow, error) {
	values, err := anchorLeaves.Args(map[string]any{"anchor_id": anchorID})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, anchorLeaves.SQL, values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var leaves []leafRow
	for rows.Next() {
		var r leafRow
		if err := rows.Scan(&r.chainID, &r.seq, &r.entryHash, &r.storedEntryHash, &r.prev, &r.payload, &r.digest,
			&r.actor, &r.eventType, &r.createdAt, &r.createdAtISO, &r.lastSeq, &r.lastHash); err != nil {
			return nil, err
		}
		leaves = append(leaves, r)
	}
	return leaves, rows.Err()
}

// leafEntry：叶子行 → 锚校验的输入。内嵌的 HashEntry 里 EntryHash 是叶子记的 entry_hash。
func (r *leafRow) leafEntry() *domain.LeafEntry {
	leaf := &domain.LeafEntry{
		ChainID: r.chainID, Seq: r.seq, EntryHash: r.entryHash,
		StoredEntryHash: r.storedEntryHash, LastSeq: r.lastSeq, LastEntryHash: r.lastHash,
	}
	if r.eventType != nil {
		leaf.Actor, leaf.EventType = *r.actor, *r.eventType
	}
	if r.digest != nil {
		leaf.PayloadDigest = *r.digest
	}
	if r.prev != nil {
		leaf.PrevHash = *r.prev
	}
	if r.createdAtISO != nil {
		leaf.CreatedAtISO = *r.createdAtISO
	}
	if r.payload != nil {
		leaf.Payload, _ = py.DecodeJSONOrdered([]byte(*r.payload))
	}
	if r.createdAt != nil {
		leaf.CreatedAt = *r.createdAt
	}
	return leaf
}

// ─────────────────────────────────────────────────────────────
// 读取：事件列表 / 锚列表（分页，供 API 的 items/total/limit/offset 信封）
// ─────────────────────────────────────────────────────────────

var (
	countAnchors = control.MustCompile("SELECT COUNT(*) FROM audit_anchors")
	listAnchors  = control.MustCompile(
		"SELECT anchor_id, window_start, window_end, chain_count, merkle_root, prev_anchor_hash, " +
			"anchor_hash, created_at, created_at_iso FROM audit_anchors ORDER BY anchor_seq DESC " +
			"LIMIT :limit OFFSET :offset")

	countEvents = control.MustCompile("SELECT COUNT(*) FROM audit_events WHERE chain_id = :chain_id")

	// listEvents：从最新一端往回翻页（seq 降序 + OFFSET），每页取回后在内存里翻转成升序：任务详情页
	// 要的是「最近 N 条、按时间顺序看」。直接 ORDER BY seq ASC LIMIT 会固定返回最早的 N 条。
	listEvents = control.MustCompile(
		"SELECT chain_id, seq, event_type, actor, payload, payload_digest, prev_hash, entry_hash, " +
			"created_at_iso FROM audit_events WHERE chain_id = :chain_id " +
			"ORDER BY seq DESC LIMIT :limit OFFSET :offset")
)

// 分页缺省值（API 层在请求没给 limit 时用）。
const (
	DefaultEventPageSize  = 200
	DefaultAnchorPageSize = 50
)

// page：分页读取的公共部分——先取总数，再按 offset 取一页。越界的 offset 返回空页（rows 为 nil）。
func page(ctx context.Context, tx pgx.Tx, count, list *control.Stmt, params map[string]any, limit, offset int64) (pgx.Rows, int64, error) {
	if limit < 0 {
		limit = 0
	}
	if offset < 0 {
		offset = 0
	}
	values, err := count.Args(params)
	if err != nil {
		return nil, 0, err
	}
	var total int64
	if err := tx.QueryRow(ctx, count.SQL, values...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit == 0 || offset >= total {
		return nil, total, nil
	}
	args := make(map[string]any, len(params)+2)
	for k, v := range params {
		args[k] = v
	}
	args["limit"], args["offset"] = limit, offset
	values, err = list.Args(args)
	if err != nil {
		return nil, 0, err
	}
	rows, err := tx.Query(ctx, list.SQL, values...)
	if err != nil {
		return nil, 0, err
	}
	return rows, total, nil
}

// ListAnchors：锚列表，按 anchor_seq 降序（最新在前）。
func ListAnchors(ctx context.Context, tx pgx.Tx, limit, offset int64) (*AnchorPage, error) {
	rows, total, err := page(ctx, tx, countAnchors, listAnchors, nil, limit, offset)
	if err != nil {
		return nil, err
	}
	if rows == nil {
		return &AnchorPage{Items: []AnchorResult{}, Total: total}, nil
	}
	defer rows.Close()
	items := []AnchorResult{}
	for rows.Next() {
		var a AnchorResult
		var id control.UUID
		var windowStart, windowEnd, createdAt pgtype.Timestamptz
		var prev pgtype.Text
		if err := rows.Scan(&id, &windowStart, &windowEnd, &a.ChainCount, &a.MerkleRoot, &prev,
			&a.AnchorHash, &createdAt, &a.CreatedAt); err != nil {
			return nil, err
		}
		a.AnchorID = id.String()
		a.WindowStart, a.WindowEnd = domain.ISOExactMicro(windowStart.Time), domain.ISOExactMicro(windowEnd.Time)
		if prev.Valid {
			a.PrevAnchorHash = &prev.String
		}
		items = append(items, a)
	}
	return &AnchorPage{Items: items, Total: total}, rows.Err()
}

// ListEvents：某条链的事件分页——offset=0 是最新的一页，页内按 seq 升序；offset 从最新一端往前数
// （offset=limit 即再往前一页）。Total 是该链的事件总数。链不存在返回空页（Total=0）。
func ListEvents(ctx context.Context, tx pgx.Tx, chainID string, limit, offset int64) (*EventPage, error) {
	rows, total, err := page(ctx, tx, countEvents, listEvents, map[string]any{"chain_id": chainID}, limit, offset)
	if err != nil {
		return nil, err
	}
	if rows == nil {
		return &EventPage{Items: []Event{}, Total: total}, nil
	}
	defer rows.Close()
	items := []Event{}
	for rows.Next() {
		var e Event
		var payload string
		if err := rows.Scan(&e.ChainID, &e.Seq, &e.EventType, &e.Actor, &payload, &e.PayloadDigest,
			&e.PrevHash, &e.EntryHash, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.Payload, _ = py.DecodeJSONOrdered([]byte(payload))
		items = append(items, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// 取回是 seq 降序，翻转成升序
	for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
		items[i], items[j] = items[j], items[i]
	}
	return &EventPage{Items: items, Total: total}, nil
}
