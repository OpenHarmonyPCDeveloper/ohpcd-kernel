package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"reflect"
	"sort"
	"strconv"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 审计的哈希原语与配对的纯校验——「进链的字节」全在这里定义。纯计算，无 IO。
//
// 三类摘要，输入必须逐字节确定：
//
//	payload_digest = sha256(canonical_json(payload))
//	entry_hash     = sha256(canonical_json([prev_hash, payload_digest, actor, event_type, seq, created_at_iso]))
//	anchor_hash    = sha256(merkle_root + prev_anchor_hash + created_at_iso)
//
// canonical_json = json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)。
//
// 为什么 entry_hash 用 JSON 数组做 framing 而不是把六个字段直接拼接：actor 是自由文本，直接拼接时 actor 里
// 出现分隔符就能让 (actor, event_type) 两字段互相「挪位」而摘要不变。JSON 数组给每个字段明确边界，没有这种歧义。
// anchor_hash 的三个字段都是定长格式（64 位十六进制 / 定长 ISO），直接拼接无歧义。
//
// created_at 用应用侧 UTC ISO8601（微秒、Z 结尾）。同一个字符串既进哈希，也原样存进 created_at_iso 列；
// 校验时读回该列重算——这是「写入时的 hash == 校验时重算的 hash」的全部依据。

const GenesisDomain = "ohpcd-control/audit/genesis/v1"

// GenesisHash：固定的哨兵，三处共用——链首事件的 prev_hash、首锚的 prev_anchor_hash、
// 新建 audit_chains 行的 last_entry_hash。有意不用 sha256(b"")（那是 Merkle 空树的根，
// 两个语义不同的值不该长得一样）。
var GenesisHash = SHA256Hex([]byte(GenesisDomain))

// EmptyRoot：空叶子集合的 Merkle 根——一个与任何真实哈希都无关的固定值，测试与排障时用它对照。
var EmptyRoot = SHA256Hex(nil)

// SHA256Hex：SHA-256 十六进制（字符串按 UTF-8 编码）。
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ─────────────────────────────────────────────────────────────
// Merkle 树
// ─────────────────────────────────────────────────────────────

// MerkleRoot：把一组叶子哈希归并成 Merkle 根。不修改入参；同一组叶子必然得到同一个根。
//
// 叶子是 64 位十六进制的 SHA-256 字符串，先按字符串升序排序——根只取决于叶子集合；
// 两两配对，父节点 = sha256(a + b)（两个子节点的十六进制字符串按 UTF-8 直接拼接）；
// 某一层是奇数个时，末位与自身配对；空列表返回 EmptyRoot；单个叶子就是根（不再哈希）。
//
// 已知边界：叶子与内部节点都是 64 位十六进制，没有做域分隔。审计这边不受影响：
// 验证锚时每个叶子都必须对应库里真实存在的事件，且 chain_count 另行核对。
func MerkleRoot(leaves []string) string {
	if len(leaves) == 0 {
		return EmptyRoot
	}
	level := append([]string(nil), leaves...)
	sort.Strings(level)
	for len(level) > 1 {
		parents := make([]string, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			right := left // 奇数个：末位与自身配对
			if i+1 < len(level) {
				right = level[i+1]
			}
			parents = append(parents, SHA256Hex([]byte(left+right)))
		}
		level = parents
	}
	return level[0]
}

// ─────────────────────────────────────────────────────────────
// 规范 JSON 与三类摘要
// ─────────────────────────────────────────────────────────────

// NotSerializableError：值编不成 JSON 的错（"Object of type X is not JSON serializable"）。
// 这里的值都是服务层自己拼的，正常到不了这里；留下这一种错是为了让调用方把它转成业务错误。
type NotSerializableError struct{ Type string }

func (e *NotSerializableError) Error() string {
	return "Object of type " + e.Type + " is not JSON serializable"
}

// CanonicalJSON：规范 JSON——键排序（每一层都排）、紧凑分隔符、非 ASCII 原样输出。
//
// 不做任何容错：不可序列化的对象原样返回错误，由调用方转成业务错误。canonical 的定义只此一处，
// 写入与校验都必须经过它。
//
// 值模型与 internal/py 一致：*py.OD（保序对象，排序后键序无关）/ map[string]any / []any / string / bool / nil /
// json.Number（库内读回的 JSONB）/ int64（服务层拼的整数）/ float64（Python 的 float 写法）。
func CanonicalJSON(v any) (string, error) {
	var b bytes.Buffer
	if err := writeCanonical(&b, v); err != nil {
		return "", err
	}
	return b.String(), nil
}

func writeCanonical(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case string:
		py.Quote(b, x)
	case json.Number:
		// 解析时留着原文的数字：整数原样，浮点按 Python 的 repr(float)
		return py.CompactJSON.Encode(b, reflect.ValueOf(x))
	case int:
		b.WriteString(strconv.FormatInt(int64(x), 10))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case float64:
		// json.dumps 缺省 allow_nan=True：非有限数照写（审计的敏感键扫描在那之前就把它们拒了）
		switch {
		case math.IsNaN(x):
			b.WriteString("NaN")
		case math.IsInf(x, 1):
			b.WriteString("Infinity")
		case math.IsInf(x, -1):
			b.WriteString("-Infinity")
		default:
			b.WriteString(py.FloatRepr(x))
		}
	case []any:
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, item); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case []string:
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			py.Quote(b, item)
		}
		b.WriteByte(']')
	case *py.OD:
		if x == nil {
			b.WriteString("null")
			return nil
		}
		return writeCanonicalObject(b, x.Keys, func(k string) any { return x.Vals[k] })
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		return writeCanonicalObject(b, keys, func(k string) any { return x[k] })
	default:
		return &NotSerializableError{Type: reflect.TypeOf(v).String()}
	}
	return nil
}

// writeCanonicalObject：对象的键按码点升序（Go 的字符串比较是逐字节的，对合法 UTF-8 与 Python 的码点序一致）。
func writeCanonicalObject(b *bytes.Buffer, keys []string, val func(string) any) error {
	sort.Strings(keys)
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		py.Quote(b, k)
		b.WriteByte(':')
		if err := writeCanonical(b, val(k)); err != nil {
			return err
		}
	}
	b.WriteByte('}')
	return nil
}

// DigestOfCanonical：对规范 JSON 文本求摘要。写入路径用它：入库的文本与被哈希的文本是同一串。
func DigestOfCanonical(canonical string) string { return SHA256Hex([]byte(canonical)) }

// PayloadDigest：payload 的摘要。入参必须是可被 CanonicalJSON 序列化的 JSON 对象。
func PayloadDigest(payload any) (string, error) {
	canonical, err := CanonicalJSON(payload)
	if err != nil {
		return "", err
	}
	return DigestOfCanonical(canonical), nil
}

// EntryHash：一条事件的哈希——覆盖前一条的哈希与本条全部内容（payload 以摘要进入）。六个字段都是
// 字符串或整数，规范 JSON 不会失败。
func EntryHash(prevHash, payloadDigest, actor, eventType string, seq int64, createdAtISO string) string {
	var b bytes.Buffer
	_ = writeCanonical(&b, []any{prevHash, payloadDigest, actor, eventType, seq, createdAtISO})
	return DigestOfCanonical(b.String())
}

// AnchorHash：一个锚的哈希 = merkle_root || prev_anchor_hash || created_at_iso。
// 首锚没有前驱（prevAnchorHash 为空），拼接时用 GenesisHash 占位——锚链上每个位置的 prev 都是定长 64 位十六进制。
func AnchorHash(merkleRoot, prevAnchorHash, createdAtISO string) string {
	if prevAnchorHash == "" {
		prevAnchorHash = GenesisHash
	}
	return SHA256Hex([]byte(merkleRoot + prevAnchorHash + createdAtISO))
}

// ─────────────────────────────────────────────────────────────
// 时间 → ISO8601（UTC，Z 结尾）
// ─────────────────────────────────────────────────────────────

// ISOExactMicro：time → '2026-12-01T10:20:30.123456Z'（Python 的 isoformat(timespec="microseconds")）。
// 审计链用：同一个字符串既进哈希，也原样存进 created_at_iso 列。时区不明的时间不能进链；
// Go 的 time.Time 总有时区，这里统一转到 UTC。
func ISOExactMicro(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000") + "Z"
}

// ISOAuto：Python 的 isoformat() 缺省写法——微秒为 0 时不带小数位，否则 6 位。API 层的 iso(dt) 用它。
func ISOAuto(t time.Time) string {
	t = t.UTC()
	if t.Nanosecond() == 0 {
		return t.Format("2006-01-02T15:04:05") + "Z"
	}
	return t.Format("2006-01-02T15:04:05.000000") + "Z"
}

// ─────────────────────────────────────────────────────────────
// 纯校验：输入是库内读回的一行，输出是「第一个发现的问题」或空串
// ─────────────────────────────────────────────────────────────

// HashEntry：校验时用到的事件列（库内读回的一行）。Payload 是 JSONB 列解码后的值；
// CreatedAt 是 TIMESTAMPTZ 列（只为时间范围查询而存，校验时核对它与 CreatedAtISO 一致）。
type HashEntry struct {
	Seq           int64
	PayloadDigest string
	Payload       any
	PrevHash      string
	Actor         string
	EventType     string
	EntryHash     string
	CreatedAtISO  string
	CreatedAt     time.Time
}

// ContentFault：只看这一条自身——payload 与摘要、六字段与 entry_hash、两列时间是否一致。
// 不检查它和前后条的衔接（那是 EntryFault 的事），所以既能用于整链校验，也能单独用于锚的叶子校验。
// 返回第一个发现的问题；空串表示没问题。
func ContentFault(entry *HashEntry) string {
	seq := strconv.FormatInt(entry.Seq, 10)
	digest := entry.PayloadDigest
	actual, err := PayloadDigest(entry.Payload)
	if err != nil || actual != digest {
		return "payload_digest_mismatch: seq " + seq + " 的 payload 与其摘要不符（内容被改）"
	}
	recomputed := EntryHash(entry.PrevHash, digest, entry.Actor, entry.EventType, entry.Seq, entry.CreatedAtISO)
	if recomputed != entry.EntryHash {
		return "entry_hash_mismatch: seq " + seq + " 按库内字段重算的 entry_hash 与存储值不符"
	}
	if ISOExactMicro(entry.CreatedAt) != entry.CreatedAtISO {
		return "created_at_mismatch: seq " + seq + " 的 created_at 与 created_at_iso 不一致"
	}
	return ""
}

// EntryFault：整链校验里核对一条——先看 seq 与前一条的衔接，再看内容。
// prevEntryHash 为 nil 表示这应当是链首（prev_hash 必须是 GenesisHash）。
func EntryFault(entry *HashEntry, expectedSeq int64, prevEntryHash *string) string {
	seq := strconv.FormatInt(entry.Seq, 10)
	if entry.Seq != expectedSeq {
		return "seq_gap: expected " + strconv.FormatInt(expectedSeq, 10) + ", got " + seq
	}
	prevHash := entry.PrevHash
	if prevEntryHash == nil {
		if prevHash != GenesisHash {
			return "bad_genesis: seq " + seq + " 是链首但 prev_hash 不是 GENESIS_HASH"
		}
	} else if prevHash != *prevEntryHash {
		return "prev_hash_mismatch: seq " + seq + " 的 prev_hash 与上一条的 entry_hash 不衔接"
	}
	return ContentFault(entry)
}

// LeafEntry：锚校验里核对一条叶子（打锚时的链尾快照）相对当前库内状态。
//
// 叶子要同时满足三件事：
//
//	a) 该链、该 seq 的事件仍在库里且 entry_hash 未变——链没被截断或整条重写；
//	b) 这个事件按库内字段重算仍自洽——内容没被改（只改 payload 的 JSONB 也算）；
//	c) 该链自打锚后若没有增长，链头必须仍等于叶子——链头没被改。
//
// 链在打锚后继续增长是正常的：叶子落在历史中间，照样通过。
//
// 内嵌的 HashEntry 里 EntryHash 是叶子记的 entry_hash（audit_anchor_leaves）；StoredEntryHash 是事件
// 当前的 entry_hash，LastSeq / LastEntryHash 是链头——三者联表得到，nil 表示「不在库里」。
type LeafEntry struct {
	HashEntry
	ChainID         string
	StoredEntryHash *string // 事件当前的 entry_hash；nil = 事件已不在历史中
	LastSeq         *int64  // 链头 seq；nil = 链已不存在
	LastEntryHash   *string // 链头 entry_hash
}

func LeafFault(leaf *LeafEntry) string {
	chainID, seq := leaf.ChainID, leaf.Seq
	seqStr := strconv.FormatInt(seq, 10)
	where := "chain=" + chainID + " seq=" + seqStr
	// 先说链、再说事件：整条链被删时两个都缺，报「链没了」比「叶子没了」更准确
	if leaf.LastSeq == nil {
		return "chain_missing: chain=" + chainID + " 已不存在"
	}
	if leaf.StoredEntryHash == nil {
		return "leaf_missing: " + where + " 的事件不在历史中（链被截断或整条重写）"
	}
	if *leaf.StoredEntryHash != leaf.EntryHash {
		return "leaf_hash_mismatch: " + where + " 的 entry_hash 已变为另一个值"
	}
	if fault := ContentFault(&leaf.HashEntry); fault != "" {
		return "leaf_entry_tampered: " + where + " -> " + fault
	}
	lastSeq := *leaf.LastSeq
	if lastSeq < seq {
		return "chain_truncated: chain=" + chainID + " 链头 seq=" + strconv.FormatInt(lastSeq, 10) +
			" 落后于叶子 seq=" + seqStr
	}
	if lastSeq == seq && (leaf.LastEntryHash == nil || *leaf.LastEntryHash != leaf.EntryHash) {
		return "chain_head_mismatch: chain=" + chainID + " 链头 entry_hash 与叶子不符"
	}
	return ""
}
