package domain

import (
	"math"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 哈希原语与配对的纯校验——「进链的字节」的唯一定义处。
//
// 两层互证：期望值一半取自 Python（hashlib + json.dumps 的金样），一半由测试里独立拼 sha256 得到；
// 再用它们构造合法行，逐种篡改看校验是否报出正确的原因码。

const (
	iso   = "2026-12-01T10:20:30.123456Z"
	rootA = "1111111111111111111111111111111111111111111111111111111111111111"
	rootB = "2222222222222222222222222222222222222222222222222222222222222222"
)

var at = time.Date(2026, 12, 1, 10, 20, 30, 123456000, time.UTC)

var isoRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$`)

// ─────────────────────────────────────────────────────────────
// 规范 JSON
// ─────────────────────────────────────────────────────────────

func mustCanonical(t *testing.T, v any) string {
	t.Helper()
	s, err := CanonicalJSON(v)
	if err != nil {
		t.Fatalf("CanonicalJSON(%v): %v", v, err)
	}
	return s
}

func TestCanonicalJSONKeysSortedAndCompact(t *testing.T) {
	v := py.NewOD("b", 1, "a", []any{1, 2}, "c", py.NewOD("z", 1, "y", 2))
	if got := mustCanonical(t, v); got != `{"a":[1,2],"b":1,"c":{"y":2,"z":1}}` {
		t.Fatalf("got %s", got)
	}
}

func TestCanonicalJSONInsertionOrderDoesNotMatter(t *testing.T) {
	a := py.NewOD("a", 1, "b", 2, "c", py.NewOD("x", 1, "y", 2))
	b := py.NewOD("c", py.NewOD("y", 2, "x", 1), "b", 2, "a", 1)
	if mustCanonical(t, a) != mustCanonical(t, b) {
		t.Fatal("insertion order changed the canonical form")
	}
}

func TestCanonicalJSONNonASCIIIsNotEscaped(t *testing.T) {
	// ensure_ascii=False：中文、emoji 原样输出，不被转成 \uXXXX
	if got := mustCanonical(t, py.NewOD("k", "中文😀é")); got != `{"k":"中文😀é"}` {
		t.Fatalf("got %s", got)
	}
}

func TestCanonicalJSONControlCharsAreEscapedLikeJsonDumps(t *testing.T) {
	if got := mustCanonical(t, py.NewOD("k", "a\"b\\c\n\t")); got != `{"k":"a\"b\\c\n\t"}` {
		t.Fatalf("got %s", got)
	}
}

func TestCanonicalJSONMixedValue(t *testing.T) {
	// json.dumps({"x":[1,1.5,True,None,"s"],"y":{"z":-3}}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
	v := py.NewOD("x", []any{1, 1.5, true, nil, "s"}, "y", py.NewOD("z", -3))
	if got := mustCanonical(t, v); got != `{"x":[1,1.5,true,null,"s"],"y":{"z":-3}}` {
		t.Fatalf("got %s", got)
	}
}

func TestCanonicalJSONFloatReprMatchesPython(t *testing.T) {
	// Python repr(float)：1e-7 → 1e-07；1e15 定点、1e16 起指数；5e-324 是最小次正规数；0.30000000000000004 原样
	fl := py.NewOD("a", 1e-7, "b", 1e-4, "c", 1e15, "d", 1e16, "e", 9999999999999998.0,
		"f", 0.30000000000000004, "g", 5e-324, "h", 1.0, "i", -0.1)
	want := `{"a":1e-07,"b":0.0001,"c":1000000000000000.0,"d":1e+16,"e":9999999999999998.0,` +
		`"f":0.30000000000000004,"g":5e-324,"h":1.0,"i":-0.1}`
	if got := mustCanonical(t, fl); got != want {
		t.Fatalf("got %s", got)
	}
	// -0.0 的 repr 仍是 -0.0（JSONB 读回会变成 0.0，所以审计在入链前拒掉它——那是 audit 包的事）
	if got := mustCanonical(t, py.NewOD("v", math.Copysign(0, -1))); got != `{"v":-0.0}` {
		t.Fatalf("got %s", got)
	}
}

func TestCanonicalJSONNonFiniteMatchesPythonAllowNan(t *testing.T) {
	// json.dumps 缺省 allow_nan=True：照写 NaN / Infinity / -Infinity
	inf := math.Inf(1)
	if got := mustCanonical(t, py.NewOD("a", math.NaN(), "b", inf, "c", -inf)); got != `{"a":NaN,"b":Infinity,"c":-Infinity}` {
		t.Fatalf("got %s", got)
	}
}

func TestCanonicalJSONMapAndDecodedNumbers(t *testing.T) {
	// 库内读回的 JSONB 文本 → 解码（数字留原文）→ 再规范化，必须与 Python json.loads + json.dumps 一致
	v, err := py.DecodeJSON([]byte(`{"v":0.0000001,"w":1.0,"n":10,"m":-0,"big":123456789012345678901234567890}`))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"big":123456789012345678901234567890,"m":0,"n":10,"v":1e-07,"w":1.0}`
	if got := mustCanonical(t, v); got != want {
		t.Fatalf("got %s", got)
	}
	if got := mustCanonical(t, map[string]any{"b": nil, "a": []any{true}}); got != `{"a":[true],"b":null}` {
		t.Fatalf("got %s", got)
	}
	if got := mustCanonical(t, []string{"b", "a"}); got != `["b","a"]` {
		t.Fatalf("got %s", got)
	}
}

func TestCanonicalJSONRejectsUnsupportedValue(t *testing.T) {
	type unsupported struct{ A int }
	// Python 的 TypeError("Object of type Decimal is not JSON serializable")——这里换成任意 Go 结构体
	_, err := CanonicalJSON(unsupported{})
	if err == nil {
		t.Fatal("expected error for unsupported type")
	}
	if _, ok := err.(*NotSerializableError); !ok || !strings.Contains(err.Error(), " is not JSON serializable") {
		t.Fatalf("err = %v (%T)", err, err)
	}
	if _, err := CanonicalJSON(py.NewOD("a", []any{unsupported{}})); err == nil {
		t.Fatal("expected error inside nested value")
	}
}

// ─────────────────────────────────────────────────────────────
// 三类摘要
// ─────────────────────────────────────────────────────────────

func mustDigest(t *testing.T, v any) string {
	t.Helper()
	d, err := PayloadDigest(v)
	if err != nil {
		t.Fatalf("PayloadDigest(%v): %v", v, err)
	}
	return d
}

func TestPayloadDigestIsSha256OfCanonicalJSON(t *testing.T) {
	// Python: payload_digest({"b": 1, "a": "中文"}) == hashlib.sha256('{"a":"中文","b":1}'.encode()).hexdigest()
	if got := mustDigest(t, py.NewOD("b", 1, "a", "中文")); got != "78d145429acf033939ca3676748013583b73c65617891b3f6f0cd3cb64fc2dfd" {
		t.Fatalf("digest = %s", got)
	}
}

func TestPayloadDigestKeyOrderIndependent(t *testing.T) {
	if mustDigest(t, py.NewOD("a", 1, "b", 2)) != mustDigest(t, py.NewOD("b", 2, "a", 1)) {
		t.Fatal("key order changed the digest")
	}
}

func TestPayloadDigestContentChangesDigest(t *testing.T) {
	if mustDigest(t, py.NewOD("a", 1)) == mustDigest(t, py.NewOD("a", 2)) {
		t.Fatal("content change must change the digest")
	}
}

func TestDigestOfCanonicalText(t *testing.T) {
	text := mustCanonical(t, py.NewOD("a", 1))
	if DigestOfCanonical(text) != mustDigest(t, py.NewOD("a", 1)) {
		t.Fatal("DigestOfCanonical != PayloadDigest")
	}
	if DigestOfCanonical(text) != SHA256Hex([]byte(`{"a":1}`)) {
		t.Fatal("DigestOfCanonical != sha256 of the text")
	}
}

func TestEntryHashMatchesReference(t *testing.T) {
	digest := mustDigest(t, py.NewOD("b", 1, "a", "中文")) // 金样脚本用的是这个 payload 的摘要
	// 参考写法：直接拼 JSON 数组文本再 sha256（Python: hashlib.sha256(json.dumps([...], separators=(",", ":")).encode())）
	preimage := `["` + GenesisHash + `","` + digest + `","alice","task.created",1,"` + iso + `"]`
	if got := EntryHash(GenesisHash, digest, "alice", "task.created", 1, iso); got != SHA256Hex([]byte(preimage)) {
		t.Fatalf("entry_hash = %s", got)
	}
	// 金样（Python entry_hash(GENESIS_HASH, digest, "alice", "task.created", 1, ISO)）
	if got := EntryHash(GenesisHash, digest, "alice", "task.created", 1, iso); got != "f8c029374dd7b70aee7b852f98e2c2e1f9c30c9ff2a0e33eef8817f072a2497a" {
		t.Fatalf("entry_hash = %s", got)
	}
}

func TestEntryHashEveryFieldIsCovered(t *testing.T) {
	base := func() string {
		return EntryHash(GenesisHash, strings.Repeat("a", 64), "alice", "task.created", 1, iso)
	}
	cases := map[string]string{
		"prev_hash":      EntryHash(strings.Repeat("f", 64), strings.Repeat("a", 64), "alice", "task.created", 1, iso),
		"payload_digest": EntryHash(GenesisHash, strings.Repeat("e", 64), "alice", "task.created", 1, iso),
		"actor":          EntryHash(GenesisHash, strings.Repeat("a", 64), "bob", "task.created", 1, iso),
		"event_type":     EntryHash(GenesisHash, strings.Repeat("a", 64), "alice", "task.failed", 1, iso),
		"seq":            EntryHash(GenesisHash, strings.Repeat("a", 64), "alice", "task.created", 2, iso),
		"created_at_iso": EntryHash(GenesisHash, strings.Repeat("a", 64), "alice", "task.created", 1, "2026-12-01T10:20:30.123457Z"),
	}
	b := base()
	for field, got := range cases {
		if got == b {
			t.Errorf("changing %s did not change entry_hash", field)
		}
	}
}

func TestEntryHashActorAndEventTypeCannotShiftIntoEachOther(t *testing.T) {
	// JSON 数组 framing：actor 含分隔符也挪不进 event_type 的位置。
	a := EntryHash("p", "d", "alice\ntask.created", "x", 1, iso)
	b := EntryHash("p", "d", "alice", "task.created\nx", 1, iso)
	if a == b {
		t.Fatal("actor/event_type boundary is ambiguous")
	}
}

func TestEntryHashPreimageIsNotNaiveConcatenation(t *testing.T) {
	naive := SHA256Hex([]byte("pdalicetask.created1" + iso))
	if EntryHash("p", "d", "alice", "task.created", 1, iso) == naive {
		t.Fatal("preimage must be a JSON array, not a concatenation")
	}
}

func TestEntryHashSeqIsBoundAsNumber(t *testing.T) {
	// seq 进哈希时是数字 1，不是字符串 "1"（Python 的类型签名保证了这一点；Go 里由参数类型保证，
	// 这里钉住规范 JSON 对数字与字符串的写法确实不同）
	c1, _ := CanonicalJSON([]any{"p", "d", "a", "t", int64(1), iso})
	c2, _ := CanonicalJSON([]any{"p", "d", "a", "t", "1", iso})
	if c1 == c2 {
		t.Fatal("1 and \"1\" serialize the same")
	}
}

func TestAnchorHashLiteralConcatenation(t *testing.T) {
	if got := AnchorHash(rootA, rootB, iso); got != SHA256Hex([]byte(rootA+rootB+iso)) {
		t.Fatalf("anchor_hash = %s", got)
	}
	// 金样（Python anchor_hash(ROOT_A, ROOT_B, ISO)）
	if got := AnchorHash(rootA, rootB, iso); got != "4eab37bd05c3af836b72fbb87a4d79b7f5edd7b243bb727c093bf3cb48d96176" {
		t.Fatalf("anchor_hash = %s", got)
	}
}

func TestAnchorHashFirstAnchorUsesGenesisAsPrev(t *testing.T) {
	if AnchorHash(rootA, "", iso) != AnchorHash(rootA, GenesisHash, iso) {
		t.Fatal("empty prev must be replaced by GENESIS_HASH")
	}
	if got := AnchorHash(rootA, "", iso); got != "2a80ca45bbcb377ae50d8ae968f62928d88b929737acbbd0d05ee5edb40e0b19" {
		t.Fatalf("anchor_hash = %s", got)
	}
	// 空树的根也是一个有定义的值
	if AnchorHash(EmptyRoot, "", iso) != SHA256Hex([]byte(EmptyRoot+GenesisHash+iso)) {
		t.Fatal("anchor_hash(EMPTY_ROOT) mismatch")
	}
}

func TestAnchorHashFieldsAreCovered(t *testing.T) {
	base := AnchorHash(rootA, "", iso)
	if AnchorHash(rootB, "", iso) == base {
		t.Fatal("merkle_root not covered")
	}
	if AnchorHash(rootA, "", iso[:len(iso)-1]+"1") == base {
		t.Fatal("created_at_iso not covered")
	}
}

// ─────────────────────────────────────────────────────────────
// 时间 → ISO8601
// ─────────────────────────────────────────────────────────────

func TestISOExactMicroFormat(t *testing.T) {
	if got := ISOExactMicro(at); got != iso {
		t.Fatalf("iso_utc = %s", got)
	}
	if !isoRE.MatchString(ISOExactMicro(at)) {
		t.Fatalf("iso_utc out of shape: %s", ISOExactMicro(at))
	}
}

func TestISOExactMicroZeroPadded(t *testing.T) {
	dt := time.Date(2026, 1, 2, 3, 4, 5, 7000, time.UTC)
	if got := ISOExactMicro(dt); got != "2026-01-02T03:04:05.000007Z" {
		t.Fatalf("got %s", got)
	}
}

func TestISOExactMicroConvertsOtherOffsetsToUTC(t *testing.T) {
	plus8 := time.FixedZone("+08", 8*3600)
	minus5 := time.FixedZone("-05", -5*3600)
	if got := ISOExactMicro(at.In(plus8)); got != iso {
		t.Fatalf("+08 → %s", got)
	}
	if got := ISOExactMicro(at.In(minus5)); got != iso {
		t.Fatalf("-05 → %s", got)
	}
	// 跨午夜：2026-12-01 20:00:00-05:00 就是次日的 01:00:00Z
	dt := time.Date(2026, 12, 1, 20, 0, 0, 0, minus5)
	if got := ISOExactMicro(dt); got != "2026-12-02T01:00:00.000000Z" {
		t.Fatalf("got %s", got)
	}
}

func TestISOExactMicroRoundTrips(t *testing.T) {
	back, err := time.Parse(time.RFC3339Nano, ISOExactMicro(at))
	if err != nil {
		t.Fatal(err)
	}
	if !back.Equal(at) {
		t.Fatalf("round trip = %v", back)
	}
}

func TestISOAuto(t *testing.T) {
	// Python isoformat() 缺省：微秒为 0 不带小数位
	whole := time.Date(2026, 12, 1, 10, 20, 30, 0, time.UTC)
	if got := ISOAuto(whole); got != "2026-12-01T10:20:30Z" {
		t.Fatalf("got %s", got)
	}
	if got := ISOAuto(at); got != iso {
		t.Fatalf("got %s", got)
	}
	// 亚微秒部分截掉（库里只存到微秒）
	if got := ISOAuto(at.Add(900 * time.Nanosecond)); got != iso {
		t.Fatalf("got %s", got)
	}
}

// ─────────────────────────────────────────────────────────────
// 纯校验：单条事件、整链、锚的叶子
// ─────────────────────────────────────────────────────────────

// makeEntry：一条自洽的事件行（库内读回的形态）。mutate 先改字段，然后按改后的字段补摘要与哈希——
// 已经填了的不动，用来构造「只改了一处」的行。
func makeEntry(t *testing.T, mutate ...func(*HashEntry)) *HashEntry {
	e := &HashEntry{
		Seq:          1,
		EventType:    "task.created",
		Actor:        "alice",
		Payload:      py.NewOD("task_id", "t-1", "note", "中文 😀"),
		PrevHash:     GenesisHash,
		CreatedAt:    at,
		CreatedAtISO: iso,
	}
	for _, m := range mutate {
		m(e)
	}
	if e.PayloadDigest == "" {
		e.PayloadDigest = mustDigest(t, e.Payload)
	}
	if e.EntryHash == "" {
		e.EntryHash = EntryHash(e.PrevHash, e.PayloadDigest, e.Actor, e.EventType, e.Seq, e.CreatedAtISO)
	}
	return e
}

// makeLeaf：一条叶子（链尾快照）+ 联表得到的事件列 + 链头列。链头缺省等于叶子（链没变）。
func makeLeaf(t *testing.T, e *HashEntry, mutate ...func(*LeafEntry)) *LeafEntry {
	stored, lastSeq, lastHash := e.EntryHash, e.Seq, e.EntryHash
	leaf := &LeafEntry{HashEntry: *e, ChainID: "chain-1", StoredEntryHash: &stored, LastSeq: &lastSeq, LastEntryHash: &lastHash}
	for _, m := range mutate {
		m(leaf)
	}
	return leaf
}

func TestContentFaultValidEntryHasNoFault(t *testing.T) {
	// 金样：Python payload_digest({"task_id": "t-1", "note": "中文 😀"}) / entry_hash(...)
	e := makeEntry(t)
	if e.PayloadDigest != "88f31004f2d13a270f5ad688a2ad2a3a4c2757ee2f98dda572e0a567787b6a0e" {
		t.Fatalf("payload digest = %s", e.PayloadDigest)
	}
	if e.EntryHash != "464ea581678a7c38c827f0b9e4c0a395af97baef87c07f781a62d4272f7d32bd" {
		t.Fatalf("entry hash = %s", e.EntryHash)
	}
	if got := ContentFault(e); got != "" {
		t.Fatalf("fault = %q", got)
	}
}

func TestContentFaultDetectsEdits(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*HashEntry)
		want   string
	}{
		// payload 被改而摘要没动
		{"payload_edited_without_touching_digest", func(e *HashEntry) { e.Payload = py.NewOD("task_id", "t-1", "note", "被改过") },
			"payload_digest_mismatch: seq 1 的 payload 与其摘要不符（内容被改）"},
		{"digest_edited_without_touching_entry_hash", func(e *HashEntry) { e.PayloadDigest = strings.Repeat("0", 64) },
			"payload_digest_mismatch: seq 1 的 payload 与其摘要不符（内容被改）"},
		{"actor_edited", func(e *HashEntry) { e.Actor = "mallory" },
			"entry_hash_mismatch: seq 1 按库内字段重算的 entry_hash 与存储值不符"},
		{"entry_hash_replaced", func(e *HashEntry) { e.EntryHash = strings.Repeat("f", 64) },
			"entry_hash_mismatch: seq 1 按库内字段重算的 entry_hash 与存储值不符"},
		// 两列时间必须一致：只改 TIMESTAMPTZ 那列同样被检出
		{"timestamptz_column_edited_alone", func(e *HashEntry) { e.CreatedAt = e.CreatedAt.Add(time.Second) },
			"created_at_mismatch: seq 1 的 created_at 与 created_at_iso 不一致"},
		{"iso_text_edited_alone", func(e *HashEntry) { e.CreatedAtISO = strings.Replace(iso, "123456", "654321", 1) },
			"entry_hash_mismatch: seq 1 按库内字段重算的 entry_hash 与存储值不符"},
	}
	for _, c := range cases {
		e := makeEntry(t)
		c.mutate(e) // 构造好之后再改——摘要与哈希保持原样
		if got := ContentFault(e); got != c.want {
			t.Errorf("%s: fault = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestEntryFaultValidChainStart(t *testing.T) {
	if got := EntryFault(makeEntry(t), 1, nil); got != "" {
		t.Fatalf("fault = %q", got)
	}
}

func TestEntryFaultValidSecondEntry(t *testing.T) {
	first := makeEntry(t)
	second := makeEntry(t, func(e *HashEntry) { e.Seq = 2; e.PrevHash = first.EntryHash })
	prev := first.EntryHash
	if got := EntryFault(second, 2, &prev); got != "" {
		t.Fatalf("fault = %q", got)
	}
}

func TestEntryFaultSeqGapReportedFirst(t *testing.T) {
	// 同时有内容问题，但先报 seq
	row := makeEntry(t, func(e *HashEntry) { e.Seq = 3 }, func(e *HashEntry) { e.Actor = "mallory" })
	if got := EntryFault(row, 2, nil); !strings.HasPrefix(got, "seq_gap: expected 2, got 3") {
		t.Fatalf("fault = %q", got)
	}
	// 删掉 seq 2 后，seq 3 那条自己完好，但排在第 2 个位置上——报 seq_gap
	row = makeEntry(t, func(e *HashEntry) { e.Seq = 3 })
	prev := strings.Repeat("a", 64)
	if got := EntryFault(row, 2, &prev); !strings.HasPrefix(got, "seq_gap") {
		t.Fatalf("fault = %q", got)
	}
}

func TestEntryFaultBadGenesis(t *testing.T) {
	row := makeEntry(t, func(e *HashEntry) { e.PrevHash = strings.Repeat("0", 64) })
	if got := EntryFault(row, 1, nil); !strings.HasPrefix(got, "bad_genesis: seq 1 是链首但 prev_hash 不是 GENESIS_HASH") {
		t.Fatalf("fault = %q", got)
	}
}

func TestEntryFaultPrevHashDoesNotLink(t *testing.T) {
	row := makeEntry(t, func(e *HashEntry) { e.Seq = 2; e.PrevHash = strings.Repeat("0", 64) })
	prev := strings.Repeat("a", 64)
	if got := EntryFault(row, 2, &prev); !strings.HasPrefix(got, "prev_hash_mismatch") {
		t.Fatalf("fault = %q", got)
	}
}

func TestLeafFaultUnchangedChain(t *testing.T) {
	if got := LeafFault(makeLeaf(t, makeEntry(t))); got != "" {
		t.Fatalf("fault = %q", got)
	}
}

func TestLeafFaultChainGrewAfterAnchor(t *testing.T) {
	// 打锚后链继续增长：叶子落在历史中间，仍然有效
	lastSeq, lastHash := int64(9), strings.Repeat("b", 64)
	if got := LeafFault(makeLeaf(t, makeEntry(t), func(l *LeafEntry) { l.LastSeq, l.LastEntryHash = &lastSeq, &lastHash })); got != "" {
		t.Fatalf("fault = %q", got)
	}
}

func TestLeafFaultEventMissing(t *testing.T) {
	leaf := makeLeaf(t, makeEntry(t), func(l *LeafEntry) { l.StoredEntryHash = nil })
	if got := LeafFault(leaf); !strings.HasPrefix(got, "leaf_missing: chain=chain-1 seq=1 的事件不在历史中") {
		t.Fatalf("fault = %q", got)
	}
}

func TestLeafFaultEntryHashReplaced(t *testing.T) {
	stored := strings.Repeat("f", 64)
	leaf := makeLeaf(t, makeEntry(t), func(l *LeafEntry) { l.StoredEntryHash = &stored })
	if got := LeafFault(leaf); !strings.HasPrefix(got, "leaf_hash_mismatch: chain=chain-1 seq=1 的 entry_hash 已变为另一个值") {
		t.Fatalf("fault = %q", got)
	}
}

func TestLeafFaultPayloadEditedInPlace(t *testing.T) {
	// 只改 JSONB、不动 entry_hash——叶子仍能对上 hash，但内容重算不上
	leaf := makeLeaf(t, makeEntry(t))
	leaf.Payload = py.NewOD("task_id", "t-1", "note", "被改过")
	if got := LeafFault(leaf); !strings.HasPrefix(got, "leaf_entry_tampered: chain=chain-1 seq=1 -> payload_digest_mismatch") {
		t.Fatalf("fault = %q", got)
	}
}

func TestLeafFaultActorEditedInPlace(t *testing.T) {
	leaf := makeLeaf(t, makeEntry(t))
	leaf.Actor = "mallory"
	if got := LeafFault(leaf); !strings.HasPrefix(got, "leaf_entry_tampered") {
		t.Fatalf("fault = %q", got)
	}
}

func TestLeafFaultChainHeadReplaced(t *testing.T) {
	lastHash := strings.Repeat("f", 64)
	leaf := makeLeaf(t, makeEntry(t), func(l *LeafEntry) { l.LastEntryHash = &lastHash })
	if got := LeafFault(leaf); !strings.HasPrefix(got, "chain_head_mismatch: chain=chain-1 链头 entry_hash 与叶子不符") {
		t.Fatalf("fault = %q", got)
	}
}

func TestLeafFaultChainTruncatedBehindLeaf(t *testing.T) {
	lastSeq := int64(3)
	leaf := makeLeaf(t, makeEntry(t, func(e *HashEntry) { e.Seq = 5 }), func(l *LeafEntry) { l.LastSeq = &lastSeq })
	if got := LeafFault(leaf); !strings.HasPrefix(got, "chain_truncated: chain=chain-1 链头 seq=3 落后于叶子 seq=5") {
		t.Fatalf("fault = %q", got)
	}
}

func TestLeafFaultChainRowDeleted(t *testing.T) {
	leaf := makeLeaf(t, makeEntry(t), func(l *LeafEntry) { l.LastSeq, l.LastEntryHash = nil, nil })
	if got := LeafFault(leaf); !strings.HasPrefix(got, "chain_missing: chain=chain-1 已不存在") {
		t.Fatalf("fault = %q", got)
	}
}
