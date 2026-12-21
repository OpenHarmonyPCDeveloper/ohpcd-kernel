package credential

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// credential/tokens 的单元测试（含与 Python 版的金样互证）。
//
// 两层互证：ref* 是独立写法（只用标准库的 hmac / sha256 / base64），被测函数的输出必须与之一致；
// 金样那一层拿 Python 版签出的令牌字符串与验证结论当答案。
//
// 不变量（tokens.go 模块文档）：
//
//	T1 往返                        → TestRoundtrip* / TestFormat*
//	T2 换密钥 / 换 typ / 改字节     → TestRejectsTampered* / TestDomainSeparation*
//	T3 非规范编码                  → TestCanonicalEncodingOnly*
//	T4 过期 vs 无效                → TestExpiry*

const (
	fixedNow = 1_800_000_000.0 // 固定的「现在」
	wid      = "11111111-2222-4333-8444-555555555555"
	tid      = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	taskID   = "12345678-1234-4234-8234-123456789abc"
	gid      = "c0000000-c111-4222-8333-444444444444"
)

// 单元测试夹具，不是凭证。
var (
	signSecret  = "unit-test-signing-secret-" + strings.Repeat("k", 40)
	otherSecret = "another-signing-secret-" + strings.Repeat("o", 40)
)

var tokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

// ─────────────────────────────────────────────────────────────
// 独立参考实现（不碰被测函数）
// ─────────────────────────────────────────────────────────────

func refB64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func refMAC(secret, signingInput string) []byte {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(signingInput))
	return h.Sum(nil)
}

// refSignRaw：对一份已经写好的紧凑 JSON 载荷签名。
func refSignRaw(payloadJSON, secret, typ string) string {
	payload := refB64([]byte(payloadJSON))
	return payload + "." + refB64(refMAC(secret, typ+":"+payload))
}

func unb64(part string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		panic(err)
	}
	return b
}

// refSign：被测的 claims 构造 + 独立的签名。
func refSign(t *testing.T, c *py.OD, secret, typ string) string {
	t.Helper()
	payloadJSON, err := py.DumpsASCII(c)
	if err != nil {
		t.Fatal(err)
	}
	return refSignRaw(payloadJSON, secret, typ)
}

// forged：手工拼一张令牌：签名按 over 计算（空串 = 规范 payload 段）——用来伪造
// 「签名合法、但字符串不是规范写法」的令牌。
func forged(payload []byte, secret, typ, over string) string {
	payloadB64 := B64URLEncode(payload)
	signed := over
	if signed == "" {
		signed = payloadB64
	}
	return signed + "." + B64URLEncode(refMAC(secret, typ+":"+signed))
}

func segments(t *testing.T, token string) (payload, sig []byte) {
	t.Helper()
	payloadB64, sigB64, _ := strings.Cut(token, ".")
	payload, err := B64URLDecode(payloadB64)
	if err != nil {
		t.Fatal(err)
	}
	sig, err = B64URLDecode(sigB64)
	if err != nil {
		t.Fatal(err)
	}
	return payload, sig
}

func mkClaims(kv ...any) *py.OD {
	c := py.NewOD("typ", WorkerTyp, "wid", wid, "tid", tid, "jti", strings.Repeat("ab", 16),
		"iat", int64(fixedNow)-10, "exp", int64(fixedNow)+600)
	for i := 0; i+1 < len(kv); i += 2 {
		c.Set(kv[i].(string), kv[i+1])
	}
	return c
}

func mkScoped(kv ...any) *py.OD {
	c := py.NewOD("typ", ScopedTyp, "wid", wid, "tid", tid, "task", taskID, "gid", gid, "lbl", "npm_token",
		"jti", strings.Repeat("cd", 16), "iat", int64(fixedNow)-10, "exp", int64(fixedNow)+300)
	for i := 0; i+1 < len(kv); i += 2 {
		c.Set(kv[i].(string), kv[i+1])
	}
	return c
}

func sign(t *testing.T, c *py.OD, secret, typ string) string {
	t.Helper()
	token, err := Sign(c, secret, typ)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return token
}

func dumps(t *testing.T, c *py.OD) string {
	t.Helper()
	s, err := py.DumpsSeps(c, py.CompactJSON)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func expectError(t *testing.T, token, typ, secret, code string, at float64) *domain.Error {
	t.Helper()
	_, err := VerifyAt(token, secret, typ, at)
	if err == nil {
		t.Fatalf("令牌 %q 居然验过了", token)
	}
	if err.Status != 401 || err.Code != code {
		t.Fatalf("code/status = %q/%d，想要 %q/401（%s）", err.Code, err.Status, code, err.Message)
	}
	return err
}

func expectVerified(t *testing.T, token, secret, typ string, at float64, want *py.OD) {
	t.Helper()
	got, err := VerifyAt(token, secret, typ, at)
	if err != nil {
		t.Fatalf("verify: %q（%s）", err.Message, err.Code)
	}
	if dumps(t, got) != dumps(t, want) {
		t.Fatalf("验出来的载荷不对：\n got %s\nwant %s", dumps(t, got), dumps(t, want))
	}
}

func flipLast(segment string) string {
	if strings.HasSuffix(segment, "A") {
		return segment[:len(segment)-1] + "B"
	}
	return segment[:len(segment)-1] + "A"
}

// payloadWithB64LengthMod：找一份紧凑 JSON，它的 b64url 长度 % 4 == mod（用来构造可解码的非规范写法）。
func payloadWithB64LengthMod(t *testing.T, mod int) []byte {
	t.Helper()
	for n := 0; n < 64; n++ {
		raw, err := py.DumpsASCII(mkClaims("n", int64(n)))
		if err != nil {
			t.Fatal(err)
		}
		if len(B64URLEncode([]byte(raw)))%4 == mod {
			return []byte(raw)
		}
	}
	t.Fatal("没找到合适长度的载荷")
	return nil
}

func expOf(t *testing.T, claims *py.OD) float64 {
	t.Helper()
	v, _ := claims.Get("exp")
	f, err := v.(json.Number).Float64()
	if err != nil {
		t.Fatalf("exp 不是数字：%T", v)
	}
	return f
}

// ═════════════════════════════════════════════════════════════
// T1 往返与格式
// ═════════════════════════════════════════════════════════════

func TestWorkerTokenRoundtrip(t *testing.T) {
	expectVerified(t, sign(t, mkClaims(), signSecret, WorkerTyp), signSecret, WorkerTyp, fixedNow, mkClaims())
}

func TestScopedTokenRoundtrip(t *testing.T) {
	expectVerified(t, sign(t, mkScoped(), signSecret, ScopedTyp), signSecret, ScopedTyp, fixedNow, mkScoped())
}

func TestRoundtripSurvivesTrickyValues(t *testing.T) {
	cases := map[string][]any{
		"中文标签":  {"lbl", "中文标签"},
		"emoji": {"lbl", "emoji-😀-label"},
		"引号与换行": {"note", "quotes \" and \\ backslash\nnewline"},
		"嵌套与大整数": {"n", 1.5, "t", true, "z", nil, "l", []any{int64(1), "a", py.NewOD("k", int64(2))},
			"big", json.Number("100000000000000000000")},
		"浮点写法": {"neg", -0.001, "sci", 1e-7},
	}
	for name, kv := range cases {
		t.Run(name, func(t *testing.T) {
			c := mkScoped(kv...)
			expectVerified(t, sign(t, c, signSecret, ScopedTyp), signSecret, ScopedTyp, fixedNow, c)
		})
	}
}

func TestFractionalExpIsPreserved(t *testing.T) {
	c := mkClaims("exp", json.Number("1800000600.5"))
	got, err := VerifyAt(sign(t, c, signSecret, WorkerTyp), signSecret, WorkerTyp, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	if expOf(t, got) != 1800000600.5 {
		t.Fatalf("exp = %v", expOf(t, got))
	}
}

func TestTwoUrlsafeSegmentsWithoutPadding(t *testing.T) {
	token := sign(t, mkClaims(), signSecret, WorkerTyp)
	if !tokenRe.MatchString(token) || strings.Count(token, ".") != 1 || strings.ContainsAny(token, "=+") {
		t.Fatalf("令牌形状不对：%q", token)
	}
}

// 签名串 = "typ:b64url_payload"，HMAC-SHA256，紧凑 JSON（ensure_ascii）——与规格书逐字节一致。
func TestMatchesIndependentReferenceByteForByte(t *testing.T) {
	worker := `{"typ":"worker","wid":"` + wid + `","tid":"` + tid + `","jti":"` + strings.Repeat("ab", 16) +
		`","iat":1799999990,"exp":1800000600}`
	scoped := `{"typ":"scoped","wid":"` + wid + `","tid":"` + tid + `","task":"` + taskID + `","gid":"` + gid +
		`","lbl":"npm_token","jti":"` + strings.Repeat("cd", 16) + `","iat":1799999990,"exp":1800000300}`
	scopedUnicode := strings.Replace(scoped, `"npm_token"`, `"\u4e2d\u6587"`, 1)
	for _, tc := range []struct {
		c    *py.OD
		typ  string
		want string
	}{
		{mkClaims(), WorkerTyp, worker},
		{mkScoped(), ScopedTyp, scoped},
		{mkScoped("lbl", "中文"), ScopedTyp, scopedUnicode},
	} {
		if got := sign(t, tc.c, signSecret, tc.typ); got != refSignRaw(tc.want, signSecret, tc.typ) {
			t.Fatalf("%s 令牌与参考实现不同：\n got %s\nwant %s", tc.typ, got, refSignRaw(tc.want, signSecret, tc.typ))
		}
	}
}

func TestSignatureIs32BytesOfHMACSHA256(t *testing.T) {
	payload, sig := segments(t, sign(t, mkClaims(), signSecret, WorkerTyp))
	if len(sig) != 32 {
		t.Fatalf("签名 %d 字节", len(sig))
	}
	if string(sig) != string(refMAC(signSecret, "worker:"+B64URLEncode(payload))) {
		t.Fatal("签名不是 HMAC-SHA256(secret, \"worker:\" + payload)")
	}
}

// 载荷键按规格书的顺序写出（不排序）：typ 永远在第一位，一眼能认出类型。
func TestPayloadKeyOrderIsAsSpecified(t *testing.T) {
	payload, _ := segments(t, sign(t, mkClaims(), signSecret, WorkerTyp))
	v, err := py.DecodeJSONOrdered(payload)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(v.(*py.OD).Keys); got != "[typ wid tid jti iat exp]" {
		t.Fatalf("载荷键序 %s", got)
	}
}

func TestWorkerClaimsShape(t *testing.T) {
	want := `{"typ":"worker","wid":"` + wid + `","tid":"` + tid + `","jti":"` + strings.Repeat("ab", 16) + `","iat":1,"exp":2}`
	if got := dumps(t, WorkerClaims(wid, tid, strings.Repeat("ab", 16), 1, 2)); got != want {
		t.Fatalf("worker 载荷形状：\n got %s\nwant %s", got, want)
	}
}

func TestScopedClaimsShape(t *testing.T) {
	want := `{"typ":"scoped","wid":"` + wid + `","tid":"` + tid + `","task":"` + taskID + `","gid":"` + gid +
		`","lbl":"npm_token","jti":"` + strings.Repeat("cd", 16) + `","iat":1,"exp":2}`
	if got := dumps(t, ScopedClaims(wid, tid, taskID, gid, "npm_token", strings.Repeat("cd", 16), 1, 2)); got != want {
		t.Fatalf("scoped 载荷形状：\n got %s\nwant %s", got, want)
	}
}

// 同一份载荷签两次得到同一个字符串——唯一性由调用方的随机 jti 保证。
func TestSigningIsDeterministic(t *testing.T) {
	if sign(t, mkClaims(), signSecret, WorkerTyp) != sign(t, mkClaims(), signSecret, WorkerTyp) {
		t.Fatal("同一份载荷签两次得到了不同的令牌")
	}
}

// ═════════════════════════════════════════════════════════════
// T2 域分隔：两种令牌绝不互通
// ═════════════════════════════════════════════════════════════

func TestWorkerTokenRejectedWhenScopedExpected(t *testing.T) {
	expectError(t, sign(t, mkClaims(), signSecret, WorkerTyp), ScopedTyp, signSecret, CodeInvalid, fixedNow)
}

func TestScopedTokenRejectedWhenWorkerExpected(t *testing.T) {
	expectError(t, sign(t, mkScoped(), signSecret, ScopedTyp), WorkerTyp, signSecret, CodeInvalid, fixedNow)
}

// 同一份载荷、同一把密钥，只因 typ 不同，两个签名完全不同。
func TestTypIsBoundIntoTheSigningInput(t *testing.T) {
	payload := B64URLEncode([]byte(dumps(t, mkClaims())))
	if string(refMAC(signSecret, "worker:"+payload)) == string(refMAC(signSecret, "scoped:"+payload)) {
		t.Fatal("typ 没进签名输入")
	}
}

// 签名按 scoped 算、载荷里却写 worker：两头都对不上，哪种期望都是无效。
func TestTypInsideClaimsIsCheckedToo(t *testing.T) {
	workerPayload, _ := segments(t, sign(t, mkClaims(), signSecret, WorkerTyp))
	token := refSignRaw(string(workerPayload), signSecret, ScopedTyp)
	expectError(t, token, ScopedTyp, signSecret, CodeInvalid, fixedNow)
	expectError(t, token, WorkerTyp, signSecret, CodeInvalid, fixedNow)
}

// 签名与期望的 typ 一致，只有载荷里的 typ 不对：签名过后，栽在载荷检查上。
func TestClaimsTypMismatchIsCaughtAfterValidSignature(t *testing.T) {
	token := refSign(t, mkClaims("typ", "admin"), signSecret, ScopedTyp)
	err := expectError(t, token, ScopedTyp, signSecret, CodeInvalid, fixedNow)
	if err.Message != "token 类型不符" {
		t.Fatalf("报的是 %q", err.Message)
	}
}

// typ="admin" 能按 admin 签与验，但 service 层只会传 worker / scoped 两种。
func TestOtherTypNeverPassesAsWorkerOrScoped(t *testing.T) {
	token := sign(t, mkClaims("typ", "admin"), signSecret, "admin")
	got, err := VerifyAt(token, signSecret, "admin", fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	if typ, _ := got.Get("typ"); typ != "admin" {
		t.Fatalf("typ = %v", typ)
	}
	expectError(t, token, WorkerTyp, signSecret, CodeInvalid, fixedNow)
	expectError(t, token, ScopedTyp, signSecret, CodeInvalid, fixedNow)
}

// ═════════════════════════════════════════════════════════════
// T2 篡改
// ═════════════════════════════════════════════════════════════

func TestWrongSecret(t *testing.T) {
	expectError(t, sign(t, mkClaims(), signSecret, WorkerTyp), WorkerTyp, otherSecret, CodeInvalid, fixedNow)
}

func TestSignedWithOtherSecret(t *testing.T) {
	expectError(t, sign(t, mkClaims(), otherSecret, WorkerTyp), WorkerTyp, signSecret, CodeInvalid, fixedNow)
}

// 改载荷里的一个字符（仍是合法 base64）：签名立刻对不上。
func TestPayloadSegmentEdited(t *testing.T) {
	payloadB64, sigB64, _ := strings.Cut(sign(t, mkClaims(), signSecret, WorkerTyp), ".")
	err := expectError(t, flipLast(payloadB64)+"."+sigB64, WorkerTyp, signSecret, CodeInvalid, fixedNow)
	if err.Message != "token 签名无效" {
		t.Fatalf("报的是 %q", err.Message)
	}
}

func TestSignatureSegmentEdited(t *testing.T) {
	payloadB64, sigB64, _ := strings.Cut(sign(t, mkClaims(), signSecret, WorkerTyp), ".")
	expectError(t, payloadB64+"."+flipLast(sigB64), WorkerTyp, signSecret, CodeInvalid, fixedNow)
}

func TestSignatureTruncatedOrExtended(t *testing.T) {
	head, sigB64, _ := strings.Cut(sign(t, mkClaims(), signSecret, WorkerTyp), ".")
	expectError(t, head+"."+sigB64[:len(sigB64)-4], WorkerTyp, signSecret, CodeInvalid, fixedNow)
	expectError(t, head+"."+sigB64+"AAAA", WorkerTyp, signSecret, CodeInvalid, fixedNow)
}

// 把 A 令牌的签名接到 B 令牌的载荷上。
func TestClaimsSwappedBetweenTwoTokens(t *testing.T) {
	a := sign(t, mkClaims("jti", strings.Repeat("aa", 16)), signSecret, WorkerTyp)
	b := sign(t, mkClaims("jti", strings.Repeat("bb", 16)), signSecret, WorkerTyp)
	aPayload, _, _ := strings.Cut(a, ".")
	_, bSig, _ := strings.Cut(b, ".")
	expectError(t, aPayload+"."+bSig, WorkerTyp, signSecret, CodeInvalid, fixedNow)
}

func TestMalformedShapes(t *testing.T) {
	for _, token := range []string{"", "not-a-token", "onlyone", "a.b.c", ".", "abc.", ".abc", "..", "a.."} {
		err := expectError(t, token, WorkerTyp, signSecret, CodeInvalid, fixedNow)
		if err.Message != "token 格式无效" {
			t.Errorf("%q 报的是 %q", token, err.Message)
		}
	}
}

func TestPayloadThatIsNotAUsableClaimObject(t *testing.T) {
	nonFinite := map[string]string{
		"nan":  `{"typ":"worker","wid":"` + wid + `","tid":"` + tid + `","jti":"ab","iat":1,"exp":NaN}`,
		"+inf": `{"typ":"worker","wid":"` + wid + `","tid":"` + tid + `","jti":"ab","iat":1,"exp":Infinity}`,
		"-inf": `{"typ":"worker","wid":"` + wid + `","tid":"` + tid + `","jti":"ab","iat":1,"exp":-Infinity}`,
	}
	for _, payload := range [][]byte{
		[]byte("not json"),
		[]byte("[1,2,3]"),
		[]byte(`"a string"`),
		[]byte("null"),
		[]byte("42"),
		{},                         // 空
		[]byte(`{"typ":"worker"}`), // 没有 exp / jti
		{0xff, 0xfe, 0x00},         // 不是 UTF-8
	} {
		expectError(t, forged(payload, signSecret, WorkerTyp, ""), WorkerTyp, signSecret, CodeInvalid, fixedNow)
	}
	for _, text := range nonFinite {
		expectError(t, forged([]byte(text), signSecret, WorkerTyp, ""), WorkerTyp, signSecret, CodeInvalid, fixedNow)
	}
}

// ═════════════════════════════════════════════════════════════
// T3 只认规范编码
// ═════════════════════════════════════════════════════════════

func TestB64URLHelpersRoundtripWithoutPadding(t *testing.T) {
	for _, raw := range [][]byte{{}, []byte("a"), []byte("ab"), []byte("abc"), {0x00, 0xff, 0xfe, 0x01}, make([]byte, 256)} {
		if len(raw) == 256 {
			for i := range raw {
				raw[i] = byte(i)
			}
		}
		encoded := B64URLEncode(raw)
		if strings.Contains(encoded, "=") {
			t.Fatalf("%q 带填充", encoded)
		}
		decoded, err := B64URLDecode(encoded)
		if err != nil || string(decoded) != string(raw) || B64URLEncode(decoded) != encoded {
			t.Fatalf("%q 往返失败：%v", encoded, err)
		}
	}
}

func TestDecodeRejectsCharactersOutsideTheAlphabet(t *testing.T) {
	for _, part := range []string{"ab!cd", "ab cd", "ab\ncd", "abcd=", "ab=d", "中文"} {
		if _, err := B64URLDecode(part); err == nil {
			t.Errorf("b64url_decode(%q) 没报错", part)
		}
	}
}

func TestDecodeAcceptsTheUrlsafeAlphabet(t *testing.T) {
	if got, err := B64URLDecode("a-b_cA"); err != nil || fmt.Sprintf("%x", got) != "6be6ff70" {
		t.Fatalf("b64url_decode(\"a-b_cA\") = %x %v", got, err)
	}
	if B64URLEncode([]byte{0xfb, 0xff, 0xbf}) != "-_-_" {
		t.Fatal("b64url_encode(fb ff bf) 不是 \"-_-_\"")
	}
}

// 带填充的写法能解出同样的字节、签名也能对上——仍然拒收：同一个令牌只允许有一种字符串写法，
// 否则按 token_hash 比对时会出现「两个字符串、一个令牌」。
func TestPaddedTokenRejectedEvenWithValidSignature(t *testing.T) {
	raw := payloadWithB64LengthMod(t, 2)
	padded := B64URLEncode(raw) + "=="
	if ref, err := base64.URLEncoding.DecodeString(padded); err != nil || string(ref) != string(raw) {
		t.Fatal("前提不成立：填充写法应当能解出同样的字节")
	}
	err := expectError(t, forged(raw, signSecret, WorkerTyp, padded), WorkerTyp, signSecret, CodeInvalid, fixedNow)
	if err.Message != "token 无法解析" {
		t.Fatalf("报的是 %q", err.Message)
	}
}

// 签名段里混进一个字母表外的字符：不校验的解码器会无视它、照样验签通过。
func TestStrayCharacterInSignatureRejected(t *testing.T) {
	token := forged([]byte(dumps(t, mkClaims())), signSecret, WorkerTyp, "")
	head, sigB64, _ := strings.Cut(token, ".")
	expectError(t, head+"."+sigB64[:4]+"!"+sigB64[4:], WorkerTyp, signSecret, CodeInvalid, fixedNow)
}

func TestStrayCharacterInPayloadRejected(t *testing.T) {
	payloadB64 := B64URLEncode([]byte(dumps(t, mkClaims())))
	dirty := payloadB64[:3] + "!" + payloadB64[3:]
	expectError(t, dirty+"."+B64URLEncode(refMAC(signSecret, "worker:"+dirty)), WorkerTyp, signSecret, CodeInvalid, fixedNow)
}

// 最后一组 base64 字符的闲置比特不为零：解出同样的字节，但不是规范写法。
func TestNonzeroTrailingBitsRejected(t *testing.T) {
	raw := payloadWithB64LengthMod(t, 3)
	payloadB64 := B64URLEncode(raw)
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	// 3 字符一组承载 2 字节：最后一个字符只有高 4 位有意义，拨动低 2 位解出的字节不变
	idx := strings.IndexByte(alphabet, payloadB64[len(payloadB64)-1])
	variant := payloadB64[:len(payloadB64)-1] + string(alphabet[idx^0b01])
	token := forged(raw, signSecret, WorkerTyp, variant)
	if _, err := B64URLDecode(variant); err == nil {
		// 解码器放行这种写法（与 Python 的 b64decode(validate=True) 相同）：被测函数必须靠规范编码检查拒掉
		err := expectError(t, token, WorkerTyp, signSecret, CodeInvalid, fixedNow)
		if err.Message != "token 不是规范编码" {
			t.Fatalf("报的是 %q", err.Message)
		}
		return
	}
	// 解码器已拒绝这种写法：同样必须拒掉
	expectError(t, variant+"."+B64URLEncode([]byte("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")), WorkerTyp, signSecret, CodeInvalid, fixedNow)
}

// 用 + / 而不是 - _ 写出的同一字节串：能解码，但不是规范写法。
func TestStandardAlphabetVariantRejected(t *testing.T) {
	raw := []byte{0xfb, 0xff, 0xbf} // 标准字母表下含 + 与 /，urlsafe 下含 - 与 _
	std := base64.RawStdEncoding.EncodeToString(raw)
	if !strings.Contains(std, "+") || !strings.Contains(std, "/") || std == B64URLEncode(raw) {
		t.Fatalf("前提不成立：%q", std)
	}
	if got, err := B64URLDecode(std); err != nil || string(got) != string(raw) {
		t.Fatal("前提不成立：按标准字母表写应当也能解出同样的字节")
	}
	err := expectError(t, forged(raw, signSecret, WorkerTyp, std), WorkerTyp, signSecret, CodeInvalid, fixedNow)
	if err.Message != "token 不是规范编码" {
		t.Fatalf("报的是 %q", err.Message)
	}
}

// ═════════════════════════════════════════════════════════════
// 缺字段：结构不全一律「无效」
// ═════════════════════════════════════════════════════════════

func TestRequiredKeyAbsent(t *testing.T) {
	for _, key := range []string{"typ", "exp", "jti"} {
		c := py.NewOD()
		for _, k := range mkClaims().Keys {
			if k != key {
				v, _ := mkClaims().Get(k)
				c.Set(k, v)
			}
		}
		expectError(t, refSign(t, c, signSecret, WorkerTyp), WorkerTyp, signSecret, CodeInvalid, fixedNow)
	}
}

func TestExpOfWrongTypeOrNonFinite(t *testing.T) {
	for _, exp := range []any{nil, "1800000600", true, false, []any{int64(1)}, py.NewOD("a", int64(1))} {
		err := expectError(t, refSign(t, mkClaims("exp", exp), signSecret, WorkerTyp), WorkerTyp, signSecret, CodeInvalid, fixedNow)
		if err.Message != "token 载荷缺少合法的 exp" {
			t.Errorf("exp=%#v 报的是 %q", exp, err.Message)
		}
	}
	for _, text := range []string{
		`{"typ":"worker","wid":"` + wid + `","tid":"` + tid + `","jti":"ab","iat":1,"exp":NaN}`,
		`{"typ":"worker","wid":"` + wid + `","tid":"` + tid + `","jti":"ab","iat":1,"exp":Infinity}`,
		`{"typ":"worker","wid":"` + wid + `","tid":"` + tid + `","jti":"ab","iat":1,"exp":-Infinity}`,
	} {
		err := expectError(t, refSignRaw(text, signSecret, WorkerTyp), WorkerTyp, signSecret, CodeInvalid, fixedNow)
		if err.Message != "token 载荷不是合法 JSON" {
			t.Errorf("%s 报的是 %q", text[len(text)-12:], err.Message)
		}
	}
}

func TestJtiOfWrongTypeOrBlank(t *testing.T) {
	for _, jti := range []any{nil, "", "  ", int64(123), 1.5, true, []any{int64(1)}, py.NewOD("a", int64(1))} {
		err := expectError(t, refSign(t, mkClaims("jti", jti), signSecret, WorkerTyp), WorkerTyp, signSecret, CodeInvalid, fixedNow)
		if err.Message != "token 载荷缺少 jti" {
			t.Errorf("jti=%#v 报的是 %q", jti, err.Message)
		}
	}
}

// ═════════════════════════════════════════════════════════════
// T4 过期
// ═════════════════════════════════════════════════════════════

func TestValidJustBeforeExp(t *testing.T) {
	expectVerified(t, sign(t, mkClaims("exp", int64(fixedNow)+10), signSecret, WorkerTyp), signSecret, WorkerTyp,
		float64(int64(fixedNow))+10-1e-3, mkClaims("exp", int64(fixedNow)+10))
}

// RFC 7519：当前时刻必须严格早于 exp；等于即过期。
func TestExpiredExactlyAtExp(t *testing.T) {
	exp := int64(fixedNow) + 10
	err := expectError(t, sign(t, mkClaims("exp", exp), signSecret, WorkerTyp), WorkerTyp, signSecret, CodeExpired, float64(exp))
	if err.Message != "token 已过期" {
		t.Fatalf("报的是 %q", err.Message)
	}
}

func TestExpiredLongAgo(t *testing.T) {
	err := expectError(t, sign(t, mkClaims("exp", int64(fixedNow)-10_000), signSecret, WorkerTyp), WorkerTyp, signSecret, CodeExpired, fixedNow)
	if !strings.Contains(err.Message, "过期") {
		t.Fatalf("报的是 %q", err.Message)
	}
}

// 既过期又缺 jti：报「无效」而不是「过期」——结构不全的令牌不该被当成只是旧了。
func TestMissingFieldBeatsExpired(t *testing.T) {
	c := mkClaims("exp", int64(fixedNow)-10)
	idx := -1
	for i, k := range c.Keys {
		if k == "jti" {
			idx = i
		}
	}
	c.Keys = append(c.Keys[:idx], c.Keys[idx+1:]...)
	expectError(t, refSign(t, c, signSecret, WorkerTyp), WorkerTyp, signSecret, CodeInvalid, fixedNow)
}

// 既过期又是别的密钥签的：签名先拦下，报「无效」。
func TestBadSignatureBeatsExpired(t *testing.T) {
	expectError(t, sign(t, mkClaims("exp", int64(fixedNow)-10), otherSecret, WorkerTyp), WorkerTyp, signSecret, CodeInvalid, fixedNow)
}

func TestRealClockIsUsedWhenNowNotGiven(t *testing.T) {
	stale := sign(t, mkClaims("exp", time.Now().Unix()-5), signSecret, WorkerTyp)
	if _, err := Verify(stale, signSecret, WorkerTyp); err == nil || err.Code != CodeExpired {
		t.Fatalf("过期令牌按真实时钟该报过期：%v", err)
	}
	fresh := sign(t, mkClaims("exp", time.Now().Unix()+600), signSecret, WorkerTyp)
	got, err := Verify(fresh, signSecret, WorkerTyp)
	if err != nil {
		t.Fatalf("新鲜令牌被拒：%q（%s）", err.Message, err.Code)
	}
	if w, _ := got.Get("wid"); w != wid {
		t.Fatalf("wid = %v", w)
	}
}

// ═════════════════════════════════════════════════════════════
// 签名端的自我约束
// ═════════════════════════════════════════════════════════════

// 签不出自己验不过的令牌：这是编程错误，是 ValueError 而不是 401。
// （字符串 / 列表 / None 当载荷在 Go 里是类型错误，编译期就挡住；能表达出来的只有 nil。）
func TestRefusesToSignUnverifiableClaims(t *testing.T) {
	for i, c := range []*py.OD{
		mkClaims("typ", ScopedTyp),
		py.NewOD("exp", int64(1), "jti", "x"),
		py.NewOD("typ", WorkerTyp, "jti", "x"),
		py.NewOD("typ", WorkerTyp, "exp", int64(1)),
		mkClaims("exp", math.NaN()),
		mkClaims("jti", ""),
		mkClaims("jti", "  "),
		nil,
	} {
		var ve *py.ValueError
		_, err := Sign(c, signSecret, WorkerTyp)
		if !errors.As(err, &ve) {
			t.Errorf("第 %d 份不合规的载荷没被拒：%v", i, err)
		}
	}
}

func TestRefusesEmptySecretOrTyp(t *testing.T) {
	var ve *py.ValueError
	if _, err := Sign(mkClaims(), "", WorkerTyp); !errors.As(err, &ve) || ve.Msg != "secret must be a non-empty string" {
		t.Errorf("空 secret：%v", err)
	}
	if _, err := Sign(mkClaims(), signSecret, ""); !errors.As(err, &ve) || ve.Msg != "typ must be a non-empty string" {
		t.Errorf("空 typ：%v", err)
	}
}

func TestSignErrorsAreNotControlErrors(t *testing.T) {
	_, err := Sign(mkClaims("jti", ""), signSecret, WorkerTyp)
	var de *domain.Error
	if err == nil || errors.As(err, &de) {
		t.Fatalf("签名端的错误不该是业务错误：%v", err)
	}
}

// ═════════════════════════════════════════════════════════════
// 错误契约
// ═════════════════════════════════════════════════════════════

func TestCodesAreTheTwoDocumentedOnes(t *testing.T) {
	if CodeInvalid != "auth_invalid_token" || CodeExpired != "auth_token_expired" {
		t.Fatalf("%q / %q", CodeInvalid, CodeExpired)
	}
	if WorkerTyp != "worker" || ScopedTyp != "scoped" {
		t.Fatalf("%q / %q", WorkerTyp, ScopedTyp)
	}
}

func TestEveryVerifyFailureIs401Unauthorized(t *testing.T) {
	bad := []string{
		"",
		"a.b.c",
		sign(t, mkClaims(), otherSecret, WorkerTyp),                        // 别的密钥签的
		sign(t, mkScoped(), signSecret, ScopedTyp),                         // typ 不符
		sign(t, mkClaims("exp", int64(fixedNow)-1), signSecret, WorkerTyp), // 过期
		refSignRaw(`{"typ":"worker"}`, signSecret, WorkerTyp),              // 缺字段
	}
	for _, token := range bad {
		_, err := VerifyAt(token, signSecret, WorkerTyp, fixedNow)
		if err == nil {
			t.Errorf("令牌 %q 验过了", token)
			continue
		}
		if err.Status != 401 || (err.Code != CodeInvalid && err.Code != CodeExpired) {
			t.Errorf("code/status = %q/%d", err.Code, err.Status)
		}
	}
}

func TestErrorNeverEchoesTokenOrClaims(t *testing.T) {
	token := sign(t, mkClaims(), signSecret, WorkerTyp)
	broken := []string{
		token[:len(token)-2],
		"garbage",
		sign(t, mkClaims(), otherSecret, WorkerTyp),
		refSignRaw(`{"typ":"worker"}`, signSecret, WorkerTyp),
		sign(t, mkClaims("exp", int64(fixedNow)-1), signSecret, WorkerTyp),
	}
	for _, b := range broken {
		_, err := VerifyAt(b, signSecret, WorkerTyp, fixedNow)
		if err == nil {
			t.Fatalf("坏令牌 %q 验过了", b)
		}
		rendered := err.Message + fmt.Sprint(err.Details)
		for _, leak := range []string{token, signSecret, wid, tid} {
			if strings.Contains(rendered, leak) {
				t.Fatalf("报错 %q 里带出了不该出现的内容（长度 %d 的那一段）", err.Message, len(leak))
			}
		}
		if err.Details == nil || len(err.Details) != 0 {
			t.Fatalf("details 应为空字典：%v", err.Details)
		}
	}
}

// 密钥缺失是服务端的问题，但对这次请求而言令牌就是验不了：报 auth_invalid_token（401），
// 不让空密钥把请求炸成 500。
func TestUnusableSecretOrTypIsAClean401(t *testing.T) {
	token := sign(t, mkClaims(), signSecret, WorkerTyp)
	err := expectError(t, token, WorkerTyp, "", CodeInvalid, fixedNow)
	if err.Message != "令牌无法验证" {
		t.Fatalf("报的是 %q", err.Message)
	}
	err = expectError(t, token, "", signSecret, CodeInvalid, fixedNow)
	if err.Message != "令牌无法验证" {
		t.Fatalf("报的是 %q", err.Message)
	}
}

// ═════════════════════════════════════════════════════════════
// 与金样逐字节互认
// ═════════════════════════════════════════════════════════════

// Python 版签出的令牌字符串：Go 版对同一份载荷必须签出同一个字符串（字节级兼容：Python 版签出、现在还在用的
// 令牌，Go 版要认得）。
func TestSignMatchesPython(t *testing.T) {
	for _, row := range loadGolden(t).Tokens.Sign {
		v, err := py.DecodeJSONOrdered(row.Claims)
		if err != nil {
			t.Fatalf("%s：金样里的 claims 解不开: %v", row.Name, err)
		}
		got, err := Sign(v.(*py.OD), row.Secret, row.Typ)
		if err != nil {
			t.Errorf("%s：Go 版签不出: %v", row.Name, err)
			continue
		}
		if got != row.Token {
			t.Errorf("%s：Go 签出的令牌与 Python 不同\n got %s\nwant %s", row.Name, got, row.Token)
		}
	}
}

// Python 版 verify 的 50 条结论：验过 → 载荷相同；没过 → code / 状态 / 文案相同、details 为空。
func TestVerifyMatchesPython(t *testing.T) {
	for _, row := range loadGolden(t).Tokens.Verify {
		got, err := VerifyAt(row.Token, row.Secret, row.Typ, row.Now)
		if row.OK {
			if err != nil {
				t.Errorf("%s：Python 验过、Go 拒了（%s：%s）", row.Name, err.Code, err.Message)
				continue
			}
			gotJSON, derr := py.DumpsSeps(got, py.SpacedJSON)
			if derr != nil || gotJSON != row.ClaimsJSON {
				t.Errorf("%s：验出的载荷不同\n got %s\nwant %s", row.Name, gotJSON, row.ClaimsJSON)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s：Python 拒了、Go 验过了", row.Name)
			continue
		}
		if err.Code != row.Code || err.Status != row.HTTPStatus || err.Message != row.Message {
			t.Errorf("%s：Go (%q, %d, %q) ≠ Python (%q, %d, %q)", row.Name,
				err.Code, err.Status, err.Message, row.Code, row.HTTPStatus, row.Message)
		}
		if err.Details == nil || len(err.Details) != 0 || len(row.Details) != 0 {
			t.Errorf("%s：details Go %v / Python %v，都该是空字典", row.Name, err.Details, row.Details)
		}
	}
}

// Python 的 b64decode(validate=True) 对几种写法的态度：Python 报错的 Go 必须报错；
// Python 解得开的，Go 的解码器要么解出同样的字节，要么只因「本格式不带填充」而拒收。
func TestB64FactsFromPython(t *testing.T) {
	for _, row := range loadGolden(t).B64Strict {
		got, err := B64URLDecode(row.Input)
		switch {
		case row.Error != "":
			if err == nil {
				t.Errorf("b64 %q：Python 报错、Go 解出了 %x", row.Input, got)
			}
		case strings.Contains(row.Input, "="):
			if err == nil {
				t.Errorf("b64 %q：带填充的输入 Go 也该拒收", row.Input)
			}
		default:
			if err != nil || fmt.Sprintf("%x", got) != row.DecodedHex {
				t.Errorf("b64 %q：Go 得 %x %v，Python 解出 %s", row.Input, got, err, row.DecodedHex)
			}
		}
	}
}
