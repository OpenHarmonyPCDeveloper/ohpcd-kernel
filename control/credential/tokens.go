package credential

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 无依赖的 HMAC-SHA256 紧凑令牌。
//
// 格式 `b64url(json).b64url(sig)`：两段、无填充。签名串是 "typ:payload"——typ 进签名输入做域分隔：
// 一张 worker 令牌拿去当 scoped 令牌验，签名这一关就过不了，两种令牌即使其余字段相同也绝不互通。
//
// Verify 的检查顺序（失败一律 401，code 只分「无效 / 过期」两种）：
//
//	1 结构：恰好一个点号、两段可解码、且是规范编码（解码再编码逐字节相同）；
//	2 签名：HMAC-SHA256，常量时间比较；
//	3 载荷：typ 相符、exp 是有限数值、jti 是非空字符串；
//	4 过期：now >= exp 即过期（RFC 7519：当前时刻必须严格早于 exp）。
//
// 先结构后过期：缺字段的令牌无论新旧都报「无效」，不会被误报成「只是过期」。
// 签名通过之前不解释载荷——被篡改的令牌永远走不到第 3 步。
//
// 不变量：
//
//	T1 Verify(Sign(c, k, typ), k, typ) == c
//	T2 换密钥 / 换 typ / 改任何一个字节 → auth_invalid_token
//	T3 非规范编码（带填充、混入字母表外字符）→ auth_invalid_token
//	T4 过期 → auth_token_expired；其余失败 → auth_invalid_token；全部 401

const (
	WorkerTyp = "worker"
	ScopedTyp = "scoped"
	// TaskTyp：按任务的短期凭据（Runner 协议 1.3）——只对一个任务、一台工位、一代租约有效，见 TaskClaims。
	// 与前两种是同一个家族：同一把密钥、同一种签名，typ 进签名输入，所以三种令牌即使其余字段相同也绝不互通。
	TaskTyp = "task"

	CodeInvalid = "auth_invalid_token"
	CodeExpired = "auth_token_expired"
)

// b64std：urlsafe 字母表（- _）换回标准字母表（+ /）之后交给它。所以按标准字母表写的输入也解得开（verify 另有
// 规范编码检查兜住）；字母表外的字符直接报错，不静默丢弃。不带 Strict：不检查最后一组里的闲置比特
// （金样 nonzero_trailing_bits：解得开，随后才被规范编码检查拒掉报「不是规范编码」），这里保持一致。
var b64std = base64.RawStdEncoding

var toStdAlphabet = strings.NewReplacer("-", "+", "_", "/")

// B64URLEncode：urlsafe base64，去掉填充。
func B64URLEncode(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

// B64URLDecode：解码无填充的 urlsafe base64。字母表外的字符（含空白）直接报错，不静默丢弃——
// 不做校验的解码器会把混进去的无关字符无视掉，于是「另一个字符串」能解出同样的字节。
// 本格式永不带填充，含 '=' 的输入一律拒收。
func B64URLDecode(part string) ([]byte, error) {
	if strings.Contains(part, "=") {
		return nil, &py.ValueError{Msg: "padded base64 is not accepted"}
	}
	if strings.ContainsAny(part, "\r\n") {
		// Go 的解码器会无视换行符；换行符是字母表外的字符，要拒掉
		return nil, base64.CorruptInputError(strings.IndexAny(part, "\r\n"))
	}
	return b64std.DecodeString(toStdAlphabet.Replace(part))
}

func mac(secret string, signingInput []byte) []byte {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write(signingInput)
	return h.Sum(nil)
}

func signingInput(typ, payloadB64 string) []byte {
	return []byte(typ + ":" + payloadB64)
}

// ClaimFault：载荷三项硬性要求：typ 相符、exp 是有限数值、jti 是非空字符串。
// 返回第一处问题的中文说明；全部满足返回空串。Sign 与 Verify 共用这一份规则，
// 区别只在 Sign 把问题当编程错误（ValueError），Verify 当鉴权失败（401）。
func ClaimFault(claims any, typ string) string {
	obj, ok := claims.(*py.OD)
	if !ok || obj == nil {
		return "token 载荷不是 JSON 对象"
	}
	if t, _ := obj.Get("typ"); t != any(typ) {
		return "token 类型不符"
	}
	if !finiteNumber(mustGet(obj, "exp")) {
		return "token 载荷缺少合法的 exp"
	}
	jti, isStr := mustGet(obj, "jti").(string)
	if !isStr || py.Strip(jti) == "" {
		return "token 载荷缺少 jti"
	}
	return ""
}

func mustGet(obj *py.OD, key string) any {
	v, _ := obj.Get(key)
	return v
}

// asFloat：数字值转 float64。认两种来源：解析出来的数字（py.DecodeJSON* 一律给 json.Number，保留原文）
// 和 Go 这边自己拼的载荷（WorkerClaims / ScopedClaims 给的是 int64）。bool 不是数字。
func asFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case int:
		return float64(x), true
	case int8:
		return float64(x), true
	case int16:
		return float64(x), true
	case int32:
		return float64(x), true
	case int64:
		return float64(x), true
	case uint:
		return float64(x), true
	case uint8:
		return float64(x), true
	case uint16:
		return float64(x), true
	case uint32:
		return float64(x), true
	case uint64:
		return float64(x), true
	case float32:
		return float64(x), true
	case float64:
		return x, true
	}
	return math.NaN(), false
}

// finiteNumber：exp 得是数字（bool、字符串、null 都不行）且有限——
// JSON 规范之外的 NaN / Infinity 一律拒掉：exp 若是 NaN，任何比较都是 False，令牌就永不过期。
func finiteNumber(v any) bool {
	f, ok := asFloat(v)
	return ok && !math.IsNaN(f) && !math.IsInf(f, 0)
}

// hasNonFinite：载荷里任何位置出现 NaN / Infinity。
func hasNonFinite(v any) bool {
	switch x := v.(type) {
	case float64:
		return math.IsNaN(x) || math.IsInf(x, 0)
	case *py.OD:
		for _, k := range x.Keys {
			if hasNonFinite(x.Vals[k]) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if hasNonFinite(e) {
				return true
			}
		}
	}
	return false
}

// Sign：签发一张令牌。claims 必须自带 typ / exp / jti，且 typ 与参数一致（键按插入序写出，不排序）。
// 这里不合规是调用方的编程错误，返回 *py.ValueError——绝不签出一张自己验不过的令牌。
func Sign(claims *py.OD, secret, typ string) (string, error) {
	if secret == "" {
		return "", &py.ValueError{Msg: "secret must be a non-empty string"}
	}
	if typ == "" {
		return "", &py.ValueError{Msg: "typ must be a non-empty string"}
	}
	if fault := ClaimFault(claims, typ); fault != "" {
		return "", &py.ValueError{Msg: "cannot sign token: " + fault}
	}
	payload, err := py.DumpsASCII(claims)
	if err != nil {
		return "", err
	}
	payloadB64 := B64URLEncode([]byte(payload))
	return payloadB64 + "." + B64URLEncode(mac(secret, signingInput(typ, payloadB64))), nil
}

// Verify：验签 + 结构检查 + 过期检查，返回载荷。任何失败返回 401 的 *domain.Error：
// 过期是 auth_token_expired，其余全是 auth_invalid_token。错误消息只说明是哪一关没过，绝不回显令牌或载荷内容。
func Verify(token, secret, typ string) (*py.OD, *domain.Error) {
	return VerifyAt(token, secret, typ, float64(time.Now().UnixNano())/1e9)
}

// VerifyAt：Verify 的可确定版本（now 由调用方给）。
func VerifyAt(token, secret, typ string, now float64) (*py.OD, *domain.Error) {
	if !strings.Contains(token, ".") {
		return nil, invalid("token 格式无效")
	}
	// 密钥 / 类型不对是服务端的问题，但对这次请求而言令牌就是验不了：报无效，不让空密钥把请求炸成 500。
	if secret == "" || typ == "" {
		return nil, invalid("令牌无法验证")
	}
	payloadB64, signatureB64, _ := strings.Cut(token, ".")
	if payloadB64 == "" || signatureB64 == "" || strings.Contains(signatureB64, ".") {
		return nil, invalid("token 格式无效")
	}
	payload, errPayload := B64URLDecode(payloadB64)
	signature, errSignature := B64URLDecode(signatureB64)
	if errPayload != nil || errSignature != nil {
		return nil, invalid("token 无法解析")
	}
	// 规范编码：同一个字节串只有一种合法写法。带填充、混入无关字符的写法一律拒收，
	// 不给「字符串不同、令牌相同」留任何余地（按 token_hash 比对时会出事）。
	if B64URLEncode(payload) != payloadB64 || B64URLEncode(signature) != signatureB64 {
		return nil, invalid("token 不是规范编码")
	}
	if !hmac.Equal(mac(secret, signingInput(typ, payloadB64)), signature) {
		return nil, invalid("token 签名无效")
	}
	// json.loads(payload.decode("utf-8"), parse_constant=拒)：坏字节、坏 JSON、NaN / Infinity 都是这一关
	var decoded any
	var decodeErr error
	if !utf8.Valid(payload) {
		decodeErr = py.ErrNotUTF8
	} else {
		decoded, decodeErr = py.DecodeJSONTextOrdered(string(payload))
	}
	if decodeErr != nil || hasNonFinite(decoded) {
		return nil, invalid("token 载荷不是合法 JSON")
	}
	if fault := ClaimFault(decoded, typ); fault != "" {
		return nil, invalid(fault)
	}
	if now >= expFloat(decoded.(*py.OD)) {
		return nil, domain.UnauthorizedCode(CodeExpired, "token 已过期")
	}
	return decoded.(*py.OD), nil
}

func invalid(message string) *domain.Error {
	return domain.UnauthorizedCode(CodeInvalid, message)
}

func expFloat(obj *py.OD) float64 {
	f, _ := asFloat(mustGet(obj, "exp"))
	return f
}

// ─────────────────────────────────────────────────────────────
// 两种令牌的载荷形状——只在这里定义，service 层不自己拼键名
// ─────────────────────────────────────────────────────────────

// WorkerClaims：工位令牌：{"typ":"worker","wid","tid","jti","iat","exp"}。
func WorkerClaims(workerID, tenantID, jti string, iat, exp int64) *py.OD {
	return py.NewOD("typ", WorkerTyp, "wid", workerID, "tid", tenantID, "jti", jti, "iat", iat, "exp", exp)
}

// ScopedClaims：任务级令牌：{"typ":"scoped","wid","tid","task","gid","lbl","jti","iat","exp"}。
func ScopedClaims(workerID, tenantID, taskID, grantID, label, jti string, iat, exp int64) *py.OD {
	return py.NewOD("typ", ScopedTyp, "wid", workerID, "tid", tenantID, "task", taskID, "gid", grantID,
		"lbl", label, "jti", jti, "iat", iat, "exp", exp)
}

// TaskClaims：按任务的短期凭据（Runner 协议 1.3）：
// {"typ":"task","wid","tid","task","fence","jti","iat","exp"}。比工位令牌多了 task 与 fence 两项——
// 凭据里写明了它只对哪个任务、哪一代租约有效。
func TaskClaims(workerID, tenantID, taskID string, fence int64, jti string, iat, exp int64) *py.OD {
	return py.NewOD("typ", TaskTyp, "wid", workerID, "tid", tenantID, "task", taskID, "fence", fence,
		"jti", jti, "iat", iat, "exp", exp)
}

// DeclaredType：令牌载荷里**自称**的类型（typ）。不验签、不做任何检查，只解析得出来就返回；解析不出来返回空串。
//
// 只用来决定把一枚令牌交给哪一种校验：任务级接口的 Authorization 头里既可能是工位令牌，也可能是任务级凭据，
// 按自称的类型分开之后，各自仍要用自己的类型完整验签（Verify / VerifyAt）。所以在这里改 typ 没有用——
// 自称是 task 的工位令牌走 task 的校验时签名这一关就过不了，反过来也一样；不认识的自称类型一律按工位令牌验。
func DeclaredType(token string) string {
	payloadB64, _, ok := strings.Cut(token, ".")
	if !ok {
		return ""
	}
	payload, err := B64URLDecode(payloadB64)
	if err != nil || !utf8.Valid(payload) {
		return ""
	}
	decoded, err := py.DecodeJSONTextOrdered(string(payload))
	if err != nil {
		return ""
	}
	obj, ok := decoded.(*py.OD)
	if !ok {
		return ""
	}
	typ, _ := obj.Get("typ")
	s, _ := typ.(string)
	return s
}
