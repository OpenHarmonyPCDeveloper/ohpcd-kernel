package audit

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 错误码。
const (
	CodeSensitivePayload = "audit_sensitive_payload" // AuditPayloadError：payload 含敏感键，422
	CodeInvalidPayload   = "audit_invalid_payload"   // AuditPayloadInvalidError：payload 不可稳定入链，422

	CodeInvalidChainKind  = "audit_invalid_chain_kind" // record() 的入参校验：稳定的 code，统一 422
	CodeInvalidChainID    = "audit_invalid_chain_id"
	CodeUnknownEventType  = "audit_unknown_event_type"
	CodeInvalidActor      = "audit_invalid_actor"
	CodeChainHeadMissing  = "audit_chain_head_missing"  // 链行被删：500
	CodeChainKindMismatch = "audit_chain_kind_mismatch" // 同一 chain_id 换了链种类：409
)

// SystemChainID：系统链的 chain_id——锚、预算告警等不属于单个任务 / 工位的事件。
const SystemChainID = "system"

var chainKinds = map[string]bool{"task": true, "worker": true, "system": true, "run": true}

// KnownChainKind：chain_kind 是否合法（task / worker / system / run）。
func KnownChainKind(kind string) bool { return chainKinds[kind] }

var maxAbsFloat = 1e16

// SensitiveKeys：敏感键全集（规范化后的小写形式）：通用的 9 个 + 本系统里真实会出现的同类拼写
// （access_token / worker_token / ticket_secret …）。
//
// 仍是**精确匹配**规范化后的键名，不做子串或后缀匹配——否则 fencing_token、token_in、token_out 这类
// 非敏感的计数键会被误拒，把正常的状态变更事务一起回滚。
var SensitiveKeys = map[string]bool{
	// 通用的 9 个
	"token": true, "secret": true, "password": true, "privatekey": true, "authorization": true,
	"apikey": true, "prompt": true, "prompttext": true, "ciphertext": true,
	// 补充
	"accesstoken": true, "refreshtoken": true, "idtoken": true, "authtoken": true, "bearertoken": true,
	"sessiontoken": true, "apitoken": true, "workertoken": true, "scopedtoken": true, "jwttoken": true,
	"ticketsecret": true, "clientsecret": true, "secretkey": true, "jwtsecret": true, "masterkey": true,
	"signingkey": true, "encryptionkey": true, "privatekeypem": true, "passwd": true, "pwd": true,
	"passphrase": true, "bearer": true, "cookie": true, "setcookie": true, "credential": true,
	"credentials": true, "plaintext": true,
}

// NormalizeKey：键名规范化——去掉**所有**下划线 / 连字符 / 空白（串里任何位置，不只是两端）并转小写。
// 'API_Key' -> 'apikey'，'a-b_c d' -> 'abcd'。
//
// 空白 = Unicode White_Space 再加 \x1c–\x1f，比 Go 的 unicode.IsSpace 多这四个。
func NormalizeKey(key string) string {
	return strings.ToLower(strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || py.IsSpace(r) {
			return -1
		}
		return r
	}, key))
}

// FindSensitiveKey：返回 payload 里第一个敏感键的路径（如 '$.a.list[0].Token'），没有则空串。
//
// 只回答敏感键这一个问题——顶层是不是对象不在这里判（那是 CanonicalPayload 的事）；但扫到不可稳定入链的值
// （NUL、非有限浮点数、不支持的类型）时返回错误（*domain.Error，422），与 CanonicalPayload 给出同一个错误。
// 「第一个」按对象的键序：*py.OD 是插入序（与 Python 的 dict 一致），map[string]any 是键的升序（Go 的 map 没有插入序，
// 这里取确定的顺序，避免同一条消息时对时错）。
func FindSensitiveKey(payload any) (string, error) { return scan(payload, "$") }

// CanonicalPayload：校验 payload 并返回它的规范 JSON 文本——进 hash、进库的都是这一串。
//
// 返回的错误是 CodeSensitivePayload（敏感键）或 CodeInvalidPayload（不可稳定入链），都是 422。
// 两种错误都必须发生在任何数据库访问之前（不变量 A4：被拒的调用在库里不留痕）。
func CanonicalPayload(payload any) (string, error) {
	switch p := payload.(type) {
	case nil:
		payload = map[string]any{}
	case *py.OD:
		if p == nil {
			payload = map[string]any{}
		}
	}
	switch payload.(type) {
	case map[string]any, *py.OD:
	default:
		return "", domain.NewError(422, CodeInvalidPayload, "payload 必须是 JSON 对象，得到 "+py.TypeName(payload))
	}
	offending, err := scan(payload, "$")
	if err != nil {
		return "", err
	}
	if offending != "" {
		// 敏感内容永不入链——消息里只带键路径，不带值
		return "", domain.NewError(422, CodeSensitivePayload, "敏感键不得入审计链: "+offending).
			WithDetails(map[string]any{"key_path": offending})
	}
	canonical, err := domain.CanonicalJSON(payload)
	if err == nil {
		// 孤立代理项在这里暴露（PostgreSQL 也不接受）
		err = py.EncodeUTF8(canonical)
	}
	if err != nil {
		return "", domain.NewError(422, CodeInvalidPayload, "payload 无法序列化为规范 JSON: "+err.Error())
	}
	return canonical, nil
}

// scan：深度优先扫描 payload。发现敏感键返回其路径；不可稳定入链的值直接返回错误。
func scan(value any, path string) (string, error) {
	switch x := value.(type) {
	case nil, bool:
		return "", nil
	case string:
		return scanString(x, path)
	case int, int64:
		return "", nil
	case json.Number:
		// 库内读回的数字：整数字面量与 int 同等对待，浮点字面量按 float 的规矩
		if !py.IsFloatLiteral(x.String()) {
			return "", nil
		}
		return scanFloat(py.ParseFloat(x.String()), path)
	case float64:
		return scanFloat(x, path)
	case *py.OD:
		if x == nil {
			return "", nil
		}
		for _, key := range x.Keys {
			found, err := scanMember(key, x.Vals[key], path)
			if found != "" || err != nil {
				return found, err
			}
		}
		return "", nil
	case map[string]any:
		keys := make([]string, 0, len(x))
		for key := range x {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			found, err := scanMember(key, x[key], path)
			if found != "" || err != nil {
				return found, err
			}
		}
		return "", nil
	case []any:
		return scanList(len(x), func(i int) any { return x[i] }, path)
	case []string:
		return scanList(len(x), func(i int) any { return x[i] }, path)
	}
	return "", domain.NewError(422, CodeInvalidPayload, fmt.Sprintf("%s: 不支持的类型 %s", path, py.TypeName(value)))
}

// scanMember：对象的一个成员——键本身敏感就返回子路径，否则往下扫。键恒为字符串。
func scanMember(key string, item any, path string) (string, error) {
	child := path + "." + key
	if SensitiveKeys[NormalizeKey(key)] {
		return child, nil
	}
	return scan(item, child)
}

func scanList(n int, at func(int) any, path string) (string, error) {
	for i := 0; i < n; i++ {
		found, err := scan(at(i), fmt.Sprintf("%s[%d]", path, i))
		if found != "" || err != nil {
			return found, err
		}
	}
	return "", nil
}

func scanString(s, path string) (string, error) {
	if strings.IndexByte(s, 0) >= 0 {
		return "", domain.NewError(422, CodeInvalidPayload, path+": 字符串含 NUL 字符，JSONB 不接受")
	}
	return "", nil
}

// scanFloat：PostgreSQL JSONB 把 1e16 存成整数、把 -0.0 存成 0.0，非有限数根本存不进去——这三种写进去读回来
// 摘要就对不上，入链前就拒。
func scanFloat(value float64, path string) (string, error) {
	switch {
	case math.IsNaN(value) || math.IsInf(value, 0):
		return "", domain.NewError(422, CodeInvalidPayload,
			fmt.Sprintf("%s: 非有限浮点数 %s 不能入链", path, py.FloatRepr(value)))
	case value == 0 && math.Signbit(value):
		return "", domain.NewError(422, CodeInvalidPayload, path+": -0.0 入库读回是 0.0，摘要将对不上")
	case math.Abs(value) >= maxAbsFloat:
		return "", domain.NewError(422, CodeInvalidPayload,
			fmt.Sprintf("%s: 浮点数 %s 的绝对值 ≥ 1e16，JSONB 读回会变成整数，摘要将对不上", path, py.FloatRepr(value)))
	}
	return "", nil
}
