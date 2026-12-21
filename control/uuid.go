package control

import (
	"crypto/rand"
	"errors"
	"math/big"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// UUID：PostgreSQL uuid 列在 Go 这边的值（Python 那边是 uuid.UUID）。
//
// 内嵌 pgtype.UUID 是为了绑参与扫描：pgx 对 uuid 参数缺省用二进制格式（16 字节），纯字符串会被拒
// （只认实现了 UUIDValuer 的类型）；这个类型在二进制、文本两种格式下都能编，也能直接当扫描目标。
// Valid=false 对应 SQL NULL。文本形式固定是小写带连字符的 36 位（str(uuid.UUID)）。
type UUID struct{ pgtype.UUID }

// ErrBadUUID：uuid.UUID(hex) 失败——Python 那边是 ValueError，文案有两种（长度不对 / int() 读不了），
// 调用方一律只回答「是不是 UUID」：两种都 errors.Is 到这里。
var ErrBadUUID = errors.New("badly formed hexadecimal UUID string")

// IntLiteralError：int(hex, 16) 的那一种 ValueError——文案带着读不了的原文（Python 的 %.200R）。
type IntLiteralError struct{ Input string }

func (e *IntLiteralError) Error() string {
	return "invalid literal for int() with base 16: " + py.Trunc(py.ReprStr(e.Input), 200)
}

// Is：对调用方来说与 ErrBadUUID 是同一件事。
func (e *IntLiteralError) Is(target error) bool { return target == ErrBadUUID }

// NullUUID：SQL NULL 的 uuid。
func NullUUID() UUID { return UUID{} }

// NewUUID4：uuid.uuid4()——16 个随机字节，版本号 4、变体 RFC 4122。
func NewUUID4() (UUID, error) {
	var u UUID
	if _, err := rand.Read(u.Bytes[:]); err != nil {
		return UUID{}, err
	}
	u.Bytes[6] = (u.Bytes[6] & 0x0f) | 0x40
	u.Bytes[8] = (u.Bytes[8] & 0x3f) | 0x80
	u.Valid = true
	return u, nil
}

// ParseUUID：uuid.UUID(hex)——CPython 3.12 的规矩（部署环境里是 3.12.3；3.13 起实现换了写法，规则没变）：
//
//	去掉所有 'urn:' / 'uuid:' → 两端的花括号去掉 → 连字符全部去掉 → 必须正好 32 个字符
//	→ 按 int(s, 16) 读：首尾空白、正负号、0x 前缀、数字之间夹单个下划线都算合法写法，数值范围 0 ≤ n < 2^128
//
// 所以 '{urn:uuid:…}'、全大写、不带连字符这些写法 Python 那边都认，这里也一样。
func ParseUUID(s string) (UUID, error) {
	s = strings.ReplaceAll(s, "urn:", "")
	s = strings.ReplaceAll(s, "uuid:", "")
	s = strings.Trim(s, "{}")
	s = strings.ReplaceAll(s, "-", "")
	if py.Len(s) != 32 {
		return UUID{}, ErrBadUUID
	}
	digits, neg, ok := hexDigits(s)
	if !ok {
		return UUID{}, &IntLiteralError{Input: s}
	}
	n, ok := new(big.Int).SetString(digits, 16)
	if !ok {
		// 走到这里只可能是 hexDigits 放过了不该放的字符
		return UUID{}, &IntLiteralError{Input: s}
	}
	if neg {
		n.Neg(n)
	}
	if n.Sign() < 0 || n.BitLen() > 128 {
		return UUID{}, ErrBadUUID
	}
	var u UUID
	b := n.Bytes()
	copy(u.Bytes[16-len(b):], b)
	u.Valid = true
	return u, nil
}

func isHexDigit(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// hexDigits：int(s, 16) 的语法部分，只回答十六进制数字串（去掉前缀与下划线）和符号。
//
// 两步，照 CPython 的 PyLong_FromUnicodeObject：
//  1. Unicode 空白换成空格、Unicode 十进制数字（٣、５……）换成 ASCII 数字；碰到别的非 ASCII 字符就停；
//  2. [空白] [正负号] (0x 前缀，后可跟一个下划线)? 十六进制数字（之间可夹单个下划线） [空白]，别的都不行；
//     空白只认 C 的 isspace()。前缀必须紧跟在符号后面（00x1 不行），下划线不能打头、不能收尾、不能连写。
func hexDigits(s string) (digits string, neg, ok bool) {
	runes := py.Runes(s)
	buf := make([]byte, 0, len(runes))
	for _, r := range runes {
		switch {
		case r < 0x7f:
			buf = append(buf, byte(r))
			continue
		case unicode.IsSpace(r):
			buf = append(buf, ' ')
			continue
		}
		d := py.DecimalDigit(r)
		if d < 0 {
			buf = append(buf, '?')
			break
		}
		buf = append(buf, byte('0'+d))
	}
	i := 0
	for i < len(buf) && py.IsCSpace(buf[i]) {
		i++
	}
	if i < len(buf) && (buf[i] == '+' || buf[i] == '-') {
		neg = buf[i] == '-'
		i++
	}
	prefixed := false
	if i+1 < len(buf) && buf[i] == '0' && (buf[i+1] == 'x' || buf[i+1] == 'X') {
		prefixed = true
		i += 2
	}
	if prefixed && i < len(buf) && buf[i] == '_' {
		i++
	}
	if i < len(buf) && buf[i] == '_' {
		// 打头的下划线不行
		return "", false, false
	}
	start := i
	prevUnderscore := false
	for i < len(buf) && (buf[i] == '_' || isHexDigit(buf[i])) {
		if buf[i] == '_' {
			if prevUnderscore {
				// 连续的下划线不行
				return "", false, false
			}
			prevUnderscore = true
		} else {
			prevUnderscore = false
		}
		i++
	}
	if prevUnderscore || i == start {
		// 末尾的下划线不行；一个数字都没有也不行
		return "", false, false
	}
	digits = strings.ReplaceAll(string(buf[start:i]), "_", "")
	for i < len(buf) && py.IsCSpace(buf[i]) {
		i++
	}
	if i != len(buf) {
		return "", false, false
	}
	return digits, neg, true
}
