package py

// Python 的几个文本函数在 Go 里的对应：str.strip()、urllib.parse.unquote_plus()、bytes.decode("utf-8", "replace")、
// 以及「一个字符」怎么数。接入层的输入是外部发来的字节和查询串，Python 版怎么把它们变成字符串，
// 这里就怎么做——查询串里一个非法的 % 转义、请求体里一段坏掉的 UTF-8，Go 版给出的答复才能与接入层的真值表
// 逐字相同。
//
// 字符串一律按「Python 码点」处理。JSON 转义出来的孤立代理字符（"\ud800" 这种）Python 留在 str 里，
// Go 的合法 UTF-8 放不下，所以解析器按 WTF-8 写成三字节（ED A0 80 … ED BF BF）原样带着；
// 凡是按字符数、按字符切的地方都得把它算成一个（pyLen / pyRunes / pyString）。

import (
	"bytes"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// isWTF8Surrogate：s[i:] 是不是一个按 WTF-8 写的代理码点。
func IsWTF8Surrogate(s string, i int) bool {
	return i+2 < len(s) && s[i] == 0xed && s[i+1]&0xe0 == 0xa0 && s[i+2]&0xc0 == 0x80
}

// writeRune：按 Python 的码点写一个字符——代理码点写 WTF-8 三字节，其余照 UTF-8。
func WriteRune(b *bytes.Buffer, r rune) {
	if utf16.IsSurrogate(r) {
		b.Write([]byte{byte(0xe0 | r>>12), byte(0x80 | (r>>6)&0x3f), byte(0x80 | r&0x3f)})
		return
	}
	b.WriteRune(r)
}

// pyRunes：字符串 → Python 的字符序列（代理码点算一个）。
func Runes(s string) []rune {
	rs := make([]rune, 0, len(s))
	for i := 0; i < len(s); {
		if IsWTF8Surrogate(s, i) {
			rs = append(rs, rune(0xd000|int(s[i]&0x0f)<<12|int(s[i+1]&0x3f)<<6|int(s[i+2]&0x3f)))
			i += 3
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		rs = append(rs, r)
		i += size
	}
	return rs
}

// pyString：pyRunes 的逆。
func String(rs []rune) string {
	var b bytes.Buffer
	b.Grow(len(rs) * utf8.UTFMax)
	for _, r := range rs {
		WriteRune(&b, r)
	}
	return b.String()
}

// pyLen：Python 的 len(str)。
func Len(s string) int {
	n := 0
	for i := 0; i < len(s); {
		if IsWTF8Surrogate(s, i) {
			i += 3
		} else {
			_, size := utf8.DecodeRuneInString(s[i:])
			i += size
		}
		n++
	}
	return n
}

// pyIsSpace：Python 认的字符空白 = Unicode White_Space 再加 \x1c–\x1f（unicode.IsSpace 里没有这四个）。
// str.strip()、str.isspace() 和 re 的 \s（str 模式）用的是同一张表；只有 int(str) 首尾跳空白是按 C 的
// isspace() 来的（pyIsCSpace），不认这四个。
func IsSpace(r rune) bool {
	return unicode.IsSpace(r) || ('\x1c' <= r && r <= '\x1f')
}

// pyStrip：str.strip()。
func Strip(s string) string { return strings.TrimFunc(s, IsSpace) }

// encodeUTF8：str.encode("utf-8")——碰到孤立代理字符就是 UnicodeEncodeError，位置按字符数计（从 0 起）。
// Python 那边小库绑定参数、httpx 发请求体、JSONResponse 回响应，都是走到这一步才报；这里在对应的时点调。
// 不带孤立代理字符的文本一律通过（别的坏字节 Python 的 str 里本来就没有）。
func EncodeUTF8(text string) error {
	if utf8.ValidString(text) {
		return nil
	}
	for i, r := range Runes(text) {
		if utf16.IsSurrogate(r) {
			return &InternalError{"UnicodeEncodeError", fmt.Sprintf(
				"'utf-8' codec can't encode character '\\u%04x' in position %d: surrogates not allowed", r, i)}
		}
	}
	return nil
}

// pyUTF8Replace：bytes.decode("utf-8", "replace")。坏的字节换成 U+FFFD，但一个合法的开头字节后面跟着的
// 凑不齐的后续字节，和开头合起来只换一个——这是 CPython 解码器的「最大子部分」规矩，和 Go 的
// utf8.DecodeRune 逐字节来不一样：E4 B8 → 一个 U+FFFD，E4 E4 B8 → 两个。
// 代理区的三字节（ED A0 80 起）在这里算坏的（Python 的 utf-8 编解码器不认，只有 surrogatepass 认）。
func UTF8Replace(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var sb strings.Builder
	sb.Grow(len(b) + 8)
	for i := 0; i < len(b); {
		if b[i] < utf8.RuneSelf {
			sb.WriteByte(b[i])
			i++
			continue
		}
		n, ok := UTF8Subpart(b[i:])
		if ok {
			sb.Write(b[i : i+n])
		} else {
			sb.WriteRune(utf8.RuneError)
		}
		i += n
	}
	return sb.String()
}

// utf8Subpart：b[0] 起的这一段在 decode("utf-8", "replace") 里算多长、合不合法。
// 开头字节本身不合法、或者紧跟着的字节不在它允许的范围里 → 只算开头这一个；
// 范围对但后续字节不够数 / 不是后续字节 → 开头加上凑得上数的后续字节合起来算一段。
func UTF8Subpart(b []byte) (int, bool) {
	c := b[0]
	var n int
	switch {
	case c < 0xc2: // 0x80–0xBF 是孤儿后续字节，0xC0 / 0xC1 是过长编码
		return 1, false
	case c <= 0xdf:
		n = 2
	case c <= 0xef:
		n = 3
	case c <= 0xf4:
		n = 4
	default:
		return 1, false
	}
	if len(b) < 2 {
		return 1, false
	}
	switch {
	case c == 0xe0 && b[1]&0xe0 == 0x80: // E0 的第二个字节要从 A0 起
		return 1, false
	case c == 0xed && b[1]&0xe0 == 0xa0: // ED 的第二个字节不能进代理区
		return 1, false
	case c == 0xf0 && b[1] < 0x90: // F0 的第二个字节要从 90 起
		return 1, false
	case c == 0xf4 && b[1] > 0x8f: // F4 的第二个字节到 8F 为止
		return 1, false
	}
	size := 1
	for size < n && size < len(b) && b[size]&0xc0 == 0x80 {
		size++
	}
	return size, size == n
}

// queryParam：Starlette 的 request.query_params.get(key)。按 CPython 的 parse_qsl（keep_blank_values）来：
// 按 & 切、空的段跳过、只认第一个 =（没有 = 的段值是空串）、+ 是空格、%xx 按最大子部分规矩解，同名取最后一个。
// 原始查询串是按 latin-1 变成字符串的（Starlette 就这么做的），所以没被转义的高位字节原样留着。
func QueryParam(rawQuery, key string) (string, bool) {
	var value string
	found := false
	for _, nameValue := range strings.Split(rawQuery, "&") {
		if nameValue == "" {
			continue
		}
		name, v, _ := strings.Cut(nameValue, "=")
		if UnquoteLatin1(name) != key {
			continue
		}
		value, found = UnquoteLatin1(v), true
	}
	return value, found
}

// pyUnquoteLatin1：urllib.parse.unquote_plus(str)。输入是按 latin-1 摆开的查询串片段——
// 每个字节对应一个码点（高位字节是 U+0080–U+00FF）。ASCII 段里的 %xx 先解成字节，再按 UTF-8 解
// （坏的换成 U+FFFD）；非 ASCII 的码点不参与，原样过。
func UnquoteLatin1(s string) string {
	s = Latin1String(strings.ReplaceAll(s, "+", " "))
	if !strings.Contains(s, "%") {
		return s
	}
	var sb strings.Builder
	for i := 0; i < len(s); {
		if s[i] >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(s[i:])
			sb.WriteRune(r)
			i += size
			continue
		}
		j := i
		for j < len(s) && s[j] < utf8.RuneSelf {
			j++
		}
		sb.WriteString(UTF8Replace(UnquoteASCII([]byte(s[i:j]))))
		i = j
	}
	return sb.String()
}

// UnquotePath：urllib.parse.unquote(path)——Starlette 拿原始路径解出来、用来匹配路由的那个路径（scope["path"]）。
// 只认 %xx（+ 不当空格），十六进制不合法的连同 % 原样留着；解出来的字节按 UTF-8 认，坏的换成 U+FFFD
// （最大子部分规矩）。入参是请求行里 ? 之前的那一段原始路径。
func UnquotePath(raw string) string {
	if !strings.Contains(raw, "%") {
		return raw
	}
	return UTF8Replace(UnquoteASCII([]byte(raw)))
}

// pyUnquoteASCII：urllib.parse._unquote_impl——按 % 切段，每段开头两个十六进制字符是合法的就换成那个字节，
// 不合法的连同 % 原样留着。
func UnquoteASCII(s []byte) []byte {
	if !bytes.Contains(s, []byte("%")) {
		return s
	}
	bits := bytes.Split(s, []byte("%"))
	res := make([]byte, 0, len(s))
	res = append(res, bits[0]...)
	for _, item := range bits[1:] {
		hi, okHi := HexDigit(item, 0)
		lo, okLo := HexDigit(item, 1)
		if okHi && okLo {
			res = append(res, byte(hi<<4|lo))
			res = append(res, item[2:]...)
		} else {
			res = append(res, '%')
			res = append(res, item...)
		}
	}
	return res
}

// hexDigit：b[i] 是不是十六进制数字（大小写都算），是的话给出数值。
func HexDigit(b []byte, i int) (int, bool) {
	if i >= len(b) {
		return 0, false
	}
	switch c := b[i]; {
	case '0' <= c && c <= '9':
		return int(c - '0'), true
	case 'a' <= c && c <= 'f':
		return int(c-'a') + 10, true
	case 'A' <= c && c <= 'F':
		return int(c-'A') + 10, true
	}
	return 0, false
}

// latin1String：原始字节的查询串 → Starlette 手里的那个字符串（每个字节一个码点）。
func Latin1String(raw string) string {
	ascii := true
	for i := 0; i < len(raw); i++ {
		if raw[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if ascii {
		return raw
	}
	rs := make([]rune, len(raw))
	for i := 0; i < len(raw); i++ {
		rs[i] = rune(raw[i])
	}
	return string(rs)
}
