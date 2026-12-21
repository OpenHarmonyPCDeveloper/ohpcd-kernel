package py

import (
	"errors"
	"math"
	"strconv"
	"strings"
	"unicode"
)

// Python 的 float(str)。预算判定那边的上限和用量可以是数字字符串（"1.0" 算读得懂，"unlimited" 不算）。
// 照 CPython 3.12 的 PyFloat_FromString 分三步：
//  1. Unicode 空白换成空格、Unicode 十进制数字（٣、５……）换成 ASCII 数字；碰到别的非 ASCII 字符就停
//     （CPython 在那一位放了个 '?' 再截断——'?' 进不了任何合法写法，所以等于报错）；
//  2. 夹着下划线的（没有就直接进第 3 步）：每个下划线的前一个字符和后一个字符都得是数字，删掉下划线再往下走；
//  3. 首尾去空白（只认 C 的 isspace()，\x1c–\x1f 不算，和 int(str) 一样），剩下的必须整个是一个数：
//     [正负号] inf / infinity / nan（不分大小写），或者 [正负号] 数字串（可以带一个小数点、带指数）。
//
// 溢出给 ±Inf、下溢给 0，都不报错。读不懂的报 ValueError，文案与 Python 相同。
func FloatFromString(s string) (float64, error) {
	t := floatTransform(s)
	if strings.IndexByte(t, 0) >= 0 {
		// 串里夹着 NUL：C 那边按 NUL 结尾算，后面的一概不算数，整串读不完
		return 0, floatNotString(s)
	}
	if strings.IndexByte(t, '_') >= 0 {
		body := make([]byte, 0, len(t))
		prev := byte(0)
		for i := 0; i < len(t); i++ {
			c := t[i]
			if c == '_' {
				// 前一个字符得是数字：开头的、跟在符号后面的、连续两个的下划线都不行
				if !asciiDigit(prev) {
					return 0, floatNotString(s)
				}
			} else {
				body = append(body, c)
				// 后一个字符得是数字：跟在小数点、指数字母后面的下划线都不行
				if prev == '_' && !asciiDigit(c) {
					return 0, floatNotString(s)
				}
			}
			prev = c
		}
		if prev == '_' {
			// 结尾的下划线也不行
			return 0, floatNotString(s)
		}
		t = string(body)
	}
	i, j := 0, len(t)
	for i < j && IsCSpace(t[i]) {
		i++
	}
	if i == j {
		return 0, floatNotString(s)
	}
	for i < j-1 && IsCSpace(t[j-1]) {
		j--
	}
	core := t[i:j]
	num := strtodPrefix(core)
	if num != core {
		// 一个字符都没认出来、或者只认了前面一段，都是这一句
		return 0, floatNotString(s)
	}
	if len(num) >= 3 && strings.EqualFold(num[len(num)-3:], "nan") {
		// CPython 给的 nan 尾数位是 0、带符号（Go 的解析不带符号，尾数位是 1）
		bits := nanBits
		if num[0] == '-' {
			bits |= 1 << 63
		}
		return math.Float64frombits(bits), nil
	}
	f, err := strconv.ParseFloat(num, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0, floatNotString(s)
	}
	return f, nil
}

// nanBits：float('nan') 的位模式——安静的 NaN，尾数位是 0。Go 的 math.NaN() 尾数最低位是 1，
// 按 repr 看不出分别，但金样是按位比的，所以各处造 NaN 都用这一个。
const nanBits = uint64(0x7ff8000000000000)

// floatTransform：第一步。只在第一步用得到的「是不是空白」按 Python 的规矩（unicode.White_Space），
// 不含 \x1c–\x1f——那四个在第三步也不算空白。
func floatTransform(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range Runes(s) {
		switch {
		case r < 0x7f:
			b.WriteByte(byte(r))
			continue
		case unicode.IsSpace(r):
			b.WriteByte(' ')
			continue
		}
		d := DecimalDigit(r)
		if d < 0 {
			b.WriteByte('?')
			return b.String()
		}
		b.WriteByte(byte('0' + d))
	}
	return b.String()
}

// strtodPrefix：strtod 能从 s 的开头认出多长的一个数，返回那一小段；一个都认不出返回空串。
// s 是纯 ASCII。整串数字很长时 Go 的 strconv.ParseFloat 与 CPython 那份 strtod 都是按正确舍入给的，结果一致。
func strtodPrefix(s string) string {
	rest := s
	if len(rest) > 0 && (rest[0] == '+' || rest[0] == '-') {
		rest = rest[1:]
	}
	used := len(s) - len(rest)
	for _, word := range [...]string{"infinity", "inf", "nan"} {
		if n := prefixFold(rest, word); n > 0 {
			return s[:used+n]
		}
	}
	digits := 0
	n := 0
	for n < len(rest) && asciiDigit(rest[n]) {
		n++
		digits++
	}
	if n < len(rest) && rest[n] == '.' {
		n++
		for n < len(rest) && asciiDigit(rest[n]) {
			n++
			digits++
		}
	}
	if digits == 0 {
		// 一个数字都没有：只有符号、只有小数点、别的字符，都算没认出来
		return ""
	}
	if n < len(rest) && (rest[n] == 'e' || rest[n] == 'E') {
		m := n + 1
		if m < len(rest) && (rest[m] == '+' || rest[m] == '-') {
			m++
		}
		k := m
		for k < len(rest) && asciiDigit(rest[k]) {
			k++
		}
		// 指数后面一个数字都没有：指数字母和符号不算认过
		if k > m {
			n = k
		}
	}
	return s[:used+n]
}

// prefixFold：s 的开头是不是 word（不分大小写），是就返回 word 的长度，否则 0。
func prefixFold(s, word string) int {
	if len(s) < len(word) {
		return 0
	}
	for i := 0; i < len(word); i++ {
		if s[i]|0x20 != word[i] {
			return 0
		}
	}
	return len(word)
}

func asciiDigit(c byte) bool { return '0' <= c && c <= '9' }

// floatNotString：读不下去的 ValueError。文案是 could not convert string to float: %R——repr 的是原串。
// CPython 的 PyOS_string_to_double 里还有一句带 %.200s 的（引的是去掉首尾空白的那一串），但那一步认出来的长度
// 总是短于整串，紧接着就被 float_from_string_inner 的「没读完」换成这一句，所以对外只见得到这一句。
func floatNotString(s string) error {
	return &ValueError{"could not convert string to float: " + ReprStr(s)}
}
