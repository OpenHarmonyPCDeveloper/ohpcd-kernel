package py

// 这一组小函数把 Python 版里对 JSON 载荷的取值习惯原样搬过来：
// 载荷来自外部平台，任何字段都可能是任何类型——那边的写法是「不是对象就当空的、假值就当没有」，
// 解析永远不崩。要的就是同一份容忍度，所以不换成强类型结构体。

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
)

// errIntOverflow：Python 的整数是任意精度的，超出 int64 的整数要到绑进 sqlite 那一步才报这个错；
// Go 这边 int64 装不下，在 int() 这一步就报同一个错（类名和文案照抄 sqlite 的）。
var ErrIntOverflow = &InternalError{"OverflowError", "Python int too large to convert to SQLite INTEGER"}

// pyMaxStrDigits：int(str) 的位数上限（sys.get_int_max_str_digits() 的缺省值）。
const MaxStrDigits = 4300

// truthy：Python 的真值判断（None / False / 0 / "" / [] / {} 为假）。
func Truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case json.Number:
		return ParseFloat(x.String()) != 0
	case float64:
		return x != 0
	case int:
		return x != 0
	case int64:
		return x != 0
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	return true
}

// or：Python 的 `a or b`。
func Or(a, b any) any {
	if Truthy(a) {
		return a
	}
	return b
}

// obj：载荷里的子对象——不是对象就当空的。
func Obj(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

// list：载荷里的数组——不是数组就当空的。
func List(v any) []any {
	if a, ok := v.([]any); ok {
		return a
	}
	return nil
}

// pyStr：Python 的 str()。只把解析里会碰到的那几类（字符串 / 数字 / 布尔 / None）按原样转，
// 数组和对象给个 JSON 形状（只出现在「平台把字段换成了离谱的类型」的场合）。
func Str(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case bool:
		if x {
			return "True"
		}
		return "False"
	case string:
		return x
	case json.Number:
		return NumberStr(x.String())
	case float64:
		return FloatRepr(x)
	case int, int64:
		return fmt.Sprint(x)
	case []any, map[string]any:
		b, err := json.Marshal(x)
		if err != nil {
			return fmt.Sprint(x)
		}
		return string(b)
	}
	return fmt.Sprint(v)
}

// isFloatLiteral：JSON 数字字面量是不是浮点数（带小数点或指数）——Python 的 json 按这个分 int / float。
func IsFloatLiteral(s string) bool { return strings.ContainsAny(s, ".eE") }

// pyParseFloat：字面量 → 浮点。超出 double 范围的按 Python 的规矩给 ±Inf（下溢给 0），不像 Go 报错。
func ParseFloat(s string) float64 {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return math.Float64frombits(nanBits)
	}
	return f
}

// pyNumberStr：一个 JSON 数字字面量的 str()——整数原样（-0 是整数 0），浮点按 Python 的 repr。
func NumberStr(s string) string {
	if !IsFloatLiteral(s) {
		if s == "-0" {
			return "0"
		}
		return s
	}
	return FloatRepr(ParseFloat(s))
}

// pyFloatRepr：Python 的 repr(float)。最短往返数字；小数点前有一位到十六位时用定点写法（没有小数部分补 .0），
// 否则用 e 记法（指数至少两位、带正负号）：1e15 → "1000000000000000.0"，1e16 → "1e+16"，1e-4 → "0.0001"，1e-5 → "1e-05"。
func FloatRepr(f float64) string {
	switch {
	case math.IsNaN(f):
		return "nan"
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	}
	neg := math.Signbit(f)
	if neg {
		f = -f
	}
	var s string
	if f == 0 {
		s = "0.0"
	} else {
		// "d.dddde±XX"：digits 是去掉小数点的数字串，dp 是小数点该在 digits 的第几位之前
		mant := strconv.FormatFloat(f, 'e', -1, 64)
		e := strings.IndexByte(mant, 'e')
		digits := strings.Replace(mant[:e], ".", "", 1)
		exp, _ := strconv.Atoi(mant[e+1:])
		dp := exp + 1
		switch {
		case dp <= -4 || dp > 16:
			s = digits[:1]
			if len(digits) > 1 {
				s += "." + digits[1:]
			}
			sign := "+"
			if exp < 0 {
				sign, exp = "-", -exp
			}
			s += fmt.Sprintf("e%s%02d", sign, exp)
		case dp <= 0:
			s = "0." + strings.Repeat("0", -dp) + digits
		case dp >= len(digits):
			s = digits + strings.Repeat("0", dp-len(digits)) + ".0"
		default:
			s = digits[:dp] + "." + digits[dp:]
		}
	}
	if neg {
		s = "-" + s
	}
	return s
}

// pyTypeName：type(x).__name__（错误原因串里要用 Python 的类型名）。
func TypeName(v any) string {
	switch x := v.(type) {
	case nil:
		return "NoneType"
	case bool:
		return "bool"
	case string:
		return "str"
	case json.Number:
		if IsFloatLiteral(x.String()) {
			return "float"
		}
		return "int"
	case float64:
		return "float"
	case int, int64:
		return "int"
	case []any:
		return "list"
	case map[string]any:
		return "dict"
	}
	return fmt.Sprintf("%T", v)
}

// pyInt：Python 的 int(x)。整数原样；浮点向零截断（inf 抛 OverflowError、nan 抛 ValueError）；字符串按
// int(str) 的规矩解析（pyIntFromString）；bool 是 1 / 0；别的类型抛 TypeError。返回的错误就是 Python 会抛的
// 那一个（ValueError / TypeError / OverflowError），调用方不用再包。
// 已知差异：Python 的整数是任意精度，超出 int64 的要到绑进小库那一步才报 OverflowError，这里在转换时就报。
func Int(v any) (int64, error) {
	switch x := v.(type) {
	case json.Number:
		if i, err := strconv.ParseInt(x.String(), 10, 64); err == nil {
			return i, nil
		}
		if IsFloatLiteral(x.String()) {
			return FloatToInt(ParseFloat(x.String()))
		}
		return 0, ErrIntOverflow
	case int64:
		return x, nil
	case int:
		return int64(x), nil
	case float64:
		return FloatToInt(x)
	case string:
		return IntFromString(x)
	case bool:
		if x {
			return 1, nil
		}
		return 0, nil
	case *OD:
		return 0, intTypeError("dict")
	}
	return 0, intTypeError(TypeName(v))
}

// intTypeError：Python 的 int() 对不认的类型报的那一句。
func intTypeError(name string) error {
	return &InternalError{"TypeError", "int() argument must be a string, a bytes-like object or a real number, not '" + name + "'"}
}

// floatToInt：Python 的 int(float)——向零截断；超出 int64 量程的（那边是任意精度整数）在这里就报 OverflowError。
func FloatToInt(f float64) (int64, error) {
	switch {
	case math.IsNaN(f):
		return 0, &ValueError{"cannot convert float NaN to integer"}
	case math.IsInf(f, 0):
		return 0, &InternalError{"OverflowError", "cannot convert float infinity to integer"}
	}
	f = math.Trunc(f)
	if f < -9223372036854775808.0 || f >= 9223372036854775808.0 {
		return 0, ErrIntOverflow
	}
	return int64(f), nil
}

func InvalidInt(s string) error {
	// Python 的文案是 %.200R：repr 截到 200 个字符
	return &ValueError{"invalid literal for int() with base 10: " + Trunc(Repr(s), 200)}
}

// isCSpace：C 的 isspace()——int(str) 首尾跳过的是这几个字符（\x1c–\x1f 不算，和 str.strip() 不同）。
func IsCSpace(c byte) bool {
	switch c {
	case '\t', '\n', '\v', '\f', '\r', ' ':
		return true
	}
	return false
}

// pyDecimalDigit：Unicode 十进制数字（Nd）的数值 0–9；不是给 -1。Nd 的码位是十个一组的连续段，
// 段内偏移量取个位就是数值。
func DecimalDigit(r rune) int {
	if !unicode.Is(unicode.Nd, r) {
		return -1
	}
	start := r
	for unicode.Is(unicode.Nd, start-1) {
		start--
	}
	return int(r-start) % 10
}

// pyIntFromString：Python 的 int(str)，结果不设量程（Python 的整数是任意精度）。两步，照 CPython 的
// PyLong_FromUnicodeObject：
//  1. Unicode 空白换成空格、Unicode 十进制数字（٣、５……）换成 ASCII 数字；碰到别的非 ASCII 字符就停；
//  2. [空白] [正负号] 数字（数字之间可以夹单个下划线） [空白]，别的都不行；空白只认 C 的 isspace()。
//
// 位数上限（sys.get_int_max_str_digits() 的缺省值 4300）只数数字字符：下划线不计、前导零要计——"0" * 5000 在
// 3.12 上同样报错。这一点录在控制面路由金样的 fencing 表里。
// 报错文案 `invalid literal for int() with base 10: %.200R`——repr 的是原串，截到 200 个字符。
func IntBigFromString(s string) (*big.Int, error) {
	runes := Runes(s)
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
		d := DecimalDigit(r)
		if d < 0 {
			buf = append(buf, '?')
			break
		}
		buf = append(buf, byte('0'+d))
	}
	i := 0
	for i < len(buf) && IsCSpace(buf[i]) {
		i++
	}
	neg := false
	if i < len(buf) && (buf[i] == '+' || buf[i] == '-') {
		neg = buf[i] == '-'
		i++
	}
	digits := make([]byte, 0, len(buf)-i)
	prevUnderscore := false
	if i < len(buf) && buf[i] == '_' {
		// 开头的下划线不行
		return nil, InvalidInt(s)
	}
	for i < len(buf) && (buf[i] == '_' || ('0' <= buf[i] && buf[i] <= '9')) {
		if buf[i] == '_' {
			if prevUnderscore {
				// 连续的下划线不行
				return nil, InvalidInt(s)
			}
		} else {
			digits = append(digits, buf[i])
		}
		prevUnderscore = buf[i] == '_'
		i++
	}
	if prevUnderscore || len(digits) == 0 {
		// 末尾的下划线不行；一个数字都没有也不行
		return nil, InvalidInt(s)
	}
	for i < len(buf) && IsCSpace(buf[i]) {
		i++
	}
	if i != len(buf) {
		return nil, InvalidInt(s)
	}
	if len(digits) > MaxStrDigits {
		return nil, &ValueError{fmt.Sprintf("Exceeds the limit (%d digits) for integer string conversion: value has %d digits; "+
			"use sys.set_int_max_str_digits() to increase the limit", MaxStrDigits, len(digits))}
	}
	n, ok := new(big.Int).SetString(string(digits), 10)
	if !ok {
		return nil, InvalidInt(s)
	}
	if neg {
		n.Neg(n)
	}
	return n, nil
}

// IntFromString：Python 的 int(str) 落到 int64——超出量程的（Python 那边是任意精度整数）报 OverflowError。
func IntFromString(s string) (int64, error) {
	n, err := IntBigFromString(s)
	if err != nil {
		return 0, err
	}
	if !n.IsInt64() {
		return 0, ErrIntOverflow
	}
	return n.Int64(), nil
}

// asInt64：小库里的整数值（int64 / 浮点 / 数字字符串按 int() 转）→ *int64，NULL 或转不了的 → nil。
func AsInt64(v any) *int64 {
	if v == nil {
		return nil
	}
	if i, err := Int(v); err == nil {
		return &i
	}
	return nil
}

// asString：小库里的文本值 → *string，NULL → nil（其它类型按 str() 转，与 sqlite 的动态类型一致）。
func AsString(v any) *string {
	if v == nil {
		return nil
	}
	if b, ok := v.([]byte); ok {
		s := string(b)
		return &s
	}
	s := Str(v)
	return &s
}

// pyEq：Python 的 `==`。数字按数值比（301 == 301.0），其余按类型和值比；数组 / 对象逐项比
// （里面再夹着 1 和 1.0 这种 Python 算相等、这里算不等——只影响载荷字段被换成离谱类型的场合）。
func Eq(a, b any) bool {
	if an, aok := a.(json.Number); aok {
		if bn, bok := b.(json.Number); bok {
			af, aerr := an.Float64()
			bf, berr := bn.Float64()
			return aerr == nil && berr == nil && af == bf
		}
		return false
	}
	switch a.(type) {
	case []any, map[string]any:
		switch b.(type) {
		case []any, map[string]any:
			return reflect.DeepEqual(a, b)
		}
		return false
	}
	return a == b
}

// pyRepr：Python 的 str()/repr() 给日志用的近似——错误对象（控制面的 {code, message}）进去，
// 出来是看得懂的 `{'code': 'x', 'message': 'y'}`（键排序；那边是插入序，只影响可读性）。
func Repr(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case string:
		return ReprStr(x)
	case bool, json.Number, float64, int, int64:
		return Str(x)
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, Repr(k)+": "+Repr(x[k]))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case []any:
		parts := make([]string, 0, len(x))
		for _, item := range x {
			parts = append(parts, Repr(item))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	return fmt.Sprint(v)
}

// trunc：按字符截断（Python 的 s[:n]）。
func Trunc(s string, n int) string {
	if Len(s) <= n {
		return s
	}
	return String(Runes(s)[:n])
}

// pyReprStr：Python 的 repr(str)，照 CPython 的 unicode_repr：引号缺省用单引号，串里有单引号而没有双引号时
// 改用双引号；引号字符和反斜杠加反斜杠；\t \n \r 用短写法；其余控制字符（含 0x7f）写 \xHH；非 ASCII 里
// 不可打印的（类别 C* 与 Z*，ASCII 空格除外）写 \xHH / \uHHHH / \UHHHHHHHH，十六进制小写；孤立代理写 \udXXX。
func ReprStr(s string) string {
	quote := byte('\'')
	if strings.ContainsRune(s, '\'') && !strings.ContainsRune(s, '"') {
		quote = '"'
	}
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte(quote)
	for _, r := range Runes(s) {
		switch {
		case r == rune(quote) || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r < ' ' || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r < 0x7f:
			b.WriteRune(r)
		case utf16.IsSurrogate(r) || !unicode.IsPrint(r):
			switch {
			case r <= 0xff:
				fmt.Fprintf(&b, `\x%02x`, r)
			case r <= 0xffff:
				fmt.Fprintf(&b, `\u%04x`, r)
			default:
				fmt.Fprintf(&b, `\U%08x`, r)
			}
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte(quote)
	return b.String()
}

// pydantic 把字符串转成 int 的规矩（ lax 模式，pydantic-core 里是 Rust 写的）：先去掉首尾的
// Unicode 空白（\x1c–\x1f 不算），再认这几种写法——可带符号的十进制整数，可以像 Python 字面量那样
// 在数字之间夹下划线，也可以是以 .0 结尾的小数；别的一律 int_parsing。整数是任意精度的，
// 这里用 big.Int 接着，量程的检查交给调用方。
var IntSyntax = regexp.MustCompile(`^[+-]?[0-9](_?[0-9])*(\.0+)?$`)

// pyParseInt：pydantic 的 int 字段收到字符串时的结果；不合法 → nil, false。
func ParseInt(s string) (*big.Int, bool) {
	s = strings.TrimFunc(s, unicode.IsSpace)
	if !IntSyntax.MatchString(s) {
		return nil, false
	}
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimLeft(s, "+-")
	if i := strings.IndexByte(s, '.'); i >= 0 {
		s = s[:i]
	}
	n, ok := new(big.Int).SetString(strings.ReplaceAll(s, "_", ""), 10)
	if !ok {
		return nil, false
	}
	if neg {
		n.Neg(n)
	}
	return n, true
}

// splitLines：Python 的 str.splitlines()。行边界是 \n、\r、\r\n、\v、\f、\x1c–\x1e（\x1f 不算）、\x85、\u2028、\u2029；
// 空串给空表；末尾的行边界不产生空行（"a\n" → ["a"]，"\n" → [""]）。
func SplitLines(s string) []string {
	if s == "" {
		return nil
	}
	rs := Runes(s)
	var lines []string
	start := 0
	for i := 0; i < len(rs); i++ {
		if !isLineBreak(rs[i]) {
			continue
		}
		lines = append(lines, String(rs[start:i]))
		if rs[i] == '\r' && i+1 < len(rs) && rs[i+1] == '\n' {
			i++
		}
		start = i + 1
	}
	if start < len(rs) {
		lines = append(lines, String(rs[start:]))
	}
	return lines
}

func isLineBreak(r rune) bool {
	switch r {
	case '\n', '\r', '\v', '\f', '\x1c', '\x1d', '\x1e', '\u0085', '\u2028', '\u2029':
		return true
	}
	return false
}

func Strp(s string) *string { return &s }
