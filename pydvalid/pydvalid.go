// Package pydvalid 按 pydantic 2.14（lax 模式）的规矩校验 JSON 形状的输入。
//
// 控制面的每个接口都把请求体声明成一个 pydantic 模型（fastapi.Body → ohpcd_control.api.schemas），Go 版要给出
// 一样的结果：哪些输入能过、过了之后各字段是什么值、不过时报哪几条错误（类型、位置、文案），逐项都要对上。
// 规则逐条对照 pydantic-core 的源码移植（字符串 / 整数 / 布尔 / 列表 / 字典 / 模型），时间字符串的解析对照
// speedate（pydantic-core 用的日期时间解析库）。行为以 `control/api` 的金样回放测试为准：金样在部署环境里的
// pydantic 2.14.4 / pydantic_core 2.50.5 上录制，源码按 pydantic-core v2.41.4 读，两者对不上的地方以金样为准。
//
// 输入与输出都是 JSON 形状的值：nil、bool、json.Number（Python 的整数，位数不限）、float64（含 NaN、±Inf）、
// string、[]any、*py.OD（保持键序的字典）。时间字段通过校验后是 time.Time（带时区）或 pydjson.NaiveTime
// （不带时区）。
//
// 只做了控制面用到的那些：裸 BaseModel（没有 model_config）、Optional、长度 / 正则 / 大小约束、list、dict、
// Literal、嵌套模型、field_validator。别的写法（union 的智能匹配、字符串约束的裁剪、strict 模式、序列化别名等）
// 没有移植，api/schemas.go 里出现不了它们。
package pydvalid

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// Kind：字段的类型。Any 对应 typing.Any，任何值都原样通过。
type Kind uint8

const (
	Any Kind = iota
	Str
	Int
	Bool
	Datetime
	List
	Dict
	Literal
	Sub
)

// Type：一个字段的类型与约束（Field(...) 里的参数）。一律用下面的构造函数造，不要手写字面量。
type Type struct {
	Kind     Kind
	Optional bool     // 写成 `X | None`：None 原样通过
	MinLen   int      // 字符串 / 列表：min_length。0 表示没有
	MaxLen   int      // 字符串 / 列表：max_length。0 表示没有
	Pattern  string   // 字符串：pattern 的原文，报错时原样写进文案
	Ge       *int64   // 整数：ge
	Le       *int64   // 整数：le
	Item     *Type    // 列表的元素类型、字典的值类型
	Choices  []string // 字面量的取值
	Model    *Model   // Kind == Sub 时的子模型
	// Strict：布尔字段的 StrictBool——只认真正的布尔值（字符串 "yes" / "no"、0 / 1 不悄悄当成
	// true / false）。其余 Kind 上没有意义
	Strict bool

	re *regexp.Regexp
}

// I64：给 Ge / Le 用的指针。
func I64(n int64) *int64 { return &n }

func AnyOf() Type { return Type{Kind: Any} }

// StrOf：字符串字段，min / max 是长度约束（0 表示没有）。
func StrOf(min, max int) Type { return Type{Kind: Str, MinLen: min, MaxLen: max} }

// StrRe：带正则的字符串字段。写错正则是程序错误，构造时就把问题暴露出来。
func StrRe(pattern string, min, max int) Type {
	return Type{Kind: Str, MinLen: min, MaxLen: max, Pattern: pattern, re: regexp.MustCompile(pattern)}
}

// IntOf：整数字段；ge / le 可以为 nil。
func IntOf(ge, le *int64) Type { return Type{Kind: Int, Ge: ge, Le: le} }

func BoolOf() Type { return Type{Kind: Bool} }

// StrictBoolOf：StrictBool 字段——只认真正的布尔值。
func StrictBoolOf() Type               { return Type{Kind: Bool, Strict: true} }
func DatetimeOf() Type                 { return Type{Kind: Datetime} }
func LiteralOf(choices ...string) Type { return Type{Kind: Literal, Choices: choices} }
func ListOf(item Type, max int) Type   { return Type{Kind: List, Item: &item, MaxLen: max} }

// ListOfRange：list[…] 的 min_length 与 max_length 都给了的写法（Field(…, min_length=…, max_length=…)）。
func ListOfRange(item Type, min, max int) Type {
	return Type{Kind: List, Item: &item, MinLen: min, MaxLen: max}
}
func DictOf(item Type) Type { return Type{Kind: Dict, Item: &item} }
func SubOf(m *Model) Type   { return Type{Kind: Sub, Model: m} }

// Opt：`X | None`。
func (t Type) Opt() Type { t.Optional = true; return t }

// Field：模型的一个字段（模型里的字段按声明序排列）。
type Field struct {
	Name     string
	Type     Type
	Required bool            // 没有缺省值
	Default  any             // 缺省值；没有工厂时用它（nil 就是 None）
	Factory  func() any      // default_factory
	Check    func(any) error // field_validator：类型与约束都通过之后才跑；返回的错误的文案就是 ValueError 的文案
}

// Req：必填字段。
func Req(name string, t Type) Field { return Field{Name: name, Type: t, Required: true} }

// Def：有缺省值的字段。
func Def(name string, t Type, value any) Field { return Field{Name: name, Type: t, Default: value} }

// DefFactory：缺省值由工厂给出（default_factory）。
func DefFactory(name string, t Type, factory func() any) Field {
	return Field{Name: name, Type: t, Factory: factory}
}

// Checked：挂一个字段级校验器（field_validator）。缺省值不经过它（pydantic 的 validate_default 缺省是关的）。
func (f Field) Checked(fn func(any) error) Field { f.Check = fn; return f }

func (f *Field) defaultValue() any {
	if f.Factory != nil {
		return f.Factory()
	}
	return f.Default
}

// Model：一个请求体模型。
type Model struct {
	Name   string
	Fields []Field
	// Check：模型级的补充核对，可有可无。字段逐个核对之后调用：收到原始的请求体与到这时为止的错误，返回最终的
	// 错误表（空 = 通过）。字段级校验器（Field.Check）表达不了的约束用它——例如值是联合类型、每个成员各报一条
	// 错误；需要让位给它的条目由它自己从收到的错误表里去掉。
	Check func(obj *py.OD, issues []Issue) []Issue
}

// Issue：一条校验错误（pydantic 错误表里的一项）。Loc 是相对模型根的路径：字段名、嵌套的字段名、字典的键，
// 列表的下标是 json.Number。
type Issue struct {
	Type string
	Loc  []any
	Msg  string
}

// Validate：校验一份请求体。通过时返回校验后的值（字段按声明序，缺省的补上，多出的键不要）与 nil；
// 不通过时返回 nil 与全部错误（按字段声明序，字段内部按出现顺序）。
func (m *Model) Validate(v any) (*py.OD, []Issue) {
	d, ok := v.(*py.OD)
	if !ok || d == nil {
		return nil, []Issue{{Type: "model_type", Msg: "Input should be a valid dictionary or instance of " + m.Name}}
	}
	out := py.NewOD()
	var issues []Issue
	for i := range m.Fields {
		f := &m.Fields[i]
		raw, present := d.Get(f.Name)
		var val any
		if !present {
			if f.Required {
				issues = append(issues, Issue{Type: "missing", Loc: []any{f.Name}, Msg: "Field required"})
				continue
			}
			val = f.defaultValue()
		} else {
			var faults []*fault
			val, faults = f.Type.apply(raw)
			if len(faults) > 0 {
				for _, ft := range faults {
					issues = append(issues, ft.issue([]any{f.Name}))
				}
				continue
			}
			if f.Check != nil {
				if err := f.Check(val); err != nil {
					issues = append(issues, Issue{Type: "value_error", Loc: []any{f.Name}, Msg: "Value error, " + err.Error()})
					continue
				}
			}
		}
		out.Set(f.Name, val)
	}
	if m.Check != nil {
		issues = m.Check(d, issues)
	}
	if len(issues) > 0 {
		return nil, issues
	}
	return out, nil
}

// ValidateValue：按类型与约束校验一个单值——查询 / 路径 / 请求头参数走这条（FastAPI 对它们逐个调字段的 validate，
// 不经过模型）。通过时返回校验后的值；不通过时返回 nil 与全部错误（Loc 是空的，参数所在的位置由调用方补在前面）。
// 没带这个参数的情况调用方自己处理：必填的报 missing，有缺省值的取缺省值。
func ValidateValue(t Type, v any) (any, []Issue) {
	val, faults := t.apply(v)
	if len(faults) == 0 {
		return val, nil
	}
	issues := make([]Issue, 0, len(faults))
	for _, f := range faults {
		issues = append(issues, f.issue(nil))
	}
	return nil, issues
}

// fault：一个字段内部的失败。typ 是 pydantic 的错误类型，msg 是完整文案；loc 是相对这个字段的路径
// （列表的下标、字典的键、子模型的字段），由列表 / 字典 / 子模型逐层往前面补。
type fault struct {
	typ string
	msg string
	loc []any
}

func f1(typ, msg string) []*fault { return []*fault{{typ: typ, msg: msg}} }

func (f *fault) issue(prefix []any) Issue {
	loc := append(append([]any{}, prefix...), f.loc...)
	return Issue{Type: f.typ, Loc: loc, Msg: f.msg}
}

// under：把一层路径补到一组错误的前面。
func under(path any, faults []*fault) []*fault {
	for _, f := range faults {
		f.loc = append([]any{path}, f.loc...)
	}
	return faults
}

func isNone(v any) bool {
	d, ok := v.(*py.OD)
	return v == nil || (ok && d == nil)
}

// apply：按类型与约束校验一个值。通过时返回校验后的值；不通过时返回 nil 与全部错误。
func (t *Type) apply(v any) (any, []*fault) {
	if t.Optional && isNone(v) {
		return nil, nil
	}
	switch t.Kind {
	case Any:
		return v, nil
	case Str:
		return t.str(v)
	case Int:
		return t.int(v)
	case Bool:
		if t.Strict {
			return strictBoolOf(v)
		}
		return boolOf(v)
	case Datetime:
		return datetimeOf(v)
	case List:
		return t.list(v)
	case Dict:
		return t.dict(v)
	case Literal:
		return literalOf(v, t.Choices)
	case Sub:
		out, issues := t.Model.Validate(v)
		if len(issues) > 0 {
			var faults []*fault
			for _, is := range issues {
				faults = append(faults, &fault{typ: is.Type, msg: is.Msg, loc: is.Loc})
			}
			return nil, faults
		}
		return out, nil
	}
	panic(fmt.Sprintf("pydvalid：没有这种类型 %d", t.Kind))
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// ── 字符串 ───────────────────────────────────────────────────────────────────

func (t *Type) str(v any) (any, []*fault) {
	s, ok := v.(string)
	if !ok {
		return nil, f1("string_type", "Input should be a valid string")
	}
	// 输入先转成 Rust 的字符串——有约束的 str 才这么做（长度、正则都要先转）：带孤立代理字符的在这一步就报，
	// 长度与约束都轮不到。没有约束的 str 原样通过，带孤立代理字符的也通过。
	if t.constrained() && hasLoneSurrogate(s) {
		return nil, f1("string_unicode", msgStringUnicode)
	}
	// 长度按字符数（码点）计；约束依次判，只报第一条
	if n := py.Len(s); n < t.MinLen {
		return nil, f1("string_too_short", fmt.Sprintf("String should have at least %d character%s", t.MinLen, plural(t.MinLen)))
	}
	if t.MaxLen > 0 && py.Len(s) > t.MaxLen {
		return nil, f1("string_too_long", fmt.Sprintf("String should have at most %d character%s", t.MaxLen, plural(t.MaxLen)))
	}
	if t.re != nil && !t.re.MatchString(s) {
		return nil, f1("string_pattern_mismatch", "String should match pattern '"+t.Pattern+"'")
	}
	return s, nil
}

// ── 整数 ─────────────────────────────────────────────────────────────────────

const (
	msgIntType        = "Input should be a valid integer"
	msgIntParsing     = "Input should be a valid integer, unable to parse string as an integer"
	msgIntFromFloat   = "Input should be a valid integer, got a number with a fractional part"
	msgIntParsingSize = "Unable to parse input string as an integer, exceeded maximum size"
	msgFiniteNumber   = "Input should be a finite number"
	msgBoolType       = "Input should be a valid boolean"
	msgBoolParsing    = "Input should be a valid boolean, unable to interpret input"
	msgDatetimeType   = "Input should be a valid datetime"
	msgListType       = "Input should be a valid list"
	msgDictType       = "Input should be a valid dictionary"
	msgStringUnicode  = "Input should be a valid string, unable to parse raw data as a unicode string"
	maxIntStrDigits   = 4300 // jiter 解析整数的位数上限（CPython 3.11 起 int() 的同一条限制）
)

// constrained：str 带长度或正则约束（pydantic-core 里走 StrConstrainedValidator 的那些）。
func (t *Type) constrained() bool { return t.MinLen > 0 || t.MaxLen > 0 || t.re != nil }

// hasLoneSurrogate：字符串里有孤立代理字符（请求体里的 "\ud800" 转义解析出来的），转不成 Rust 的字符串——
// 整数、布尔、时间这些「从字符串转」的校验器都先过这一关，过不了就报 string_unicode。
func hasLoneSurrogate(s string) bool { return py.EncodeUTF8(s) != nil }

func (t *Type) int(v any) (any, []*fault) {
	n, f := intOf(v)
	if f != nil {
		return nil, []*fault{f}
	}
	// 约束按 multiple_of → le → lt → ge → gt 的顺序判（这里只用到 ge / le）
	if t.Le != nil && n.Cmp(new(big.Int).SetInt64(*t.Le)) > 0 {
		return nil, f1("less_than_equal", "Input should be less than or equal to "+strconv.FormatInt(*t.Le, 10))
	}
	if t.Ge != nil && n.Cmp(new(big.Int).SetInt64(*t.Ge)) < 0 {
		return nil, f1("greater_than_equal", "Input should be greater than or equal to "+strconv.FormatInt(*t.Ge, 10))
	}
	return json.Number(n.String()), nil
}

// intOf：lax 模式下的整数——bool 当 0 / 1，Python 的整数原样通过，浮点与字符串各有各的规矩。
func intOf(v any) (*big.Int, *fault) {
	switch x := v.(type) {
	case bool:
		if x {
			return big.NewInt(1), nil
		}
		return new(big.Int), nil
	case json.Number:
		if n, ok := new(big.Int).SetString(string(x), 10); ok {
			return n, nil
		}
		// 带小数点或指数的字面量（请求体里不会有）按浮点处理
		f, err := x.Float64()
		if err != nil {
			return nil, &fault{typ: "int_type", msg: msgIntType}
		}
		return floatAsInt(f)
	case float64:
		return floatAsInt(x)
	case string:
		return strAsInt(x)
	}
	return nil, &fault{typ: "int_type", msg: msgIntType}
}

// floatAsInt：浮点必须是有限值、没有小数部分，并且严格落在 i64 的范围内（两端都取不到：
// float(-2**63) 报的是超出大小，而 Python 的整数 -9223372036854775808 能通过）。
func floatAsInt(f float64) (*big.Int, *fault) {
	switch {
	case math.IsInf(f, 0) || math.IsNaN(f):
		return nil, &fault{typ: "finite_number", msg: msgFiniteNumber}
	case f != math.Trunc(f):
		return nil, &fault{typ: "int_from_float", msg: msgIntFromFloat}
	case float64(math.MinInt64) < f && f < float64(math.MaxInt64):
		return big.NewInt(int64(f)), nil
	}
	return nil, &fault{typ: "int_parsing_size", msg: msgIntParsingSize}
}

// strAsInt：字符串分两步——先让 jiter 按整数口径直接解析；不行再清洗一遍（去首尾空白、正负号、前导零、
// 全是 0 的小数部分、成对的下划线）重新解析。第一步超限报的是「超出大小」，第二步怎么失败都只是「解析不了」。
func strAsInt(s string) (*big.Int, *fault) {
	if hasLoneSurrogate(s) {
		return nil, &fault{typ: "string_unicode", msg: msgStringUnicode}
	}
	n, st := jiterInt(s)
	if st == jiterOK {
		return n, nil
	}
	if st == jiterTooLarge {
		return nil, &fault{typ: "int_parsing_size", msg: msgIntParsingSize}
	}
	c, ok := cleanIntStr(s)
	if !ok {
		return nil, &fault{typ: "int_parsing", msg: msgIntParsing}
	}
	n, st = jiterInt(c)
	if st != jiterOK {
		return nil, &fault{typ: "int_parsing", msg: msgIntParsing}
	}
	return n, nil
}

const (
	jiterOK       = iota // 解析成功
	jiterInvalid         // 不是整数的写法
	jiterTooLarge        // 去掉符号与前导零后超过 4300 位
)

// jiterInt：jiter 的 NumberInt——可选的负号加 ASCII 数字，正号、小数点、下划线一概不认。
func jiterInt(s string) (*big.Int, int) {
	neg := len(s) > 0 && s[0] == '-'
	body := strings.TrimPrefix(s, "-")
	if len(body) == 0 {
		return nil, jiterInvalid
	}
	for i := 0; i < len(body); i++ {
		if body[i] < '0' || body[i] > '9' {
			return nil, jiterInvalid
		}
	}
	digits := strings.TrimLeft(body, "0")
	if len(digits) > maxIntStrDigits {
		return nil, jiterTooLarge
	}
	n := new(big.Int)
	if len(digits) > 0 {
		n.SetString(digits, 10)
	}
	if neg {
		n.Neg(n)
	}
	return n, jiterOK
}

// cleanIntStr：pydantic-core 的 clean_int_str——把 Python 的 int() 能接受、jiter 不接受的写法整理成 jiter 接受的
// 样子。返回 false 表示整理不了（"+-1"、"  x  " 这类）；整理了半天什么都没变的也算失败（说明直接解析已经因为
// 写法失败，再解析一次也一样）。
func cleanIntStr(s string) (string, bool) {
	before := len(s)
	// Rust 的 trim：Unicode White_Space（比 Python 的 str.strip() 窄，U+001C 到 U+001F 不算）
	s = strings.TrimFunc(s, unicode.IsSpace)
	if rest, ok := strings.CutPrefix(s, "+"); ok {
		if strings.HasPrefix(rest, "-") {
			return "", false
		}
		s = rest
	}
	negative := false
	if rest, ok := strings.CutPrefix(s, "-"); ok {
		if strings.HasPrefix(rest, "-") || strings.HasPrefix(rest, "+") {
			return "", false
		}
		negative = true
		s = rest
	}
	s, ok := stripLeadingZeros(s)
	if !ok {
		return "", false
	}
	// 小数部分全是 0 就截掉（"1_000.0" → "1_000"），不按浮点转是为了大整数不丢精度
	if i := strings.IndexByte(s, '.'); i >= 0 {
		if dec := s[i+1:]; len(dec) > 0 && strings.Trim(dec, "0") == "" {
			s = s[:i]
		}
	}
	if stripped, ok := stripUnderscores(s); ok {
		s = stripped
	} else if len(s) == before {
		return "", false
	}
	if negative {
		return "-" + s, true
	}
	return s, true
}

// stripLeadingZeros：去掉前导零（连同夹在其中的下划线）。只剩 0 时留一个（"000" → "0"）；碰到小数点时
// 连前面那个 0 一起留着（"00.0" → "0.0"）；第一个字符不是 0、数字或负号就是整理不了。
func stripLeadingZeros(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	switch c := s[0]; {
	case c == '0':
	case ('1' <= c && c <= '9') || c == '-':
		return s, true
	default:
		return "", false
	}
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case c == '0' || c == '_':
		case ('1' <= c && c <= '9') || c == '-':
			return s[i:], true
		case c == '.':
			return s[i-1:], true
		default:
			return "", false
		}
	}
	return s[len(s)-1:], true
}

// stripUnderscores：去掉数字中间的下划线（"1_000" → "1000"）。首尾是下划线、连续下划线都不行
// （Python 的 int() 同样不接受）。
func stripUnderscores(s string) (string, bool) {
	if strings.HasPrefix(s, "_") || strings.HasSuffix(s, "_") || !strings.Contains(s, "_") || strings.Contains(s, "__") {
		return "", false
	}
	return strings.ReplaceAll(s, "_", ""), true
}

// ── 布尔 ─────────────────────────────────────────────────────────────────────

// boolOf：lax 模式下的布尔。bool 本身；字符串不分大小写（0 / f / n / no / off / false 与 1 / t / y / on / yes / true）；
// 整数只认 0 和 1；浮点先按整数口径转换，转不了的（NaN、±Inf、带小数、绝对值不小于 2^63）报的是类型不符。
func boolOf(v any) (any, []*fault) {
	switch x := v.(type) {
	case bool:
		return x, nil
	case string:
		if hasLoneSurrogate(x) {
			return nil, f1("string_unicode", msgStringUnicode)
		}
		// 不分大小写只认 ASCII 字母（Rust 的 eq_ignore_ascii_case；Go 的 EqualFold 还会把长 s 当成 s）
		falseWords := []string{"f", "n", "no", "off", "false"}
		trueWords := []string{"t", "y", "on", "yes", "true"}
		if x == "0" || eqAnyASCII(x, falseWords) {
			return false, nil
		}
		if x == "1" || eqAnyASCII(x, trueWords) {
			return true, nil
		}
		return nil, f1("bool_parsing", msgBoolParsing)
	case json.Number:
		if n, ok := new(big.Int).SetString(string(x), 10); ok {
			if !n.IsInt64() {
				return nil, f1("bool_type", msgBoolType)
			}
			return intAsBool(n.Int64())
		}
		f, err := x.Float64()
		if err != nil {
			return nil, f1("bool_type", msgBoolType)
		}
		return floatAsBool(f)
	case float64:
		return floatAsBool(x)
	}
	return nil, f1("bool_type", msgBoolType)
}

// strictBoolOf：StrictBool——只认 bool 本身；别的（"yes"、1、0.0 …）一律是类型不符。
func strictBoolOf(v any) (any, []*fault) {
	if b, ok := v.(bool); ok {
		return b, nil
	}
	return nil, f1("bool_type", msgBoolType)
}

// eqAnyASCII：s 与 words 里的某一个不分 ASCII 大小写相同。
func eqAnyASCII(s string, words []string) bool {
	for _, w := range words {
		if len(s) == len(w) && strings.EqualFold(s, w) {
			for i := 0; i < len(s); i++ {
				if s[i] >= utf8.RuneSelf {
					return false
				}
			}
			return true
		}
	}
	return false
}

func floatAsBool(f float64) (any, []*fault) {
	n, fault := floatAsInt(f)
	if fault != nil {
		return nil, f1("bool_type", msgBoolType)
	}
	return intAsBool(n.Int64())
}

func intAsBool(i int64) (any, []*fault) {
	switch i {
	case 0:
		return false, nil
	case 1:
		return true, nil
	}
	return nil, f1("bool_parsing", msgBoolParsing)
}

// ── 列表 / 字典 / 字面量 ─────────────────────────────────────────────────────

// list：元素错误定位到下标、按顺序全部收集；长度超过 max_length 时只报一条 too_long（实际长度就是列表本身的长度）。
func (t *Type) list(v any) (any, []*fault) {
	items, ok := v.([]any)
	if !ok {
		return nil, f1("list_type", msgListType)
	}
	// 长度约束在逐项校验之前判（先上限、后下限），只报这一条
	if t.MaxLen > 0 && len(items) > t.MaxLen {
		return nil, f1("too_long", fmt.Sprintf("List should have at most %d items after validation, not %d", t.MaxLen, len(items)))
	}
	if t.MinLen > 0 && len(items) < t.MinLen {
		return nil, f1("too_short", fmt.Sprintf("List should have at least %d item%s after validation, not %d", t.MinLen, plural(t.MinLen), len(items)))
	}
	out := make([]any, 0, len(items))
	var faults []*fault
	for i, item := range items {
		val, fs := t.Item.apply(item)
		if len(fs) > 0 {
			faults = append(faults, under(json.Number(strconv.Itoa(i)), fs)...)
			continue
		}
		out = append(out, val)
	}
	if len(faults) > 0 {
		return nil, faults
	}
	return out, nil
}

// dict：值的错误定位到键，按键的插入序收集。
func (t *Type) dict(v any) (any, []*fault) {
	d, ok := v.(*py.OD)
	if !ok || d == nil {
		return nil, f1("dict_type", msgDictType)
	}
	out := py.NewOD()
	var faults []*fault
	for _, k := range d.Keys {
		val, fs := t.Item.apply(d.Vals[k])
		if len(fs) > 0 {
			faults = append(faults, under(k, fs)...)
			continue
		}
		out.Set(k, val)
	}
	if len(faults) > 0 {
		return nil, faults
	}
	return out, nil
}

// literalOf：任何不等于取值之一的输入（连非字符串都算）都是 literal_error。
func literalOf(v any, choices []string) (any, []*fault) {
	if s, ok := v.(string); ok {
		// 字符串要先能转成 Rust 的字符串才拿来比；带孤立代理字符的报的是 string_unicode，不是字面量错误
		if hasLoneSurrogate(s) {
			return nil, f1("string_unicode", msgStringUnicode)
		}
		for _, c := range choices {
			if s == c {
				return s, nil
			}
		}
	}
	return nil, f1("literal_error", "Input should be "+expectedChoices(choices))
}

// expectedChoices：pydantic 报字面量错误时列出的取值——一个用单引号，两个用 or 连，三个以上逗号加 or。
func expectedChoices(choices []string) string {
	quoted := make([]string, len(choices))
	for i, c := range choices {
		quoted[i] = "'" + c + "'"
	}
	switch len(quoted) {
	case 1:
		return quoted[0]
	case 2:
		return quoted[0] + " or " + quoted[1]
	}
	return strings.Join(quoted[:len(quoted)-1], ", ") + " or " + quoted[len(quoted)-1]
}
