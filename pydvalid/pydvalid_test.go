package pydvalid

// 校验引擎的单测：把金样回放（`control/api`）里验证过的规矩用少量手写用例钉住，每条用例对应一条规则，
// 改坏了能直接看出是哪条规矩。期望值都与金样对过（金样里同样的输入给出同样的结果）。

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydjson"
)

type want struct {
	typ string
	loc []any
	msg string
}

func validate(m *Model, v any) []Issue {
	_, issues := m.Validate(v)
	return issues
}

// 一条错误也没有时返回校验后的值，有错误时让测试失败。
func okValue(t *testing.T, m *Model, v any, what string) *py.OD {
	t.Helper()
	out, issues := m.Validate(v)
	if len(issues) != 0 {
		t.Fatalf("%s：不该报错，得到 %v", what, issues)
	}
	return out
}

func checkIssues(t *testing.T, got []Issue, want []want, what string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s：得到 %d 条错误 %v，想要 %d 条 %v", what, len(got), got, len(want), want)
	}
	for i, w := range want {
		if got[i].Type != w.typ || got[i].Msg != w.msg || !reflect.DeepEqual(got[i].Loc, w.loc) {
			t.Errorf("%s：第 %d 条得到 %v，想要 %v", what, i, got[i], w)
		}
	}
}

// applyOne：只校验一个值（不经模型），返回校验后的值与错误。
func applyOne(t *testing.T, ty Type, v any) (any, []*fault) {
	t.Helper()
	return ty.apply(v)
}

func faultWants(fs []*fault) []want {
	out := make([]want, len(fs))
	for i, f := range fs {
		out[i] = want{typ: f.typ, loc: f.loc, msg: f.msg}
	}
	return out
}

func loneSurrogate() string {
	var b bytes.Buffer
	py.WriteRune(&b, 0xD800)
	return b.String()
}

// ── 模型 ─────────────────────────────────────────────────────────────────────

func TestModelNotADict(t *testing.T) {
	m := &Model{Name: "M", Fields: []Field{Req("a", AnyOf())}}
	msg := "Input should be a valid dictionary or instance of M"
	for _, v := range []any{nil, []any{}, "", json.Number("1"), true, 1.5, (*py.OD)(nil)} {
		checkIssues(t, validate(m, v), []want{{typ: "model_type", msg: msg}}, "非字典的请求体")
	}
}

func TestModelMissingAndOrder(t *testing.T) {
	m := &Model{Name: "M", Fields: []Field{
		Req("a", AnyOf()), Def("b", AnyOf(), json.Number("1")), Req("c", AnyOf()), Req("d", AnyOf()),
	}}
	body := py.NewOD("d", json.Number("9"), "b", json.Number("2"))
	// 错误按字段声明序，与请求体里的键序无关；多出来的键不报错
	checkIssues(t, validate(m, body), []want{
		{typ: "missing", loc: []any{"a"}, msg: "Field required"},
		{typ: "missing", loc: []any{"c"}, msg: "Field required"},
	}, "缺必填字段")
}

func TestModelOutputShape(t *testing.T) {
	m := &Model{Name: "M", Fields: []Field{
		Req("a", StrOf(0, 0)),
		Def("b", IntOf(nil, nil), json.Number("7")),
		DefFactory("c", ListOf(AnyOf(), 0), func() any { return []any{"fresh"} }),
		Def("d", DictOf(AnyOf()), py.NewOD("k", "v")),
		Def("e", AnyOf().Opt(), nil),
	}}
	body := py.NewOD("zz_extra", json.Number("1"), "a", "x")
	out := okValue(t, m, body, "补缺省值")
	// 结果按声明序；缺省值补上；多出来的键不要；没有值的可选字段是 None
	if !reflect.DeepEqual(out.Keys, []string{"a", "b", "c", "d", "e"}) {
		t.Errorf("结果的键是 %v", out.Keys)
	}
	if out.Vals["a"] != "x" || out.Vals["b"] != json.Number("7") || out.Vals["e"] != nil {
		t.Errorf("结果的值不对：%v", out.Vals)
	}
	if list, ok := out.Vals["c"].([]any); !ok || !reflect.DeepEqual(list, []any{"fresh"}) {
		t.Errorf("c 应当是工厂给的列表，得到 %#v", out.Vals["c"])
	}
	if d, ok := out.Vals["d"].(*py.OD); !ok || len(d.Keys) != 1 || d.Keys[0] != "k" {
		t.Errorf("d 应当是字典 k → v，得到 %#v", out.Vals["d"])
	}

	// default_factory 每次给新的：上一次的结果改了，不影响这一次
	okValue(t, m, body, "第一次").Vals["c"].([]any)[0] = "mutated"
	if list := okValue(t, m, body, "第二次").Vals["c"].([]any); !reflect.DeepEqual(list, []any{"fresh"}) {
		t.Errorf("第二次的 c 受到了第一次的影响：%v", list)
	}
}

func TestValidatorAfterType(t *testing.T) {
	m := &Model{Name: "M", Fields: []Field{
		Def("p", StrOf(0, 0), "bad").Checked(func(any) error { return errors.New("nope") }),
	}}
	// 缺省值不经过字段级校验器
	if v := okValue(t, m, py.NewOD(), "缺省值").Vals["p"]; v != "bad" {
		t.Errorf("缺省值是 %#v", v)
	}
	checkIssues(t, validate(m, py.NewOD("p", "x")), []want{
		{typ: "value_error", loc: []any{"p"}, msg: "Value error, nope"},
	}, "字段级校验器")
	// 类型不符时校验器轮不到
	checkIssues(t, validate(m, py.NewOD("p", json.Number("1"))), []want{
		{typ: "string_type", loc: []any{"p"}, msg: "Input should be a valid string"},
	}, "类型不符")
}

func TestOptionalAndSub(t *testing.T) {
	sub := &Model{Name: "Sub", Fields: []Field{Req("s", StrOf(2, 0))}}
	m := &Model{Name: "M", Fields: []Field{
		Def("x", StrOf(1, 0).Opt(), "d"),
		Def("s", SubOf(sub).Opt(), nil),
	}}
	out := okValue(t, m, py.NewOD("x", nil), "显式的 None")
	if out.Vals["x"] != nil || out.Vals["s"] != nil {
		t.Errorf("可选字段给了 None 应当原样保留：%v", out.Vals)
	}
	if v := okValue(t, m, py.NewOD(), "没给").Vals["x"]; v != "d" {
		t.Errorf("没给的可选字段应当取缺省值，得到 %#v", v)
	}
	checkIssues(t, validate(m, py.NewOD("x", "", "s", py.NewOD("s", "a"), "t", json.Number("1"))), []want{
		{typ: "string_too_short", loc: []any{"x"}, msg: "String should have at least 1 character"},
		{typ: "string_too_short", loc: []any{"s", "s"}, msg: "String should have at least 2 characters"},
	}, "子模型里的错误")
}

// ── 字符串 ───────────────────────────────────────────────────────────────────

func TestStringRules(t *testing.T) {
	ty := StrOf(0, 0)
	for _, v := range []any{nil, json.Number("1"), true, 1.5, []any{}, py.NewOD()} {
		if _, fs := applyOne(t, ty, v); len(fs) != 1 || fs[0].typ != "string_type" {
			t.Errorf("%#v 应当报 string_type，得到 %v", v, fs)
		}
	}
	// 带孤立代理字符的字符串：有约束的 str 要先转成 Rust 的字符串，转不了就报；没有约束的原样通过
	bad := loneSurrogate()
	if v, fs := applyOne(t, ty, bad); len(fs) != 0 || v != bad {
		t.Errorf("没有约束的 str 应当原样通过带孤立代理字符的字符串：得到 %q %v", v, fs)
	}
	for _, c := range []Type{StrOf(1, 0), StrOf(0, 5), StrRe("^a+$", 0, 0)} {
		if _, fs := applyOne(t, c, bad); len(fs) != 1 || fs[0].typ != "string_unicode" || fs[0].msg != msgStringUnicode {
			t.Errorf("有约束的 str 应当报 string_unicode，得到 %v", fs)
		}
	}

	ty = StrOf(3, 5)
	if _, fs := applyOne(t, ty, "ab"); fs[0].msg != "String should have at least 3 characters" {
		t.Errorf("太短的文案：%v", fs)
	}
	if _, fs := applyOne(t, ty, "abcdef"); fs[0].msg != "String should have at most 5 characters" {
		t.Errorf("太长的文案：%v", fs)
	}
	// 长度按字符数计
	if _, fs := applyOne(t, StrOf(2, 2), "中文"); len(fs) != 0 {
		t.Errorf("两个汉字应当正好： %v", fs)
	}
	if _, fs := applyOne(t, StrOf(1, 1), ""); len(fs) != 1 || fs[0].msg != "String should have at least 1 character" {
		t.Errorf("单数的文案：%v", fs)
	}

	// 约束依次判、只报第一条
	ty = StrRe("^a+$", 3, 0)
	if _, fs := applyOne(t, ty, ""); fs[0].typ != "string_too_short" {
		t.Errorf("空串应当先报太短：%v", fs)
	}
	if _, fs := applyOne(t, ty, "bbb"); fs[0].typ != "string_pattern_mismatch" || fs[0].msg != "String should match pattern '^a+$'" {
		t.Errorf("正则的文案：%v", fs)
	}
}

// ── 整数 ─────────────────────────────────────────────────────────────────────

func TestIntFromNumbers(t *testing.T) {
	ty := IntOf(nil, nil)
	cases := []struct {
		v    any
		want string // 校验后的十进制原文；以 ! 开头的是错误类型
	}{
		{true, "1"}, {false, "0"},
		{json.Number("123456789012345678901234567890"), "123456789012345678901234567890"},
		{1.0, "1"}, {-0.0, "0"}, {20000000000.0, "20000000000"},
		{1.5, "!int_from_float"}, {math.NaN(), "!finite_number"}, {math.Inf(1), "!finite_number"},
		{math.Inf(-1), "!finite_number"},
		// 两端都取不到：严格落在 (-2^63, 2^63) 里的整数才行
		{float64(1 << 63), "!int_parsing_size"}, {float64(-(1 << 63)), "!int_parsing_size"},
		{math.Nextafter(float64(1<<63), 0), "9223372036854774784"},
	}
	for _, c := range cases {
		v, fs := applyOne(t, ty, c.v)
		if strings.HasPrefix(c.want, "!") {
			if len(fs) != 1 || fs[0].typ != c.want[1:] {
				t.Errorf("%v 应当报 %s，得到 %v", c.v, c.want[1:], fs)
			}
			continue
		}
		if len(fs) != 0 || v != json.Number(c.want) {
			t.Errorf("%v 应当得到 %s，得到 %#v %v", c.v, c.want, v, fs)
		}
	}
}

func TestIntFromStrings(t *testing.T) {
	ty := IntOf(nil, nil)
	cases := []struct {
		s    string
		want string
	}{
		{"1", "1"}, {"-1", "-1"}, {" 1 ", "1"}, {"+1", "1"}, {"00", "0"}, {"-00", "0"}, {"+0", "0"},
		{"1_000", "1000"}, {"-1_000", "-1000"}, {"1_0_0", "100"}, {"0_000", "0"},
		{"1.0", "1"}, {"1.00", "1"}, {"-1.0", "-1"}, {"+1.0", "1"}, {"-0.0", "0"}, {"0.0", "0"}, {"1_000.0", "1000"},
		{"999999999999999999999999999999", "999999999999999999999999999999"},
		{strings.Repeat("1", 4300), strings.Repeat("1", 4300)},
		{strings.Repeat("0", 4305) + "1", "1"},
		{"1__0", "!int_parsing"}, {"_1", "!int_parsing"}, {"1_", "!int_parsing"}, {"1.5", "!int_parsing"}, {"1.", "!int_parsing"},
		{"1e3", "!int_parsing"}, {"0x10", "!int_parsing"}, {"++1", "!int_parsing"}, {"+-1", "!int_parsing"}, {"--1", "!int_parsing"},
		{"- 1", "!int_parsing"}, {"  x  ", "!int_parsing"}, {"１２", "!int_parsing"},
		// 首尾空白按 Rust 的定义：零宽空格不算空白
		{"\u200b1", "!int_parsing"},
		// 下划线去掉之后有 6000 个字符、3000 位——末尾是下划线，Python 的 int() 也不收
		{strings.Repeat("1_", 3000), "!int_parsing"},
		// 第一步直接解析时超过 4300 位报超出大小；带正号的要先整理再解析，整理后失败只算解析不了
		{strings.Repeat("1", 4301), "!int_parsing_size"}, {"-" + strings.Repeat("1", 4301), "!int_parsing_size"},
		{"+" + strings.Repeat("1", 4301), "!int_parsing"},
		// 带孤立代理字符的字符串转不成 Rust 的字符串，两步解析都轮不到
		{loneSurrogate(), "!string_unicode"}, {"a" + loneSurrogate() + "b", "!string_unicode"},
	}
	for _, c := range cases {
		v, fs := applyOne(t, ty, c.s)
		if strings.HasPrefix(c.want, "!") {
			if len(fs) != 1 || fs[0].typ != c.want[1:] {
				t.Errorf("%q 应当报 %s，得到 %v", c.s[:min(len(c.s), 12)], c.want[1:], fs)
			}
			continue
		}
		if len(fs) != 0 || v != json.Number(c.want) {
			t.Errorf("%q 应当得到 %s…，得到 %#v %v", c.s[:min(len(c.s), 12)], c.want[:min(len(c.want), 12)], v, fs)
		}
	}
}

func TestIntConstraints(t *testing.T) {
	v, fs := applyOne(t, IntOf(I64(1), nil), json.Number("0"))
	if v != nil || len(fs) != 1 || fs[0].typ != "greater_than_equal" || fs[0].msg != "Input should be greater than or equal to 1" {
		t.Errorf("下限：%v %v", v, fs)
	}
	v, fs = applyOne(t, IntOf(nil, I64(64)), json.Number("65"))
	if v != nil || len(fs) != 1 || fs[0].typ != "less_than_equal" || fs[0].msg != "Input should be less than or equal to 64" {
		t.Errorf("上限：%v %v", v, fs)
	}
	// 两条都不满足时先报上限
	_, fs = applyOne(t, IntOf(I64(5), I64(3)), json.Number("4"))
	if len(fs) != 1 || fs[0].typ != "less_than_equal" {
		t.Errorf("上限与下限的先后：%v", fs)
	}
}

// ── 布尔 ─────────────────────────────────────────────────────────────────────

func TestBoolRules(t *testing.T) {
	ty := BoolOf()
	cases := []struct {
		v    any
		want any // true / false / 错误类型
	}{
		{"0", false}, {"1", true}, {"true", true}, {"TRUE", true}, {"yEs", true}, {"Y", true}, {"T", true}, {"ON", true},
		{"false", false}, {"False", false}, {"nO", false}, {"N", false}, {"F", false}, {"OFF", false},
		// 首尾空白不认
		{" true", "bool_parsing"}, {"yes ", "bool_parsing"}, {"01", "bool_parsing"}, {"2", "bool_parsing"}, {"-1", "bool_parsing"},
		{"maybe", "bool_parsing"}, {"✓", "bool_parsing"}, {"1.0", "bool_parsing"},
		{loneSurrogate(), "string_unicode"}, {"a" + loneSurrogate() + "b", "string_unicode"},
		{json.Number("0"), false}, {json.Number("1"), true}, {json.Number("-1"), "bool_parsing"}, {json.Number("2"), "bool_parsing"},
		{json.Number("-9223372036854775808"), "bool_parsing"},
		// 放不进 i64 的整数是类型不符
		{json.Number("9223372036854775808"), "bool_type"}, {json.Number("-9223372036854775809"), "bool_type"},
		{json.Number("1180591620717411303424"), "bool_type"},
		{0.0, false}, {-0.0, false}, {1.0, true}, {2.0, "bool_parsing"},
		// 浮点先按整数口径转换：带小数、NaN、±Inf、绝对值不小于 2^63 的都转不了 → 类型不符
		{1.5, "bool_type"}, {0.5, "bool_type"}, {math.NaN(), "bool_type"}, {math.Inf(1), "bool_type"},
		{1e19, "bool_type"}, {float64(-(1 << 63)), "bool_type"}, {1e-300, "bool_type"},
		{nil, "bool_type"}, {[]any{}, "bool_type"}, {py.NewOD(), "bool_type"},
	}
	for _, c := range cases {
		v, fs := applyOne(t, ty, c.v)
		if s, ok := c.want.(string); ok {
			if len(fs) != 1 || fs[0].typ != s {
				t.Errorf("%#v 应当报 %s，得到 %v", c.v, s, fs)
			}
			continue
		}
		if len(fs) != 0 || v != c.want {
			t.Errorf("%#v 应当得到 %v，得到 %#v %v", c.v, c.want, v, fs)
		}
	}
}

// ── 时间 ─────────────────────────────────────────────────────────────────────

// jsonText：按 pydantic 的 JSON 写法写出（零时区 Z、其余 ±HH:MM、微秒不为零才带六位小数）。
func jsonText(t *testing.T, v any) string {
	t.Helper()
	text, err := pydjson.MarshalString(v)
	if err != nil {
		t.Fatalf("%#v 写不成 JSON: %v", v, err)
	}
	return strings.Trim(text, `"`)
}

func TestDatetimeFromStrings(t *testing.T) {
	ty := DatetimeOf()
	cases := []struct {
		s    string
		want string // JSON 写法；以 ! 开头的是「错误类型: 文案」
	}{
		{"2026-12-04T05:06:07Z", "2026-12-04T05:06:07Z"},
		{"2026-12-04t05:06:07z", "2026-12-04T05:06:07Z"},
		{"2026-12-04 05:06:07", "2026-12-04T05:06:07"},
		{"2026-12-04_12:00:00", "2026-12-04T12:00:00"},
		{"2026-12-04T05:06:07+08:00", "2026-12-04T05:06:07+08:00"},
		{"2026-12-04T05:06:07+0800", "2026-12-04T05:06:07+08:00"},
		{"2026-12-04T05:06:07-00:00", "2026-12-04T05:06:07Z"},
		// 时区的小时与分钟之间要么有冒号，要么紧挨着写；只写小时的不行
		{"2026-12-04T05:06:07+08", "!datetime_from_date_parsing: Input should be a valid datetime or date, unexpected extra characters at the end of the input"},
		{"2026-12-04T05:06:07-05:30", "2026-12-04T05:06:07-05:30"},
		{"2026-12-04T05:06:07+23:59", "2026-12-04T05:06:07+23:59"},
		{"2026-12-04T05:06:07.5Z", "2026-12-04T05:06:07.500000Z"},
		{"2026-12-04T05:06:07,5Z", "2026-12-04T05:06:07.500000Z"},
		{"2026-12-04T05:06:07.123+08:00", "2026-12-04T05:06:07.123000+08:00"},
		// 小数超过六位的直接丢掉，不四舍五入
		{"2026-12-04T05:06:07.1234567", "2026-12-04T05:06:07.123456"},
		{"9999-12-31T23:59:59.9999995Z", "9999-12-31T23:59:59.999999Z"},
		// 不带时区的不带时区段；秒可以不写
		{"2026-12-04T05:06:07", "2026-12-04T05:06:07"},
		{"2026-12-04T05:06", "2026-12-04T05:06:00"},
		{"0001-01-01T00:00:00+14:00", "0001-01-01T00:00:00+14:00"},
		// 只有日期：当天 00:00:00，不带时区
		{"2026-12-04", "2026-12-04T00:00:00"},
		{"2024-02-29", "2024-02-29T00:00:00"},
		// 时间戳：绝对值不超过 2*10^10 按秒，超过按毫秒
		{"0", "1970-01-01T00:00:00Z"}, {"1700000000", "2023-11-14T22:13:20Z"}, {"-1", "1969-12-31T23:59:59Z"},
		{"20000000000", "2603-10-11T11:33:20Z"}, {"20000000001", "1970-08-20T11:33:20.001000Z"},
		{"-20000000001", "1969-05-14T12:26:39.999000Z"},
		{"1.5", "1970-01-01T00:00:01.500000Z"}, {"1.", "1970-01-01T00:00:01Z"}, {".5", "1970-01-01T00:00:00.500000Z"},
		{"1", "1970-01-01T00:00:01Z"},
		// 只有四五个字符的按日期解析时太短，报的是那一路的错误
		{"1e400", "!datetime_from_date_parsing: Input should be a valid datetime or date, input is too short"},
		{"2e10", "!datetime_from_date_parsing: Input should be a valid datetime or date, input is too short"},
		// 解析不了的报的是按日期解析那一路的错误
		{"not-a-date", "!datetime_from_date_parsing: Input should be a valid datetime or date, invalid character in year"},
		{"2026-12-4", "!datetime_from_date_parsing: Input should be a valid datetime or date, input is too short"},
		{"2026-1-04", "!datetime_from_date_parsing: Input should be a valid datetime or date, input is too short"},
		{"10000-01-01", "!datetime_from_date_parsing: Input should be a valid datetime or date, invalid date separator, expected `-`"},
		{"2026-13-04", "!datetime_from_date_parsing: Input should be a valid datetime or date, month value is outside expected range of 1-12"},
		{"2026-02-30", "!datetime_from_date_parsing: Input should be a valid datetime or date, day value is outside expected range"},
		{"2026-12-04T12:00:00.", "!datetime_from_date_parsing: Input should be a valid datetime or date, unexpected extra characters at the end of the input"},
		{"2026-12-04T12:00:60", "!datetime_from_date_parsing: Input should be a valid datetime or date, unexpected extra characters at the end of the input"},
		{"99999999999999999999", "!datetime_from_date_parsing: Input should be a valid datetime or date, invalid date separator, expected `-`"},
		{"9223372036854775807", "!datetime_from_date_parsing: Input should be a valid datetime or date, dates after 9999 are not supported as unix timestamps"},
		{"-9223372036854775808", "!datetime_from_date_parsing: Input should be a valid datetime or date, dates before 0000 are not supported as unix timestamps"},
		{"9223372036854775808", "!datetime_from_date_parsing: Input should be a valid datetime or date, invalid date separator, expected `-`"},
		// 年号 0 的结果 pydantic 不收
		{"0000-01-01", "!datetime_parsing: Input should be a valid datetime, year 0 is out of range"},
		// 带孤立代理字符的字符串转不成 Rust 的字符串，报的不是解析错误
		{loneSurrogate(), "!string_unicode: " + msgStringUnicode},
	}
	for _, c := range cases {
		v, fs := applyOne(t, ty, c.s)
		if strings.HasPrefix(c.want, "!") {
			typ, msg, _ := strings.Cut(c.want[1:], ": ")
			if len(fs) != 1 || fs[0].typ != typ || fs[0].msg != msg {
				t.Errorf("%q 应当报 %s，得到 %v", c.s, c.want[1:], fs)
			}
			continue
		}
		if len(fs) != 0 || jsonText(t, v) != c.want {
			t.Errorf("%q 应当得到 %s，得到 %s %v", c.s, c.want, jsonText(t, v), fs)
		}
	}
}

func TestDatetimeFromNumbers(t *testing.T) {
	ty := DatetimeOf()
	numbers := []struct {
		v    any
		want string
	}{
		{json.Number("0"), "1970-01-01T00:00:00Z"},
		{json.Number("253402300799"), "1978-01-11T21:31:40.799000Z"},
		{json.Number("253402300800"), "1978-01-11T21:31:40.800000Z"},
		{json.Number("253402300799000"), "9999-12-31T23:59:59Z"},
		{json.Number("-62135596800"), "1968-01-12T20:06:43.200000Z"},
		{0.5, "1970-01-01T00:00:00.500000Z"},
	}
	for _, c := range numbers {
		v, fs := applyOne(t, ty, c.v)
		if len(fs) != 0 || jsonText(t, v) != c.want {
			t.Errorf("%v 应当得到 %s，得到 %s %v", c.v, c.want, jsonText(t, v), fs)
		}
	}
	bad := []struct {
		v    any
		want string
	}{
		{json.Number("253402300800000"), "datetime_parsing: Input should be a valid datetime, dates after 9999 are not supported as unix timestamps"},
		{json.Number("1180591620717411303424"), "datetime_parsing: Input should be a valid datetime, dates after 9999 are not supported as unix timestamps"},
		{json.Number("-9223372036854775809"), "datetime_parsing: Input should be a valid datetime, dates before 0000 are not supported as unix timestamps"},
		{math.NaN(), "datetime_parsing: Input should be a valid datetime, NaN values not permitted"},
		{math.Inf(1), "datetime_parsing: Input should be a valid datetime, dates after 9999 are not supported as unix timestamps"},
		{true, "datetime_type: Input should be a valid datetime"},
		{[]any{}, "datetime_type: Input should be a valid datetime"},
		{py.NewOD(), "datetime_type: Input should be a valid datetime"},
	}
	for _, c := range bad {
		_, fs := applyOne(t, ty, c.v)
		if len(fs) != 1 || fs[0].typ+": "+fs[0].msg != c.want {
			t.Errorf("%v 应当报 %s，得到 %v", c.v, c.want, fs)
		}
	}
	// 连浮点都放不下的整数是类型不符（10**400）
	if _, fs := applyOne(t, ty, json.Number(strings.Repeat("1", 400))); len(fs) != 1 || fs[0].typ != "datetime_type" {
		t.Errorf("10**400 得到 %v", fs)
	}
}

func TestDatetimeZoneKeepsWallClock(t *testing.T) {
	v, _ := applyOne(t, DatetimeOf(), "2026-12-04T05:06:07+08:00")
	when, ok := v.(time.Time)
	if !ok {
		t.Fatalf("带时区的时间应当是 time.Time，得到 %T", v)
	}
	// 墙上的时间就是输入里写的那个，时区是 +08:00；换算成 UTC 才是前一天 21:06:07
	if h, m, s := when.Clock(); h != 5 || m != 6 || s != 7 {
		t.Errorf("墙上时间是 %02d:%02d:%02d", h, m, s)
	}
	if _, offset := when.Zone(); offset != 8*3600 {
		t.Errorf("时区偏移是 %d 秒", offset)
	}
	if utc := when.UTC(); utc.Hour() != 21 || utc.Day() != 3 {
		t.Errorf("UTC 是 %s", utc.Format(time.RFC3339))
	}
	v, _ = applyOne(t, DatetimeOf(), "2026-12-04T05:06:07")
	if _, ok := v.(pydjson.NaiveTime); !ok {
		t.Fatalf("不带时区的时间应当是 pydjson.NaiveTime，得到 %T", v)
	}
}

func TestDatetimeInternals(t *testing.T) {
	// speedate 的整数解析：每一步都查溢出，带负号时多收一个 i64 的最小值
	cases := []struct {
		s    string
		n    int64
		bad  byte
		good bool
	}{
		{"1", 1, 0, true}, {"+1", 1, 0, true}, {"-1", -1, 0, true}, {"000", 0, 0, true},
		{"9223372036854775807", math.MaxInt64, 0, true}, {"-9223372036854775808", math.MinInt64, 0, true},
		{"9223372036854775808", 0, '8', false}, {"+9223372036854775808", 0, '8', false},
		{"18446744073709551620", 0, '0', false}, {"", 0, 0, false}, {"-", 0, '-', false}, {"+", 0, '+', false},
		{"1.5", 0, '.', false}, {"1a", 0, 'a', false}, {"- 1", 0, ' ', false},
	}
	for _, c := range cases {
		n, bad, ok := sdIntParse(c.s)
		if ok != c.good || (ok && n != c.n) || (!ok && bad != c.bad) {
			t.Errorf("sdIntParse(%q) 得到 %d %q %v", c.s, n, bad, ok)
		}
	}

	// 时间戳分界：绝对值不超过 2*10^10 按秒，超过按毫秒（毫秒里不满一秒的换算成微秒，负数向下取整）
	waters := []struct {
		ts      int64
		seconds int64
		micro   int
		ok      bool
	}{
		{20_000_000_000, 20_000_000_000, 0, true},
		{20_000_000_001, 20_000_000, 1000, true},
		{-20_000_000_001, -20_000_001, 999_000, true},
		{-62_167_219_200_001, -62_167_219_201, 999_000, true},
	}
	for _, c := range waters {
		seconds, micro, e := watershed(c.ts)
		if e != sdOK || seconds != c.seconds || micro != c.micro {
			t.Errorf("watershed(%d) 得到 %d %d %d", c.ts, seconds, micro, e)
		}
	}
	if _, _, e := watershed(math.MinInt64); e != sdTooSmall {
		t.Errorf("i64 最小值应当报超出下限，得到 %d", e)
	}

	// 时间戳 → 年月日（speedate 的估算法）
	calc := []struct {
		sec   int64
		year  int
		month int
		day   int
		rest  int
	}{
		{0, 1970, 1, 1, 0}, {1_654_560_000, 2022, 6, 7, 0}, {-1, 1969, 12, 31, 86399},
		{unix0000, 0, 1, 1, 0}, {unix9999, 9999, 12, 31, 86399},
		{951_782_400, 2000, 2, 29, 0}, // 闰日
	}
	for _, c := range calc {
		d, rest, e := fromTimestampCalc(c.sec)
		if e != sdOK || d.year != c.year || d.month != c.month || d.day != c.day || rest != c.rest {
			t.Errorf("fromTimestampCalc(%d) 得到 %v %d %d", c.sec, d, rest, e)
		}
	}
	if _, _, e := fromTimestampCalc(unix0000 - 1); e != sdTooSmall {
		t.Errorf("0000 年之前应当报超出下限，得到 %d", e)
	}
	if _, _, e := fromTimestampCalc(unix9999 + 1); e != sdTooLarge {
		t.Errorf("9999 年之后应当报超出上限，得到 %d", e)
	}
	for y, leap := range map[int64]bool{2000: true, 1900: false, 2024: true, 2023: false, 1600: true} {
		if isLeapYear(y) != leap {
			t.Errorf("%d 年是不是闰年判错了", y)
		}
	}
	// 只按日期解析时，时间戳必须恰好是某天的零点
	if _, e := parseDateBytes("1"); e != sdNotExact {
		t.Errorf("parseDateBytes(1) 得到 %d", e)
	}
	if d, e := parseDateBytes("0"); e != sdOK || d != (sdDate{1970, 1, 1}) {
		t.Errorf("parseDateBytes(0) 得到 %v %d", d, e)
	}
	if _, e := parseDateBytes("2026-12-04T00:00:00"); e != sdExtraCharacters {
		t.Errorf("只按日期解析时后面多出来的字符算错，得到 %d", e)
	}

	// Rust 浮点转整数的饱和转换
	if satI64(1e300) != math.MaxInt64 || satI64(-1e300) != math.MinInt64 || satI64(math.NaN()) != 0 || satI64(2.9) != 2 {
		t.Error("satI64 不对")
	}
	if satU32(1e300) != math.MaxUint32 || satU32(-1.5) != 0 || satU32(2.9) != 2 {
		t.Error("satU32 不对")
	}
}

// ── 列表 / 字典 / 字面量 ─────────────────────────────────────────────────────

func TestListRules(t *testing.T) {
	ty := ListOf(StrOf(0, 0), 3)
	for _, v := range []any{nil, "x", json.Number("1"), py.NewOD()} {
		if _, fs := applyOne(t, ty, v); len(fs) != 1 || fs[0].typ != "list_type" {
			t.Errorf("%#v 应当报 list_type", v)
		}
	}
	// 超长只报一条，不再看元素
	_, fs := applyOne(t, ty, []any{json.Number("1"), json.Number("1"), json.Number("1"), json.Number("1")})
	checkIssues(t, issuesOf(fs), []want{{typ: "too_long", msg: "List should have at most 3 items after validation, not 4"}}, "超长")
	// 元素的错误定位到下标，全部收集
	_, fs = applyOne(t, ty, []any{"a", json.Number("1"), "b"})
	checkIssues(t, issuesOf(fs), []want{
		{typ: "string_type", loc: []any{json.Number("1")}, msg: "Input should be a valid string"},
	}, "元素")
	// Optional 的列表给了 None 原样通过
	if v, fs := applyOne(t, ty.Opt(), nil); v != nil || len(fs) != 0 {
		t.Errorf("None 得到 %#v %v", v, fs)
	}
	// 嵌套列表：下标一层层往前面补
	nested := ListOf(ListOf(StrOf(0, 0), 0), 0)
	_, fs = applyOne(t, nested, []any{[]any{"a", json.Number("1")}})
	checkIssues(t, issuesOf(fs), []want{{typ: "string_type", loc: []any{json.Number("0"), json.Number("1")}, msg: "Input should be a valid string"}}, "嵌套")
}

func issuesOf(fs []*fault) []Issue {
	out := make([]Issue, 0, len(fs))
	for _, f := range fs {
		is := f.issue(nil)
		if len(is.Loc) == 0 {
			is.Loc = nil
		}
		out = append(out, is)
	}
	return out
}

func TestDictRules(t *testing.T) {
	ty := DictOf(IntOf(nil, nil))
	for _, v := range []any{nil, "x", []any{}, (*py.OD)(nil)} {
		if _, fs := applyOne(t, ty, v); len(fs) != 1 || fs[0].typ != "dict_type" {
			t.Errorf("%#v 应当报 dict_type", v)
		}
	}
	// 值的错误定位到键，按键的插入序；通过的值是校验后的（bool 按整数口径转成了 1）
	_, fs := applyOne(t, ty, py.NewOD("b", "x", "a", json.Number("1"), "c", 1.5, "d", true))
	checkIssues(t, issuesOf(fs), []want{
		{typ: "int_parsing", loc: []any{"b"}, msg: msgIntParsing},
		{typ: "int_from_float", loc: []any{"c"}, msg: msgIntFromFloat},
	}, "值的错误")
	v, _ := applyOne(t, ty, py.NewOD("b", "2", "a", json.Number("1")))
	if d := v.(*py.OD); !reflect.DeepEqual(d.Keys, []string{"b", "a"}) || d.Vals["b"] != json.Number("2") {
		t.Errorf("结果应当保持键序、值是校验后的，得到 %v", d)
	}
	// dict[str, Any]：值原样通过（连嵌套的结构也不动）
	raw := py.NewOD("k", []any{json.Number("1"), py.NewOD("n", nil)})
	v, _ = applyOne(t, DictOf(AnyOf()), raw)
	if d := v.(*py.OD); len(d.Keys) != 1 || len(d.Vals["k"].([]any)) != 2 {
		t.Errorf("Any 的值原样通过：%#v", d)
	}
}

func TestLiteralRules(t *testing.T) {
	cases := []struct {
		choices []string
		msg     string
	}{
		{[]string{"push"}, "Input should be 'push'"},
		{[]string{"push", "pull_request"}, "Input should be 'push' or 'pull_request'"},
		{[]string{"push", "pull_request", "workflow_dispatch", "schedule"},
			"Input should be 'push', 'pull_request', 'workflow_dispatch' or 'schedule'"},
	}
	for _, c := range cases {
		ty := LiteralOf(c.choices...)
		for _, v := range []any{nil, json.Number("1"), true, []any{}, py.NewOD(), "Push", "pus"} {
			_, fs := applyOne(t, ty, v)
			if len(fs) != 1 || fs[0].typ != "literal_error" || fs[0].msg != c.msg {
				t.Errorf("%#v 得到 %v", v, fs)
			}
		}
		if v, fs := applyOne(t, ty, c.choices[0]); len(fs) != 0 || v != c.choices[0] {
			t.Errorf("取值之内的字符串应当通过：%v %v", v, fs)
		}
	}
}

func TestCleanIntStr(t *testing.T) {
	cases := []struct {
		s    string
		want string
		ok   bool
	}{
		{" 1 ", "1", true}, {"+1", "1", true}, {"-1", "-1", true}, {"000", "0", true}, {"0_000", "0", true},
		{"1.00", "1", true}, {"-1.0", "-1", true}, {"1_000", "1000", true},
		{"1_000.0", "1000", true}, {"-1_000", "-1000", true}, {"00.0", "0", true},
		// 整理不了的
		{"+-1", "", false}, {"-+1", "", false}, {"--1", "", false}, {"_1", "", false}, {"1__0", "", false},
		{"x", "", false}, {"", "", false}, {".5", "", false},
		// 整理了半天什么都没变的也算失败
		{"1", "", false},
		// 负号只是暂时拿掉、返回时再加回去，不算「什么都没变」
		{"-1", "-1", true},
		// 整理了但还留着下划线的，原样交出去（后面解析自然失败）
		{"+1_", "1_", true},
	}
	for _, c := range cases {
		got, ok := cleanIntStr(c.s)
		if ok != c.ok || got != c.want {
			t.Errorf("cleanIntStr(%q) 得到 %q %v，想要 %q %v", c.s, got, ok, c.want, c.ok)
		}
	}
}
