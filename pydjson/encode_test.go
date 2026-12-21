package pydjson

// 手写的期望值，钉住 pydantic JSON 模式的写法。真正对着 Python 版录下来的那批值在 `control/api` 的
// 信封金样回放里（TestGoldenEnvelopeOK）。

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

func marshal(t *testing.T, v any) string {
	t.Helper()
	raw, err := Marshal(v)
	if err != nil {
		t.Fatalf("写不出来：%v", err)
	}
	return string(raw)
}

func assertMarshalError(t *testing.T, v any, contains string) {
	t.Helper()
	raw, err := Marshal(v)
	if err == nil || !strings.Contains(err.Error(), contains) {
		t.Fatalf("应该报含 %q 的错，得到 %v（%s）", contains, err, raw)
	}
	var se *Error
	if !errors.As(err, &se) {
		t.Fatalf("应该是 *pydjson.Error，得到 %T", err)
	}
}

func TestMarshalScalars(t *testing.T) {
	for _, c := range []struct {
		v    any
		want string
	}{
		{nil, "null"},
		{true, "true"}, {false, "false"},
		{json.Number("0"), "0"}, {json.Number("-7"), "-7"},
		{json.Number("9223372036854775807"), "9223372036854775807"},
		{json.Number("123456789012345678901234567890"), "123456789012345678901234567890"}, // Python 的整数没有位数上限
		{json.Number("-0"), "0"}, // -0 解析出来是整数 0
		{int(3), "3"}, {int8(-3), "-3"}, {int16(300), "300"}, {int32(70000), "70000"},
		{int64(9223372036854775807), "9223372036854775807"},
		{uint(3), "3"}, {uint8(255), "255"}, {uint16(65535), "65535"}, {uint32(4000000000), "4000000000"},
		{uint64(18446744073709551615), "18446744073709551615"},
		{"", `""`},
	} {
		if got := marshal(t, c.v); got != c.want {
			t.Errorf("%#v：得到 %s，想要 %s", c.v, got, c.want)
		}
	}
}

// 浮点用 Python 的 repr；NaN 与 ±Inf 写成 null。
func TestMarshalFloats(t *testing.T) {
	tenth, fifth := 0.1, 0.2
	for _, c := range []struct {
		v    any
		want string
	}{
		{0.0, "0.0"}, {math.Copysign(0, -1), "-0.0"}, {1.0, "1.0"}, {2.5, "2.5"}, {3.5, "3.5"}, {0.1, "0.1"},
		{1e5, "100000.0"}, {1e15, "1000000000000000.0"}, {1234567890123456.0, "1234567890123456.0"},
		{9999999999999998.0, "9999999999999998.0"},
		// 与 Python 的 repr 不同的三处排法：1e15 repr 是 1e+15、1e-5 是 1e-05、1e-7 是 1e-07
		{1e16, "1e+16"}, {1.2345678901234568e16, "1.2345678901234568e+16"}, {1e21, "1e+21"},
		{1e-4, "0.0001"}, {1e-5, "0.00001"}, {1e-6, "1e-6"}, {1e-7, "1e-7"}, {1.5e-7, "1.5e-7"}, {1e-100, "1e-100"},
		{-2.5e-3, "-0.0025"}, {0.000123456789, "0.000123456789"}, {12345.6789, "12345.6789"},
		{5e-324, "5e-324"}, {-5e-324, "-5e-324"}, {1.7976931348623157e308, "1.7976931348623157e+308"},
		{2.2250738585072014e-308, "2.2250738585072014e-308"},
		{tenth + fifth, "0.30000000000000004"}, // 常量表达式会算成精确的 0.3，所以用变量
		{float32(0.1), "0.10000000149011612"},
		{json.Number("1E2"), "100.0"}, {json.Number("1e400"), "null"},
	} {
		if got := marshal(t, c.v); got != c.want {
			t.Errorf("%v：得到 %s，想要 %s", c.v, got, c.want)
		}
	}
	for _, v := range []any{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if got := marshal(t, v); got != "null" {
			t.Errorf("%v：得到 %s，想要 null", v, got)
		}
	}
	if got := marshal(t, py.NewOD("a", math.Inf(1), "b", json.Number("1"))); got != `{"a":null,"b":1}` {
		t.Errorf("得到 %s", got)
	}
}

// 字符串只转义 " \ 与 0x20 以下的控制字符（同 json.dumps(ensure_ascii=False)），其余原样；含孤立代理字符的写不了。
func TestMarshalStrings(t *testing.T) {
	for _, c := range []struct {
		v    string
		want string
	}{
		{"", `""`},
		{"a\"b\\c", `"a\"b\\c"`},
		{"\n\t\r\b\f", `"\n\t\r\b\f"`},
		{"\x00\x01\x1f", `"\u0000\u0001\u001f"`},
		{"\x7f", "\"\x7f\""}, // DEL 不转义
		{"中文", "\"中文\""},
		{"</script> & ' `", "\"</script> & ' `\""}, // < > & 不转义（encoding/json 会）
		{"\U0001F600", "\"\U0001F600\""},
	} {
		if got := marshal(t, c.v); got != c.want {
			t.Errorf("%q：得到 %s，想要 %s", c.v, got, c.want)
		}
	}
	var b bytes.Buffer
	py.WriteRune(&b, 'a')
	py.WriteRune(&b, 0xD800)
	assertMarshalError(t, b.String(), "surrogates not allowed")
}

type pair struct {
	A int    `json:"a"`
	B string `json:"b,omitempty"`
	C []int  `json:"-"`
	d bool   // 未导出的字段不写
}

type quoted string

func (q quoted) MarshalJSON() ([]byte, error) { return []byte(`"<` + string(q) + `>"`), nil }

type embeds struct {
	pair
	Z int `json:"z"`
}

// 字典保插入序，map 按键名排序；空指针 / nil 切片 / nil map 是 null；结构体按字段声明序，规则同 encoding/json。
func TestMarshalCollections(t *testing.T) {
	for _, c := range []struct {
		v    any
		want string
	}{
		{py.NewOD(), "{}"},
		{py.NewOD("b", json.Number("1"), "a", "x", "b", json.Number("2")), `{"b":2,"a":"x"}`},
		{py.NewOD("items", py.NewOD("k", json.Number("1")), "none", nil), `{"items":{"k":1},"none":null}`},
		{map[string]any{"b": json.Number("1"), "a": nil}, `{"a":null,"b":1}`},
		{map[string]string{}, `{}`},
		{map[string]int(nil), `null`},
		{[]any{}, `[]`}, {[]any{json.Number("1"), "a"}, `[1,"a"]`},
		{[]int(nil), `null`}, {[2]int{1, 2}, `[1,2]`},
		{[]*int{new(int), nil}, `[0,null]`},
		{py.NewOD("p", new(int)), `{"p":0}`},
		{pair{A: 1}, `{"a":1}`},
		{pair{A: 1, B: "x", C: []int{9}, d: true}, `{"a":1,"b":"x"}`},
		{struct {
			X int
			Y string `json:"y"`
		}{1, "s"}, `{"X":1,"y":"s"}`},
		{[]pair{{A: 1}, {A: 2, B: "b"}}, `[{"a":1},{"a":2,"b":"b"}]`},
		{map[string]any{"中文": json.Number("1"), "": nil, "a b": true}, `{"":null,"a b":true,"中文":1}`},
	} {
		if got := marshal(t, c.v); got != c.want {
			t.Errorf("%#v：得到 %s，想要 %s", c.v, got, c.want)
		}
	}
}

// time.Time 按 datetime.isoformat() 的写法；Naive 的不写偏移。
func TestMarshalTime(t *testing.T) {
	cst := time.FixedZone("CST", 8*3600)
	for _, c := range []struct {
		v    any
		want string
	}{
		{time.Date(2026, 12, 4, 5, 6, 7, 0, time.UTC), `"2026-12-04T05:06:07Z"`},
		{time.Date(2026, 12, 4, 5, 6, 7, 123456000, time.UTC), `"2026-12-04T05:06:07.123456Z"`},
		{time.Date(2026, 12, 4, 5, 6, 7, 1000, time.UTC), `"2026-12-04T05:06:07.000001Z"`},
		{time.Date(2026, 12, 4, 13, 6, 7, 0, cst), `"2026-12-04T13:06:07+08:00"`},
		{time.Date(2026, 12, 4, 0, 6, 7, 0, time.FixedZone("", -5*3600)), `"2026-12-04T00:06:07-05:00"`},
		{time.Date(2026, 12, 4, 10, 36, 7, 0, time.FixedZone("", 5*3600+1800)), `"2026-12-04T10:36:07+05:30"`},
		{time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC), `"0001-01-01T00:00:00Z"`},
		{time.Date(9999, 12, 31, 23, 59, 59, 999999000, time.UTC), `"9999-12-31T23:59:59.999999Z"`},
		{Naive(time.Date(2026, 12, 4, 5, 6, 7, 0, time.UTC)), `"2026-12-04T05:06:07"`},
		{Naive(time.Date(2026, 12, 4, 5, 6, 7, 500000000, time.UTC)), `"2026-12-04T05:06:07.500000"`},
	} {
		if got := marshal(t, c.v); got != c.want {
			t.Errorf("%v：得到 %s，想要 %s", c.v, got, c.want)
		}
	}
	assertMarshalError(t, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), "year 10000 is out of range")
	assertMarshalError(t, time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC), "year 0 is out of range")
}

// 实现了 json.Marshaler 的类型原样写入（uuid.UUID、控制面的 UUID 都是这样写的）；空指针是 null。
func TestMarshalMarshaler(t *testing.T) {
	id, err := control.ParseUUID("12345678-1234-4234-8234-123456789abc")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		v    any
		want string
	}{
		{quoted("x"), `"<x>"`},
		{py.NewOD("q", quoted("x")), `{"q":"<x>"}`},
		{json.RawMessage(`{"a":1}`), `{"a":1}`},
		{py.NewOD("id", id), `{"id":"12345678-1234-4234-8234-123456789abc"}`},
		{py.NewOD("id", &id), `{"id":"12345678-1234-4234-8234-123456789abc"}`},
		{control.UUID{}, `null`}, // 无效值（NULL）：pgtype 的写法
		{py.NewOD("id", (*control.UUID)(nil)), `{"id":null}`},
		{py.NewOD("q", (*quoted)(nil)), `{"q":null}`},
		{[]control.UUID{id, {}}, `["12345678-1234-4234-8234-123456789abc",null]`},
	} {
		if got := marshal(t, c.v); got != c.want {
			t.Errorf("%#v：得到 %s，想要 %s", c.v, got, c.want)
		}
	}
}

// 写不了的值报错，不悄悄写出别的东西：[]byte（Python 那边当字符串写，这里没有约定的写法）、通道、嵌入字段的结构体。
func TestMarshalUnencodable(t *testing.T) {
	assertMarshalError(t, []byte("ab"), "[]byte")
	assertMarshalError(t, py.NewOD("k", []byte("ab")), "[]byte")
	assertMarshalError(t, make(chan int), "无法把 chan int 写成 JSON")
	assertMarshalError(t, map[int]string{1: "a"}, "键得是字符串")
	assertMarshalError(t, embeds{pair: pair{A: 1}, Z: 2}, "嵌入字段 pair")
	type exported struct {
		pair
		Z int `json:"z"`
	}
	assertMarshalError(t, exported{pair: pair{A: 1}, Z: 2}, "嵌入字段 pair")
}
