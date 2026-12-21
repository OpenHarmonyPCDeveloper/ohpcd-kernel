package py

import (
	"encoding/json"
	"math"
	"testing"
)

// json.dumps(ensure_ascii=True) 的字符串写法（控制面令牌的载荷走这条）。
// 期望值是本机 CPython `json.dumps(v, ensure_ascii=True, separators=(",", ":"))` 的输出。
func TestDumpsASCII(t *testing.T) {
	for _, tc := range []struct {
		name string
		v    any
		want string
	}{
		{"中文值", NewOD("a", "中文"), `{"a":"\u4e2d\u6587"}`},
		{"超出 BMP 写成代理对", "😀", `"\ud83d\ude00"`},
		{"拉丁字母", "é", `"\u00e9"`},
		{"控制字符", "\x00\x1f\x7f", `"\u0000\u001f\u007f"`},
		{"ASCII 部分照旧只转义引号、反斜杠与控制字符", "q\"b\\n", `"q\"b\\n"`},
		{"非 ASCII 的键", NewOD("键", int64(1)), `{"\u952e":1}`},
		{"行 / 段分隔符也转义", "\u2028\u2029", `"\u2028\u2029"`},
		{"BMP 末位", "\uffff", `"\uffff"`},
		{"BMP 之外的最小码点", "\U00010000", `"\ud800\udc00"`},
		{"短转义与斜杠尖括号原样", "\b\f\n\r\t/<>", `"\b\f\n\r\t/<>"`},
		{"数字写法不变", NewOD("n", 1.5, "big", json.Number("100000000000000000000"), "sci", 1e-07,
			"neg", -0.001, "z", nil, "t", true),
			`{"n":1.5,"big":100000000000000000000,"sci":1e-07,"neg":-0.001,"z":null,"t":true}`},
		{"数组嵌套", []any{"a", NewOD("k", []any{int64(1), nil, true})}, `["a",{"k":[1,null,true]}]`},
		// WTF-8 的孤立代理（Python str 里的 \ud800）：按它自己的码点写
		{"孤立代理", "\xed\xa0\x80\xed\xb0\x81", `"\ud800\udc01"`},
		{"结构体键名也转义", struct {
			Name string `json:"名"`
		}{"x"}, `{"\u540d":"x"}`},
		{"Go map 的键排序后转义", map[string]int{"é": 1, "a": 2}, `{"a":2,"\u00e9":1}`},
	} {
		got, err := DumpsASCII(tc.v)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", tc.name, got, tc.want)
		}
	}
}

// ensure_ascii=False 的两条老路不受影响：非 ASCII 原样输出。
func TestDumpsDefaultStaysRaw(t *testing.T) {
	if got, _ := Dumps(NewOD("a", "中文")); got != `{"a":"中文"}` {
		t.Errorf("Dumps: %s", got)
	}
	if got, _ := DumpsSeps(NewOD("a", "中文", "b", int64(1)), SpacedJSON); got != `{"a": "中文", "b": 1}` {
		t.Errorf("SpacedJSON: %s", got)
	}
	// 两条路只是分隔符不同，ensure_ascii 各管各的
	spacedASCII := EncOpts{ItemSep: ", ", KeySep: ": ", EnsureASCII: true}
	if got, _ := DumpsSeps(NewOD("a", "中文", "b", int64(1)), spacedASCII); got != `{"a": "\u4e2d\u6587", "b": 1}` {
		t.Errorf("spaced + ascii: %s", got)
	}
}

func TestDumpsASCIIRejectsNonFinite(t *testing.T) {
	for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, err := DumpsASCII(v); err == nil {
			t.Errorf("DumpsASCII(%v) 没报错", v)
		}
	}
}
