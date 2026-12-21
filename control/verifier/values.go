package verifier

// verifier.rules（规则集 m0-1）的值模型——规则函数里的 Python 值在 Go 这边的对应：
//
//	None → nil          bool → bool          int → *big.Int（不限位数）     float → float64（含 NaN / ±Inf / 负零）
//	str → string        list → []any         dict → *py.OD（键只有字符串：上报值和验收声明都来自 JSON）
//
// bytes / bytearray / object() / MISSING 这几种只有规则函数的单测会造：[]byte、ByteArray、pyObject、Missing。
// 空表、空字典是不为 nil 的切片和 *py.OD——Python 里 [] 与 None、{} 与 None 是两回事。
//
// 服务里进来的值都是 py.DecodeJSONOrdered 解出来的（数字留着原文，是 json.Number），先过 FromJSON 换成上面的形状：
// 整数字面量是不限位数的整数，带小数点或指数的是浮点（超出 double 范围的按 Python 的规矩给 ±Inf）。

import (
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// ByteArray：Python 的 bytearray（str() 的写法与 bytes 不同：外面多一层 bytearray(…)）。
type ByteArray []byte

// pyObject：Python 的 object()——_show / str() 都写成 <object>。
type pyObject struct{}

// missingType：rules.MISSING 的类型。
type missingType struct{}

// Missing：rules.MISSING——路径没取到值时的占位，与任何合法 JSON 值（含 None）都不同。
var Missing any = missingType{}

// FromJSON：py.DecodeJSONOrdered 解出来的值换成值模型。已经是值模型里的值原样过。
func FromJSON(v any) any {
	switch x := v.(type) {
	case nil, bool, string, float64, *big.Int:
		return x
	case json.Number:
		return numberValue(x)
	case int:
		return big.NewInt(int64(x))
	case int64:
		return big.NewInt(x)
	case *py.OD:
		d := py.NewOD()
		if x != nil {
			for _, k := range x.Keys {
				val, _ := x.Get(k)
				d.Set(k, FromJSON(val))
			}
		}
		return d
	case []any:
		items := make([]any, 0, len(x))
		for _, item := range x {
			items = append(items, FromJSON(item))
		}
		return items
	}
	return v
}

// numberValue：JSON 数字——整数字面量是不限位数的整数（-0 是整数 0），带小数点 / 指数的是浮点。
func numberValue(n json.Number) any {
	lit := n.String()
	if !py.IsFloatLiteral(lit) {
		if b, ok := new(big.Int).SetString(lit, 10); ok {
			return b
		}
	}
	return py.ParseFloat(lit)
}

func isMissing(v any) bool { return v == Missing }

func isBool(v any) bool {
	_, ok := v.(bool)
	return ok
}

// isNumber：rules._is_number——int 或 float，bool 不算（Python 里 bool 是 int 的子类）。
func isNumber(v any) bool {
	switch v.(type) {
	case *big.Int, float64:
		return true
	}
	return false
}

// typeName：type(value).__name__。
func typeName(v any) string {
	switch v.(type) {
	case nil:
		return "NoneType"
	case bool:
		return "bool"
	case *big.Int:
		return "int"
	case float64:
		return "float"
	case string:
		return "str"
	case []any:
		return "list"
	case *py.OD:
		return "dict"
	case []byte:
		return "bytes"
	case ByteArray:
		return "bytearray"
	case pyObject, missingType:
		return "object"
	}
	return fmt.Sprintf("%T", v)
}

// fallback：rules._fallback——进不了 JSON 的值写成 <类型名>；bytes / bytearray 写 <N bytes>。
func fallback(v any) string {
	switch x := v.(type) {
	case []byte:
		return fmt.Sprintf("<%d bytes>", len(x))
	case ByteArray:
		return fmt.Sprintf("<%d bytes>", len(x))
	}
	return "<" + typeName(v) + ">"
}

// repr：Python 的 str() / repr()。None、布尔、数字、bytes 的 str() 与 repr() 写法相同；字符串自己的 str()
// 是原文，列表、字典里的元素一律按 repr 写（字符串带引号、转义）。位数超过 4300 的整数转文本报 ValueError
// （与 Python 同一句）。
func repr(v any) (string, error) {
	if s, ok := v.(string); ok {
		return s, nil
	}
	return reprNested(v)
}

// reprNested：容器里的元素（以及容器本身）的 repr。
func reprNested(v any) (string, error) {
	switch x := v.(type) {
	case string:
		return py.ReprStr(x), nil
	case []any:
		parts := make([]string, 0, len(x))
		for _, item := range x {
			text, err := reprNested(item)
			if err != nil {
				return "", err
			}
			parts = append(parts, text)
		}
		return "[" + strings.Join(parts, ", ") + "]", nil
	case *py.OD:
		parts := make([]string, 0, len(x.Keys))
		for _, k := range x.Keys {
			val, _ := x.Get(k)
			text, err := reprNested(val)
			if err != nil {
				return "", err
			}
			parts = append(parts, py.ReprStr(k)+": "+text)
		}
		return "{" + strings.Join(parts, ", ") + "}", nil
	}
	return reprScalar(v)
}

// reprScalar：不是字符串也不是容器的值的 str() / repr()。
func reprScalar(v any) (string, error) {
	switch x := v.(type) {
	case nil:
		return "None", nil
	case bool:
		if x {
			return "True", nil
		}
		return "False", nil
	case *big.Int:
		if decimalDigits(x) > py.MaxStrDigits {
			return "", &py.ValueError{Msg: "Exceeds the limit (" + strconv.Itoa(py.MaxStrDigits) + " digits) for integer string conversion; " +
				"use sys.set_int_max_str_digits() to increase the limit"}
		}
		return x.String(), nil
	case float64:
		return py.FloatRepr(x), nil
	case []byte:
		return reprBytes(x), nil
	case ByteArray:
		return "bytearray(" + reprBytes(x) + ")", nil
	case pyObject, missingType:
		// Python 写的是 <object object at 0x…>，地址随进程变，没有可比对的写法
		return "<object object at 0x0>", nil
	}
	return "<" + typeName(v) + ">", nil
}

// reprBytes：Python 的 repr(bytes)——引号缺省用单引号，串里有单引号而没有双引号时改用双引号；
// 退格、制表、换行、回车用短写法，其余不可打印的字节写 \xHH。
func reprBytes(b []byte) string {
	quote := byte('\'')
	hasSingle, hasDouble := false, false
	for _, c := range b {
		hasSingle = hasSingle || c == '\''
		hasDouble = hasDouble || c == '"'
	}
	if hasSingle && !hasDouble {
		quote = '"'
	}
	var s strings.Builder
	s.WriteByte('b')
	s.WriteByte(quote)
	for _, c := range b {
		switch {
		case c == quote || c == '\\':
			s.WriteByte('\\')
			s.WriteByte(c)
		case c == '\b':
			s.WriteString(`\b`)
		case c == '\n':
			s.WriteString(`\n`)
		case c == '\r':
			s.WriteString(`\r`)
		case c == '\t':
			s.WriteString(`\t`)
		case c < 0x20 || c >= 0x7f:
			fmt.Fprintf(&s, `\x%02x`, c)
		default:
			s.WriteByte(c)
		}
	}
	s.WriteByte(quote)
	return s.String()
}

// decimalDigits：整数的十进制位数（不算负号）。
func decimalDigits(x *big.Int) int {
	s := x.String()
	if s[0] == '-' {
		return len(s) - 1
	}
	return len(s)
}
