// Package pydjson 按 pydantic 的 JSON 模式把值写成 JSON（TypeAdapter(object).dump_json 的写法）。
//
// 控制面的路由都声明成 -> dict，FastAPI 把返回值交给 pydantic 序列化成应答字节——与失败信封走的
// json.dumps（py.Dumps）不是同一条路，写法有三处不同：
//
//   - 浮点：NaN 与 ±Inf 写成 null（json.dumps 是报错）；
//   - 时间：ISO 8601，带时区的写偏移（UTC 写 Z）、不带时区的（Naive）不写，微秒为 0 时不带小数部分
//     （json.dumps 不认识 datetime）；
//   - 含孤立代理字符的字符串：写不了（Python 那边是 PydanticSerializationError，回 500）。
//
// 其余写法相同：浮点的数字是最短的那一串（排法见 floatText，与 repr 有三处不同）、整数原样、字符串只转义 " \ 与
// 0x20 以下的控制字符（非 ASCII 原样）、字典保插入序。认得的值：nil、布尔、整数、浮点、字符串、json.Number（解析时
// 留着原文的数字）、*py.OD /
// py.Custom（保插入序的字典）、键是字符串的 map（按键名排序）、切片与数组（nil 切片是 null）、结构体
// （字段声明序，键名与 omitempty 取 json 标签，规则同 encoding/json）、time.Time、实现了 json.Marshaler 的类型
// （原样写入）。Python 那边的枚举、dataclass 在这里都是「带名字的字符串 / 结构体」，写法相同；bytes、集合这类
// 在这里没有对应的表示（[]byte 报错，写法由调用处明确给出）。
package pydjson

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// Error：Python 那边 pydantic 序列化不了时抛的 PydanticSerializationError。路由返回值走到这里就是 500。
type Error struct{ Msg string }

func (e *Error) Error() string {
	return "PydanticSerializationError: Error serializing to JSON: " + e.Msg
}

// Marshal：把 v 写成 JSON 字节（utf-8）。
func Marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := encode(&b, reflect.ValueOf(v)); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// MarshalString：同 Marshal，返回字符串。
func MarshalString(v any) (string, error) {
	raw, err := Marshal(v)
	return string(raw), err
}

func encode(b *bytes.Buffer, rv reflect.Value) error {
	// 空指针一律是 null：实现了 json.Marshaler 的类型在空指针上调用会崩（Python 那边的 None 就是 null）
	if !rv.IsValid() || (rv.Kind() == reflect.Pointer && rv.IsNil()) {
		b.WriteString("null")
		return nil
	}
	if rv.CanInterface() {
		switch x := rv.Interface().(type) {
		case py.Custom:
			return encodeOD(b, x.Custom())
		case *py.OD:
			return encodeOD(b, x)
		case json.Number:
			return encodeNumber(b, x)
		case json.RawMessage:
			b.Write(x)
			return nil
		case []byte:
			// Python 那边 bytes 会被当成字符串写；这里写不了——要写什么（十六进制？base64？）由调用处明确给出
			return &Error{Msg: "[]byte 不是 JSON 值，要写什么由调用处明确给出"}
		case time.Time:
			return encodeTime(b, x, false)
		case NaiveTime:
			return encodeTime(b, x.Time, true)
		case json.Marshaler:
			raw, err := x.MarshalJSON()
			if err != nil {
				return &Error{Msg: err.Error()}
			}
			b.Write(raw)
			return nil
		}
	}
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface:
		if rv.IsNil() {
			b.WriteString("null")
			return nil
		}
		return encode(b, rv.Elem())
	case reflect.Bool:
		if rv.Bool() {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
		return nil
	case reflect.String:
		return encodeString(b, rv.String())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		b.WriteString(strconv.FormatInt(rv.Int(), 10))
		return nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		b.WriteString(strconv.FormatUint(rv.Uint(), 10))
		return nil
	case reflect.Float32, reflect.Float64:
		encodeFloat(b, rv.Float())
		return nil
	case reflect.Slice, reflect.Array:
		if rv.Kind() == reflect.Slice && rv.IsNil() {
			b.WriteString("null")
			return nil
		}
		b.WriteByte('[')
		for i := 0; i < rv.Len(); i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := encode(b, rv.Index(i)); err != nil {
				return err
			}
		}
		b.WriteByte(']')
		return nil
	case reflect.Map:
		return encodeMap(b, rv)
	case reflect.Struct:
		return encodeStruct(b, rv)
	}
	return &Error{Msg: "无法把 " + rv.Type().String() + " 写成 JSON"}
}

// encodeOD：有序字典按插入序写成对象。
func encodeOD(b *bytes.Buffer, d *py.OD) error {
	b.WriteByte('{')
	for i, k := range d.Keys {
		if i > 0 {
			b.WriteByte(',')
		}
		py.Quote(b, k)
		b.WriteByte(':')
		if err := encode(b, reflect.ValueOf(d.Vals[k])); err != nil {
			return err
		}
	}
	b.WriteByte('}')
	return nil
}

// encodeMap：Go 的 map 没有顺序，键名排序后写。
func encodeMap(b *bytes.Buffer, rv reflect.Value) error {
	if rv.IsNil() {
		b.WriteString("null")
		return nil
	}
	if rv.Type().Key().Kind() != reflect.String {
		return &Error{Msg: "JSON 对象的键得是字符串，不是 " + rv.Type().Key().String()}
	}
	keys := make([]string, 0, rv.Len())
	for _, k := range rv.MapKeys() {
		keys = append(keys, k.String())
	}
	sort.Strings(keys)
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		py.Quote(b, k)
		b.WriteByte(':')
		if err := encode(b, rv.MapIndex(reflect.ValueOf(k).Convert(rv.Type().Key()))); err != nil {
			return err
		}
	}
	b.WriteByte('}')
	return nil
}

// encodeStruct：按字段声明序；json 标签给出键名和 omitempty，规则同 encoding/json。嵌入字段（匿名字段）报错——
// 导出的还是未导出的都报：未导出的嵌入结构体在 encoding/json 里会被悄悄跳过（字段全丢），导出的会摊平，
// 键序说不清。要哪些键按什么顺序写，把字段一个个列出来。
func encodeStruct(b *bytes.Buffer, rv reflect.Value) error {
	b.WriteByte('{')
	first := true
	for i := 0; i < rv.NumField(); i++ {
		f := rv.Type().Field(i)
		if f.Anonymous {
			return &Error{Msg: rv.Type().String() + " 里有嵌入字段 " + f.Name + "，要写哪些键把字段一个个列出来"}
		}
		if f.PkgPath != "" {
			continue
		}
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		fv := rv.Field(i)
		if strings.Contains(opts, "omitempty") && py.IsEmpty(fv) {
			continue
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		py.Quote(b, name)
		b.WriteByte(':')
		if err := encode(b, fv); err != nil {
			return err
		}
	}
	b.WriteByte('}')
	return nil
}

// encodeNumber：解析时留着原文的数字。整数字面量原样写（-0 是整数 0）；浮点字面量按 Python 的 repr(float) 写，
// 超范围的（Python 解析出来是 inf）是 null。
func encodeNumber(b *bytes.Buffer, n json.Number) error {
	lit := n.String()
	if !py.IsFloatLiteral(lit) {
		if lit == "-0" {
			b.WriteString("0")
			return nil
		}
		b.WriteString(lit)
		return nil
	}
	encodeFloat(b, py.ParseFloat(lit))
	return nil
}

// encodeFloat：pydantic 写浮点的写法（floatText）；NaN 与 ±Inf 是 null。
func encodeFloat(b *bytes.Buffer, f float64) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		b.WriteString("null")
		return
	}
	b.WriteString(floatText(f))
}

// floatText：pydantic-core 写有限浮点的写法——数字是最短的那一串（与 Python 的 repr 相同），排法是它里面 ryu 的
// pretty 模式，与 repr 有三处不同：
//
//	值的十进制是 digits × 10^k（digits 是那串最短数字），kk = len(digits) + k 是小数点左边的位数
//	  0 ≤ k 且 kk ≤ 16   整数写法，后面补 .0        1e15 → 1000000000000000.0（repr 是 1e+15）
//	  0 < kk ≤ 16        小数点落在数字里          3.5
//	  -5 < kk ≤ 0        0. 后面补零再写数字        1e-5 → 0.00001（repr 是 1e-05）
//	  只有一位数字         digits e±(kk-1)           1e16 → 1e+16、1e-7 → 1e-7（repr 是 1e-07）
//	  其余               d.ddd e±(kk-1)            1.7976931348623157e+308
//
// 指数带正负号、不补零。
func floatText(f float64) string {
	var b strings.Builder
	if math.Signbit(f) {
		b.WriteByte('-')
	}
	mantissa, expText, _ := strings.Cut(strconv.FormatFloat(math.Abs(f), 'e', -1, 64), "e")
	digits := strings.Replace(mantissa, ".", "", 1)
	exp, _ := strconv.Atoi(expText)
	k := exp - (len(digits) - 1)
	kk := len(digits) + k
	switch {
	case k >= 0 && kk <= 16:
		b.WriteString(digits)
		b.WriteString(strings.Repeat("0", k))
		b.WriteString(".0")
	case kk > 0 && kk <= 16:
		b.WriteString(digits[:kk])
		b.WriteByte('.')
		b.WriteString(digits[kk:])
	case kk > -5 && kk <= 0:
		b.WriteString("0.")
		b.WriteString(strings.Repeat("0", -kk))
		b.WriteString(digits)
	case len(digits) == 1:
		b.WriteString(digits)
		writeExponent(&b, kk-1)
	default:
		b.WriteString(digits[:1])
		b.WriteByte('.')
		b.WriteString(digits[1:])
		writeExponent(&b, kk-1)
	}
	return b.String()
}

func writeExponent(b *strings.Builder, n int) {
	b.WriteByte('e')
	if n >= 0 {
		b.WriteByte('+')
	}
	b.WriteString(strconv.Itoa(n))
}

// encodeString：写法同 json.dumps(ensure_ascii=False)（py.Quote），但孤立代理字符写不了——Python 那边是
// str.encode("utf-8") 报 UnicodeEncodeError。
func encodeString(b *bytes.Buffer, s string) error {
	if err := py.EncodeUTF8(s); err != nil {
		return &Error{Msg: err.Error()}
	}
	py.Quote(b, s)
	return nil
}

// NaiveTime：Python 那边不带时区的 datetime——墙上时间就是它本身，写出来不带时区偏移。Go 的时间总带时区
// （UTC 写 Z），控制面读出来的时间也都带（库里是 timestamptz、now 取 UTC），用不到它；留这个类型是因为 pydantic
// 的写法里有这一条。
type NaiveTime struct{ time.Time }

// Naive：把墙上时间当成不带时区的 datetime。
func Naive(wall time.Time) NaiveTime { return NaiveTime{wall} }

// encodeTime：datetime.isoformat() 的写法——微秒为 0 时不带小数部分，带的话补足六位；带时区且偏移为 0 写 Z，
// 其余写 ±HH:MM；不带时区的什么都不写。
func encodeTime(b *bytes.Buffer, t time.Time, naive bool) error {
	if y := t.Year(); y < 1 || y > 9999 {
		return &Error{Msg: "year " + strconv.Itoa(y) + " is out of range"}
	}
	_, offset := t.Zone()
	s := t.Format("2006-01-02T15:04:05")
	if us := t.Nanosecond() / 1000; us != 0 {
		s += fmt.Sprintf(".%06d", us)
	}
	if naive {
		b.WriteByte('"')
		b.WriteString(s)
		b.WriteByte('"')
		return nil
	}
	switch {
	case offset == 0:
		s += "Z"
	case offset < 0:
		s += fmt.Sprintf("-%02d:%02d", -offset/3600, (-offset%3600)/60)
	default:
		s += fmt.Sprintf("+%02d:%02d", offset/3600, (offset%3600)/60)
	}
	b.WriteByte('"')
	b.WriteString(s)
	b.WriteByte('"')
	return nil
}
