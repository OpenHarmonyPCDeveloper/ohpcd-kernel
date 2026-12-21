package py

// Python 的 json.dumps 在 Go 里的对应。两处用到：
//   - 回响应：Starlette 的 JSONResponse 是 json.dumps(content, ensure_ascii=False, allow_nan=False,
//     separators=(",", ":")) 再 encode("utf-8")——没有尾换行，非 ASCII 原样输出；
//   - 账本里存投递原文：直接调 json.dumps(…, ensure_ascii=False)，用默认分隔符（", " 和 ": "）。
//
// 不用 encoding/json：它会把 < > & 转成 \u003c 这类转义，map 的键没有顺序（Python 那边是插入序），
// 浮点数的写法也不一样。两边回的每个字节都要对得上，所以自己写一个。
//
// 键的顺序靠 od（有序字典）和结构体的字段声明序保着；要按条件决定有哪些键的值自己实现 pyObj。
// 孤立代理字符按 WTF-8 原样写进结果（Python 的 json.dumps 不拒绝它）；要不要报 UnicodeEncodeError
// 由调用方按 Python 的时点决定（encodeUTF8）。

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// encOpts：json.dumps 的分隔符与 ensure_ascii。
type EncOpts struct {
	ItemSep, KeySep string
	// EnsureASCII：ensure_ascii=True——非 ASCII 一律写成 \uXXXX（超出 BMP 的写成代理对）。
	EnsureASCII bool
}

var (
	CompactJSON = EncOpts{ItemSep: ",", KeySep: ":"}   // JSONResponse（separators=(",", ":"))
	SpacedJSON  = EncOpts{ItemSep: ", ", KeySep: ": "} // json.dumps 的默认值
	ASCIIJSON   = EncOpts{ItemSep: ",", KeySep: ":", EnsureASCII: true}
)

// od：有序字典——保住 Python dict 的插入序（已有的键原位替换，位置不变）。
type OD struct {
	Keys []string
	Vals map[string]any
}

// newOD：键值交替着给。
func NewOD(kv ...any) *OD {
	d := &OD{}
	for i := 0; i+1 < len(kv); i += 2 {
		d.Set(kv[i].(string), kv[i+1])
	}
	return d
}

func (d *OD) Set(key string, v any) *OD {
	if d.Vals == nil {
		d.Vals = map[string]any{}
	}
	if _, ok := d.Vals[key]; !ok {
		d.Keys = append(d.Keys, key)
	}
	d.Vals[key] = v
	return d
}

func (d *OD) Get(key string) (any, bool) {
	v, ok := d.Vals[key]
	return v, ok
}

// pyObj：自己决定键序和有哪些键的值。
type Custom interface {
	Custom() *OD
}

// pyDumps：json.dumps(v, ensure_ascii=False, allow_nan=False, separators=(",", ":"))。
// 只有一种错：NaN / Inf（Python 那边是 ValueError: Out of range float values are not JSON compliant）。
func Dumps(v any) (string, error) { return DumpsSeps(v, CompactJSON) }

// DumpsASCII：json.dumps(v, ensure_ascii=True, allow_nan=False, separators=(",", ":"))——控制面令牌的载荷写法。
func DumpsASCII(v any) (string, error) { return DumpsSeps(v, ASCIIJSON) }

func DumpsSeps(v any, o EncOpts) (string, error) {
	var b bytes.Buffer
	if err := o.Encode(&b, reflect.ValueOf(v)); err != nil {
		return "", err
	}
	return b.String(), nil
}

func (o EncOpts) Encode(b *bytes.Buffer, rv reflect.Value) error {
	if !rv.IsValid() {
		b.WriteString("null")
		return nil
	}
	if rv.CanInterface() {
		switch x := rv.Interface().(type) {
		case Custom:
			return o.EncodeOD(b, x.Custom())
		case *OD:
			if x == nil {
				b.WriteString("null")
				return nil
			}
			return o.EncodeOD(b, x)
		case json.Number:
			return pyEncodeNumber(b, x)
		case json.RawMessage:
			b.Write(x)
			return nil
		}
	}
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface:
		if rv.IsNil() {
			b.WriteString("null")
			return nil
		}
		return o.Encode(b, rv.Elem())
	case reflect.Bool:
		if rv.Bool() {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
		return nil
	case reflect.String:
		o.quote(b, rv.String())
		return nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		b.WriteString(strconv.FormatInt(rv.Int(), 10))
		return nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		b.WriteString(strconv.FormatUint(rv.Uint(), 10))
		return nil
	case reflect.Float32, reflect.Float64:
		f := rv.Float()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return &InternalError{"ValueError", "Out of range float values are not JSON compliant: " + FloatRepr(f)}
		}
		b.WriteString(FloatRepr(f))
		return nil
	case reflect.Slice, reflect.Array:
		if rv.Kind() == reflect.Slice && rv.IsNil() {
			b.WriteString("null")
			return nil
		}
		b.WriteByte('[')
		for i := 0; i < rv.Len(); i++ {
			if i > 0 {
				b.WriteString(o.ItemSep)
			}
			if err := o.Encode(b, rv.Index(i)); err != nil {
				return err
			}
		}
		b.WriteByte(']')
		return nil
	case reflect.Map:
		if rv.IsNil() {
			b.WriteString("null")
			return nil
		}
		if rv.Type().Key().Kind() != reflect.String {
			return fmt.Errorf("JSON 对象的键得是字符串，不是 %s", rv.Type().Key())
		}
		keys := make([]string, 0, rv.Len())
		for _, k := range rv.MapKeys() {
			keys = append(keys, k.String())
		}
		sort.Strings(keys) // Go 的 map 没有顺序；要保序的用 od
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteString(o.ItemSep)
			}
			o.quote(b, k)
			b.WriteString(o.KeySep)
			if err := o.Encode(b, rv.MapIndex(reflect.ValueOf(k).Convert(rv.Type().Key()))); err != nil {
				return err
			}
		}
		b.WriteByte('}')
		return nil
	case reflect.Struct:
		return o.EncodeStruct(b, rv)
	}
	return fmt.Errorf("%s 这种值不会写成 JSON", rv.Kind())
}

// encodeOD：有序字典按插入序写成对象。
func (o EncOpts) EncodeOD(b *bytes.Buffer, d *OD) error {
	b.WriteByte('{')
	for i, k := range d.Keys {
		if i > 0 {
			b.WriteString(o.ItemSep)
		}
		o.quote(b, k)
		b.WriteString(o.KeySep)
		if err := o.Encode(b, reflect.ValueOf(d.Vals[k])); err != nil {
			return err
		}
	}
	b.WriteByte('}')
	return nil
}

// encodeStruct：按字段声明序；json 标签给出键名和 omitempty，规则同 encoding/json。
// 嵌入字段（匿名结构体）不展开——那种写法键序说不清，要拆开写。
func (o EncOpts) EncodeStruct(b *bytes.Buffer, rv reflect.Value) error {
	b.WriteByte('{')
	first := true
	for i := 0; i < rv.NumField(); i++ {
		f := rv.Type().Field(i)
		if f.PkgPath != "" {
			continue
		}
		if f.Anonymous {
			return fmt.Errorf("%s 里有嵌入字段 %s，JSON 键序说不清", rv.Type(), f.Name)
		}
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		fv := rv.Field(i)
		if strings.Contains(opts, "omitempty") && IsEmpty(fv) {
			continue
		}
		if !first {
			b.WriteString(o.ItemSep)
		}
		first = false
		o.quote(b, name)
		b.WriteString(o.KeySep)
		if err := o.Encode(b, fv); err != nil {
			return err
		}
	}
	b.WriteByte('}')
	return nil
}

// pyIsEmpty：encoding/json 对 omitempty 的「空」：false / 0 / nil / 长度为 0。
func IsEmpty(rv reflect.Value) bool {
	switch rv.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return rv.Len() == 0
	case reflect.Bool:
		return !rv.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return rv.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return rv.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return rv.Float() == 0
	case reflect.Interface, reflect.Pointer:
		return rv.IsNil()
	}
	return false
}

// pyEncodeNumber：解析时留着原文的数字。整数字面量原样写（-0 是整数 0）；浮点字面量按 Python 的 repr(float) 写
// （1e16 → 1e+16，100.0 → 100.0），超范围的（Python 解析出来是 inf）按 allow_nan=False 报错。
func pyEncodeNumber(b *bytes.Buffer, n json.Number) error {
	lit := n.String()
	if !IsFloatLiteral(lit) {
		if lit == "-0" {
			b.WriteString("0")
			return nil
		}
		b.WriteString(lit)
		return nil
	}
	f := ParseFloat(lit)
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return &InternalError{"ValueError", "Out of range float values are not JSON compliant: " + FloatRepr(f)}
	}
	b.WriteString(FloatRepr(f))
	return nil
}

// pyQuote：json.dumps(ensure_ascii=False) 的字符串写法——只转义 " \ 和 0x00–0x1F（\b \t \n \f \r 用短写法，
// 其余 \u00xx）；非 ASCII 原样输出，0x7F 也原样输出（CPython 只把 0x20 以下当要转义的控制字符；
// ensure_ascii=True 的那条路径才把 0x7F 写成 \u007f，见 quoteASCII）。孤立代理字符（WTF-8 的三字节）也原样写出去。
func Quote(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch c {
			case '"', '\\':
				b.WriteByte('\\')
				b.WriteByte(c)
			case '\b':
				b.WriteString(`\b`)
			case '\f':
				b.WriteString(`\f`)
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				b.WriteString(`\r`)
			case '\t':
				b.WriteString(`\t`)
			default:
				if c < 0x20 {
					fmt.Fprintf(b, `\u%04x`, c)
				} else {
					b.WriteByte(c)
				}
			}
			i++
			continue
		}
		if IsWTF8Surrogate(s, i) {
			b.WriteString(s[i : i+3])
			i += 3
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		b.WriteRune(r)
		i += size
	}
	b.WriteByte('"')
}

// quote：按 ensure_ascii 的取值选字符串写法。
func (o EncOpts) quote(b *bytes.Buffer, s string) {
	if o.EnsureASCII {
		quoteASCII(b, s)
		return
	}
	Quote(b, s)
}

// quoteASCII：json.dumps(ensure_ascii=True) 的字符串写法——ASCII 部分与 Quote 相同（" \ 与控制字符转义，
// 0x20–0x7E 原样），非 ASCII 一律 \uXXXX：超出 BMP 的写成代理对，孤立代理字符（WTF-8 的三字节）按它自己的码点写。
// 小写十六进制（CPython 的 ascii_escape_unichar 用 %04x）。
func quoteASCII(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch c {
			case '"', '\\':
				b.WriteByte('\\')
				b.WriteByte(c)
			case '\b':
				b.WriteString(`\b`)
			case '\f':
				b.WriteString(`\f`)
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				b.WriteString(`\r`)
			case '\t':
				b.WriteString(`\t`)
			default:
				if c < 0x20 || c == 0x7f {
					fmt.Fprintf(b, `\u%04x`, c)
				} else {
					b.WriteByte(c)
				}
			}
			i++
			continue
		}
		var r rune
		if IsWTF8Surrogate(s, i) {
			r = 0xd000 | rune(s[i]&0x0f)<<12 | rune(s[i+1]&0x3f)<<6 | rune(s[i+2]&0x3f)
			i += 3
		} else {
			var size int
			r, size = utf8.DecodeRuneInString(s[i:])
			i += size
		}
		if r > 0xffff {
			r -= 0x10000
			fmt.Fprintf(b, `\u%04x`, 0xd800+(r>>10))
			fmt.Fprintf(b, `\u%04x`, 0xdc00+(r&0x3ff))
		} else {
			fmt.Fprintf(b, `\u%04x`, r)
		}
	}
	b.WriteByte('"')
}
