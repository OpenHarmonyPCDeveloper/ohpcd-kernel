package py

// JSON 解析，按 CPython json 模块（3.12）的规矩来。请求体是外部发来的：Python 版收什么、拒什么、拒的时候报哪一句、
// 报在第几个字符上，这里都照做——管理端点的 422 和 webhook 的 400 两边才能给出同样的答复。
//
// 与 CPython 的差别只在嵌套深度的上限附近：Python 那边是 RecursionError，阈值由解释器定，还随调用处变几层
// （见 JSONDepthLimit）。这里按调用处给的固定上限判（缺省 JSONDepthLimit；服务进程里解析请求体的那几处各自给
// 实测的数）——正常的 webhook 载荷远用不到，同时挡住靠深层嵌套撑爆递归栈的请求。
//
// 转义出来的孤立代理字符（"\ud800" 这种）Python 留在 str 里，Go 的合法 UTF-8 字符串放不下：解析器按 WTF-8
// 把它写成三字节（ED A0 80 … ED BF BF）原样带着，算一个字符（见 pytext.go）；到回响应那一步序列化失败
// （pyQuote 报错 → 500），对应 Python 那边的 UnicodeEncodeError。

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// pyJSONError：Python 的 json.JSONDecodeError。pos 按字符数计（从 0 起），msg 与 CPython 3.12 一致。
type JSONError struct {
	Pos  int
	Line int
	Col  int
	Msg  string
}

func (e *JSONError) Error() string {
	// str(JSONDecodeError) 的样子："<msg>: line 1 column 7 (char 6)"
	return fmt.Sprintf("%s: line %d column %d (char %d)", e.Msg, e.Line, e.Col, e.Pos)
}

// errJSONTooDeep：嵌套过深。Python 那边是 RecursionError——不是 ValueError，两个端点对它的处理跟坏 JSON 不一样，
// 所以单独成一个错，不并入 pyJSONError。
var ErrJSONTooDeep = errors.New("JSON 嵌套过深")

// tooDeepErr：紧挨着上限的那一层是对象还是数组——Python 的 RecursionError 文案里带着这个词。
type TooDeepErr struct{ object bool }

func (e *TooDeepErr) Error() string { return ErrJSONTooDeep.Error() }
func (e *TooDeepErr) Unwrap() error { return ErrJSONTooDeep }

// wrapTooDeep：只有最里层撞上限的那一次调用把 errJSONTooDeep 换成带词的，外层原样往上传。
func WrapTooDeep(err error, object bool) error {
	if err == ErrJSONTooDeep {
		return &TooDeepErr{object: object}
	}
	return err
}

// recursionError：嵌套过深在 Python 那边冒到顶上的那个 RecursionError。
func RecursionError(err error) *InternalError {
	what := "array"
	var td *TooDeepErr
	if errors.As(err, &td) && td.object {
		what = "object"
	}
	return &InternalError{"RecursionError", "maximum recursion depth exceeded while decoding a JSON " + what + " from a unicode string"}
}

// JSONDepthLimit：直接调用 json.loads 时能接受的最多嵌套层数（顶层容器算第 1 层）。CPython 3.12.3 的扫描器进入
// 第 9998 层容器时报 RecursionError、9997 层能过。
//
// 这个上限还跟调用处有关——解释器当时已经用掉的递归额度要从里面扣。下面几项是在同一个环境里量的：
//
//	模块顶层直接调用            9997 层能过
//	asyncio 任务里              9993 层能过
//	uvicorn 收请求，处理函数里 json.loads(raw)        9992 层能过（接入层的 webhook 路由）
//	uvicorn 收请求，FastAPI 读请求体 request.json()   9991 层能过（新连接上；沿用已有连接时是 9992）
//
// 所以移植某个函数时按它自己的调用方式取数：直接调用的函数用这个常量；服务进程里解析请求体的那几处给各自实测的数
// （DecodeJSONLimit / DecodeJSONOrderedLimit）。
const JSONDepthLimit = 9997

var ErrNotUTF8 = errors.New("不是 UTF-8")

// decodeJSON：与 Python 的 json.loads(bytes) 同规矩——数字保留原文（json.Number），尾部多余内容算错，
// 不是合法 UTF-8 的字节也算错（Go 的标准解码器会把坏字节悄悄换成 U+FFFD，Python 那边是抛 ValueError）。
func DecodeJSON(data []byte) (any, error) {
	v, _, err := DecodeJSONChecked(data)
	return v, err
}

// decodeJSONChecked：decodeJSON 多给一个 lone——解析结果里有孤立代理字符（Python 那边会带着它去回响应，
// 序列化失败回 500）。这里只在响应真的回显了它时才失败，所以调用方只用它来做差分测试。
func DecodeJSONChecked(data []byte) (v any, lone bool, err error) {
	return DecodeJSONCheckedLimit(data, 0)
}

// DecodeJSONCheckedLimit：同 DecodeJSONChecked，嵌套上限由调用方给（见 DecodeJSONLimit）。
func DecodeJSONCheckedLimit(data []byte, limit int) (v any, lone bool, err error) {
	text, loneText, err := DecodeText(data)
	if err != nil {
		return nil, false, err
	}
	p := &jsonParser{rs: Runes(text), limit: limit}
	v, err = p.document()
	return v, loneText || p.lone, err
}

// DecodeJSONLimit：同 DecodeJSON，嵌套上限由调用方给（limit 层能过、第 limit+1 层报过深）。0 表示用 JSONDepthLimit。
func DecodeJSONLimit(data []byte, limit int) (any, error) {
	text, _, err := DecodeText(data)
	if err != nil {
		return nil, err
	}
	p := &jsonParser{rs: Runes(text), limit: limit}
	return p.document()
}

// decodeJSONOrdered：同 decodeJSON，只是对象解析成 od（按插入序，重复的键按第一次出现的位置算）——
// 管理端点校验失败时要把请求体原样回显，键序得跟发来的一样。
func DecodeJSONOrdered(data []byte) (any, error) {
	text, _, err := DecodeText(data)
	if err != nil {
		return nil, err
	}
	p := &jsonParser{rs: Runes(text), ordered: true}
	return p.document()
}

// DecodeJSONOrderedLimit：同 DecodeJSONOrdered，嵌套上限由调用方给（见 DecodeJSONLimit）。
func DecodeJSONOrderedLimit(data []byte, limit int) (any, error) {
	text, _, err := DecodeText(data)
	if err != nil {
		return nil, err
	}
	p := &jsonParser{rs: Runes(text), ordered: true, limit: limit}
	return p.document()
}

// decodeJSONText：与 Python 的 json.loads(str) 同规矩（账本里存的载荷走这条路）。与字节输入只差一处：
// 以 U+FEFF 开头时报错（字节输入把它当 BOM 去掉），文案照 CPython。
func DecodeJSONText(text string) (any, error) {
	v, _, err := DecodeJSONTextChecked(text)
	return v, err
}

// decodeJSONTextOrdered：decodeJSONText 的有序版——对象解析成 od（令牌载荷里的键序留得住）。
func DecodeJSONTextOrdered(text string) (any, error) {
	rs := Runes(text)
	p := &jsonParser{rs: rs, ordered: true}
	if len(rs) > 0 && rs[0] == '\ufeff' {
		return nil, p.errAt(0, "Unexpected UTF-8 BOM (decode using utf-8-sig)")
	}
	return p.document()
}

func DecodeJSONTextChecked(text string) (v any, lone bool, err error) {
	rs := Runes(text)
	p := &jsonParser{rs: rs}
	if len(rs) > 0 && rs[0] == '\ufeff' {
		return nil, false, p.errAt(0, "Unexpected UTF-8 BOM (decode using utf-8-sig)")
	}
	v, err = p.document()
	return v, p.lone, err
}

// decodeText：bytes → str，按 CPython json.detect_encoding 认编码，再严格解码。
//   - 开头是 UTF-32 / UTF-16 / UTF-8 的 BOM 就按它来（utf-8 的 BOM 去掉）；
//   - 没 BOM 的看前四个字节里的 0：00 00 开头是 UTF-32BE，00 XX 是 UTF-16BE，XX 00 00 00 是 UTF-32LE，XX 00 XX XX 是 UTF-16LE；
//   - 其余按 UTF-8。
//
// 严格到 Python 的程度：截断的多字节序列、过长编码都算错；代理码点（UTF-8 字节里的 ED A0 80 起、UTF-16 / UTF-32 里的
// 代理单元，Python 用 surrogatepass 放行）按 WTF-8 原样带着。
func DecodeText(data []byte) (string, bool, error) {
	switch DetectEncoding(data) {
	case "utf-8":
		return DecodeUTF8(data)
	case "utf-8-sig":
		return DecodeUTF8(data[3:])
	case "utf-16":
		if len(data) < 2 {
			return "", false, ErrNotUTF8
		}
		if data[0] == 0xff && data[1] == 0xfe {
			return DecodeUTF16(data[2:], false)
		}
		if data[0] == 0xfe && data[1] == 0xff {
			return DecodeUTF16(data[2:], true)
		}
		return DecodeUTF16(data, false)
	case "utf-16-le":
		return DecodeUTF16(data, false)
	case "utf-16-be":
		return DecodeUTF16(data, true)
	case "utf-32":
		if len(data) < 4 {
			return "", false, ErrNotUTF8
		}
		if bytes.Equal(data[:4], []byte{0xff, 0xfe, 0, 0}) {
			return DecodeUTF32(data[4:], false)
		}
		return DecodeUTF32(data[4:], true)
	case "utf-32-le":
		return DecodeUTF32(data, false)
	default: // "utf-32-be"
		return DecodeUTF32(data, true)
	}
}

func DetectEncoding(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte{0, 0, 0xfe, 0xff}), bytes.HasPrefix(b, []byte{0xff, 0xfe, 0, 0}):
		return "utf-32"
	case bytes.HasPrefix(b, []byte{0xfe, 0xff}), bytes.HasPrefix(b, []byte{0xff, 0xfe}):
		return "utf-16"
	case bytes.HasPrefix(b, []byte{0xef, 0xbb, 0xbf}):
		return "utf-8-sig"
	}
	if len(b) >= 4 {
		if b[0] == 0 {
			if b[1] == 0 {
				return "utf-32-be"
			}
			return "utf-16-be"
		}
		if b[1] == 0 {
			if b[2] == 0 && b[3] == 0 {
				return "utf-32-le"
			}
			return "utf-16-le"
		}
	} else if len(b) == 2 {
		if b[0] == 0 {
			return "utf-16-be"
		}
		if b[1] == 0 {
			return "utf-16-le"
		}
	}
	return "utf-8"
}

// decodeUTF8：严格 UTF-8；唯一放行的是代理码点的三字节编码（ED A0 80 … ED BF BF），按 WTF-8 原样带着。
func DecodeUTF8(data []byte) (string, bool, error) {
	if utf8.Valid(data) {
		return string(data), false, nil
	}
	var b bytes.Buffer
	b.Grow(len(data))
	lone := false
	for i := 0; i < len(data); {
		c := data[i]
		if c < utf8.RuneSelf {
			b.WriteByte(c)
			i++
			continue
		}
		r, size := utf8.DecodeRune(data[i:])
		if r != utf8.RuneError || size != 1 {
			b.Write(data[i : i+size])
			i += size
			continue
		}
		// 0xED 0xA0..0xBF 0x80..0xBF：代理码点的 UTF-8 编码
		if c == 0xed && i+2 < len(data) && data[i+1]&0xe0 == 0xa0 && data[i+2]&0xc0 == 0x80 {
			b.Write(data[i : i+3])
			lone = true
			i += 3
			continue
		}
		return "", false, ErrNotUTF8
	}
	return b.String(), lone, nil
}

func DecodeUTF16(data []byte, bigEndian bool) (string, bool, error) {
	if len(data)%2 != 0 {
		return "", false, ErrNotUTF8
	}
	units := make([]uint16, len(data)/2)
	for i := range units {
		if bigEndian {
			units[i] = uint16(data[2*i])<<8 | uint16(data[2*i+1])
		} else {
			units[i] = uint16(data[2*i+1])<<8 | uint16(data[2*i])
		}
	}
	var b bytes.Buffer
	lone := false
	for i := 0; i < len(units); i++ {
		u := units[i]
		switch {
		case utf16.IsSurrogate(rune(u)) && i+1 < len(units) && utf16.IsSurrogate(rune(units[i+1])):
			r := utf16.DecodeRune(rune(u), rune(units[i+1]))
			if r != utf8.RuneError {
				b.WriteRune(r)
				i++
				continue
			}
			WriteRune(&b, rune(u))
			lone = true
		case utf16.IsSurrogate(rune(u)):
			WriteRune(&b, rune(u))
			lone = true
		default:
			b.WriteRune(rune(u))
		}
	}
	return b.String(), lone, nil
}

func DecodeUTF32(data []byte, bigEndian bool) (string, bool, error) {
	if len(data)%4 != 0 {
		return "", false, ErrNotUTF8
	}
	var b bytes.Buffer
	lone := false
	for i := 0; i < len(data); i += 4 {
		var v uint32
		if bigEndian {
			v = uint32(data[i])<<24 | uint32(data[i+1])<<16 | uint32(data[i+2])<<8 | uint32(data[i+3])
		} else {
			v = uint32(data[i+3])<<24 | uint32(data[i+2])<<16 | uint32(data[i+1])<<8 | uint32(data[i])
		}
		switch {
		case v > utf8.MaxRune:
			return "", false, ErrNotUTF8
		case v >= 0xd800 && v <= 0xdfff:
			WriteRune(&b, rune(v))
			lone = true
		default:
			b.WriteRune(rune(v))
		}
	}
	return b.String(), lone, nil
}

// ── 解析 ──────────────────────────────────────────────────────
//
// 递归下降，结构与 CPython 的 _json.c 一一对应；每处报错的文案和位置都取自那边：
//   - 值起头不对、或者已经到头：「Expecting value」位置在当前字符（到头时 = 长度）；
//   - 字符串没收尾：「Unterminated string starting at」位置在开头的引号；
//   - 字符串里的控制字符 / 不认的转义 / 不全的 \uXXXX：「Invalid control character at」在字符本身，
//     「Invalid \escape」在反斜杠，「Invalid \uXXXX escape」在 u；
//   - 对象的键不是字符串：「Expecting property name enclosed in double quotes」在当前字符（尾逗号、到头都走这里）；
//   - 缺分隔符：「Expecting ':' delimiter」「Expecting ',' delimiter」在当前字符；
//   - 一个值之后还有内容：「Extra data」在跳过空白后的第一个字符。
//
// 数字：整数部分 0 后面不跟数字；小数点和指数后面必须有数字，否则数字在它们之前结束——「1.」「1e」「01」
// 都不是一个数字出错，而是数字提前结束后撞上下一个字符。NaN / Infinity / -Infinity 三个字面量照收（Python 缺省收）。
// 数字一律记成 json.Number（原文），带小数点或指数的按 Python 的规矩当浮点数用。

type jsonParser struct {
	rs      []rune
	i       int
	lone    bool
	ordered bool // 对象解析成 *OD（插入序）而不是 map
	limit   int  // 嵌套上限；0 表示 JSONDepthLimit
}

// depthLimit：这次解析的嵌套上限。
func (p *jsonParser) depthLimit() int {
	if p.limit > 0 {
		return p.limit
	}
	return JSONDepthLimit
}

func (p *jsonParser) errAt(pos int, msg string) error {
	// JSONDecodeError 的行列：行 = pos 之前的换行数 + 1，列 = pos 到上一个换行的距离（没有换行就是 pos + 1）
	e := &JSONError{Pos: pos, Msg: msg, Line: 1, Col: pos + 1}
	for i := pos - 1; i >= 0; i-- {
		if p.rs[i] == '\n' {
			e.Line += strings.Count(string(p.rs[:pos]), "\n")
			e.Col = pos - i
			break
		}
	}
	return e
}

func (p *jsonParser) document() (any, error) {
	p.skipWS()
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.i != len(p.rs) {
		return nil, p.errAt(p.i, "Extra data")
	}
	return v, nil
}

// JSON 只认这四个空白；NBSP、垂直制表、换页都不算。
func (p *jsonParser) skipWS() {
	for p.i < len(p.rs) {
		switch p.rs[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *jsonParser) has(word string) bool {
	return p.i+len(word) <= len(p.rs) && string(p.rs[p.i:p.i+len(word)]) == word
}

func (p *jsonParser) value(depth int) (any, error) {
	if p.i >= len(p.rs) {
		return nil, p.errAt(p.i, "Expecting value")
	}
	switch c := p.rs[p.i]; {
	case c == '"':
		return p.str()
	case c == '{':
		if depth >= p.depthLimit() {
			// 进容器时就判，空的也算（Python 的扫描器在这一步报，文案里说的是这一层的种类）
			return nil, &TooDeepErr{object: true}
		}
		return p.object(depth)
	case c == '[':
		if depth >= p.depthLimit() {
			return nil, &TooDeepErr{}
		}
		return p.array(depth)
	case c == 't':
		return p.word("true", true)
	case c == 'f':
		return p.word("false", false)
	case c == 'n':
		return p.word("null", nil)
	case c == 'N':
		return p.word("NaN", jsonNaN)
	case c == 'I':
		return p.word("Infinity", jsonInf)
	case c == '-':
		if p.has("-Infinity") {
			p.i += len("-Infinity")
			return jsonNegInf, nil
		}
		return p.number()
	case c >= '0' && c <= '9':
		return p.number()
	}
	return nil, p.errAt(p.i, "Expecting value")
}

func (p *jsonParser) word(word string, v any) (any, error) {
	if !p.has(word) {
		return nil, p.errAt(p.i, "Expecting value")
	}
	p.i += len(word)
	return v, nil
}

// 非有限浮点用 float64 装（json.Number 放不下）；后面的 str() / 真值判断都按 Python 的 nan / inf 对待。
var (
	jsonNaN    = math.Float64frombits(nanBits) // json.loads('NaN') 那边的 float('nan')
	jsonInf    = math.Inf(1)
	jsonNegInf = math.Inf(-1)
)

func (p *jsonParser) number() (any, error) {
	start := p.i
	if p.i < len(p.rs) && p.rs[p.i] == '-' {
		p.i++
	}
	if p.i >= len(p.rs) || p.rs[p.i] < '0' || p.rs[p.i] > '9' {
		// 回到 '-' 那里报（只有一个 '-' 时 CPython 报在 '-' 上）
		p.i = start
		return nil, p.errAt(p.i, "Expecting value")
	}
	digits := func() {
		for p.i < len(p.rs) && p.rs[p.i] >= '0' && p.rs[p.i] <= '9' {
			p.i++
		}
	}
	if p.rs[p.i] == '0' {
		p.i++
	} else {
		digits()
	}
	if p.i+1 < len(p.rs) && p.rs[p.i] == '.' && p.rs[p.i+1] >= '0' && p.rs[p.i+1] <= '9' {
		p.i++
		digits()
	}
	if p.i < len(p.rs) && (p.rs[p.i] == 'e' || p.rs[p.i] == 'E') {
		j := p.i + 1
		if j < len(p.rs) && (p.rs[j] == '+' || p.rs[j] == '-') {
			j++
		}
		if j < len(p.rs) && p.rs[j] >= '0' && p.rs[j] <= '9' {
			p.i = j
			digits()
		}
	}
	lit := string(p.rs[start:p.i])
	if !IsFloatLiteral(lit) && lit == "-0" {
		lit = "0" // Python 的 int("-0") 是 0
	}
	return json.Number(lit), nil
}

func (p *jsonParser) str() (string, error) {
	start := p.i
	p.i++
	var b bytes.Buffer
	seg := p.i
	flush := func() {
		if seg < p.i {
			b.WriteString(String(p.rs[seg:p.i]))
		}
	}
	for {
		if p.i >= len(p.rs) {
			return "", p.errAt(start, "Unterminated string starting at")
		}
		c := p.rs[p.i]
		if c == '"' {
			flush()
			p.i++
			return b.String(), nil
		}
		if c == '\\' {
			flush()
			p.i++
			if p.i >= len(p.rs) {
				return "", p.errAt(start, "Unterminated string starting at")
			}
			esc := p.rs[p.i]
			switch esc {
			case '"', '\\', '/':
				b.WriteRune(esc)
			case 'b':
				b.WriteRune('\b')
			case 'f':
				b.WriteRune('\f')
			case 'n':
				b.WriteRune('\n')
			case 'r':
				b.WriteRune('\r')
			case 't':
				b.WriteRune('\t')
			case 'u':
				u := p.i
				hi, ok := p.hex4()
				if !ok {
					return "", p.errAt(u, "Invalid \\uXXXX escape")
				}
				// 高代理后面紧跟一个低代理的 \u 转义才配成对；配不上的各自算孤立的
				low := false
				if hi >= 0xd800 && hi < 0xdc00 && p.i+7 <= len(p.rs) && p.rs[p.i+1] == '\\' && p.rs[p.i+2] == 'u' && IsHex4(p.rs[p.i+3:p.i+7]) {
					low = HexValue(p.rs[p.i+3:p.i+7]) >= 0xdc00
				}
				switch {
				case low:
					lo := HexValue(p.rs[p.i+3 : p.i+7])
					p.i += 6 // 跳到第二个转义的末位，下面统一再往前走一格
					b.WriteRune(utf16.DecodeRune(rune(hi), rune(lo)))
				case hi >= 0xd800 && hi < 0xe000:
					WriteRune(&b, rune(hi))
					p.lone = true
				default:
					b.WriteRune(rune(hi))
				}
			default:
				return "", p.errAt(p.i-1, "Invalid \\escape")
			}
			p.i++
			seg = p.i
			continue
		}
		if c < 0x20 {
			return "", p.errAt(p.i, "Invalid control character at")
		}
		p.i++
	}
}

func IsHex4(rs []rune) bool {
	for _, r := range rs {
		if !IsHex(r) {
			return false
		}
	}
	return len(rs) == 4
}

func IsHex(r rune) bool {
	return r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F'
}

func HexValue(rs []rune) int {
	v := 0
	for _, r := range rs {
		v <<= 4
		switch {
		case r >= '0' && r <= '9':
			v |= int(r - '0')
		case r >= 'a' && r <= 'f':
			v |= int(r-'a') + 10
		default:
			v |= int(r-'A') + 10
		}
	}
	return v
}

// hex4：读 u 后面的四位十六进制；不够四位或有非十六进制的字符 → false（位置不动）。
func (p *jsonParser) hex4() (int, bool) {
	end := p.i + 5
	if end > len(p.rs) || !IsHex4(p.rs[p.i+1:end]) {
		return 0, false
	}
	v := HexValue(p.rs[p.i+1 : end])
	p.i = end - 1
	return v, true
}

func (p *jsonParser) object(depth int) (any, error) {
	// 有序模式给管理端点用：请求体要原样回显，键序不能丢（重复的键按第一次出现的位置算，同 dict）。
	d := NewOD()
	m := map[string]any{}
	put := func(key string, v any) { m[key] = v }
	if p.ordered {
		put = func(key string, v any) { d.Set(key, v) }
	}
	p.i++
	p.skipWS()
	if p.i < len(p.rs) && p.rs[p.i] == '}' {
		p.i++
		return p.result(d, m), nil
	}
	for {
		if p.i >= len(p.rs) || p.rs[p.i] != '"' {
			return nil, p.errAt(p.i, "Expecting property name enclosed in double quotes")
		}
		key, err := p.str()
		if err != nil {
			return nil, err
		}
		p.skipWS()
		if p.i >= len(p.rs) || p.rs[p.i] != ':' {
			return nil, p.errAt(p.i, "Expecting ':' delimiter")
		}
		p.i++
		p.skipWS()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, WrapTooDeep(err, true)
		}
		put(key, v)
		p.skipWS()
		if p.i < len(p.rs) && p.rs[p.i] == ',' {
			p.i++
			p.skipWS()
			continue
		}
		if p.i < len(p.rs) && p.rs[p.i] == '}' {
			p.i++
			return p.result(d, m), nil
		}
		return nil, p.errAt(p.i, "Expecting ',' delimiter")
	}
}

// result：对象解析完了该交哪一个——按解析器的模式二选一。
func (p *jsonParser) result(d *OD, m map[string]any) any {
	if p.ordered {
		return d
	}
	return m
}

func (p *jsonParser) array(depth int) (any, error) {
	arr := []any{}
	p.i++
	p.skipWS()
	if p.i < len(p.rs) && p.rs[p.i] == ']' {
		p.i++
		return arr, nil
	}
	for {
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, WrapTooDeep(err, false)
		}
		arr = append(arr, v)
		p.skipWS()
		if p.i < len(p.rs) && p.rs[p.i] == ',' {
			p.i++
			p.skipWS()
			continue
		}
		if p.i < len(p.rs) && p.rs[p.i] == ']' {
			p.i++
			return arr, nil
		}
		return nil, p.errAt(p.i, "Expecting ',' delimiter")
	}
}
