package verifier

// 验收规则集（纯函数、无 IO）。
//
// 取值与比较的小工具这一半：有界字符串（Show / Clip）、路径解析与取值（ParsePath / Resolve）、
// 严格相等（Eq）与六个操作符（Compare）。内核的四条规则和入口在 evaluate.go，功能包登记的规则在 register.go。

import (
	"bytes"
	"errors"
	"math"
	"math/big"
	"strings"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	RulesetVersion = "m0-1"

	CheckArtifact  = "artifact_exists"
	CheckFormat    = "format"
	CheckTest      = "test"
	CheckAssertion = "assertion"
)

// Operators：断言支持的操作符。
var Operators = map[string]bool{"eq": true, "ne": true, "gte": true, "lte": true, "contains": true, "exists": true}

const (
	MaxFailures = 20  // 一条 assertion Check 里最多列这么多条失败明细
	ShowLimit   = 120 // 进 detail 的外部值截断到这个长度
)

// 递归上限。Python 那边：Show 走 json 的编码器，数的是嵌套层数，与调用栈的深浅无关（Python 3.12.3 实测：
// 直接调用、多压 50 层调用栈再调用，上限都是 9997 层；第 9998 层报 RecursionError，Show 退回 <类型名>）。
// Eq 是 Python 递归，额度随调用处变，下面是经各条调用路径量的数（层 = _eq 的调用深度，最外层算第 1 层）。
// 服务进程里的调用栈比录制时深几层，临界处可能差一两层；正常的上报值远用不到。
const (
	ShowDepthLimit   = 9997
	EqDepthDirect    = 498  // 直接调 Eq
	EqDepthEvaluate  = 496  // Evaluate → 断言 → Compare 的 eq / ne
	EqDepthContains  = 495  // Evaluate → 断言 → Compare 的 contains（多一层生成器帧）
	PyRecursionLimit = 1000 // sys.getrecursionlimit() 的缺省值，只是记下来
)

var (
	errShowRecursion = errors.New("嵌套过深")
	errShowDigits    = errors.New("整数位数超限")
	errShowType      = errors.New("值不是 JSON 形状")
	errRecursion     = &py.InternalError{Kind: "RecursionError", Msg: "maximum recursion depth exceeded"}
	errIndexRange    = &py.InternalError{Kind: "IndexError", Msg: "list index out of range"}
	errIndexSize     = &py.InternalError{Kind: "IndexError", Msg: "cannot fit 'int' into an index-sized integer"}
	errBadPath       = errors.New("路径形状不对")
)

// ─────────────────────────────────────────────────────────────
// 有界字符串
// ─────────────────────────────────────────────────────────────

// Show：rules._show——任意值 → 有界字符串。外部值进 detail 的唯一通道：不产生浮点，不会被截成半个事实。
// 写法是 json.dumps(value, ensure_ascii=False, default=_fallback)——bytes、object() 这类进不了 JSON 的值写成
// "<类型名>"；写不出来（嵌套过深、整数位数超限）时整个值退回 <类型名>。超过 ShowLimit 个字符截断，末尾加省略号。
func Show(v any) string {
	if isMissing(v) {
		return "<missing>"
	}
	var b bytes.Buffer
	if err := (&jsonEncoder{withFallback: true}).encode(&b, v); err != nil {
		return fallback(v)
	}
	return clipText(b.String(), ShowLimit)
}

// DumpsJSON：json.dumps(value, ensure_ascii=False)——值模型里的值写成 JSON 文本（分隔符是缺省的 ", " 和 ": "，
// 字典按插入序，非有限浮点写成 NaN / Infinity）。判定结果要写进审计链、要回放比对时用。
// 进不了 JSON 的值（bytes、object() 这些只有测试才造的）报 errShowType。
func DumpsJSON(v any) (string, error) {
	var b bytes.Buffer
	if err := (&jsonEncoder{}).encode(&b, v); err != nil {
		return "", err
	}
	return b.String(), nil
}

// clipText：超过 limit 个字符的截到 limit 个，末尾加省略号。
func clipText(text string, limit int) string {
	if py.Len(text) <= limit {
		return text
	}
	return py.Trunc(text, limit) + "…"
}

type jsonEncoder struct {
	depth        int  // 正在写着的容器层数
	withFallback bool // default=_fallback：进不了 JSON 的值写成 "<类型名>"（只有 Show 用）
}

func (e *jsonEncoder) encode(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case *big.Int:
		if decimalDigits(x) > py.MaxStrDigits {
			return errShowDigits
		}
		b.WriteString(x.String())
	case float64:
		b.WriteString(jsonFloatText(x))
	case string:
		py.Quote(b, x)
	case []any:
		return e.encodeList(b, x)
	case *py.OD:
		return e.encodeDict(b, x)
	default:
		if !e.withFallback {
			return errShowType
		}
		py.Quote(b, fallback(v))
	}
	return nil
}

// enter：进一层容器。超过上限就是 Python 那边的 RecursionError。
func (e *jsonEncoder) enter() error {
	e.depth++
	if e.depth > ShowDepthLimit {
		return errShowRecursion
	}
	return nil
}

func (e *jsonEncoder) encodeList(b *bytes.Buffer, items []any) error {
	if err := e.enter(); err != nil {
		return err
	}
	b.WriteByte('[')
	for i, item := range items {
		if i > 0 {
			b.WriteString(", ")
		}
		if err := e.encode(b, item); err != nil {
			return err
		}
	}
	b.WriteByte(']')
	e.depth--
	return nil
}

func (e *jsonEncoder) encodeDict(b *bytes.Buffer, d *py.OD) error {
	if err := e.enter(); err != nil {
		return err
	}
	b.WriteByte('{')
	for i, k := range d.Keys {
		if i > 0 {
			b.WriteString(", ")
		}
		py.Quote(b, k)
		b.WriteString(": ")
		val, _ := d.Get(k)
		if err := e.encode(b, val); err != nil {
			return err
		}
	}
	b.WriteByte('}')
	e.depth--
	return nil
}

// jsonFloatText：json.dumps 里浮点的写法——有限的是 repr(float)，非有限的写成 NaN / Infinity / -Infinity。
func jsonFloatText(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	return py.FloatRepr(f)
}

// Clip：rules._clip——短标识（path / op）原文截断：先 str()，去掉 NUL，不加 JSON 引号。
// str() 只对位数超过 4300 的整数报错（ValueError），这里照原样返回。
func Clip(v any) (string, error) {
	text, err := repr(v)
	if err != nil {
		return "", err
	}
	return clipText(strings.ReplaceAll(text, "\x00", ""), ShowLimit), nil
}

// ─────────────────────────────────────────────────────────────
// 路径
// ─────────────────────────────────────────────────────────────

// ParsePath：rules.parse_path——'a.b[0].c' → ["a", "b", 0, "c"]。下标是 *big.Int（Python 的 int 不限位数）。
// 形状不对、不是字符串报 ValueError——不猜、不放宽。
//
// 形状：(名字 | [下标])（.名字 | [下标]）*。名字是一个或多个不是 . [ ] 的字符（换行、空格都算名字字符），
// 下标是一个或多个 Unicode 十进制数字（re 的 \d；int() 也认这些数字）。下标位数超过 4300 时 int() 报的
// ValueError 原样返回。
func ParsePath(path any) ([]any, error) {
	s, ok := path.(string)
	if !ok {
		text, err := repr(path)
		if err != nil {
			return nil, err
		}
		return nil, &py.ValueError{Msg: "invalid path: " + text}
	}
	tokens, err := scanPath(s)
	if err != nil {
		if err == errBadPath {
			return nil, &py.ValueError{Msg: "invalid path: " + py.ReprStr(s)}
		}
		return nil, err
	}
	return tokens, nil
}

// scanPath：按形状扫描一遍，顺手切出名字和下标。与 Python 那边的正则等价：名字在 . [ ] 三种字符前停下，
// 回退一步也接不上后面的部分（名字字符里没有 . 和 [）。
func scanPath(s string) ([]any, error) {
	rs := py.Runes(s)
	tokens := []any{}
	i := 0
	readName := func(at int) (int, error) {
		start := at
		for at < len(rs) && rs[at] != '.' && rs[at] != '[' && rs[at] != ']' {
			at++
		}
		if at == start {
			return at, errBadPath
		}
		tokens = append(tokens, py.String(rs[start:at]))
		return at, nil
	}
	readIndex := func(at int) (int, error) {
		at++ // 跳过 [
		start := at
		for at < len(rs) && py.DecimalDigit(rs[at]) >= 0 {
			at++
		}
		if at == start || at >= len(rs) || rs[at] != ']' {
			return at, errBadPath
		}
		digits := make([]byte, at-start)
		for k := start; k < at; k++ {
			digits[k-start] = byte('0' + py.DecimalDigit(rs[k]))
		}
		n, err := py.IntBigFromString(string(digits))
		if err != nil {
			return at, err
		}
		tokens = append(tokens, n)
		return at + 1, nil
	}
	var err error
	if i < len(rs) && rs[i] == '[' {
		if i, err = readIndex(i); err != nil {
			return nil, err
		}
	} else if i, err = readName(i); err != nil {
		return nil, err
	}
	for i < len(rs) {
		switch rs[i] {
		case '.':
			if i, err = readName(i + 1); err != nil {
				return nil, err
			}
		case '[':
			if i, err = readIndex(i); err != nil {
				return nil, err
			}
		default:
			return nil, errBadPath
		}
	}
	return tokens, nil
}

// Resolve：rules.resolve——沿路径取值。没取到时 value 是 Missing（与取到 None 区分开）。
// 下标是 *big.Int（负数按 Python 的规矩从末尾数），名字是 string。负下标越界报 IndexError。
func Resolve(root any, tokens []any) (found bool, value any, err error) {
	current := root
	for _, token := range tokens {
		switch t := token.(type) {
		case *big.Int:
			items, ok := current.([]any)
			if !ok {
				return false, Missing, nil
			}
			index := t
			if t.Sign() < 0 {
				// 负下标从末尾数；离末尾太远是 IndexError
				if !t.IsInt64() {
					return false, Missing, errIndexSize
				}
				index = new(big.Int).Add(t, big.NewInt(int64(len(items))))
				if index.Sign() < 0 {
					return false, Missing, errIndexRange
				}
			}
			if index.Sign() < 0 || !index.IsInt64() || index.Int64() >= int64(len(items)) {
				return false, Missing, nil
			}
			current = items[index.Int64()]
		case string:
			d, ok := current.(*py.OD)
			if !ok {
				return false, Missing, nil
			}
			v, has := d.Get(t)
			if !has {
				return false, Missing, nil
			}
			current = v
		default:
			return false, Missing, nil
		}
	}
	return true, current, nil
}

// ─────────────────────────────────────────────────────────────
// 比较
// ─────────────────────────────────────────────────────────────

// Eq：rules._eq 的直接调用——严格相等：bool 只等于 bool；数字按数值比（1 == 1.0，整数与浮点按精确值比，
// 2**53 + 1 != float(2**53 + 1)）；容器逐元素递归（Python 里 True == 1、1 == 1.0 == True，对验收来说太宽）。
// 两边嵌套超过 EqDepthDirect 层时报 RecursionError（Python 那边没人接这个错，一路抛出）。
func Eq(a, b any) (bool, error) { return eqLevel(a, b, 1, EqDepthDirect) }

// eqLevel：level 是 _eq 的调用深度，最外层算第 1 层。
func eqLevel(a, b any, level, maxLevel int) (bool, error) {
	if level > maxLevel {
		return false, errRecursion
	}
	if aIsBool, bIsBool := isBool(a), isBool(b); aIsBool || bIsBool {
		return aIsBool && bIsBool && a == b, nil
	}
	if isNumber(a) && isNumber(b) {
		return numbersEqual(a, b), nil
	}
	if typeName(a) != typeName(b) {
		return false, nil
	}
	switch x := a.(type) {
	case []any:
		y := b.([]any)
		if len(x) != len(y) {
			return false, nil
		}
		for i := range x {
			eq, err := eqLevel(x[i], y[i], level+1, maxLevel)
			if err != nil || !eq {
				return false, err
			}
		}
		return true, nil
	case *py.OD:
		y := b.(*py.OD)
		if !sameKeys(x, y) {
			return false, nil
		}
		for _, k := range x.Keys {
			v, _ := x.Get(k)
			w, _ := y.Get(k)
			eq, err := eqLevel(v, w, level+1, maxLevel)
			if err != nil || !eq {
				return false, err
			}
		}
		return true, nil
	}
	// None、字符串、bytes、object()：按值比（object() 按 Python 那边是按身份）
	return a == b, nil
}

// sameKeys：a.keys() == b.keys()。
func sameKeys(a, b *py.OD) bool {
	if len(a.Keys) != len(b.Keys) {
		return false
	}
	for _, k := range a.Keys {
		if _, has := b.Get(k); !has {
			return false
		}
	}
	return true
}

// numbersEqual：两边的都是数字时 Python 的 a == b。NaN 不等于任何值（包括自己）。
func numbersEqual(a, b any) bool {
	ord, ok := cmpNumbers(a, b)
	return ok && ord == 0
}

// cmpNumbers：两边的都是数字时 Python 的 <、==、>：-1 / 0 / 1。有一边是 NaN 就比不出大小，ok 为 false。
// 整数与浮点按精确值比：两边都换成 big.Float（整数任意位、浮点 53 位有效数字，都是精确的），Inf 也认。
func cmpNumbers(a, b any) (int, bool) {
	if f, ok := a.(float64); ok && math.IsNaN(f) {
		return 0, false
	}
	if f, ok := b.(float64); ok && math.IsNaN(f) {
		return 0, false
	}
	if x, ok := a.(*big.Int); ok {
		if y, ok := b.(*big.Int); ok {
			return x.Cmp(y), true
		}
	}
	return toBigFloat(a).Cmp(toBigFloat(b)), true
}

func toBigFloat(v any) *big.Float {
	if n, ok := v.(*big.Int); ok {
		return new(big.Float).SetInt(n)
	}
	return new(big.Float).SetFloat64(v.(float64))
}

// Compare：rules._compare——返回 (是否通过, 不通过的原因码)。类型上没法比的比较一律不通过。
func Compare(op string, actual, value any) (passed bool, why string, err error) {
	switch op {
	case "eq":
		eq, cmpErr := eqLevel(actual, value, 1, EqDepthEvaluate)
		return eq, "", cmpErr
	case "ne":
		eq, cmpErr := eqLevel(actual, value, 1, EqDepthEvaluate)
		return !eq, "", cmpErr
	case "gte", "lte":
		if !isNumber(actual) || !isNumber(value) {
			return false, "not_comparable", nil
		}
		ord, ok := cmpNumbers(actual, value)
		if op == "gte" {
			return ok && ord >= 0, "", nil
		}
		return ok && ord <= 0, "", nil
	case "contains":
		switch x := actual.(type) {
		case string:
			sub, ok := value.(string)
			return ok && strings.Contains(x, sub), "", nil
		case []any:
			for _, item := range x {
				eq, cmpErr := eqLevel(item, value, 1, EqDepthContains)
				if cmpErr != nil {
					return false, "", cmpErr
				}
				if eq {
					return true, "", nil
				}
			}
			return false, "", nil
		case *py.OD:
			key, ok := value.(string)
			if !ok {
				return false, "", nil
			}
			_, has := x.Get(key)
			return has, "", nil
		}
		return false, "not_comparable", nil
	}
	return false, "unknown_op", nil
}

// EvaluateAssertion：rules.evaluate_assertion——求一条断言。断言本身非法也算不通过（fail-closed），
// 说明里记原因码。只有取值时的 IndexError、比较时的 RecursionError 会报出来。
func EvaluateAssertion(assertion, root any) (bool, *py.OD, error) {
	return evaluateAssertion(assertion, root)
}

func evaluateAssertion(assertion, root any) (bool, *py.OD, error) {
	spec, ok := assertion.(*py.OD)
	if !ok {
		return false, py.NewOD("error", "assertion is not an object"), nil
	}
	path, _ := spec.Get("path")
	op, _ := spec.Get("op")
	pathText, err := Clip(path)
	if err != nil {
		return false, nil, err
	}
	opText, err := Clip(op)
	if err != nil {
		return false, nil, err
	}
	info := py.NewOD("path", pathText, "op", opText)
	opString, opIsString := op.(string)
	_, pathIsString := path.(string)
	if !opIsString || !Operators[opString] || !pathIsString {
		info.Set("error", "invalid_assertion")
		return false, info, nil
	}
	tokens, err := ParsePath(path)
	if err != nil {
		info.Set("error", "invalid_path")
		return false, info, nil
	}
	if opString == "exists" {
		found, _, err := Resolve(root, tokens)
		if err != nil {
			return false, nil, err
		}
		info.Set("exists", found)
		return found, info, nil
	}
	value, hasValue := spec.Get("value")
	if !hasValue {
		info.Set("error", "value_required")
		return false, info, nil
	}
	found, actual, err := Resolve(root, tokens)
	if err != nil {
		return false, nil, err
	}
	if !found {
		info.Set("error", "path_not_found")
		return false, info, nil
	}
	passed, why, err := Compare(opString, actual, value)
	if err != nil {
		return false, nil, err
	}
	info.Set("expected", Show(value))
	info.Set("actual", Show(actual))
	if why != "" {
		info.Set("error", why)
	}
	return passed, info, nil
}
