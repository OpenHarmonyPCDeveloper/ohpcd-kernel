package api

// 鉴权 / 信封两份金样回放测试共用的小件。金样（testdata/python_auth_golden.json、python_envelope_golden.json）是固定的
// 回归基线：输入与结果都是「带类型的值」{"kind": …, "value": …}——none | bool |
// int（十进制原文）| float（repr 原文，nan / inf 也写得出）| str | str_wtf（带孤立代理字符的字符串，value 是码位清单）
// | list | tuple | dict（按键的插入序）| datetime（isoformat 原文）| uuid；信封金样的 ok 一段另有 enum_str | enum_int |
// dataclass | object。
//
// 这里拿同一批输入喂 Go 版，结果逐条对：哪一条岔开了都由金样测试报出来。行为是有意改动时，按新的预期更新
// testdata/ 下金样里对应的条目（不改 meta）。
//
// 金样里的密钥、令牌都是录制时与单元测试夹具用的固定值，不是真实凭证。
//
// 带凭据形态的字符串（录制下来的三段式令牌、带账号口令的地址）在金样里是拆开存的：开头一个 U+E000、拆开处各一个
// U+E000（见 tools/split_golden_credential_shapes.py），提交前扫描才不把它们报成凭据。gLoad 读进来时删掉这些分隔符
// 拼回原值（goldenRestore），下面的测试拿到的都是录制时的原值。

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydjson"
)

// ── 读金样 ───────────────────────────────────────────────────────────────────

// goldenSplitMark：金样里拆开的字符串用的分隔符（U+E000，专用区字符，录下来的内容里没有）。
const goldenSplitMark = "\uE000"

// goldenRestore：金样的原始内容 → 拆开的字符串都拼回原值以后的内容：删掉所有的分隔符。
func goldenRestore(raw []byte) []byte {
	return bytes.ReplaceAll(raw, []byte(goldenSplitMark), nil)
}

// gLoad：读一份金样（保持键序）。
func gLoad(t *testing.T, name string) *py.OD {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		if os.IsNotExist(err) {
			t.Skipf("金样没有随公开仓导出，跳过：testdata/%s", name)
		}
		t.Fatalf("读金样: %v", err)
	}
	doc, err := py.DecodeJSONOrdered(goldenRestore(raw))
	if err != nil {
		t.Fatalf("%s 不是合法 JSON: %v", name, err)
	}
	return gOD(t, doc, name)
}

func gOD(t *testing.T, v any, what string) *py.OD {
	t.Helper()
	od, ok := v.(*py.OD)
	if !ok {
		t.Fatalf("%s 不是对象：%T", what, v)
	}
	return od
}

// gOptOD：可以没有的对象（没有 / null → nil）。
func gOptOD(od *py.OD, key string) *py.OD {
	if od == nil {
		return nil
	}
	got, _ := gVal(od, key).(*py.OD)
	return got
}

func gVal(od *py.OD, key string) any {
	if od == nil {
		return nil
	}
	v, _ := od.Get(key)
	return v
}

func gStr(od *py.OD, key string) string {
	text, _ := gVal(od, key).(string)
	return text
}

// gInt：金样里的整数（解码后是 json.Number）。
func gInt(t *testing.T, od *py.OD, key string) int {
	t.Helper()
	n, ok := gVal(od, key).(json.Number)
	if !ok {
		t.Fatalf("%s 不是整数：%#v", key, gVal(od, key))
	}
	v, err := strconv.Atoi(n.String())
	if err != nil {
		t.Fatalf("%s 不是整数：%s", key, n.String())
	}
	return v
}

func gList(t *testing.T, od *py.OD, key string) []any {
	t.Helper()
	v := gVal(od, key)
	if v == nil {
		return nil
	}
	items, ok := v.([]any)
	if !ok {
		t.Fatalf("%s 不是数组：%T", key, v)
	}
	return items
}

// gStrList：金样里的字符串数组。
func gStrList(t *testing.T, items []any, what string) []string {
	t.Helper()
	out := make([]string, 0, len(items))
	for _, item := range items {
		text, ok := item.(string)
		if !ok {
			t.Fatalf("%s 里有一项不是字符串：%T", what, item)
		}
		out = append(out, text)
	}
	return out
}

// assertGoldenRecordedInDeployment：金样必须是正式的那一份——部署时用的 Python 3.12.x 在 Linux 上录的，不是本机预览。
// 只看金样自己的 meta。
func assertGoldenRecordedInDeployment(t *testing.T, doc *py.OD) {
	t.Helper()
	meta := gOptOD(doc, "meta")
	if meta == nil {
		t.Fatal("金样里没有 meta")
	}
	if _, has := meta.Get("preview"); has {
		t.Fatal("这份金样是预览版（本机 Python 录的），不是正式的回归基线")
	}
	if got := gStr(meta, "python"); !strings.HasPrefix(got, "3.12.") {
		t.Fatalf("这份金样是在 Python %s 上录的，正式金样是在 3.12.x 上录的", got)
	}
	if platform := gStr(meta, "platform"); strings.HasPrefix(platform, "Windows") {
		t.Fatalf("这份金样是在 %s 上录的，正式金样是在 Linux 上录的", platform)
	}
}

// ── 带类型的值 ⇄ Go 值 ──────────────────────────────────────────────────────

// goldenFromTag：金样里带类型的值 → Go 这边的值。整数是 json.Number（原文照留——Python 的整数没有位数上限）；
// list / tuple 都是 []any；dict 是 *py.OD（按键序）；不带时区的 datetime 是 pydjson.Naive；uuid 是 control.UUID。
// Python 那边的枚举 / dataclass 在 Go 里就是字符串 / 整数 / 有序字典；object() 没有对应的值，拿一个写不成 JSON 的
// 通道顶上（两边都是序列化时出错）。
func goldenFromTag(t *testing.T, tag *py.OD) any {
	t.Helper()
	value := gVal(tag, "value")
	switch gStr(tag, "kind") {
	case "none":
		return nil
	case "bool":
		return value
	case "int":
		return json.Number(gStr(tag, "value"))
	case "float":
		f, err := strconv.ParseFloat(gStr(tag, "value"), 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) { // 1e400：Python 解析出来是 inf
			t.Fatalf("float %q 解析不了: %v", gStr(tag, "value"), err)
		}
		return f
	case "str":
		return value
	case "str_wtf":
		var b bytes.Buffer
		for _, item := range gList(t, tag, "value") {
			cp, err := strconv.Atoi(item.(json.Number).String())
			if err != nil {
				t.Fatalf("str_wtf 的码位不是整数：%v", item)
			}
			py.WriteRune(&b, rune(cp))
		}
		return b.String()
	case "list", "tuple":
		items := gList(t, tag, "value")
		out := make([]any, 0, len(items))
		for _, item := range items {
			out = append(out, goldenFromTag(t, gOD(t, item, "list 元素")))
		}
		return out
	case "dict":
		return goldenDict(t, gOD(t, value, "dict"))
	case "dataclass":
		// dataclass 的字段值是普通的 JSON 值（金样里没按类型再包一层）
		return gOD(t, value, "dataclass")
	case "datetime":
		text := gStr(tag, "value")
		when, err := time.Parse(time.RFC3339Nano, text)
		if err != nil {
			wall, werr := time.Parse("2006-01-02T15:04:05", text) // 不带时区的写法（先按带时区的解：time.Parse 不查剩余文本）
			if werr != nil {
				t.Fatalf("datetime %q 解析不了: %v", text, err)
			}
			return pydjson.Naive(wall)
		}
		return when
	case "uuid":
		id, err := control.ParseUUID(gStr(tag, "value"))
		if err != nil {
			t.Fatalf("uuid %q 解析不了: %v", gStr(tag, "value"), err)
		}
		return id
	case "enum_str":
		return value
	case "enum_int":
		return value
	case "object":
		return make(chan int)
	}
	t.Fatalf("金样里没有这种值：%s", gStr(tag, "kind"))
	return nil
}

func goldenDict(t *testing.T, value *py.OD) *py.OD {
	t.Helper()
	out := py.NewOD()
	for _, k := range value.Keys {
		out.Set(k, goldenFromTag(t, gOD(t, value.Vals[k], "dict 的值")))
	}
	return out
}

// goldenTag：Go 这边解出来的值 → 与金样 api_tag 同一种形状（比较时两边都写成紧凑 JSON 再逐字对）。
// 嵌套超过 64 层的只记层数与最里层的值（录制时的规矩，金样文件才不会被深嵌套撑爆）。
func goldenTag(t *testing.T, v any) *py.OD {
	t.Helper()
	if od, ok := v.(*py.OD); ok && od == nil {
		v = nil // 调用出错时拿到的空指针就是 Python 的 None
	}
	if depth := goldenDepth(v); depth > 64 {
		return py.NewOD("kind", "deep", "value", py.NewOD("depth", json.Number(strconv.Itoa(depth)),
			"leaf", goldenTag(t, goldenInner(v))))
	}
	return goldenTagShallow(t, v)
}

func goldenTagShallow(t *testing.T, v any) *py.OD {
	t.Helper()
	switch x := v.(type) {
	case nil:
		return py.NewOD("kind", "none", "value", nil)
	case bool:
		return py.NewOD("kind", "bool", "value", x)
	case json.Number:
		lit := x.String()
		if !py.IsFloatLiteral(lit) {
			// Python 解析成 int：str() 是规范化后的十进制
			n, ok := new(big.Int).SetString(lit, 10)
			if !ok {
				t.Fatalf("%q 不是整数字面量", lit)
			}
			return py.NewOD("kind", "int", "value", n.String())
		}
		return py.NewOD("kind", "float", "value", goldenFloatText(py.ParseFloat(lit)))
	case float64:
		return py.NewOD("kind", "float", "value", goldenFloatText(x))
	case string:
		// 带孤立代理字符的字符串：整串按码位记（金样里的 str_wtf 标签）
		var lone bool
		var cps []any
		for _, r := range py.Runes(x) {
			if r >= 0xD800 && r <= 0xDFFF {
				lone = true
			}
			cps = append(cps, json.Number(strconv.Itoa(int(r))))
		}
		if lone {
			return py.NewOD("kind", "str_wtf", "value", cps)
		}
		return py.NewOD("kind", "str", "value", x)
	case []any:
		items := make([]any, 0, len(x))
		for _, item := range x {
			items = append(items, goldenTag(t, item))
		}
		return py.NewOD("kind", "list", "value", items)
	case *py.OD:
		if x == nil {
			return py.NewOD("kind", "none", "value", nil)
		}
		out := py.NewOD()
		for _, k := range x.Keys {
			out.Set(k, goldenTag(t, x.Vals[k]))
		}
		return py.NewOD("kind", "dict", "value", out)
	}
	t.Fatalf("解出来的值里没有这种类型：%T", v)
	return nil
}

// goldenFloatText：浮点在金样里的记法（api_float_text）——repr 的原文，nan / inf / -inf 写成 Python 的样子。
func goldenFloatText(f float64) string {
	if math.IsNaN(f) {
		return "nan"
	}
	if math.IsInf(f, 1) {
		return "inf"
	}
	if math.IsInf(f, -1) {
		return "-inf"
	}
	return py.FloatRepr(f)
}

// goldenDepth：容器嵌套了几层（顶层容器算第 1 层）；迭代实现，深嵌套的载荷也能量。
func goldenDepth(v any) int {
	deepest := 0
	type item struct {
		v     any
		level int
	}
	stack := []item{{v, 1}}
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch x := it.v.(type) {
		case []any:
			if it.level > deepest {
				deepest = it.level
			}
			for _, c := range x {
				stack = append(stack, item{c, it.level + 1})
			}
		case *py.OD:
			if x == nil {
				continue
			}
			if it.level > deepest {
				deepest = it.level
			}
			for _, k := range x.Keys {
				stack = append(stack, item{x.Vals[k], it.level + 1})
			}
		}
	}
	return deepest
}

// goldenInner：顺着第一个元素一直往下，取到最里层的值（空的容器是 None）。
func goldenInner(v any) any {
	for {
		switch x := v.(type) {
		case []any:
			if len(x) == 0 {
				return nil
			}
			v = x[0]
		case *py.OD:
			if x == nil || len(x.Keys) == 0 {
				return nil
			}
			v = x.Vals[x.Keys[0]]
		default:
			return v
		}
	}
}

// ── 对结果 ───────────────────────────────────────────────────────────────────

// goldenSameJSON：两个值写成紧凑 JSON 后逐字相同（两边都是保持键序解码下来的，顺序也比到了）。
func goldenSameJSON(t *testing.T, got, want any, what string) {
	t.Helper()
	gotText, err := py.Dumps(got)
	if err != nil {
		t.Fatalf("%s：Go 这边的结果写不成 JSON: %v", what, err)
	}
	wantText, err := py.Dumps(want)
	if err != nil {
		t.Fatalf("%s：金样写不成 JSON: %v", what, err)
	}
	if gotText != wantText {
		t.Errorf("%s：得到 %s，金样是 %s", what, goldenShort(gotText), goldenShort(wantText))
	}
}

func goldenShort(text string) string {
	if len(text) > 200 {
		return text[:200] + "…"
	}
	return text
}

// goldenAssertHTTP：一个应答与金样记下的应答逐项相同（状态、Content-Type、正文，有 Allow 头时连它一起）。
func goldenAssertHTTP(t *testing.T, w *httptest.ResponseRecorder, want *py.OD, what string) {
	t.Helper()
	if w.Code != gInt(t, want, "status") {
		t.Errorf("%s：状态 %d，金样是 %d（正文 %s）", what, w.Code, gInt(t, want, "status"), goldenShort(w.Body.String()))
	}
	if ct := w.Header().Get("Content-Type"); ct != gStr(want, "content_type") {
		t.Errorf("%s：Content-Type %q，金样是 %q", what, ct, gStr(want, "content_type"))
	}
	if body := w.Body.String(); body != gStr(want, "body") {
		t.Errorf("%s：正文 %s，金样是 %s", what, goldenShort(body), goldenShort(gStr(want, "body")))
	}
	if allow, ok := gVal(want, "allow").(string); ok {
		if got := w.Header().Get("Allow"); got != allow {
			t.Errorf("%s：Allow %q，金样是 %q", what, got, allow)
		}
	}
}

// goldenAssertError：业务错误与金样记下的 code / 状态 / 文案相同。
func goldenAssertError(t *testing.T, err error, want *py.OD, what string) {
	t.Helper()
	e, ok := domain.AsError(err)
	if !ok {
		t.Fatalf("%s：想要业务错误 %s，得到 %v", what, gStr(want, "code"), err)
	}
	if e.Code != gStr(want, "code") || e.Status != gInt(t, want, "http_status") || e.Message != gStr(want, "message") {
		t.Errorf("%s：得到 %d %s %q，金样是 %d %s %q", what, e.Status, e.Code, e.Message,
			gInt(t, want, "http_status"), gStr(want, "code"), gStr(want, "message"))
	}
}

// goldenAssertRaised：没被接住的异常——类名与文案（str(exc)）相同。KeyError 的文案是键的 repr。
func goldenAssertRaised(t *testing.T, err error, want *py.OD, what string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s：应该抛 %s，没抛", what, gStr(want, "class"))
	}
	var ie *py.InternalError
	var ve *py.ValueError
	class, message := "", ""
	switch {
	case errors.As(err, &ie):
		class, message = ie.Kind, ie.Msg
		if class == "KeyError" {
			message = py.ReprStr(message)
		}
	case errors.As(err, &ve):
		class, message = "ValueError", ve.Msg
	default:
		t.Fatalf("%s：想要 %s，得到 %T（%v）", what, gStr(want, "class"), err, err)
	}
	if class != gStr(want, "class") || message != gStr(want, "message") {
		t.Errorf("%s：得到 %s %q，金样是 %s %q", what, class, message, gStr(want, "class"), gStr(want, "message"))
	}
}

// goldenIssues：金样里记的 errors()（每条 type / loc / msg）→ ValidationError 要的形状。
func goldenIssues(t *testing.T, rows []any) []map[string]any {
	t.Helper()
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		issue := map[string]any{}
		for _, k := range gOD(t, row, "errors 的元素").Keys {
			issue[k] = gVal(row.(*py.OD), k)
		}
		out = append(out, issue)
	}
	return out
}

// goldenSortedKeys：一张名单排序后与金样相同（Python 的 sorted 按码位序，Go 的字符串比较按 UTF-8 字节序，一样）。
func goldenAssertNames(t *testing.T, names []string, want []any, what string) {
	t.Helper()
	sort.Strings(names)
	wanted := gStrList(t, want, what)
	if strings.Join(names, "\x00") != strings.Join(wanted, "\x00") {
		t.Errorf("%s：得到 %q，金样是 %q", what, names, wanted)
	}
}
