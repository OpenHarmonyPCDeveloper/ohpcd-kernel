package verifier

// verifier 规则（rules）的金样回放。
//
// testdata/python_rules_golden.json 是固定的回归基线（Python 版实现的输出，Python 3.12.3）。每一行都带录制时写下的预期，
// 这里逐段逐行按录制时的调法回放：
//   - 值：金样里是 rw_tag 的带类型形状（整数记十进制文本、浮点记位型），deep 是只记层数的深嵌套占位——照层数手搭
//   - 判定结果：json.dumps 的原文逐字节比
//   - 没接住的异常：类名与文案逐字比；下标位数撞上限的那一行只比文案前缀
//
// 金样是带着 AI 功能包的预算规则录的（check_names 里的第五条 budget）。内核只登记自己的四条规则，拿金样当预期时先把
// 金样里的 budget 那一条检查去掉、未过规则与原因按剩下的重算，再与 Go 的结果逐字节比（goldenFeatureChecks）。带着 AI
// 功能包、五条规则的完整比对在 AI 的仓库里。
//
// 只跑某几段：OHPCD_VR_SECTIONS=parse,evaluate go test …（缺省全跑）。行为是有意改动时，按新的预期更新金样里
// 对应的条目（不改 meta）。

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"math/big"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const goldenPath = "testdata/python_rules_golden.json"

// ─────────────────────────────────────────────────────────────
// 比对设施
// ─────────────────────────────────────────────────────────────

func loadGolden(t *testing.T) *py.OD {
	t.Helper()
	data, err := os.ReadFile(goldenPath)
	if err != nil {
		if os.IsNotExist(err) {
			t.Skipf("金样没有随公开仓导出，跳过：%s", goldenPath)
		}
		t.Fatalf("读金样：%v", err)
	}
	v, err := py.DecodeJSONOrdered(data)
	if err != nil {
		t.Fatalf("金样不是合法 JSON：%v", err)
	}
	doc, ok := FromJSON(v).(*py.OD)
	if !ok {
		t.Fatalf("金样顶层不是对象")
	}
	return doc
}

func sectionRows(t *testing.T, doc *py.OD, name string) []any {
	t.Helper()
	v, _ := doc.Get(name)
	rows, ok := v.([]any)
	if !ok {
		t.Fatalf("金样里没有 %s 段", name)
	}
	return rows
}

// wantSection：OHPCD_VR_SECTIONS 给了就只跑列出的段。
func wantSection(t *testing.T, name string) {
	t.Helper()
	set := os.Getenv("OHPCD_VR_SECTIONS")
	if set == "" {
		return
	}
	for _, s := range strings.Split(set, ",") {
		if strings.TrimSpace(s) == name {
			return
		}
	}
	t.Skip("OHPCD_VR_SECTIONS 没列 " + name)
}

func rowObj(v any) *py.OD { return v.(*py.OD) }

func mustGet(t *testing.T, row *py.OD, key string) any {
	t.Helper()
	v, ok := row.Get(key)
	if !ok {
		t.Fatalf("行里没有 %q", key)
	}
	return v
}

func strOf(v any) string { return v.(string) }
func intOf(v any) int    { return int(v.(*big.Int).Int64()) }
func listOf(v any) []any { return v.([]any) }
func boolOf(v any) bool  { return v.(bool) }

// goldenFeatureChecks：金样录制时登记着的功能包的规则名（AI 功能包的预算规则）。内核里没有登记它们：拿金样当预期时，
// 判定结果里的这几条检查、未过规则里的这几个名字先去掉再比。
var goldenFeatureChecks = map[string]bool{"budget": true}

// goldenFeatureRaised：金样里抛错的行中，异常来自功能包的规则的那几行（按行首的标签认）：开销里的整数大到转不成浮点，
// 是预算规则算开销时抛的。内核里没有那条规则，这些行 Go 照常给出判定结果；金样没有记那时的判定结果，这里只核对 Go
// 不抛错、给出的是内核那几条检查。
var goldenFeatureRaised = map[string]bool{"cost token_in is a huge int, plus a float overflows": true}

// kernelNames：金样里的一列规则名（check_names，或某一行的 failed）去掉功能包的那几条。
func kernelNames(names any) []any {
	var kept []any
	for _, name := range listOf(names) {
		if !goldenFeatureChecks[strOf(name)] {
			kept = append(kept, name)
		}
	}
	return kept
}

// kernelVerdictText：金样里的一份判定结果（json.dumps 的原文）去掉功能包的规则那几条检查之后应有的原文——内核登记的规则
// 少，判定结果里就少这几条检查，「通过」按剩下的检查重算。整份结果先原样写一遍、与金样的原文逐字节相同，再改：重新写出
// 本身不改动任何别的字。
func kernelVerdictText(t *testing.T, text, where string) string {
	t.Helper()
	decoded, err := py.DecodeJSONTextOrdered(text)
	if err != nil {
		t.Fatalf("%s：金样里的判定结果不是合法 JSON：%v", where, err)
	}
	doc, ok := FromJSON(decoded).(*py.OD)
	if !ok {
		t.Fatalf("%s：金样里的判定结果不是对象", where)
	}
	roundTrip, err := DumpsJSON(doc)
	if err != nil {
		t.Fatalf("%s：金样里的判定结果写不成 JSON：%v", where, err)
	}
	if roundTrip != text {
		t.Fatalf("%s：金样里的判定结果解出来再写回去与原文不同\n  原文 %s\n  写回 %s", where, text, roundTrip)
	}
	checks := listOf(mustGet(t, doc, "checks"))
	kept := make([]any, 0, len(checks))
	failed := 0
	for _, c := range checks {
		check := rowObj(c)
		if goldenFeatureChecks[strOf(mustGet(t, check, "name"))] {
			continue
		}
		kept = append(kept, c)
		if !boolOf(mustGet(t, check, "passed")) {
			failed++
		}
	}
	doc.Set("checks", kept)
	doc.Set("passed", failed == 0)
	out, err := DumpsJSON(doc)
	if err != nil {
		t.Fatalf("%s：去掉功能包的检查后写不成 JSON：%v", where, err)
	}
	return out
}

// kernelReason：金样里这一行的原因在去掉功能包的规则之后的样子——还有未过的规则就列剩下的这些，一条不剩是「没有规则
// 未过」时的那一句。
func kernelReason(t *testing.T, r *py.OD) string {
	t.Helper()
	names := kernelNames(mustGet(t, r, "failed"))
	if len(names) == 0 {
		return FailureReason(&Verdict{Passed: false})
	}
	checks := make([]Check, 0, len(names))
	for _, name := range names {
		checks = append(checks, Check{Name: strOf(name)})
	}
	return FailureReason(&Verdict{Checks: checks})
}

func toAny(ss []string) []any {
	out := make([]any, 0, len(ss))
	for _, s := range ss {
		out = append(out, s)
	}
	return out
}

// nested：录制时的 _vr_nested(depth)——根列表里套 depth 层列表（连根共 depth+1 层，最里面是空表）。
func nested(depth int) []any {
	current := []any{}
	for i := 0; i < depth; i++ {
		current = []any{current}
	}
	return current
}

// errTag：Go 这边的错误 → rw_err 的形状 {class, message}。
func errTag(err error) *py.OD {
	switch e := err.(type) {
	case *py.ValueError:
		return py.NewOD("class", "ValueError", "message", e.Msg)
	case *py.InternalError:
		return py.NewOD("class", e.Kind, "message", e.Msg)
	}
	return py.NewOD("class", "GoError", "message", err.Error())
}

// fromTag：金样里的值（rw_tag 的形状，加上 deep / missing / object / bigint 几种占位）→ 值模型里的值。
func fromTag(t *testing.T, tag any) any {
	t.Helper()
	d := rowObj(tag)
	value := func() any { return mustGet(t, d, "value") }
	switch kind := strOf(mustGet(t, d, "kind")); kind {
	case "none":
		return nil
	case "bool", "str":
		return value()
	case "int":
		n, ok := new(big.Int).SetString(strOf(value()), 10)
		if !ok {
			t.Fatalf("金样里的整数不是十进制文本：%q", strOf(value()))
		}
		return n
	case "float":
		raw, err := hex.DecodeString(strOf(mustGet(t, d, "bits")))
		if err != nil || len(raw) != 8 {
			t.Fatalf("金样里的浮点位型不是 8 字节：%v", err)
		}
		return math.Float64frombits(binary.LittleEndian.Uint64(raw))
	case "bigint":
		n, ok := new(big.Int).SetString(strOf(mustGet(t, d, "digits")), 10)
		if !ok {
			t.Fatalf("金样里的 bigint 不是十进制数字串")
		}
		return n
	case "bytes":
		raw, err := base64.StdEncoding.DecodeString(strOf(value()))
		if err != nil {
			t.Fatalf("金样里的 bytes 不是 base64：%v", err)
		}
		return raw
	case "other":
		if strOf(mustGet(t, d, "class")) != "bytearray" {
			t.Fatalf("金样里的 other 不是 bytearray")
		}
		text := strings.TrimSuffix(strings.TrimPrefix(strOf(value()), "bytearray("), ")")
		return ByteArray(parseBytesLiteral(t, text))
	case "list":
		items := listOf(value())
		out := make([]any, 0, len(items))
		for _, item := range items {
			out = append(out, fromTag(t, item))
		}
		return out
	case "dict":
		out := py.NewOD()
		for _, pair := range listOf(value()) {
			kv := listOf(pair)
			out.Set(fromTag(t, kv[0]).(string), fromTag(t, kv[1]))
		}
		return out
	case "deep":
		return nested(intOf(mustGet(t, d, "depth")))
	case "missing":
		return Missing
	case "object":
		return pyObject{}
	}
	t.Fatalf("金样里不认识的形状：%q", strOf(mustGet(t, d, "kind")))
	return nil
}

// parseBytesLiteral：Python 的 b'…' / b"…" 字面量 → 字节。
func parseBytesLiteral(t *testing.T, s string) []byte {
	t.Helper()
	if len(s) < 3 || s[0] != 'b' || (s[1] != '\'' && s[1] != '"') || s[len(s)-1] != s[1] {
		t.Fatalf("不是 bytes 字面量：%q", s)
	}
	body := s[2 : len(s)-1]
	var out []byte
	for i := 0; i < len(body); {
		c := body[i]
		if c != '\\' {
			out = append(out, c)
			i++
			continue
		}
		if i+1 >= len(body) {
			t.Fatalf("bytes 字面量里的反斜杠后面没有字符：%q", s)
		}
		switch body[i+1] {
		case 'x':
			v, err := strconv.ParseUint(body[i+2:i+4], 16, 8)
			if err != nil {
				t.Fatalf("bytes 字面量里的 \\x 转义不合法：%q", s)
			}
			out = append(out, byte(v))
			i += 4
		case 'n':
			out = append(out, '\n')
			i += 2
		case 't':
			out = append(out, '\t')
			i += 2
		case 'r':
			out = append(out, '\r')
			i += 2
		case 'b':
			out = append(out, '\b')
			i += 2
		default:
			out = append(out, body[i+1])
			i += 2
		}
	}
	return out
}

// tagOf：值模型里的值 → rw_tag 的形状。
func tagOf(v any) any {
	switch x := v.(type) {
	case nil:
		return py.NewOD("kind", "none")
	case bool:
		return py.NewOD("kind", "bool", "value", x)
	case *big.Int:
		return py.NewOD("kind", "int", "value", x.String())
	case float64:
		raw := make([]byte, 8)
		binary.LittleEndian.PutUint64(raw, math.Float64bits(x))
		return py.NewOD("kind", "float", "value", py.FloatRepr(x), "bits", hex.EncodeToString(raw))
	case string:
		return py.NewOD("kind", "str", "value", x)
	case []byte:
		return py.NewOD("kind", "bytes", "value", base64.StdEncoding.EncodeToString(x))
	case ByteArray:
		return py.NewOD("kind", "other", "class", "bytearray", "value", "bytearray("+reprBytes(x)+")")
	case pyObject:
		return py.NewOD("kind", "object")
	case missingType:
		return py.NewOD("kind", "missing")
	case []any:
		items := make([]any, 0, len(x))
		for _, item := range x {
			items = append(items, tagOf(item))
		}
		return py.NewOD("kind", "list", "value", items)
	case *py.OD:
		pairs := make([]any, 0, len(x.Keys))
		for _, k := range x.Keys {
			val, _ := x.Get(k)
			pairs = append(pairs, []any{tagOf(k), tagOf(val)})
		}
		return py.NewOD("kind", "dict", "value", pairs)
	}
	return py.NewOD("kind", "GoValue", "gotype", fmt.Sprintf("%T", v))
}

// brief：日志里用的截断文本。
func brief(s string) string {
	if len(s) > 160 {
		return s[:160] + "…"
	}
	return s
}

// restFrom：s 从第 pos 个字节起的部分（pos 超出长度时给空串）。
func restFrom(s string, pos int) string {
	if pos >= len(s) {
		return ""
	}
	return s[pos:]
}

// sameJSON：两个值模型里的值写成 JSON 文本后必须一致。
func sameJSON(t *testing.T, got, want any, where string) {
	t.Helper()
	g, gErr := DumpsJSON(got)
	w, wErr := DumpsJSON(want)
	if gErr != nil || wErr != nil {
		t.Fatalf("%s：值写不成 JSON：Go %v / 金样 %v", where, gErr, wErr)
	}
	if g != w {
		t.Errorf("%s：不一致\n  Go   %s\n  金样 %s", where, brief(g), brief(w))
	}
}

// sameText：逐字节比文本；不一致时报出第一处不同的位置和两边的片段。
func sameText(t *testing.T, got, want, where string) {
	t.Helper()
	if got == want {
		return
	}
	pos := 0
	for pos < len(got) && pos < len(want) && got[pos] == want[pos] {
		pos++
	}
	t.Errorf("%s：文本不一致（第 %d 个字节起）\n  Go   %s\n  金样 %s", where, pos, brief(restFrom(got, pos)), brief(restFrom(want, pos)))
}

// assertTokens：ParsePath 的结果与金样的 tokens 比（名字是 str 形状，下标是 int 形状或 bigint 占位）。
func assertTokens(t *testing.T, tokens []any, want []any, where string) {
	t.Helper()
	if len(tokens) != len(want) {
		t.Fatalf("%s：token 个数 Go %d、金样 %d", where, len(tokens), len(want))
	}
	for i, wantTag := range want {
		w := rowObj(wantTag)
		switch kind := strOf(mustGet(t, w, "kind")); kind {
		case "str":
			if got, ok := tokens[i].(string); !ok || got != strOf(mustGet(t, w, "value")) {
				t.Errorf("%s：第 %d 个 token Go %#v、金样 %q", where, i+1, tokens[i], strOf(mustGet(t, w, "value")))
			}
		case "int":
			n, ok := tokens[i].(*big.Int)
			if !ok || n.String() != strOf(mustGet(t, w, "value")) {
				t.Errorf("%s：第 %d 个 token Go %#v、金样 %s", where, i+1, tokens[i], strOf(mustGet(t, w, "value")))
			}
		case "bigint":
			n, ok := tokens[i].(*big.Int)
			if !ok || n.String() != strOf(mustGet(t, w, "digits")) {
				t.Errorf("%s：第 %d 个 token Go %s、金样 %s（%d 位）", where, i+1,
					brief(fmt.Sprint(tokens[i])), brief(strOf(mustGet(t, w, "digits"))), len(strOf(mustGet(t, w, "digits"))))
			}
		default:
			t.Fatalf("%s：金样里 token 的形状不认识：%s", where, kind)
		}
	}
}

// ─────────────────────────────────────────────────────────────
// 各段
// ─────────────────────────────────────────────────────────────

// TestGoldenConstants：常量、规则名（金样里的 check_names 去掉功能包的 budget 之后与内核的四条相同）、操作符、递归上限与
// 金样一致；各段的行数与 counts 一致。
func TestGoldenConstants(t *testing.T) {
	doc := loadGolden(t)
	if got := strOf(mustGet(t, doc, "ruleset_version")); got != RulesetVersion {
		t.Errorf("ruleset_version：Go %q、金样 %q", RulesetVersion, got)
	}
	goldenNames := listOf(mustGet(t, doc, "check_names"))
	if kept := kernelNames(goldenNames); len(kept) != len(goldenNames)-len(goldenFeatureChecks) {
		t.Errorf("金样的规则名里应当有功能包的规则 budget，实际 %v", goldenNames)
	}
	sameJSON(t, toAny(RuleNames()), kernelNames(goldenNames), "check_names")
	ops := make([]string, 0, len(Operators))
	for op := range Operators {
		ops = append(ops, op)
	}
	sort.Strings(ops)
	sameJSON(t, toAny(ops), mustGet(t, doc, "operators"), "operators")
	if got := intOf(mustGet(t, doc, "max_failures")); got != MaxFailures {
		t.Errorf("max_failures：Go %d、金样 %d", MaxFailures, got)
	}
	if got := intOf(mustGet(t, doc, "show_limit")); got != ShowLimit {
		t.Errorf("show_limit：Go %d、金样 %d", ShowLimit, got)
	}
	sameText(t, FailureReason(&Verdict{Passed: false}), strOf(mustGet(t, doc, "reason_when_nothing_failed")), "reason_when_nothing_failed")

	limits := rowObj(mustGet(t, doc, "limits"))
	for _, site := range []string{"show_test", "show_assert", "show_direct", "show_deepstack"} {
		if got := intOf(mustGet(t, limits, site)); got != ShowDepthLimit {
			t.Errorf("递归上限 %s：Go %d、金样 %d", site, ShowDepthLimit, got)
		}
	}
	for site, want := range map[string]int{"eq_direct": EqDepthDirect, "eq_evaluate": EqDepthEvaluate, "eq_contains": EqDepthContains,
		"recursion_limit": PyRecursionLimit} {
		if got := intOf(mustGet(t, limits, site)); got != want {
			t.Errorf("递归上限 %s：Go %d、金样 %d", site, want, got)
		}
	}

	counts := rowObj(mustGet(t, doc, "counts"))
	for _, name := range []string{"parse", "resolve", "show", "clip", "eq", "compare", "depth", "evaluate"} {
		if got, want := len(sectionRows(t, doc, name)), intOf(mustGet(t, counts, name)); got != want {
			t.Errorf("%s 段的行数 %d 与 counts 里的 %d 不一致", name, got, want)
		}
	}
	failed, raised := 0, 0
	for _, row := range sectionRows(t, doc, "evaluate") {
		if _, has := rowObj(row).Get("raised"); has {
			raised++
		} else if failedList := listOf(mustGet(t, rowObj(row), "failed")); len(failedList) > 0 {
			failed++
		}
	}
	if got, want := failed, intOf(mustGet(t, counts, "evaluate_failed")); got != want {
		t.Errorf("有未过规则的判定行 %d 与 counts 里的 %d 不一致", got, want)
	}
	if got, want := raised, intOf(mustGet(t, counts, "evaluate_raised")); got != want {
		t.Errorf("抛错的判定行 %d 与 counts 里的 %d 不一致", got, want)
	}
}

// TestGoldenParse：parse_path——合法的给 tokens，形状不对、不是字符串、下标位数超限的给 ValueError。
func TestGoldenParse(t *testing.T) {
	wantSection(t, "parse")
	doc := loadGolden(t)
	for i, row := range sectionRows(t, doc, "parse") {
		r := rowObj(row)
		where := fmt.Sprintf("parse 第 %d 行", i+1)
		path := any("")
		if digitsValue, has := r.Get("digits"); has {
			// 下标位数撞 int() 的上限：a[999…9]
			path = "a[" + strings.Repeat("9", intOf(digitsValue)) + "]"
		} else {
			path = fromTag(t, mustGet(t, r, "path"))
		}
		tokens, err := ParsePath(path)
		errValue, hasErr := r.Get("error")
		if !hasErr {
			if err != nil {
				t.Errorf("%s：Go 报了错 %v，金样期望解析成功", where, err)
				continue
			}
			assertTokens(t, tokens, listOf(mustGet(t, r, "tokens")), where)
			continue
		}
		if err == nil {
			t.Errorf("%s：Go 解析成功了，金样期望报错", where)
			continue
		}
		wantErr := rowObj(errValue)
		if _, isPrefix := wantErr.Get("prefix"); isPrefix {
			if class := strOf(mustGet(t, errTag(err), "class")); class != "ValueError" {
				t.Errorf("%s：错误类别 Go %s、金样 ValueError", where, class)
			}
			if prefix := strOf(mustGet(t, wantErr, "prefix")); !strings.HasPrefix(err.Error(), prefix) {
				t.Errorf("%s：错误文案 Go %q、金样前缀 %q", where, err.Error(), prefix)
			}
			continue
		}
		sameJSON(t, errTag(err), errValue, where)
	}
}

// TestGoldenResolve：resolve——取到给值，没取到给 MISSING，负下标越界给 IndexError。
func TestGoldenResolve(t *testing.T) {
	wantSection(t, "resolve")
	doc := loadGolden(t)
	for i, row := range sectionRows(t, doc, "resolve") {
		r := rowObj(row)
		where := fmt.Sprintf("resolve 第 %d 行", i+1)
		root := fromTag(t, mustGet(t, r, "root"))
		tokens := make([]any, 0)
		for _, tag := range listOf(mustGet(t, r, "tokens")) {
			tokens = append(tokens, fromTag(t, tag))
		}
		found, value, err := Resolve(root, tokens)
		if raised, has := r.Get("raised"); has {
			if err == nil {
				t.Errorf("%s：Go 没报错（取到 %v），金样期望抛错", where, found)
				continue
			}
			sameJSON(t, errTag(err), raised, where)
			continue
		}
		if err != nil {
			t.Errorf("%s：Go 报了错 %v，金样期望不抛", where, err)
			continue
		}
		if got := boolOf(mustGet(t, r, "found")); found != got {
			t.Errorf("%s：取到没有 Go %v、金样 %v", where, found, got)
		}
		sameJSON(t, tagOf(value), mustGet(t, r, "value"), where)
	}
}

// TestGoldenShow：_show——各类值的有界字符串。
func TestGoldenShow(t *testing.T) {
	wantSection(t, "show")
	doc := loadGolden(t)
	for i, row := range sectionRows(t, doc, "show") {
		r := rowObj(row)
		value := fromTag(t, mustGet(t, r, "value"))
		sameText(t, Show(value), strOf(mustGet(t, r, "text")), fmt.Sprintf("show 第 %d 行", i+1))
	}
}

// TestGoldenClip：_clip——短标识的原文截断。
func TestGoldenClip(t *testing.T) {
	wantSection(t, "clip")
	doc := loadGolden(t)
	for i, row := range sectionRows(t, doc, "clip") {
		r := rowObj(row)
		value := fromTag(t, mustGet(t, r, "value"))
		got, err := Clip(value)
		if err != nil {
			t.Errorf("clip 第 %d 行：Go 报了错 %v", i+1, err)
			continue
		}
		sameText(t, got, strOf(mustGet(t, r, "text")), fmt.Sprintf("clip 第 %d 行", i+1))
	}
}

// TestGoldenEq：_eq——严格相等。
func TestGoldenEq(t *testing.T) {
	wantSection(t, "eq")
	doc := loadGolden(t)
	for i, row := range sectionRows(t, doc, "eq") {
		r := rowObj(row)
		where := fmt.Sprintf("eq 第 %d 行", i+1)
		equal, err := Eq(fromTag(t, mustGet(t, r, "a")), fromTag(t, mustGet(t, r, "b")))
		if err != nil {
			t.Errorf("%s：Go 报了错 %v", where, err)
			continue
		}
		if want := boolOf(mustGet(t, r, "equal")); equal != want {
			t.Errorf("%s：相等 Go %v、金样 %v", where, equal, want)
		}
	}
}

// TestGoldenCompare：_compare——六个操作符，类型上没法比的一律不通过。
func TestGoldenCompare(t *testing.T) {
	wantSection(t, "compare")
	doc := loadGolden(t)
	for i, row := range sectionRows(t, doc, "compare") {
		r := rowObj(row)
		where := fmt.Sprintf("compare 第 %d 行", i+1)
		op := fromTag(t, mustGet(t, r, "op"))
		opString, _ := op.(string)
		passed, why, err := Compare(opString, fromTag(t, mustGet(t, r, "actual")), fromTag(t, mustGet(t, r, "value")))
		if err != nil {
			t.Errorf("%s：Go 报了错 %v", where, err)
			continue
		}
		if want := boolOf(mustGet(t, r, "passed")); passed != want {
			t.Errorf("%s：是否通过 Go %v、金样 %v", where, passed, want)
		}
		wantWhy := ""
		if w, has := r.Get("why"); has && w != nil {
			wantWhy = strOf(w)
		}
		if why != wantWhy {
			t.Errorf("%s：原因码 Go %q、金样 %q", where, why, wantWhy)
		}
	}
}

// TestGoldenDepth：递归上限——每个调用点在上限两侧（以及 1500 层）的表现与金样一致。
func TestGoldenDepth(t *testing.T) {
	wantSection(t, "depth")
	doc := loadGolden(t)
	for i, row := range sectionRows(t, doc, "depth") {
		r := rowObj(row)
		site := strOf(mustGet(t, r, "site"))
		depth := intOf(mustGet(t, r, "depth"))
		where := fmt.Sprintf("depth 第 %d 行（%s，%d 层）", i+1, site, depth)
		value := nested(depth)
		var got *py.OD
		var err error
		switch site {
		case "show_test":
			detail := checkTest(py.NewOD(), py.NewOD("tests", py.NewOD("passed", true, "failed", value))).Detail
			got = py.NewOD("text", mustGet(t, detail, "failed"))
		case "show_assert":
			check, checkErr := checkAssertions(
				py.NewOD("assertions", []any{py.NewOD("path", "a", "op", "eq", "value", big.NewInt(0))}),
				py.NewOD("result", py.NewOD("a", value)),
			)
			if checkErr != nil {
				t.Fatalf("%s：Go 报了错 %v", where, checkErr)
			}
			first := rowObj(listOf(mustGet(t, check.Detail, "failures"))[0])
			got = py.NewOD("text", mustGet(t, first, "actual"))
		case "show_direct", "show_deepstack":
			// Python 的上限与调用栈深浅无关，Go 这边两个调用点是同一件事
			got = py.NewOD("text", Show(value))
		case "eq_direct":
			var equal bool
			equal, err = Eq(value, value)
			if err == nil {
				got = py.NewOD("equal", equal)
			}
		case "eq_evaluate":
			var verdict *Verdict
			verdict, err = Evaluate(
				py.NewOD("assertions", []any{py.NewOD("path", "a", "op", "eq", "value", value)}),
				nil, py.NewOD("result", py.NewOD("a", value)), nil,
			)
			if err == nil {
				got = py.NewOD("failed", toAny(verdict.Failed()))
			}
		case "eq_contains":
			var verdict *Verdict
			verdict, err = Evaluate(
				py.NewOD("assertions", []any{py.NewOD("path", "a", "op", "contains", "value", value)}),
				nil, py.NewOD("result", py.NewOD("a", []any{value})), nil,
			)
			if err == nil {
				got = py.NewOD("failed", toAny(verdict.Failed()))
			}
		default:
			t.Fatalf("%s：金样里的调用点不认识：%s", where, site)
		}
		if err != nil {
			got = py.NewOD("raised", errTag(err))
		}
		want := py.NewOD()
		for _, key := range []string{"text", "equal", "failed", "raised"} {
			if v, has := r.Get(key); has {
				want.Set(key, v)
			}
		}
		sameJSON(t, got, want, where)
	}
}

// TestGoldenEvaluate：evaluate 的判定矩阵——判定结果逐字节比；抛错的行比类名与文案；带 force 的行再比
// force_artifact_missing 的结果（硬性结论的原因取自金样里的判定结果）。
func TestGoldenEvaluate(t *testing.T) {
	wantSection(t, "evaluate")
	doc := loadGolden(t)
	for i, row := range sectionRows(t, doc, "evaluate") {
		r := rowObj(row)
		where := fmt.Sprintf("evaluate 第 %d 行（%s）", i+1, strOf(mustGet(t, r, "label")))
		var artifact []byte
		if encoded := mustGet(t, r, "artifact"); encoded != nil {
			raw, err := base64.StdEncoding.DecodeString(strOf(encoded))
			if err != nil {
				t.Fatalf("%s：金样里的产物不是 base64：%v", where, err)
			}
			artifact = raw
		}
		verdict, err := Evaluate(fromTag(t, mustGet(t, r, "acceptance")), artifact,
			fromTag(t, mustGet(t, r, "summary")), fromTag(t, mustGet(t, r, "cost")))
		if raised, has := r.Get("raised"); has {
			if goldenFeatureRaised[strOf(mustGet(t, r, "label"))] {
				if err != nil {
					t.Errorf("%s：金样里的异常来自功能包的规则，内核里 Go 不该报错，实际 %v", where, err)
				} else if len(verdict.Checks) != len(kernelRuleNames) {
					t.Errorf("%s：内核的判定结果应是 %d 条检查，得到 %d 条", where, len(kernelRuleNames), len(verdict.Checks))
				}
				continue
			}
			if err == nil {
				t.Errorf("%s：Go 没报错，金样期望抛错", where)
				continue
			}
			sameJSON(t, errTag(err), raised, where)
			continue
		}
		if err != nil {
			t.Errorf("%s：Go 报了错 %v，金样期望有判定结果", where, err)
			continue
		}
		text, err := DumpsJSON(verdict.Dict())
		if err != nil {
			t.Fatalf("%s：判定结果写不成 JSON：%v", where, err)
		}
		sameText(t, text, kernelVerdictText(t, strOf(mustGet(t, r, "verdict")), where), where+" 的判定结果")
		sameJSON(t, toAny(verdict.Failed()), kernelNames(mustGet(t, r, "failed")), where+" 的未过规则")
		sameText(t, FailureReason(verdict), kernelReason(t, r), where+" 的原因")
		if forcedText, has := r.Get("forced"); has {
			wantForced, err := py.DecodeJSONTextOrdered(strOf(forcedText))
			if err != nil {
				t.Fatalf("%s：金样里的 forced 不是合法 JSON：%v", where, err)
			}
			forcedDoc, ok := FromJSON(wantForced).(*py.OD)
			if !ok {
				t.Fatalf("%s：金样里的 forced 不是对象", where)
			}
			head := rowObj(listOf(mustGet(t, forcedDoc, "checks"))[0])
			reason := strOf(mustGet(t, rowObj(mustGet(t, head, "detail")), "reason"))
			gotForced, err := DumpsJSON(ForceArtifactMissing(verdict, reason).Dict())
			if err != nil {
				t.Fatalf("%s：硬性结论写不成 JSON：%v", where, err)
			}
			sameText(t, gotForced, kernelVerdictText(t, strOf(forcedText), where), where+" 的硬性结论")
		}
	}
}
