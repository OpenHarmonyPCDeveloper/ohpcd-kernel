package verifier

// verifier.rules（规则集 m0-1）的单测——纯函数，不连库。原实现的单元测试的移植
// （61 个测试函数，参数化的用例展开成子测试）。
//
// 金样回放（golden_test.go）管的是「与 Python 逐字节一致」，这里管的是规则集的意图：内核的四条规则各一组正反例，
// 外加三个横切面：
//   - fail-closed：求不出来的规则一律不过（非法断言、不可比较、畸形 acceptance）
//   - 路径求值 a.b[0].c
//   - Check.detail 可直接进审计链（外部值全部字符串化、有界）
//
// 内核只带这四条规则；功能包登记的规则（AI 功能包的预算规则）的测试在各自的仓库里。需要登记规则的两个用例
// （TestDetailHoldsOnlyStrIntBool、TestFailureReasonListsFailedRulesInOrder）登记的是测试用的规则。

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"math/big"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// ─────────────────────────────────────────────────────────────
// 夹具：规格书 §5 示例形态
// ─────────────────────────────────────────────────────────────

var (
	artifactBytes = []byte(`{"packages": [{"name": "numpy", "version": "1.26.4"}]}`)
	artifactSHA   = hex.EncodeToString(sha256Sum(artifactBytes))
)

func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

func i(n int64) *big.Int { return big.NewInt(n) }

// pow10：Python 测试里的 10**n。
func pow10(n int) *big.Int { return new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil) }

func od(kv ...any) *py.OD { return py.NewOD(kv...) }

// lst：Python 的列表字面量。
func lst(vs ...any) []any { return vs }

// summaryResult：result_summary.result。
func summaryResult() *py.OD {
	return od(
		"packages", lst(od("name", "numpy", "version", "1.26.4")),
		"score", 0.9,
		"count", i(3),
		"ok", true,
		"tags", lst("a", "b"),
		"meta", od("lang", "py", "notes", nil),
	)
}

// summaryValue：result_summary。
func summaryValue() *py.OD {
	return od("success", true, "tests", od("passed", true, "failed", i(0)), "result", summaryResult())
}

// costValue：cost。
func costValue() *py.OD {
	return od("token_in", i(100), "token_out", i(50), "money", 0.5)
}

// acceptance：示例形态的 acceptance；后面的键值覆盖 / 追加某一段。
func acceptance(kv ...any) *py.OD {
	base := od(
		"type", "wish.adapt",
		"assertions", lst(od("path", "packages[0].name", "op", "eq", "value", "numpy")),
		"artifact", od("required", true, "sha256", artifactSHA),
		"tests", od("required", true),
		"budget", od("max_money", 1.0, "max_tokens", i(200000)),
	)
	for n := 0; n+1 < len(kv); n += 2 {
		base.Set(kv[n].(string), kv[n+1])
	}
	return base
}

// acceptanceWithout：示例形态的 acceptance 去掉某一段。
func acceptanceWithout(key string) *py.OD {
	base := acceptance()
	out := py.NewOD()
	for _, k := range base.Keys {
		if k != key {
			v, _ := base.Get(k)
			out.Set(k, v)
		}
	}
	return out
}

// withTests：{**SUMMARY, "tests": …}。
func withTests(kv ...any) *py.OD {
	return withReported(od(kv...))
}

// withReported：{**SUMMARY, "tests": reported}——报告本身不是对象时用。
func withReported(reported any) *py.OD {
	summary := summaryValue()
	summary.Set("tests", reported)
	return summary
}

// kvOf：有序字典 → 键值交替的切片。
func kvOf(d *py.OD) []any {
	kv := make([]any, 0, 2*len(d.Keys))
	for _, k := range d.Keys {
		v, _ := d.Get(k)
		kv = append(kv, k, v)
	}
	return kv
}

func withAssertions(assertions ...any) *py.OD {
	return acceptance("assertions", lst(assertions...))
}

// run：rules.evaluate 的四种入参都显式给（artifact 为 nil 表示没有产物；summary / cost 为 nil 表示 None）。
func run(t *testing.T, accept any, artifact []byte, summary, cost any) *Verdict {
	t.Helper()
	verdict, err := Evaluate(accept, artifact, summary, cost)
	if err != nil {
		t.Fatalf("evaluate 报了错：%v", err)
	}
	return verdict
}

// runAccept：其余三个入参取示例值（示例产物、示例上报、示例开销）。
func runAccept(t *testing.T, accept any) *Verdict {
	t.Helper()
	return run(t, accept, artifactBytes, summaryValue(), costValue())
}

// only：取某条规则的 Check——顺便钉住「每条规则恰好出一条」。
func only(t *testing.T, verdict *Verdict, name string) Check {
	t.Helper()
	got := []Check{}
	for _, c := range verdict.Checks {
		if c.Name == name {
			got = append(got, c)
		}
	}
	if len(got) != 1 {
		t.Fatalf("规则 %s 应恰好出一条 Check，得到 %d 条", name, len(got))
	}
	return got[0]
}

func checkNames(verdict *Verdict) []string {
	names := make([]string, 0, len(verdict.Checks))
	for _, c := range verdict.Checks {
		names = append(names, c.Name)
	}
	return names
}

func assertOnly(t *testing.T, verdict *Verdict, failed ...string) {
	t.Helper()
	got := verdict.Failed()
	if len(got) != len(failed) {
		t.Fatalf("未过的规则 Go %v、期望 %v", got, failed)
	}
	for n := range got {
		if got[n] != failed[n] {
			t.Errorf("未过的规则 Go %v、期望 %v", got, failed)
			return
		}
	}
}

// jsonText：值模型里的值写成 json.dumps 缺省分隔符的文本。
func jsonText(t *testing.T, v any) string {
	t.Helper()
	text, err := DumpsJSON(v)
	if err != nil {
		t.Fatalf("值写不成 JSON：%v", err)
	}
	return text
}

// expectJSON：值与期望的 JSON 文本一致（按键序、按键值）。
func expectJSON(t *testing.T, got any, want string, where string) {
	t.Helper()
	wantValue, err := py.DecodeJSONTextOrdered(want)
	if err != nil {
		t.Fatalf("%s：期望值不是合法 JSON：%v", where, err)
	}
	wantText := jsonText(t, FromJSON(wantValue))
	if gotText := jsonText(t, got); gotText != wantText {
		t.Errorf("%s 不一致\n  Go   %s\n  期望 %s", where, gotText, wantText)
	}
}

// expectDetail：Check.detail 与期望的 JSON 文本一致。
func expectDetail(t *testing.T, c Check, want string) {
	t.Helper()
	expectJSON(t, c.Detail, want, "规则 "+c.Name+" 的 detail")
}

// detailValue：按路径取 detail 里的值（每一段都是对象的键）。
func detailValue(t *testing.T, detail *py.OD, keys ...string) any {
	t.Helper()
	var current any = detail
	for _, key := range keys {
		d, ok := current.(*py.OD)
		if !ok {
			t.Fatalf("detail 里 %s 处不是对象", strings.Join(keys, "."))
		}
		if current, ok = d.Get(key); !ok {
			t.Fatalf("detail 里没有 %s", strings.Join(keys, "."))
		}
	}
	return current
}

func hasKey(d *py.OD, key string) bool {
	_, has := d.Get(key)
	return has
}

// ═════════════════════════════════════════════════════════════
// 形状
// ═════════════════════════════════════════════════════════════

// 规则集版本是写进 verifications 与审计的契约值，改动必须是有意识的。
func TestRulesetVersionIsPinned(t *testing.T) {
	if RulesetVersion != "m0-1" {
		t.Errorf("RULESET_VERSION：Go %q、期望 m0-1", RulesetVersion)
	}
}

// 内核的四条按固定的次序运行；登记的规则排在后面（register_test.go）。
func TestRulesRunInFixedOrderAllPassing(t *testing.T) {
	verdict := runAccept(t, acceptance())
	want := []string{"artifact_exists", "format", "test", "assertion"}
	if got := checkNames(verdict); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("规则的顺序 Go %v、期望 %v", got, want)
	}
	if !verdict.Passed {
		t.Errorf("整体应当通过")
	}
	for _, c := range verdict.Checks {
		if !c.Passed {
			t.Errorf("规则 %s 应当通过", c.Name)
		}
	}
}

func TestPassedIffEveryCheckPasses(t *testing.T) {
	verdict := run(t, acceptance(), nil, summaryValue(), costValue())
	if verdict.Passed {
		t.Errorf("没有产物（要求有）时整体不应当通过")
	}
	assertOnly(t, verdict, CheckArtifact, CheckFormat)
}

// to_dict 的产物就是 verifications.detail / 审计 payload 里的 checks。
func TestVerdictToDictIsJSON(t *testing.T) {
	decoded, err := py.DecodeJSONTextOrdered(jsonText(t, runAccept(t, acceptance()).Dict()))
	if err != nil {
		t.Fatalf("to_dict 的产物不是合法 JSON：%v", err)
	}
	data, ok := FromJSON(decoded).(*py.OD)
	if !ok {
		t.Fatalf("to_dict 的顶层不是对象")
	}
	if strings.Join(data.Keys, ",") != "passed,checks" {
		t.Errorf("to_dict 的键 Go %v、期望 [passed checks]", data.Keys)
	}
	first := rowObj(listOf(mustGet(t, data, "checks"))[0])
	if strings.Join(first.Keys, ",") != "name,passed,detail" {
		t.Errorf("Check 的键 Go %v、期望 [name passed detail]", first.Keys)
	}
}

// 没有 acceptance（或不是对象）：有产物就过，别的什么都不要求。
func TestMissingAcceptanceOnlyRequiresArtifact(t *testing.T) {
	cases := []struct {
		name   string
		accept any
	}{
		{"None", nil},
		{"空对象", py.NewOD()},
		{"只有类型", od("type", "wish.adapt")},
		{"不是对象", lst("not", "a", "dict")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if verdict := run(t, tc.accept, artifactBytes, nil, nil); !verdict.Passed {
				t.Errorf("应当通过，未过的规则 %v", verdict.Failed())
			}
		})
	}
}

func TestMissingAcceptanceWithoutArtifactFails(t *testing.T) {
	assertOnly(t, run(t, nil, nil, summaryValue(), costValue()), CheckArtifact, CheckFormat)
}

// ═════════════════════════════════════════════════════════════
// artifact_exists
// ═════════════════════════════════════════════════════════════

func TestArtifactPresentWithMatchingSha256(t *testing.T) {
	c := only(t, runAccept(t, acceptance()), CheckArtifact)
	if !c.Passed {
		t.Errorf("应当通过：%s", jsonText(t, c.Dict()))
	}
	expectDetail(t, c, fmt.Sprintf(`{"required": true, "size": %d, "sha256": "%s"}`, len(artifactBytes), artifactSHA))
}

// 提交方没钉摘要：只要有产物就过，但把实际摘要记进证据。
func TestArtifactPresentWithoutDeclaredSha256(t *testing.T) {
	c := only(t, runAccept(t, acceptance("artifact", od("required", true))), CheckArtifact)
	if !c.Passed || detailValue(t, c.Detail, "sha256") != artifactSHA {
		t.Errorf("应当通过并记下实际摘要：%s", jsonText(t, c.Dict()))
	}
	if hasKey(c.Detail, "declared") {
		t.Errorf("没声明摘要时不该有 declared：%s", jsonText(t, c.Dict()))
	}
}

func TestDeclaredSha256IsCaseInsensitive(t *testing.T) {
	c := only(t, runAccept(t, acceptance("artifact", od("sha256", strings.ToUpper(artifactSHA)))), CheckArtifact)
	if !c.Passed {
		t.Errorf("大写摘要应当匹配：%s", jsonText(t, c.Dict()))
	}
}

func TestSha256MismatchFails(t *testing.T) {
	declared := strings.Repeat("0", 64)
	c := only(t, runAccept(t, acceptance("artifact", od("required", true, "sha256", declared))), CheckArtifact)
	if c.Passed {
		t.Errorf("摘要对不上不应当通过")
	}
	if detailValue(t, c.Detail, "error") != "sha256_mismatch" ||
		detailValue(t, c.Detail, "declared") != declared ||
		detailValue(t, c.Detail, "sha256") != artifactSHA {
		t.Errorf("detail 不对：%s", jsonText(t, c.Dict()))
	}
}

// 声明不是 64 位十六进制 → 求不出来 → 不过（不能当成「没声明」放过）。
func TestMalformedDeclaredSha256Fails(t *testing.T) {
	c := only(t, runAccept(t, acceptance("artifact", od("sha256", "nope"))), CheckArtifact)
	if c.Passed || detailValue(t, c.Detail, "error") != "acceptance sha256 is not hex64" {
		t.Errorf("畸形的摘要声明不应当通过：%s", jsonText(t, c.Dict()))
	}
}

func TestRequiredMissingArtifactFails(t *testing.T) {
	c := only(t, run(t, acceptance(), nil, summaryValue(), costValue()), CheckArtifact)
	if c.Passed {
		t.Errorf("产物缺失不应当通过")
	}
	expectDetail(t, c, `{"required": true, "reason": "missing"}`)
}

// artifact 段没写 required：缺省就是必须有。
func TestRequiredDefaultsToTrue(t *testing.T) {
	c := only(t, run(t, acceptance("artifact", py.NewOD()), nil, summaryValue(), costValue()), CheckArtifact)
	if c.Passed || detailValue(t, c.Detail, "required") != true {
		t.Errorf("required 缺省为 true，产物缺失不应当通过：%s", jsonText(t, c.Dict()))
	}
}

// 规则层面 required:false 时产物可选——service 层对产物缺失另有硬性结论。
func TestOptionalArtifactPassesWhenAbsent(t *testing.T) {
	verdict := run(t, acceptance("artifact", od("required", false)), nil, summaryValue(), costValue())
	if !only(t, verdict, CheckArtifact).Passed || !only(t, verdict, CheckFormat).Passed {
		t.Errorf("产物可选时产物缺失应当通过：%v", verdict.Failed())
	}
}

func TestArtifactSectionMustBeAnObject(t *testing.T) {
	c := only(t, runAccept(t, acceptance("artifact", "required")), CheckArtifact)
	if c.Passed || detailValue(t, c.Detail, "error") != "acceptance.artifact must be an object" {
		t.Errorf("artifact 段不是对象时不应当通过：%s", jsonText(t, c.Dict()))
	}
}

// ═════════════════════════════════════════════════════════════
// format
// ═════════════════════════════════════════════════════════════

// 最小检查：不解析不可信的字节，非空即可。
func TestAnyNonEmptyBytesPass(t *testing.T) {
	blobs := []struct {
		name string
		blob []byte
	}{
		{"空对象", []byte(`{}`)},
		{"空数组", []byte(`[]`)},
		{"二进制", append([]byte{0x00, 0x01, 0x02}, []byte("tar-ish bytes")...)},
		{"单字节", []byte("x")},
	}
	for _, tc := range blobs {
		t.Run(tc.name, func(t *testing.T) {
			c := only(t, run(t, acceptance(), tc.blob, summaryValue(), costValue()), CheckFormat)
			if !c.Passed {
				t.Errorf("非空产物应当通过：%s", jsonText(t, c.Dict()))
			}
			expectDetail(t, c, fmt.Sprintf(`{"size": %d}`, len(tc.blob)))
		})
	}
}

func TestEmptyArtifactFails(t *testing.T) {
	c := only(t, run(t, acceptance(), []byte{}, summaryValue(), costValue()), CheckFormat)
	if c.Passed {
		t.Errorf("空产物不应当通过")
	}
	expectDetail(t, c, `{"size": 0}`)
}

func TestAbsentArtifactFollowsRequired(t *testing.T) {
	if only(t, run(t, acceptance(), nil, summaryValue(), costValue()), CheckFormat).Passed {
		t.Errorf("产物必有时缺失不应当通过")
	}
	if !only(t, run(t, acceptance("artifact", od("required", false)), nil, summaryValue(), costValue()), CheckFormat).Passed {
		t.Errorf("产物可选时缺失应当通过")
	}
}

// ═════════════════════════════════════════════════════════════
// test
// ═════════════════════════════════════════════════════════════

func TestReportedPassWithZeroFailures(t *testing.T) {
	c := only(t, runAccept(t, acceptance()), CheckTest)
	if !c.Passed {
		t.Errorf("应当通过：%s", jsonText(t, c.Dict()))
	}
	expectDetail(t, c, `{"required": true, "passed": "true", "failed": "0"}`)
}

// 比明确的通过差一点的都不算过。
func TestAnythingShortOfExplicitPassFails(t *testing.T) {
	cases := []struct {
		name  string
		tests *py.OD
	}{
		{"自己就说没过", od("passed", false, "failed", i(0))},
		{"过了但有失败用例", od("passed", true, "failed", i(1))},
		{"没报 failed 数", od("passed", true)},
		{"字符串 true", od("passed", "true", "failed", i(0))},
		{"1 不是 True", od("passed", i(1), "failed", i(0))},
		{"布尔不是计数", od("passed", true, "failed", false)},
		{"failed 是字符串", od("passed", true, "failed", "0")},
		{"空报告", py.NewOD()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := only(t, run(t, acceptance(), artifactBytes, withTests(kvOf(tc.tests)...), costValue()), CheckTest)
			if c.Passed || detailValue(t, c.Detail, "error") != "tests_failed" {
				t.Errorf("不应当通过并记 tests_failed：%s", jsonText(t, c.Dict()))
			}
		})
	}
}

func TestFailedZeroAsFloatIsAccepted(t *testing.T) {
	c := only(t, run(t, acceptance(), artifactBytes, withTests("passed", true, "failed", 0.0), costValue()), CheckTest)
	if !c.Passed {
		t.Errorf("0.0 个失败应当算通过：%s", jsonText(t, c.Dict()))
	}
}

func TestNotReportedFailsWhenRequired(t *testing.T) {
	c := only(t, run(t, acceptance(), artifactBytes, od("result", py.NewOD()), costValue()), CheckTest)
	if c.Passed || detailValue(t, c.Detail, "reason") != "not reported" {
		t.Errorf("强制时没报测试结果不应当通过：%s", jsonText(t, c.Dict()))
	}
}

func TestNotReportedPassesWhenNotRequired(t *testing.T) {
	verdict := run(t, acceptance("tests", od("required", false)), artifactBytes, od("result", py.NewOD()), costValue())
	if !only(t, verdict, CheckTest).Passed {
		t.Errorf("不强制时没报测试结果应当通过")
	}
}

// 提交方没写 tests 段就不强制；写了的段里 required 缺省为 True。
func TestTestsSectionAbsentMeansNotRequired(t *testing.T) {
	acc := acceptanceWithout("tests")
	for _, summary := range []any{od("result", py.NewOD()), summaryValue()} {
		if !only(t, run(t, acc, artifactBytes, summary, costValue()), CheckTest).Passed {
			t.Errorf("没写 tests 段时不强制")
		}
	}
}

// 不强制报测试结果，但报了失败就是失败。
func TestReportedFailureFailsEvenWhenNotRequired(t *testing.T) {
	verdict := run(t, acceptance("tests", od("required", false)), artifactBytes,
		withTests("passed", false, "failed", i(2)), costValue())
	if only(t, verdict, CheckTest).Passed {
		t.Errorf("报了失败就应当不过")
	}
}

func TestReportedTestsMustBeAnObject(t *testing.T) {
	bad := []struct {
		name     string
		reported any
	}{
		{"列表", lst(i(1), i(2))},
		{"字符串", "ok"},
		{"整数", i(3)},
		{"布尔", true},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			c := only(t, run(t, acceptance(), artifactBytes, withReported(tc.reported), costValue()), CheckTest)
			if c.Passed || detailValue(t, c.Detail, "error") != "result_summary.tests not object" {
				t.Errorf("tests 报告不是对象时不应当通过：%s", jsonText(t, c.Dict()))
			}
		})
	}
}

func TestAcceptanceTestsSectionMustBeAnObject(t *testing.T) {
	c := only(t, runAccept(t, acceptance("tests", true)), CheckTest)
	if c.Passed || detailValue(t, c.Detail, "error") != "acceptance.tests must be an object" {
		t.Errorf("acceptance.tests 不是对象时不应当通过：%s", jsonText(t, c.Dict()))
	}
}

func TestNullSummaryCountsAsNotReported(t *testing.T) {
	if !only(t, run(t, nil, artifactBytes, nil, costValue()), CheckTest).Passed {
		t.Errorf("没有 acceptance 时上报为空应当通过")
	}
}

func TestMalformedSummaryFailsTestRule(t *testing.T) {
	c := only(t, run(t, nil, artifactBytes, lst(i(1), i(2)), costValue()), CheckTest)
	if c.Passed || detailValue(t, c.Detail, "error") != "result_summary must be an object" {
		t.Errorf("上报不是对象时不应当通过：%s", jsonText(t, c.Dict()))
	}
}

// ═════════════════════════════════════════════════════════════
// assertion
// ═════════════════════════════════════════════════════════════

// assertionCases：(断言, 是否通过, 不通过时的原因码)。断言的根是示例上报的 result。
var assertionCases = []struct {
	name      string
	assertion any
	passed    bool
	why       string
}{
	// eq / ne
	{"eq 相等", od("path", "packages[0].name", "op", "eq", "value", "numpy"), true, ""},
	{"eq 不等", od("path", "packages[0].name", "op", "eq", "value", "scipy"), false, ""},
	{"ne 不等", od("path", "packages[0].name", "op", "ne", "value", "scipy"), true, ""},
	{"ne 相等", od("path", "packages[0].name", "op", "ne", "value", "numpy"), false, ""},
	{"eq 对象不看键序", od("path", "packages[0]", "op", "eq", "value", od("version", "1.26.4", "name", "numpy")), true, ""},
	{"eq 整数与浮点按数值比", od("path", "count", "op", "eq", "value", 3.0), true, ""},
	{"eq 布尔", od("path", "ok", "op", "eq", "value", true), true, ""},
	{"eq True 不等于 1", od("path", "ok", "op", "eq", "value", i(1)), false, ""},
	{"eq 3 不等于 True", od("path", "count", "op", "eq", "value", true), false, ""},
	{"eq 列表", od("path", "tags", "op", "eq", "value", lst("a", "b")), true, ""},
	{"eq 列表元素类型不同", od("path", "tags", "op", "eq", "value", lst("a", true)), false, ""},
	// gte / lte
	{"gte 相等", od("path", "score", "op", "gte", "value", 0.9), true, ""},
	{"gte 小于上限", od("path", "score", "op", "gte", "value", 0.91), false, ""},
	{"lte 相等", od("path", "score", "op", "lte", "value", 0.9), true, ""},
	{"lte 大于上限", od("path", "score", "op", "lte", "value", 0.89), false, ""},
	{"gte 整数对小数", od("path", "count", "op", "gte", "value", 2.5), true, ""},
	{"gte 字符串对小数", od("path", "packages[0].version", "op", "gte", "value", i(1)), false, "not_comparable"},
	{"lte 浮点对字符串", od("path", "score", "op", "lte", "value", "1"), false, "not_comparable"},
	{"gte 布尔不是数", od("path", "ok", "op", "gte", "value", i(0)), false, "not_comparable"},
	// contains
	{"contains 列表命中", od("path", "tags", "op", "contains", "value", "a"), true, ""},
	{"contains 列表未命中", od("path", "tags", "op", "contains", "value", "z"), false, ""},
	{"contains 列表里找数字", od("path", "tags", "op", "contains", "value", i(1)), false, ""},
	{"contains 对象的键", od("path", "meta", "op", "contains", "value", "lang"), true, ""},
	{"contains 对象没有的键", od("path", "meta", "op", "contains", "value", "nope"), false, ""},
	{"contains 字符串子串", od("path", "packages[0].name", "op", "contains", "value", "ump"), true, ""},
	{"contains 字符串里找数字", od("path", "packages[0].name", "op", "contains", "value", i(1)), false, ""},
	{"contains 数值不可比较", od("path", "score", "op", "contains", "value", 0.9), false, "not_comparable"},
	// exists
	{"exists 有值", od("path", "meta.lang", "op", "exists"), true, ""},
	{"exists 值为 null 也算存在", od("path", "meta.notes", "op", "exists"), true, ""},
	{"exists 键不存在", od("path", "meta.nope", "op", "exists"), false, ""},
	{"exists 下标越界", od("path", "packages[1].name", "op", "exists"), false, ""},
	{"exists 字符串不能按下标取", od("path", "packages[0].name[0]", "op", "exists"), false, ""},
	// 路径取不到值：任何操作都不过，ne 也不例外
	{"路径取不到 eq", od("path", "nope", "op", "eq", "value", i(1)), false, "path_not_found"},
	{"路径取不到 ne", od("path", "nope", "op", "ne", "value", i(1)), false, "path_not_found"},
	{"路径取不到 gte", od("path", "nope.deep[0].deeper", "op", "gte", "value", i(0)), false, "path_not_found"},
	// 断言本身非法
	{"操作符不认识", od("path", "score", "op", "gt", "value", i(1)), false, "invalid_assertion"},
	{"操作符区分大小写", od("path", "score", "op", "EQ", "value", i(1)), false, "invalid_assertion"},
	{"缺 op", od("path", "score"), false, "invalid_assertion"},
	{"缺 path", od("op", "eq", "value", i(1)), false, "invalid_assertion"},
	{"path 不是字符串", od("path", i(1), "op", "exists"), false, "invalid_assertion"},
	{"比较缺 value", od("path", "score", "op", "gte"), false, "value_required"},
	{"路径 a..b", od("path", "a..b", "op", "exists"), false, "invalid_path"},
	{"路径 a.[0]", od("path", "a.[0]", "op", "exists"), false, "invalid_path"},
	{"路径 a[0 缺右括号", od("path", "a[0", "op", "exists"), false, "invalid_path"},
	{"路径 a[-1] 负下标不合法", od("path", "a[-1]", "op", "exists"), false, "invalid_path"},
	{"路径为空", od("path", "", "op", "exists"), false, "invalid_path"},
	{"路径只有一个点", od("path", ".", "op", "exists"), false, "invalid_path"},
	{"断言是字符串", "packages[0].name == numpy", false, "assertion is not an object"},
	{"断言是 None", nil, false, "assertion is not an object"},
}

func TestEachAssertion(t *testing.T) {
	for _, tc := range assertionCases {
		t.Run(tc.name, func(t *testing.T) {
			c := only(t, runAccept(t, withAssertions(tc.assertion)), CheckAssertion)
			if c.Passed != tc.passed {
				t.Errorf("通过与否 Go %t、期望 %t：%s", c.Passed, tc.passed, jsonText(t, c.Dict()))
			}
			wantFailed := 0
			if !tc.passed {
				wantFailed = 1
			}
			if intOf(detailValue(t, c.Detail, "total")) != 1 || intOf(detailValue(t, c.Detail, "failed")) != wantFailed {
				t.Errorf("total / failed 不对：%s", jsonText(t, c.Dict()))
			}
			if tc.passed {
				if hasKey(c.Detail, "failures") {
					t.Errorf("通过时不该有 failures：%s", jsonText(t, c.Dict()))
				}
				return
			}
			failure := rowObj(listOf(mustGet(t, c.Detail, "failures"))[0])
			if tc.why != "" && detailValue(t, failure, "error") != tc.why {
				t.Errorf("原因码 Go %v、期望 %s", mustGet(t, failure, "error"), tc.why)
			}
		})
	}
}

func TestFailureRecordsExpectedAndActual(t *testing.T) {
	c := only(t, runAccept(t, withAssertions(od("path", "packages[0].name", "op", "eq", "value", "scipy"))), CheckAssertion)
	expectJSON(t, mustGet(t, c.Detail, "failures"),
		`[{"path": "packages[0].name", "op": "eq", "expected": "\"scipy\"", "actual": "\"numpy\""}]`, "失败明细")
}

func TestOneFailureAmongManyFailsTheCheck(t *testing.T) {
	verdict := runAccept(t, withAssertions(
		od("path", "score", "op", "gte", "value", 0.5),
		od("path", "meta.lang", "op", "eq", "value", "rust"),
		od("path", "tags", "op", "contains", "value", "b"),
	))
	c := only(t, verdict, CheckAssertion)
	if c.Passed || intOf(detailValue(t, c.Detail, "total")) != 3 || intOf(detailValue(t, c.Detail, "failed")) != 1 {
		t.Errorf("三条里一条不过，整条规则不过：%s", jsonText(t, c.Dict()))
	}
	failedPaths := []string{}
	for _, f := range listOf(mustGet(t, c.Detail, "failures")) {
		failedPaths = append(failedPaths, strOf(mustGet(t, rowObj(f), "path")))
	}
	if strings.Join(failedPaths, ",") != "meta.lang" {
		t.Errorf("失败明细应只有 meta.lang：Go %v", failedPaths)
	}
	assertOnly(t, verdict, CheckAssertion)
}

func TestNoAssertionsPass(t *testing.T) {
	c := only(t, runAccept(t, withAssertions()), CheckAssertion)
	if !c.Passed {
		t.Errorf("没有断言应当通过")
	}
	expectDetail(t, c, `{"total": 0, "failed": 0}`)
}

func TestFailuresListIsCapped(t *testing.T) {
	many := make([]any, 0, 25)
	for n := 0; n < 25; n++ {
		many = append(many, od("path", fmt.Sprintf("nope%d", n), "op", "exists"))
	}
	c := only(t, runAccept(t, withAssertions(many...)), CheckAssertion)
	if c.Passed || intOf(detailValue(t, c.Detail, "failed")) != 25 ||
		len(listOf(mustGet(t, c.Detail, "failures"))) != MaxFailures || intOf(detailValue(t, c.Detail, "truncated")) != 5 {
		t.Errorf("失败明细应封顶 %d 条并记 truncated：Go %s", MaxFailures, jsonText(t, c.Dict()))
	}
}

func TestAssertionsSectionMustBeAList(t *testing.T) {
	c := only(t, runAccept(t, acceptance("assertions", od("path", "score"))), CheckAssertion)
	if c.Passed || detailValue(t, c.Detail, "error") != "acceptance.assertions must be a list" {
		t.Errorf("assertions 段不是列表时不应当通过：%s", jsonText(t, c.Dict()))
	}
}

// 路径的根是 result_summary.result，不是 result_summary 本身。
func TestRootIsResultSummaryResult(t *testing.T) {
	for _, path := range []string{"tests.passed", "success"} {
		if only(t, runAccept(t, withAssertions(od("path", path, "op", "exists"))), CheckAssertion).Passed {
			t.Errorf("%s 不在断言的根下，应当不过", path)
		}
	}
}

func TestMissingResultRootFailsEveryAssertion(t *testing.T) {
	verdict := run(t, withAssertions(od("path", "anything", "op", "exists")), artifactBytes, od("tests", py.NewOD()), costValue())
	if only(t, verdict, CheckAssertion).Passed {
		t.Errorf("没有 result 根时断言应当不过")
	}
}

func TestMalformedSummaryFailsAssertion(t *testing.T) {
	c := only(t, run(t, withAssertions(od("path", "a", "op", "exists")), artifactBytes, "nope", costValue()), CheckAssertion)
	if c.Passed || detailValue(t, c.Detail, "error") != "result_summary must be an object" {
		t.Errorf("上报不是对象时不应当通过：%s", jsonText(t, c.Dict()))
	}
}

// ═════════════════════════════════════════════════════════════
// 路径求值
// ═════════════════════════════════════════════════════════════

func TestParse(t *testing.T) {
	cases := []struct {
		path   string
		tokens []any
	}{
		{"a.b[0].c", []any{"a", "b", i(0), "c"}},
		{"a", []any{"a"}},
		{"[0]", []any{i(0)}},
		{"a-b.c_d", []any{"a-b", "c_d"}},
		{"a[0][1].b", []any{"a", i(0), i(1), "b"}},
		{"packages[10].name", []any{"packages", i(10), "name"}},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			tokens, err := ParsePath(tc.path)
			if err != nil {
				t.Fatalf("parse_path 报了错：%v", err)
			}
			if got, want := jsonText(t, tokens), jsonText(t, tc.tokens); got != want {
				t.Errorf("tokens Go %s、期望 %s", got, want)
			}
		})
	}
}

func TestResolveWalksDictsAndLists(t *testing.T) {
	root := od("a", lst(od("b", od("c", i(7)))))
	tokens, err := ParsePath("a[0].b.c")
	if err != nil {
		t.Fatalf("parse_path 报了错：%v", err)
	}
	found, value, err := Resolve(root, tokens)
	number, isInt := value.(*big.Int)
	if err != nil || !found || !isInt || number.Int64() != 7 {
		t.Errorf("应取到 7：found=%t value=%#v err=%v", found, value, err)
	}
}

func TestResolveReportsMissingWithoutConfusingNull(t *testing.T) {
	root := od("a", nil)
	if found, value, err := Resolve(root, []any{"a"}); err != nil || !found || value != nil {
		t.Errorf("值是 null 也算取到：found=%t value=%#v err=%v", found, value, err)
	}
	if found, value, err := Resolve(root, []any{"z"}); err != nil || found || !isMissing(value) {
		t.Errorf("没取到应是 MISSING：found=%t value=%#v err=%v", found, value, err)
	}
}

// ═════════════════════════════════════════════════════════════
// detail 的安全性：进得了审计链
// ═════════════════════════════════════════════════════════════

// hostileSummary：外部上报的敌意值——inf / NaN、10**400 的整数、超大浮点、负零、带 NUL 的超长文本、
// 手搭的 1500 层嵌套（不走 JSON 解码）。
func hostileSummary() *py.OD {
	return od(
		"tests", od("passed", math.Inf(1), "failed", math.NaN()),
		"result", od(
			"big", pow10(400),
			"huge_float", 1e300,
			"inf", math.Inf(1),
			"neg_zero", math.Copysign(0, -1),
			"text", strings.Repeat("x", 5000)+"\x00",
			"deep", nested(1500),
		),
	)
}

// hostileCost：NaN 的金额、超大的 token 数、负零。
func hostileCost() *py.OD {
	return od("money", math.NaN(), "token_in", 1e300, "token_out", math.Copysign(0, -1))
}

// leafTypes：detail 里所有叶子值的 Go 类型（字典和列表只往下走）。
func leafTypes(v any, into map[string]bool) {
	switch x := v.(type) {
	case *py.OD:
		for _, k := range x.Keys {
			val, _ := x.Get(k)
			leafTypes(val, into)
		}
	case []any:
		for _, item := range x {
			leafTypes(item, into)
		}
	default:
		into[fmt.Sprintf("%T", v)] = true
	}
}

// 审计拒绝 NaN / inf / ≥1e16 的浮点与 NUL：detail 里不能出现任何这类值。登记的规则把敌意的上报值原样放进说明也不行
// （说明进不了审计链时那一条记为不过，说明换成 rule_detail_not_chainable，见 register_test.go）。
func TestDetailHoldsOnlyStrIntBool(t *testing.T) {
	restoreRules(t)
	echo := domain.VerdictRule{Key: "xtest_echo", Name: "xtest_echo", Judge: func(in domain.RuleInput) (bool, *py.OD, error) {
		return true, py.NewOD("summary", in.ResultSummary, "cost", in.Cost), nil
	}}
	if err := RegisterRules(rulesTestOwner, []domain.VerdictRule{echo}); err != nil {
		t.Fatalf("登记失败：%v", err)
	}
	verdict, err := Evaluate(od(
		"assertions", lst(od("path", "big", "op", "gte", "value", i(1))),
		"tests", od("required", true),
	), nil, hostileSummary(), hostileCost())
	if err != nil {
		t.Fatalf("evaluate 报了错：%v", err)
	}
	if verdict.Passed {
		t.Errorf("敌意上报不应当整体通过")
	}
	for _, c := range verdict.Checks {
		types := map[string]bool{}
		leafTypes(c.Detail, types)
		for name := range types {
			if name != "string" && name != "*big.Int" && name != "bool" {
				t.Errorf("规则 %s 的 detail 里有 %s：%s", c.Name, name, jsonText(t, c.Dict()))
			}
		}
	}
}

// 逐条 Check 的 to_dict() 喂给审计的 canonical_payload：不抛。审计模块只认 JSON 形状的值（Python 那边 to_dict()
// 的产物本来就是这个形状），这里经由判定结果的 JSON 文本转换——服务层入链时走同一条路。
func TestChecksAreChainableByTheAuditModule(t *testing.T) {
	verdict := run(t, nil, nil, hostileSummary(), hostileCost())
	checks := make([]any, 0, len(verdict.Checks))
	for _, c := range verdict.Checks {
		checks = append(checks, c.Dict())
	}
	payload, err := py.DecodeJSONOrdered([]byte(jsonText(t, od("checks", checks))))
	if err != nil {
		t.Fatalf("判定结果的 JSON 文本解不回来：%v", err)
	}
	if _, err := audit.CanonicalPayload(payload); err != nil {
		t.Errorf("判定结果应当能进审计链：%v", err)
	}
}

func TestExternalValuesAreBoundedStrings(t *testing.T) {
	verdict := run(t, withAssertions(od("path", "text", "op", "eq", "value", "y")), artifactBytes, hostileSummary(), costValue())
	failure := rowObj(listOf(mustGet(t, only(t, verdict, CheckAssertion).Detail, "failures"))[0])
	shown := strOf(mustGet(t, failure, "actual"))
	if utf8.RuneCountInString(shown) > ShowLimit+1 || !strings.HasSuffix(shown, "…") || strings.Contains(shown, "\x00") {
		t.Errorf("外部值应是有界字符串（≤ %d 个字符、以省略号结尾、不含 NUL）：长度 %d", ShowLimit+1, utf8.RuneCountInString(shown))
	}
}

func TestShowHandlesUnserializableValues(t *testing.T) {
	if got := Show([]byte("abc")); got != `"<3 bytes>"` {
		t.Errorf("bytes 不是 JSON，走 fallback：Go %s", got)
	}
	if got := Show(od("k", pyObject{})); got != `{"k": "<object>"}` {
		t.Errorf("object() 走 fallback：Go %s", got)
	}
	if got := Show(Missing); got != "<missing>" {
		t.Errorf("MISSING：Go %s", got)
	}
	deep := mustGet(t, rowObj(mustGet(t, hostileSummary(), "result")), "deep")
	if shown := Show(deep); utf8.RuneCountInString(shown) > ShowLimit+1 {
		t.Errorf("深嵌套的 str() 应当有界：长度 %d", utf8.RuneCountInString(shown))
	}
}

// path / op 原文截断：读证据时看到的是 meta.lang，不是带引号的 JSON 串。
func TestClipKeepsPathReadable(t *testing.T) {
	if got, err := Clip("meta.lang"); err != nil || got != "meta.lang" {
		t.Errorf("_clip(\"meta.lang\")：Go %q、err %v", got, err)
	}
	clipped, err := Clip(strings.Repeat("a", 500))
	if err != nil {
		t.Fatalf("_clip 报了错：%v", err)
	}
	if utf8.RuneCountInString(clipped) != ShowLimit+1 || !strings.HasSuffix(clipped, "…") {
		t.Errorf("长路径应截到 %d 个字符并以省略号结尾：长度 %d", ShowLimit+1, utf8.RuneCountInString(clipped))
	}
}

// ═════════════════════════════════════════════════════════════
// 结论辅助
// ═════════════════════════════════════════════════════════════

func TestFailureReasonListsFailedRulesInOrder(t *testing.T) {
	restoreRules(t)
	failing := domain.VerdictRule{Key: "xtest_fail", Name: "xtest_fail", Judge: func(domain.RuleInput) (bool, *py.OD, error) {
		return false, nil, nil
	}}
	if err := RegisterRules(rulesTestOwner, []domain.VerdictRule{failing}); err != nil {
		t.Fatalf("登记失败：%v", err)
	}
	acc := acceptance("assertions", lst(od("path", "nope", "op", "exists")))
	verdict := run(t, acc, nil, summaryValue(), costValue())
	assertOnly(t, verdict, CheckArtifact, CheckFormat, CheckAssertion, "xtest_fail")
	if got, want := FailureReason(verdict), "verification failed: artifact_exists, format, assertion, xtest_fail"; got != want {
		t.Errorf("failure_reason：Go %q、期望 %q", got, want)
	}
}

func TestFailureReasonNeverEmpty(t *testing.T) {
	if got, want := FailureReason(&Verdict{Passed: false}), "verification failed: unknown"; got != want {
		t.Errorf("failure_reason：Go %q、期望 %q", got, want)
	}
}

// required:false + 自报成功：规则函数说过，硬性结论仍然不过。
func TestForceArtifactMissingOverridesRequiredFalse(t *testing.T) {
	verdict := run(t, acceptance("artifact", od("required", false)), nil, summaryValue(), costValue())
	if !verdict.Passed {
		t.Fatalf("纯规则层面应当通过：%v", verdict.Failed())
	}
	forced := ForceArtifactMissing(verdict, "result_ref is empty")
	if forced.Passed {
		t.Errorf("硬性结论应当不过")
	}
	if got, want := checkNames(forced), checkNames(verdict); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("硬性结论保留规则的顺序：Go %v、判定里是 %v", got, want)
	}
	expectJSON(t, forced.Checks[0].Dict(),
		`{"name": "artifact_exists", "passed": false, "detail": {"reason": "result_ref is empty"}}`, "硬性结论的第一条")
	for n := 1; n < len(verdict.Checks); n++ {
		sameJSON(t, forced.Checks[n].Dict(), verdict.Checks[n].Dict(), fmt.Sprintf("第 %d 条规则原样保留", n+1))
	}
}

func TestForceArtifactMissingKeepsAFailingVerdictFailed(t *testing.T) {
	verdict := run(t, acceptance("assertions", lst(od("path", "nope", "op", "exists"))), nil, summaryValue(), costValue())
	assertOnly(t, ForceArtifactMissing(verdict, "x"), CheckArtifact, CheckFormat, CheckAssertion)
}
