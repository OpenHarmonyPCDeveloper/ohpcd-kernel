package verifier

// 验收规则登记的测试。这里不引用功能包的登记内容，用一个测试用的功能包名。登记是进程范围的，这些测试登记的规则
// 只在各自的测试里有效（restoreRules），别的测试照旧按内核的四条规则比对。

import (
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const rulesTestOwner = "xtest_rules"

// restoreRules：记下登记的现状，测试结束时恢复。
func restoreRules(t *testing.T) {
	t.Helper()
	rulesMu.Lock()
	rules := append([]domain.VerdictRule(nil), featureRules...)
	owners := map[string]string{}
	for k, v := range ruleOwners {
		owners[k] = v
	}
	keyOwners := map[string]string{}
	for k, v := range ruleKeyOwners {
		keyOwners[k] = v
	}
	rulesMu.Unlock()
	t.Cleanup(func() {
		rulesMu.Lock()
		featureRules, ruleOwners, ruleKeyOwners = rules, owners, keyOwners
		rulesMu.Unlock()
	})
}

func passing(name string) domain.VerdictRule {
	return domain.VerdictRule{Key: "xtest_" + name, Name: "xtest_" + name, Judge: func(domain.RuleInput) (bool, *py.OD, error) {
		return true, nil, nil
	}}
}

// 登记之后规则排在内核的四条之后、按登记的先后；归属查得到；RegisteredRules 给的是副本。
func TestRegisterRules_AppendRulesAfterTheKernelOnes(t *testing.T) {
	restoreRules(t)
	if err := RegisterRules(rulesTestOwner, []domain.VerdictRule{passing("b"), passing("a")}); err != nil {
		t.Fatalf("登记失败：%v", err)
	}
	names := RuleNames()
	if len(names) != 6 || strings.Join(names[:4], ",") != "artifact_exists,format,test,assertion" || names[4] != "xtest_b" || names[5] != "xtest_a" {
		t.Fatalf("规则的次序 Go %v：应是内核的四条之后依次是 xtest_b、xtest_a", names)
	}
	if got := RuleOwner("xtest_b"); got != rulesTestOwner {
		t.Errorf("xtest_b 的归属是 %q，应为 %q", got, rulesTestOwner)
	}
	for _, name := range []string{"artifact_exists", "xtest_nobody"} {
		if got := RuleOwner(name); got != "" {
			t.Errorf("%s 没有登记，归属应是空串，得到 %q", name, got)
		}
	}
	rules := RegisteredRules()
	rules[0].Name = "changed"
	if RegisteredRules()[0].Name == "changed" {
		t.Error("RegisteredRules 给的应是副本")
	}
	// 同一个功能包把同样的规则再登记一次不算错，也不多出一条
	if err := RegisterRules(rulesTestOwner, []domain.VerdictRule{passing("b")}); err != nil {
		t.Errorf("重复登记失败：%v", err)
	}
	if len(RegisteredRules()) != 2 {
		t.Errorf("重复登记后登记的规则应是 2 条，得到 %d 条", len(RegisteredRules()))
	}
}

// 登记错误：没有给功能包的名字、规则名或规则键的写法不合规、没有判定函数、一次里把名字或键登记两次、用内核的规则名或
// 内核的规则读的键、用别的功能包的规则名或规则键。一次登记里有不合规的规则时，同一次里合规的也不登记。
func TestRegisterRules_RejectsBadRules(t *testing.T) {
	restoreRules(t)
	// 另一个功能包先登记了一条，下面用它的规则名、规则键试
	const otherOwner = "xtest_other"
	if err := RegisterRules(otherOwner, []domain.VerdictRule{passing("budget")}); err != nil {
		t.Fatalf("先登记的功能包登记失败：%v", err)
	}
	long := strings.Repeat("a", 33)
	noJudge := domain.VerdictRule{Key: "xtest_c", Name: "xtest_c"}
	for _, tc := range []struct {
		owner string
		rules []domain.VerdictRule
		want  []string
	}{
		{"", []domain.VerdictRule{passing("c")}, []string{"功能包的名字"}},
		{rulesTestOwner, []domain.VerdictRule{{Key: "xtest_c", Name: "Bad-Name", Judge: passing("c").Judge}}, []string{rulesTestOwner, "规则名"}},
		{rulesTestOwner, []domain.VerdictRule{{Key: "xtest_c", Name: "1abc", Judge: passing("c").Judge}}, []string{"规则名"}},
		{rulesTestOwner, []domain.VerdictRule{{Key: "xtest_c", Name: long, Judge: passing("c").Judge}}, []string{"规则名"}},
		{rulesTestOwner, []domain.VerdictRule{{Key: "Bad-Key", Name: "xtest_c", Judge: passing("c").Judge}}, []string{"规则键"}},
		{rulesTestOwner, []domain.VerdictRule{noJudge}, []string{rulesTestOwner, "xtest_c", "判定函数"}},
		{rulesTestOwner, []domain.VerdictRule{passing("c"), passing("c")}, []string{"规则名", "两次"}},
		{rulesTestOwner, []domain.VerdictRule{{Key: "xtest_d", Name: "xtest_c", Judge: passing("c").Judge}, {Key: "xtest_d", Name: "xtest_e", Judge: passing("e").Judge}}, []string{"规则键", "两次"}},
		{rulesTestOwner, []domain.VerdictRule{{Key: "xtest_f", Name: CheckFormat, Judge: passing("f").Judge}}, []string{rulesTestOwner, "规则名", "内核"}},
		{rulesTestOwner, []domain.VerdictRule{{Key: "tests", Name: "xtest_f", Judge: passing("f").Judge}}, []string{rulesTestOwner, "规则键", "内核"}},
		{rulesTestOwner, []domain.VerdictRule{{Key: "xtest_g", Name: "xtest_budget", Judge: passing("g").Judge}}, []string{rulesTestOwner, "xtest_budget", otherOwner}},
		{rulesTestOwner, []domain.VerdictRule{{Key: "xtest_budget", Name: "xtest_g", Judge: passing("g").Judge}}, []string{rulesTestOwner, "xtest_budget", otherOwner}},
	} {
		err := RegisterRules(tc.owner, tc.rules)
		if err == nil {
			t.Errorf("登记 %v（功能包 %q）应报错", tc.rules, tc.owner)
			continue
		}
		for _, want := range tc.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("登记 %v 的错误 %q 里没有 %q", tc.rules, err, want)
			}
		}
	}
	if len(RegisteredRules()) != 1 {
		t.Errorf("不合规的登记不该留下规则：登记的规则有 %d 条", len(RegisteredRules()))
	}
	if got := RuleOwner("xtest_budget"); got != otherOwner {
		t.Errorf("xtest_budget 的归属被改成了 %q", got)
	}
}

// 登记的规则排在内核的四条之后：不过时整体不过，规则名按次序进失败原因；说明没给时是空对象。
func TestRegisteredRulesDecideTheVerdict(t *testing.T) {
	restoreRules(t)
	failing := domain.VerdictRule{Key: "xtest_f", Name: "xtest_f", Judge: func(domain.RuleInput) (bool, *py.OD, error) {
		return false, py.NewOD("reason", "not good"), nil
	}}
	if err := RegisterRules(rulesTestOwner, []domain.VerdictRule{failing, passing("p")}); err != nil {
		t.Fatalf("登记失败：%v", err)
	}
	verdict, err := Evaluate(py.NewOD(), []byte("x"), py.NewOD(), nil)
	if err != nil {
		t.Fatalf("判定报了错：%v", err)
	}
	if verdict.Passed {
		t.Error("登记的规则不过，整体应当不过")
	}
	if got, want := verdict.Failed(), []string{"xtest_f"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("没通过的规则 Go %v、期望 %v", got, want)
	}
	checks := verdict.Checks
	if len(checks) != 6 || checks[4].Name != "xtest_f" || checks[4].Detail.Keys[0] != "reason" {
		t.Fatalf("内核的四条之后应是 xtest_f、带它给的说明，得到 %+v", checks)
	}
	if passedDetail := textOfDetail(t, checks[5].Detail); passedDetail != "{}" {
		t.Errorf("说明没给时应是空对象，得到 %s", passedDetail)
	}
	if got, want := FailureReason(verdict), "verification failed: xtest_f"; got != want {
		t.Errorf("失败原因 Go %q、期望 %q", got, want)
	}
}

func textOfDetail(t *testing.T, d *py.OD) string {
	t.Helper()
	text, err := DumpsJSON(d)
	if err != nil {
		t.Fatalf("说明写不成 JSON：%v", err)
	}
	return text
}

// 登记的规则拿到的是与内核的规则同样的输入：验收依据、产物的事实、换成值模型的结果摘要与开销（缺失的是空对象）。
func TestRegisteredRulesReceiveTheSameInputAsTheKernelOnes(t *testing.T) {
	restoreRules(t)
	var seen domain.RuleInput
	capture := domain.VerdictRule{Key: "xtest_in", Name: "xtest_in", Judge: func(in domain.RuleInput) (bool, *py.OD, error) {
		seen = in
		return true, nil, nil
	}}
	if err := RegisterRules(rulesTestOwner, []domain.VerdictRule{capture}); err != nil {
		t.Fatalf("登记失败：%v", err)
	}
	if _, err := Evaluate(od("type", "wish.adapt", "budget", od("max_money", 1)), []byte("abc"), nil, nil); err != nil {
		t.Fatalf("判定报了错：%v", err)
	}
	if keys := strings.Join(seen.Acceptance.Keys, ","); keys != "type,budget" {
		t.Errorf("验收依据的键 Go %s", keys)
	}
	if !seen.Facts.Present || seen.Facts.Size != 3 || len(seen.Facts.SHA256) != 64 {
		t.Errorf("产物的事实 %+v", seen.Facts)
	}
	if summary, ok := seen.ResultSummary.(*py.OD); !ok || len(summary.Keys) != 0 {
		t.Errorf("没上报的结果摘要应是空对象，得到 %#v", seen.ResultSummary)
	}
	if cost, ok := seen.Cost.(*py.OD); !ok || len(cost.Keys) != 0 {
		t.Errorf("没上报的开销应是空对象，得到 %#v", seen.Cost)
	}
}

// 判定函数交回的 error 原样返回（这一次判定没有结论）。
func TestRegisteredRuleErrorIsReturned(t *testing.T) {
	restoreRules(t)
	boom := errors.New("判不出来")
	rule := domain.VerdictRule{Key: "xtest_err", Name: "xtest_err", Judge: func(domain.RuleInput) (bool, *py.OD, error) {
		return false, nil, boom
	}}
	if err := RegisterRules(rulesTestOwner, []domain.VerdictRule{rule}); err != nil {
		t.Fatalf("登记失败：%v", err)
	}
	if _, err := Evaluate(py.NewOD(), []byte("x"), py.NewOD(), nil); !errors.Is(err, boom) {
		t.Errorf("判定应交回判定函数的 error，得到 %v", err)
	}
}

// 判定函数没接住的异常：这一条记为不过（error 写 rule_panicked），验收器自己不出错。
func TestRegisteredRulePanicFailsClosed(t *testing.T) {
	restoreRules(t)
	rule := domain.VerdictRule{Key: "xtest_panic", Name: "xtest_panic", Judge: func(domain.RuleInput) (bool, *py.OD, error) {
		panic("功能包的规则出了错")
	}}
	if err := RegisterRules(rulesTestOwner, []domain.VerdictRule{rule}); err != nil {
		t.Fatalf("登记失败：%v", err)
	}
	verdict, err := Evaluate(py.NewOD(), []byte("x"), py.NewOD(), nil)
	if err != nil {
		t.Fatalf("验收器不该出错，得到 %v", err)
	}
	if verdict.Passed {
		t.Error("出了异常的规则应记为不过")
	}
	if got, want := textOfDetail(t, verdict.Checks[4].Detail), `{"error": "rule_panicked"}`; got != want {
		t.Errorf("说明 Go %s、期望 %s", got, want)
	}
}

// 说明要能进审计链：叶子只能是字符串、整数、布尔，整数的位数不能超限。放不进去的说明换成不过（error 写
// rule_detail_not_chainable）。
func TestRegisteredRuleDetailMustBeChainable(t *testing.T) {
	restoreRules(t)
	huge, _ := new(big.Int).SetString(strings.Repeat("9", 4301), 10)
	for _, tc := range []struct {
		name   string
		detail *py.OD
		ok     bool
	}{
		{"字符串、整数、布尔", py.NewOD("a", "x", "b", big.NewInt(1), "c", true), true},
		{"嵌套的字典与列表", py.NewOD("a", py.NewOD("b", []any{"x", big.NewInt(2)})), true},
		{"浮点", py.NewOD("a", 1.5), false},
		{"空值", py.NewOD("a", nil), false},
		{"位数超限的整数", py.NewOD("a", huge), false},
		{"字典的值里有浮点", py.NewOD("a", []any{any(1.5)}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := domain.VerdictRule{Key: "xtest_detail", Name: "xtest_detail", Judge: func(domain.RuleInput) (bool, *py.OD, error) {
				return true, tc.detail, nil
			}}
			check, err := runRegistered(rule, domain.RuleInput{Acceptance: py.NewOD(), Cost: py.NewOD()})
			if err != nil {
				t.Fatalf("判定报了错：%v", err)
			}
			if tc.ok {
				if !check.Passed || textOfDetail(t, check.Detail) != textOfDetail(t, tc.detail) {
					t.Errorf("能进审计链的说明应原样保留：通过 %t、说明 %s", check.Passed, textOfDetail(t, check.Detail))
				}
			} else if check.Passed || textOfDetail(t, check.Detail) != `{"error": "rule_detail_not_chainable"}` {
				t.Errorf("进不了审计链的说明应记为不过：通过 %t、说明 %s", check.Passed, textOfDetail(t, check.Detail))
			}
		})
	}
}
