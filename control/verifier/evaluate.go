package verifier

// 内核的四条验收规则与判定入口（纯函数、无 IO）。
//
// evaluate() 是「执行侧自称成功」与「任务被标记完成」之间唯一的判定点：内核的规则固定按顺序各出一条 Check，其后是
// 功能包登记的规则（register.go）按登记的先后各出一条，整体通过当且仅当全部通过：
//
//	artifact_exists  产物存在；acceptance.artifact.sha256 声明了就必须匹配
//	format           产物非空（最小检查；不解析不可信的字节）
//	test             result_summary.tests.passed is True 且 failed == 0
//	assertion        对 result_summary.result 按路径求值 eq / ne / gte / lte / contains / exists
//
// 预算规则不在内核里：它由 AI 功能包登记（internal/control/budgetrule）。
//
// 判定原则是 fail-closed：规则求不出来 = 不过（断言格式非法、比较双方不是数字……都记为这一条不过，而不是跳过）。Check.Detail 只含规则自己构造的字符串 / 整数 / 布尔；执行侧报的任何值进 Detail 之前
// 一律经 Show 截成有界字符串——Detail 会原样进审计链，畸形或恶意的上报值不该让验收器自己出错。
// 内核的规则没接住的异常（深嵌套的相等比较）以 error 返回，类名与文案同 Python；登记的规则交回的 error 原样返回。

import (
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"strings"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// Check：一条规则的结果。Detail 是可直接入审计链的 JSON 对象（只含 str / int / bool，整数是 *big.Int）。
type Check struct {
	Name   string
	Passed bool
	Detail *py.OD
}

// Dict：Check.to_dict()。
func (c Check) Dict() *py.OD {
	return py.NewOD("name", c.Name, "passed", c.Passed, "detail", c.Detail)
}

// Verdict：一次上报的判定。Checks 的次序固定（内核的四条在前，其后是登记的先后），便于回放与比对。
type Verdict struct {
	Passed bool
	Checks []Check
}

// VerdictOf：Verdict.of(checks)——全部通过才通过。
func VerdictOf(checks []Check) *Verdict {
	passed := true
	for _, c := range checks {
		passed = passed && c.Passed
	}
	return &Verdict{Passed: passed, Checks: checks}
}

// Failed：没通过的规则名，按原顺序。
func (v *Verdict) Failed() []string {
	names := []string{}
	for _, c := range v.Checks {
		if !c.Passed {
			names = append(names, c.Name)
		}
	}
	return names
}

// Dict：Verdict.to_dict()。
func (v *Verdict) Dict() *py.OD {
	checks := make([]any, 0, len(v.Checks))
	for _, c := range v.Checks {
		checks = append(checks, c.Dict())
	}
	return py.NewOD("passed", v.Passed, "checks", checks)
}

// ─────────────────────────────────────────────────────────────
// 内核的四条规则
// ─────────────────────────────────────────────────────────────

// artifactRequired：artifact 的 required 缺省为 True；只有明确的 false 才表示「产物可选」。
func artifactRequired(spec any) bool {
	if d, ok := spec.(*py.OD); ok {
		required, has := d.Get("required")
		isFalse := has && required == false
		return !isFalse
	}
	return true
}

// ArtifactFacts：规则对产物的全部需求——在不在、多大、摘要是什么（约定在 domain，功能包登记的规则拿到的也是它）。
// 规则不读产物的内容本身，所以验收器把产物流式读过一遍之后只留下这三项，不必把整份内容留在内存里（见 EvaluateFacts）。
type ArtifactFacts = domain.ArtifactFacts

// factsOf：产物的字节 → ArtifactFacts（Evaluate 的入口用：这边手里已经是整份字节）。
func factsOf(artifact []byte) ArtifactFacts {
	if artifact == nil {
		return ArtifactFacts{}
	}
	digest := sha256.Sum256(artifact)
	return ArtifactFacts{Present: true, Size: int64(len(artifact)), SHA256: hex.EncodeToString(digest[:])}
}

// checkArtifact：产物在不在；声明了 sha256 就必须匹配（大小写不敏感，首尾空白不算）。
// facts.Present 为 false 表示 Python 的 None（没有产物）；大小为 0 是有的、只是不匹配。
func checkArtifact(acceptance *py.OD, facts ArtifactFacts) Check {
	spec, _ := acceptance.Get("artifact")
	if spec != nil {
		if _, ok := spec.(*py.OD); !ok {
			return Check{CheckArtifact, false, py.NewOD("error", "acceptance.artifact must be an object")}
		}
	}
	required := artifactRequired(spec)
	if !facts.Present {
		return Check{CheckArtifact, !required, py.NewOD("required", required, "reason", "missing")}
	}
	actual := facts.SHA256
	detail := py.NewOD("required", required, "size", big.NewInt(facts.Size), "sha256", actual)
	if specDict, isDict := spec.(*py.OD); isDict {
		if declaredValue, has := specDict.Get("sha256"); has {
			declared, isString := declaredValue.(string)
			if !isString || !isHex64(py.Strip(declared)) {
				detail.Set("error", "acceptance sha256 is not hex64")
				return Check{CheckArtifact, false, detail}
			}
			normalized := strings.ToLower(py.Strip(declared))
			if normalized != actual {
				detail.Set("declared", normalized)
				detail.Set("error", "sha256_mismatch")
				return Check{CheckArtifact, false, detail}
			}
		}
	}
	return Check{CheckArtifact, true, detail}
}

// isHex64：rules._HEX64 的 fullmatch——正好 64 个十六进制字符。
func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
			return false
		}
	}
	return true
}

// checkFormat：产物非空。
func checkFormat(acceptance *py.OD, facts ArtifactFacts) Check {
	if !facts.Present {
		spec, _ := acceptance.Get("artifact")
		required := artifactRequired(spec)
		return Check{CheckFormat, !required, py.NewOD("required", required, "reason", "missing")}
	}
	return Check{CheckFormat, facts.Size > 0, py.NewOD("size", big.NewInt(facts.Size))}
}

// checkTest：result_summary.tests.passed is True 且 failed == 0。tests 段缺省不强制（提交方显式写了才强制）；
// 写了的段里 required 缺省为 True。报了失败就不过，不管 required。
func checkTest(acceptance *py.OD, resultSummary any) Check {
	summary, ok := resultSummary.(*py.OD)
	if !ok {
		return Check{CheckTest, false, py.NewOD("error", "result_summary must be an object")}
	}
	spec, _ := acceptance.Get("tests")
	specDict, isDict := spec.(*py.OD)
	if spec != nil && !isDict {
		return Check{CheckTest, false, py.NewOD("error", "acceptance.tests must be an object")}
	}
	required := false
	if isDict {
		r, has := specDict.Get("required")
		required = !(has && r == false)
	}
	reported, has := summary.Get("tests")
	if !has || reported == nil {
		return Check{CheckTest, !required, py.NewOD("required", required, "reason", "not reported")}
	}
	reportedDict, ok := reported.(*py.OD)
	if !ok {
		return Check{CheckTest, false, py.NewOD("required", required, "error", "result_summary.tests not object")}
	}
	passedFlag, _ := reportedDict.Get("passed")
	failedCount, _ := reportedDict.Get("failed")
	passedIsTrue := passedFlag == true
	ok = passedIsTrue && isNumber(failedCount) && numbersEqual(failedCount, big.NewInt(0))
	detail := py.NewOD("required", required, "passed", Show(passedFlag), "failed", Show(failedCount))
	if !ok {
		detail.Set("error", "tests_failed")
	}
	return Check{CheckTest, ok, detail}
}

// checkAssertions：对 result_summary.result 逐条求断言；有一条不过这一条就不过。失败明细最多列 MaxFailures 条。
func checkAssertions(acceptance *py.OD, resultSummary any) (Check, error) {
	summary, ok := resultSummary.(*py.OD)
	if !ok {
		return Check{CheckAssertion, false, py.NewOD("error", "result_summary must be an object")}, nil
	}
	spec, _ := acceptance.Get("assertions")
	items := []any{}
	if spec != nil {
		items, ok = spec.([]any)
		if !ok {
			return Check{CheckAssertion, false, py.NewOD("error", "acceptance.assertions must be a list")}, nil
		}
	}
	root, _ := summary.Get("result")
	failures := []*py.OD{}
	for _, item := range items {
		assertionPassed, info, err := evaluateAssertion(item, root)
		if err != nil {
			return Check{}, err
		}
		if !assertionPassed {
			failures = append(failures, info)
		}
	}
	detail := py.NewOD("total", big.NewInt(int64(len(items))), "failed", big.NewInt(int64(len(failures))))
	if len(failures) > 0 {
		shown := failures
		if len(shown) > MaxFailures {
			shown = shown[:MaxFailures]
		}
		list := make([]any, 0, len(shown))
		for _, f := range shown {
			list = append(list, f)
		}
		detail.Set("failures", list)
		if len(failures) > MaxFailures {
			detail.Set("truncated", big.NewInt(int64(len(failures)-MaxFailures)))
		}
	}
	return Check{CheckAssertion, len(failures) == 0, detail}, nil
}

// ─────────────────────────────────────────────────────────────
// 入口
// ─────────────────────────────────────────────────────────────

// Evaluate：rules.evaluate——对一次上报做完整判定。内核的规则与登记的规则各出一条 Check；passed 当且仅当全部通过。
//
// acceptance 缺失 / 不是对象 → 只要求有产物。resultSummary / cost 为 nil 视同空对象；是别的类型（畸形）
// 则由各条规则记为不过。三个值可以是 py.DecodeJSONOrdered 解出来的原样（数字是 json.Number），这里会换成值模型。
// artifact 为 nil 表示没有产物；空字节串是「有产物、是空的」。
func Evaluate(acceptance any, artifact []byte, resultSummary, cost any) (*Verdict, error) {
	return evaluate(acceptance, factsOf(artifact), resultSummary, cost)
}

// EvaluateFacts：同 Evaluate，产物以「在不在、多大、摘要」给出（ArtifactFacts）——验收器把产物流式读过一遍之后
// 走这个入口，内存里不留产物的内容。同一段产物用 Evaluate 与 EvaluateFacts 得到的判定相同
// （facts_eval_test.go 逐项比对）；规则金样对着 Evaluate。
func EvaluateFacts(acceptance any, facts ArtifactFacts, resultSummary, cost any) (*Verdict, error) {
	return evaluate(acceptance, facts, resultSummary, cost)
}

func evaluate(acceptance any, facts ArtifactFacts, resultSummary, cost any) (*Verdict, error) {
	acc, ok := FromJSON(acceptance).(*py.OD)
	if !ok {
		acc = py.NewOD()
	}
	summary := FromJSON(resultSummary)
	if summary == nil {
		summary = py.NewOD()
	}
	costValue := FromJSON(cost)
	if costValue == nil {
		costValue = py.NewOD()
	}
	assertionCheck, err := checkAssertions(acc, summary)
	if err != nil {
		return nil, err
	}
	checks := []Check{
		checkArtifact(acc, facts),
		checkFormat(acc, facts),
		checkTest(acc, summary),
		assertionCheck,
	}
	in := domain.RuleInput{Acceptance: acc, Facts: facts, ResultSummary: summary, Cost: costValue}
	for _, rule := range registeredRules() {
		check, err := runRegistered(rule, in)
		if err != nil {
			return nil, err
		}
		checks = append(checks, check)
	}
	return VerdictOf(checks), nil
}

// ForceArtifactMissing：rules.force_artifact_missing——产物缺失时的硬性结论：artifact_exists 记为不过
// （无论 required 怎么写），整体不过。service 层对「引用为空 / 文件不存在」一律走这里，不给
// 「required: false + 自报成功」留 completed 的口子。其余的检查原样保留，便于排查。
func ForceArtifactMissing(verdict *Verdict, reason string) *Verdict {
	rest := make([]Check, 0, len(verdict.Checks))
	for _, c := range verdict.Checks {
		if c.Name != CheckArtifact {
			rest = append(rest, c)
		}
	}
	head := Check{CheckArtifact, false, py.NewOD("reason", reason)}
	return &Verdict{Passed: false, Checks: append([]Check{head}, rest...)}
}

// FailureReason：rules.failure_reason——写进 tasks.error 的一句话：列出没通过的规则名。
func FailureReason(verdict *Verdict) string {
	names := verdict.Failed()
	text := "unknown"
	if len(names) > 0 {
		text = strings.Join(names, ", ")
	}
	return "verification failed: " + text
}
