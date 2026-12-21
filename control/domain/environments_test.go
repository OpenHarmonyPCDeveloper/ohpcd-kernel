package domain

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// domain/environments：环境的几条纯规则——名字、等待计时器、部署的分支与标签规则、密钥标签、环境变量、评论。
// 与原实现的单元测试逐条对应；不连库。

const envTestID = "11111111-1111-4111-8111-111111111111"

func envRule(refType, pattern string) EnvRefRule {
	return EnvRefRule{RefType: refType, Pattern: pattern}
}

// TestEnvNameCaseAndOuterSpaceDoNotMatter：TestName.test_case_and_outer_space_do_not_matter。
func TestEnvNameCaseAndOuterSpaceDoNotMatter(t *testing.T) {
	if got := EnvFold("  Prod "); got != "prod" {
		t.Fatalf("EnvFold(\"  Prod \") = %q，应为 prod", got)
	}
	if problem := EnvNameProblem(" Prod "); problem != "" {
		t.Fatalf("\" Prod \" 不该有问题，得到 %q", problem)
	}
}

// TestEnvNameBad：TestName.test_bad_names。
func TestEnvNameBad(t *testing.T) {
	for _, bad := range []any{nil, "", "   ", json.Number("5"), strings.Repeat("x", 256)} {
		if problem := EnvNameProblem(bad); problem == "" {
			t.Errorf("名字 %v 该被拒", bad)
		}
	}
	if problem := EnvNameProblem(strings.Repeat("x", 255)); problem != "" {
		t.Errorf("255 个字符的名字不该有问题，得到 %q", problem)
	}
}

// TestEnvNameControlCharacters：TestName.test_control_characters_are_refused。
func TestEnvNameControlCharacters(t *testing.T) {
	if problem := EnvNameProblem("pro\nd"); !strings.Contains(problem, "控制字符") {
		t.Fatalf("含换行的名字的问题得到 %q，应提到控制字符", problem)
	}
}

// TestEnvWaitTimerNoneMeansNoWait：TestWaitTimer.test_none_means_no_wait。
func TestEnvWaitTimerNoneMeansNoWait(t *testing.T) {
	if problem := EnvWaitTimerProblem(nil); problem != "" {
		t.Fatalf("None 表示不等待，得到 %q", problem)
	}
}

// TestEnvWaitTimerBounds：TestWaitTimer.test_bounds。
func TestEnvWaitTimerBounds(t *testing.T) {
	for _, ok := range []any{json.Number("1"), json.Number("43200"), int64(1), 43200} {
		if problem := EnvWaitTimerProblem(ok); problem != "" {
			t.Errorf("等待计时器 %v 不该有问题，得到 %q", ok, problem)
		}
	}
}

// TestEnvWaitTimerAnythingElseIsRefused：TestWaitTimer.test_anything_else_is_refused。
func TestEnvWaitTimerAnythingElseIsRefused(t *testing.T) {
	for _, bad := range []any{json.Number("0"), json.Number("-1"), json.Number("43201"), json.Number("99999999999999999999999"), "5", json.Number("1.5"), 1.5, true} {
		if problem := EnvWaitTimerProblem(bad); problem == "" {
			t.Errorf("等待计时器 %v 该被拒", bad)
		}
	}
	// 文案：不是整数 / 超出范围，两句不同
	if got := EnvWaitTimerProblem("5"); got != "等待计时器必须是整数的分钟数" {
		t.Errorf("\"5\" 的问题得到 %q", got)
	}
	if got := EnvWaitTimerProblem(json.Number("0")); got != "等待计时器是 1 到 43200 分钟之间的整数" {
		t.Errorf("0 的问题得到 %q", got)
	}
}

// TestEnvDeployRefPrefixesAreStripped：TestDeployRef.test_prefixes_are_stripped。
func TestEnvDeployRefPrefixesAreStripped(t *testing.T) {
	if kind, name := EnvDeployRef("refs/heads/main"); kind != "branch" || name != "main" {
		t.Errorf("refs/heads/main → (%q, %q)", kind, name)
	}
	if kind, name := EnvDeployRef("refs/tags/v1.0"); kind != "tag" || name != "v1.0" {
		t.Errorf("refs/tags/v1.0 → (%q, %q)", kind, name)
	}
}

// TestEnvDeployRefPullRequestMerge：TestDeployRef.test_a_pull_request_merge_ref_has_neither_prefix。
func TestEnvDeployRefPullRequestMerge(t *testing.T) {
	if kind, name := EnvDeployRef("refs/pull/7/merge"); kind != "branch" || name != "refs/pull/7/merge" {
		t.Errorf("refs/pull/7/merge → (%q, %q)", kind, name)
	}
}

// TestEnvBranchRulesStarDoesNotCrossSlashes：TestBranchRules.test_star_does_not_cross_slashes。
func TestEnvBranchRulesStarDoesNotCrossSlashes(t *testing.T) {
	rules := []EnvRefRule{envRule("branch", "releases/*")}
	for ref, want := range map[string]bool{
		"refs/heads/releases/1.0":        true,
		"refs/heads/releases/1.0/hotfix": false,
		"refs/heads/main":                false,
	} {
		if got := EnvRefAllowed(rules, ref); got != want {
			t.Errorf("规则 releases/* 对 %s：得到 %v，应为 %v", ref, got, want)
		}
	}
}

// TestEnvBranchRulesDoubleStarCrossesSlashes：TestBranchRules.test_double_star_crosses_slashes。
func TestEnvBranchRulesDoubleStarCrossesSlashes(t *testing.T) {
	rules := []EnvRefRule{envRule("branch", "**-fix")}
	if !EnvRefAllowed(rules, "refs/heads/a/b-fix") {
		t.Error("**-fix 应放行 refs/heads/a/b-fix")
	}
	if EnvRefAllowed(rules, "refs/heads/fix") {
		t.Error("**-fix 不该放行 refs/heads/fix")
	}
}

// TestEnvBranchRulesTagsSeparateFromBranches：TestBranchRules.test_tags_are_compared_separately_from_branches。
func TestEnvBranchRulesTagsSeparateFromBranches(t *testing.T) {
	rules := []EnvRefRule{envRule("tag", "v*")}
	if !EnvRefAllowed(rules, "refs/tags/v1.2.0") {
		t.Error("标签规则 v* 应放行 refs/tags/v1.2.0")
	}
	if EnvRefAllowed(rules, "refs/heads/v1.2.0") {
		t.Error("标签规则 v* 不该放行 refs/heads/v1.2.0")
	}
}

// TestEnvBranchRulesQuestionMarkAndClasses：TestBranchRules.test_question_mark_and_character_classes。
func TestEnvBranchRulesQuestionMarkAndClasses(t *testing.T) {
	rules := []EnvRefRule{envRule("branch", "release-?.x"), envRule("branch", "hotfix-[!0-9]*")}
	for ref, want := range map[string]bool{
		"refs/heads/release-1.x":  true,
		"refs/heads/release-10.x": false,
		"refs/heads/hotfix-a1":    true,
		"refs/heads/hotfix-1":     false,
	} {
		if got := EnvRefAllowed(rules, ref); got != want {
			t.Errorf("规则对 %s：得到 %v，应为 %v", ref, got, want)
		}
	}
}

// TestEnvBranchRulesAnyMatchIsEnough：TestBranchRules.test_any_matching_rule_is_enough_and_no_rules_allow_nothing。
func TestEnvBranchRulesAnyMatchIsEnough(t *testing.T) {
	if !EnvRefAllowed([]EnvRefRule{envRule("branch", "dev"), envRule("branch", "main")}, "refs/heads/main") {
		t.Error("两条规则里有一条匹配就够")
	}
	if EnvRefAllowed(nil, "refs/heads/main") {
		t.Error("没有规则时什么都不放行")
	}
}

// TestEnvBranchRulesPullRequestNeedsItsOwnRule：TestBranchRules.test_a_pull_request_run_needs_its_own_rule。
func TestEnvBranchRulesPullRequestNeedsItsOwnRule(t *testing.T) {
	if EnvRefAllowed([]EnvRefRule{envRule("branch", "main")}, "refs/pull/7/merge") {
		t.Error("pull_request 触发的运行 ref 是 refs/pull/<号>/merge，规则 main 不该放行它")
	}
	if !EnvRefAllowed([]EnvRefRule{envRule("branch", "refs/pull/*/merge")}, "refs/pull/7/merge") {
		t.Error("照 refs/pull/*/merge 写的规则应放行它")
	}
}

// TestEnvBranchRulesBracesAreLiteral：TestBranchRules.test_braces_are_taken_literally。
func TestEnvBranchRulesBracesAreLiteral(t *testing.T) {
	rules := []EnvRefRule{envRule("branch", "{main,dev}")}
	if EnvRefAllowed(rules, "refs/heads/main") {
		t.Error("{main,dev} 不做花括号展开，不该放行 main")
	}
	if !EnvRefAllowed(rules, "refs/heads/{main,dev}") {
		t.Error("{main,dev} 应按字面放行 refs/heads/{main,dev}")
	}
}

// TestEnvPatternProblem：TestBranchRules.test_pattern_problem。
func TestEnvPatternProblem(t *testing.T) {
	if problem := EnvPatternProblem("branch", "main"); problem != "" {
		t.Errorf("(branch, main) 不该有问题，得到 %q", problem)
	}
	if problem := EnvPatternProblem("pull", "main"); problem == "" {
		t.Error("种类 pull 该被拒")
	}
	if problem := EnvPatternProblem(json.Number("1"), "main"); problem == "" {
		t.Error("种类不是字符串该被拒")
	}
	if problem := EnvPatternProblem("branch", json.Number("1")); problem == "" {
		t.Error("模式不是字符串该被拒")
	}
	for _, bad := range []string{"", "   ", strings.Repeat("x", 201), "a\nb", "release-[0"} {
		if problem := EnvPatternProblem("branch", bad); problem == "" {
			t.Errorf("模式 %q 该被拒", bad)
		}
	}
	if got := EnvPatternProblem("branch", strings.Repeat("x", 200)); got != "" {
		t.Errorf("200 个字符的模式不该有问题，得到 %q", got)
	}
}

// TestEnvSecretLabelsLabelAndBack：TestSecretLabels.test_label_and_back。
func TestEnvSecretLabelsLabelAndBack(t *testing.T) {
	if got := EnvSecretLabel(envTestID, "token"); got != "env:"+envTestID+":TOKEN" {
		t.Errorf("EnvSecretLabel = %q", got)
	}
	envID, name, ok := ParseEnvSecretLabel("env:" + envTestID + ":TOKEN")
	if !ok || envID != envTestID || name != "TOKEN" {
		t.Errorf("ParseEnvSecretLabel → (%q, %q, %v)", envID, name, ok)
	}
}

// TestEnvSecretLabelsAnythingElse：TestSecretLabels.test_anything_else_is_not_an_environment_secret。
func TestEnvSecretLabelsAnythingElse(t *testing.T) {
	for _, value := range []string{"repo:abc:TOKEN", "env:abc", "env:abc:", "env:" + envTestID + ":A:B", "env:" + envTestID, "TOKEN"} {
		if _, _, ok := ParseEnvSecretLabel(value); ok {
			t.Errorf("%q 不是环境密钥的写法", value)
		}
	}
}

// TestEnvSecretLabelsPrefix：TestSecretLabels.test_prefix。
func TestEnvSecretLabelsPrefix(t *testing.T) {
	if got := EnvSecretLabelPrefix(envTestID); got != "env:"+envTestID+":" {
		t.Errorf("EnvSecretLabelPrefix = %q", got)
	}
}

// TestEnvVariablesNamesFollowSecretRules：TestVariables.test_names_follow_the_secret_rules。
func TestEnvVariablesNamesFollowSecretRules(t *testing.T) {
	if problem := EnvVariableNameProblem("REGION"); problem != "" {
		t.Errorf("REGION 不该有问题，得到 %q", problem)
	}
	for _, bad := range []any{"GITHUB_TOKEN", "2x", "a-b", "", nil} {
		if problem := EnvVariableNameProblem(bad); problem == "" {
			t.Errorf("变量名 %v 该被拒", bad)
		}
	}
}

// TestEnvVariablesValuesMayBeEmpty：TestVariables.test_values_may_be_empty_but_not_oversized。
func TestEnvVariablesValuesMayBeEmpty(t *testing.T) {
	if problem := EnvVariableValueProblem(""); problem != "" {
		t.Errorf("空串不该有问题，得到 %q", problem)
	}
	if problem := EnvVariableValueProblem(strings.Repeat("中", 16_384)); problem != "" { // 恰好 48 KB
		t.Errorf("恰好 48 KB 的值不该有问题，得到 %q", problem)
	}
	if problem := EnvVariableValueProblem(strings.Repeat("中", 16_385)); !strings.Contains(problem, "48 KB") {
		t.Errorf("超过 48 KB 的值的问题得到 %q，应提到 48 KB", problem)
	}
	if problem := EnvVariableValueProblem("a\x00b"); problem == "" {
		t.Error("含 NUL 的值该被拒")
	}
	if problem := EnvVariableValueProblem(json.Number("5")); problem == "" {
		t.Error("不是字符串的值该被拒")
	}
}

// TestEnvVariablesStoredName：TestVariables.test_stored_name_is_upper_case。
func TestEnvVariablesStoredName(t *testing.T) {
	if got := EnvStoredName("region"); got != "REGION" {
		t.Errorf("EnvStoredName(\"region\") = %q", got)
	}
}

// TestEnvCommentRequiredAndBounded：TestComment.test_a_comment_is_required_and_bounded。
func TestEnvCommentRequiredAndBounded(t *testing.T) {
	if problem := EnvCommentProblem("ok"); problem != "" {
		t.Errorf("\"ok\" 不该有问题，得到 %q", problem)
	}
	for _, bad := range []any{"", "   ", strings.Repeat("x", 1001), nil} {
		if problem := EnvCommentProblem(bad); problem == "" {
			t.Errorf("评论 %v 该被拒", bad)
		}
	}
}

// TestEnvReviewTimesOutAfter30Days：test_review_times_out_after_30_days。
func TestEnvReviewTimesOutAfter30Days(t *testing.T) {
	if EnvReviewTimeout != 30*24*time.Hour {
		t.Errorf("EnvReviewTimeout = %v，应为 30 天", EnvReviewTimeout)
	}
	if EnvMaxReviewers != 6 || len(EnvBranchPolicies) != 2 || EnvBranchPolicies[0] != "none" || EnvBranchPolicies[1] != "selected" {
		t.Errorf("EnvMaxReviewers = %d，EnvBranchPolicies = %v", EnvMaxReviewers, EnvBranchPolicies)
	}
	if py.Str(EnvMaxWaitTimer) != "43200" {
		t.Errorf("EnvMaxWaitTimer = %d", EnvMaxWaitTimer)
	}
}
