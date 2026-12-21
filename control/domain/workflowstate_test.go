package domain

import (
	"strings"
	"testing"
)

// domain/workflowstate：工作流启用 / 停用状态的规则（原实现的单元测试的逐条移植）。
// 「建 run 时存下来的 workflow_path 也过了规范化」「不合规的路径让建 run 报 422」两条要调 runs 包的函数，
// 落在 runs 包（runs/workflow_state_test.go）。

func TestWorkflowStateRepositoryRelativeWorkflowFilesAreFine(t *testing.T) {
	for _, path := range []string{".github/workflows/ci.yml", "ci.yaml", "a/b/c.yml"} {
		if problem := WorkflowPathProblem(path); problem != "" {
			t.Errorf("路径 %q 是仓库内的相对路径，不该有问题，得到 %q", path, problem)
		}
	}
}

func TestWorkflowStateKeyIsNormalizedTheSameWayEverywhere(t *testing.T) {
	// 去首尾空白、反斜杠当正斜杠：写法不同、指向同一个文件的路径算同一个键
	if got := NormalizeWorkflowPath("  .github/workflows/ci.yml "); got != ".github/workflows/ci.yml" {
		t.Errorf("去首尾空白之后是 %q", got)
	}
	if got := NormalizeWorkflowPath(`.github\workflows\ci.yml`); got != ".github/workflows/ci.yml" {
		t.Errorf("反斜杠当正斜杠之后是 %q", got)
	}
}

func TestWorkflowStateBadPathsSayWhy(t *testing.T) {
	cases := []struct {
		path any
		why  string
	}{
		{nil, "字符串"},
		{42, "字符串"},
		{"", "长度"},
		{"   ", "长度"},
		{strings.Repeat("x", 197) + ".yml", "长度"}, // 201 个字符
		{"/ci.yml", "相对路径"},
		{"../ci.yml", "相对路径"},
		{"a/../b/ci.yml", "相对路径"},
		{"ci.txt", "结尾"},
		{"ci", "结尾"},
		{"ci.yml.bak", "结尾"},
		{"a b/ci.yml", "空白"},
		{"a\tb/ci.yml", "空白"},
		{"a\x00b/ci.yml", "空白"},
	}
	for _, c := range cases {
		problem := WorkflowPathProblem(c.path)
		if problem == "" || !strings.Contains(problem, c.why) {
			t.Errorf("路径 %v 的问题得到 %q，应含 %q", c.path, problem, c.why)
		}
	}
}

func TestWorkflowStateOnlyTheTwoGithubStates(t *testing.T) {
	for _, good := range []string{"active", "disabled_manually"} {
		if problem := WorkflowStateProblem(good); problem != "" {
			t.Errorf("状态 %q 是 GitHub 的叫法，不该有问题，得到 %q", good, problem)
		}
	}
	for _, bad := range []any{"disabled", "enabled", "Active", "", nil, true, 1} {
		if problem := WorkflowStateProblem(bad); problem == "" {
			t.Errorf("状态 %v 不是 GitHub 的叫法，应当报出问题", bad)
		}
	}
}
