package domain

import (
	"strings"
	"testing"
)

// 原实现的单元测试：test_rules_follow_github
func TestRepoVariableRulesFollowGithub(t *testing.T) {
	if RepoVariableMaxPerRepo != 500 || RepoVariableMaxTotalBytes != 256*1024 {
		t.Errorf("上限是 (%d, %d)，应为 (500, %d)", RepoVariableMaxPerRepo, RepoVariableMaxTotalBytes, 256*1024)
	}
	if problem := RepoVariableNameProblem("APP_NAME"); problem != "" {
		t.Errorf("APP_NAME 是合规的名字，得到 %q", problem)
	}
	if problem := RepoVariableNameProblem("2FAST"); problem != "变量的名字不能以数字开头" {
		t.Errorf("2FAST 的名字问题是 %q，应为「变量的名字不能以数字开头」", problem)
	}
	if problem := RepoVariableNameProblem("GITHUB_TOKEN"); !strings.Contains(problem, "GITHUB_") {
		t.Errorf("GITHUB_TOKEN 的名字问题应提到 GITHUB_，得到 %q", problem)
	}
	if problem := RepoVariableNameProblem("A B"); problem == "" {
		t.Error("带空格的名字应当被拒")
	}
	// 值可以是空串；48 KB 按 UTF-8 编码后的字节数算（「文」是 3 个字节）
	if problem := RepoVariableValueProblem(""); problem != "" {
		t.Errorf("空串是合规的值，得到 %q", problem)
	}
	if problem := RepoVariableValueProblem(strings.Repeat("文", 16*1024)); problem != "" {
		t.Errorf("正好 48 KB 的值是合规的，得到 %q", problem)
	}
	if problem := RepoVariableValueProblem(strings.Repeat("文", 16*1024+1)); problem == "" {
		t.Error("超过 48 KB 的值应当被拒")
	}
	if stored := RepoVariableStoredName("app_Name"); stored != "APP_NAME" {
		t.Errorf("库里存的名字是 %q，应为 APP_NAME", stored)
	}
}
