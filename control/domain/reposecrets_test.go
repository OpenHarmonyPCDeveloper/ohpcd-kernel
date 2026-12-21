package domain

import (
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// domain/reposecrets：仓库密钥的名字 / 值 / 标签规则（原实现的单元测试的前三条）。
// 同一个文件里另外几组用例落在它们各自对应的包：表达式里的 secrets 引用与 if 的限制在 runs 包，
// 租户凭证库不收 repo: 开头的标签在 credential 包。

const rsTestRepoID = "11111111-2222-4333-8444-555555555555"

func TestRepoSecretNameRulesFollowGitHub(t *testing.T) {
	for _, good := range []string{"a", "TOKEN", "my_token_2", "_private", "GITHUBX", "my_github_token", strings.Repeat("x", 64)} {
		if problem := RepoSecretNameProblem(good); problem != "" {
			t.Errorf("名字 %q 不该有问题，得到 %q", good, problem)
		}
	}
	cases := []struct {
		name  any
		piece string
	}{
		{nil, "请填写密钥的名字"},
		{"", "请填写密钥的名字"},
		{"1abc", "不能以数字开头"},
		{"9", "不能以数字开头"},
		{"GITHUB_TOKEN", "不能以 GITHUB_ 开头"},
		{"github_repo_token", "不能以 GITHUB_ 开头"},
		// 名字不分大小写（库里按大写存），所以小写的 github_ 同样留着不给用
		{"github_token", "不能以 GITHUB_ 开头"},
		{"a-b", "只能用字母、数字、下划线"},
		{"a b", "只能用字母、数字、下划线"},
		{"a.b", "只能用字母、数字、下划线"},
		{"名字", "只能用字母、数字、下划线"},
		{strings.Repeat("x", 65), "最长 64 个字符"},
	}
	for _, c := range cases {
		problem := RepoSecretNameProblem(c.name)
		if problem == "" || !strings.Contains(problem, c.piece) {
			t.Errorf("名字 %v 的问题得到 %q，应含 %q", c.name, problem, c.piece)
		}
	}
}

func TestRepoSecretValueRulesCountUTF8Bytes(t *testing.T) {
	limit := RepoSecretMaxValueBytes
	if limit != 48*1024 {
		t.Fatalf("RepoSecretMaxValueBytes = %d，应为 %d", limit, 48*1024)
	}
	for _, good := range []string{strings.Repeat("x", limit), strings.Repeat("字", limit/3)} {
		if problem := RepoSecretValueProblem(good); problem != "" {
			t.Errorf("长度 %d 的值不该有问题，得到 %q", len(good), problem)
		}
	}
	cases := []struct {
		value any
		piece string
	}{
		{nil, "请填写密钥的值"},
		{"", "请填写密钥的值"},
		{strings.Repeat("x", limit+1), "最大 48 KB"},
		// 字符数不到上限，字节数超了
		{strings.Repeat("字", limit/3+1), "最大 48 KB"},
		// JSON 转义出来的孤立代理字符 "\ud800"，按 WTF-8 带着三个字节
		{"\xed\xa0\x80", "不是合法的 Unicode 文本"},
	}
	for _, c := range cases {
		problem := RepoSecretValueProblem(c.value)
		if problem == "" || !strings.Contains(problem, c.piece) {
			t.Errorf("值（类型 %T）的问题得到 %q，应含 %q", c.value, problem, c.piece)
		}
	}
}

func TestRepoSecretLabelsRoundTrip(t *testing.T) {
	// 库里一律按大写存；引用时的写法不进标签
	if got, want := RepoSecretLabel(rsTestRepoID, "deploy_token"), "repo:"+rsTestRepoID+":DEPLOY_TOKEN"; got != want {
		t.Errorf("label(deploy_token) = %q，应为 %q", got, want)
	}
	if got, want := RepoSecretLabel(rsTestRepoID, "DEPLOY_TOKEN"), "repo:"+rsTestRepoID+":DEPLOY_TOKEN"; got != want {
		t.Errorf("label(DEPLOY_TOKEN) = %q，应为 %q", got, want)
	}
	if got, want := RepoSecretStoredName("Deploy_Token"), "DEPLOY_TOKEN"; got != want {
		t.Errorf("stored_name(Deploy_Token) = %q，应为 %q", got, want)
	}
	// 标签总长在凭证标签上限（128）之内
	if got := RepoSecretLabel(rsTestRepoID, strings.Repeat("x", RepoSecretMaxNameChars)); py.Len(got) > 128 {
		t.Errorf("最长的标签有 %d 个字符，超过 128", py.Len(got))
	}
	if repoID, name, ok := ParseRepoSecretLabel("repo:" + rsTestRepoID + ":DEPLOY_TOKEN"); !ok || repoID != rsTestRepoID || name != "DEPLOY_TOKEN" {
		t.Errorf("parse 得到 %q, %q, %v", repoID, name, ok)
	}
	for _, notARepoSecret := range []string{
		"deploy-token", "repo:", "repo:" + rsTestRepoID, "repo:" + rsTestRepoID + ":", "repo::TOKEN",
		"repo:" + rsTestRepoID + ":A:B", " repository:" + rsTestRepoID + ":A", "xrepo:a:B",
	} {
		if repoID, name, ok := ParseRepoSecretLabel(notARepoSecret); ok {
			t.Errorf("parse(%q) 不该认，得到 %q, %q", notARepoSecret, repoID, name)
		}
	}
}
