package domain

import (
	"bytes"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// domain.refs：git ref 名（分支 / 标签 / 提交号）的形状校验（原实现的单元测试的移植）。

// refDotsProblem：含 `..` 或 `@{` 时的那一句（文字里带引号，单独成一个常量免得写错）。
const refDotsProblem = "不能含 .. 或 @{"

func TestOrdinaryRefsPass(t *testing.T) {
	for _, ref := range []string{
		"main",
		"refs/heads/main",
		"refs/tags/v1.0",
		"feature/x",
		"release-1.2",
		"dependabot/npm_and_yarn/foo-abc123",
		strings.Repeat("a", 40), // 提交号
		"refs/pull/123/head",
		"v1.0+build.1",
		"中文分支", // git 的 ref 名可以是任意 UTF-8 文本
	} {
		if got := RefProblem(ref); got != "" {
			t.Errorf("RefProblem(%q) = %q，想要没有问题", ref, got)
		}
	}
}

func TestBadRefsNameTheirProblem(t *testing.T) {
	// 孤立代理字符（JSON 里的 "\ud800" 转义解出来的）：Go 的字面量写不出它，用 py.WriteRune 拼出来
	var loneBuf bytes.Buffer
	py.WriteRune(&loneBuf, 0xD800)
	for _, c := range []struct{ ref, why string }{
		{"", "不能为空"},
		{strings.Repeat("a", MaxRefChars+1), "过长"},
		{"-feature", "不能以 - 开头"},
		{"a..b", refDotsProblem},
		{"a@{1", refDotsProblem},
		{"a b", "含不允许的字符"},
		{"a\tb", "含不允许的字符"},
		{"a\nb", "含不允许的字符"},
		{"a\x00b", "含不允许的字符"},
		{"a\x7fb", "含不允许的字符"},
		{"a~b", "含不允许的字符"},
		{"a^b", "含不允许的字符"},
		{"a:b", "含不允许的字符"},
		{"a?b", "含不允许的字符"},
		{"a*b", "含不允许的字符"},
		{"a[b", "含不允许的字符"},
		{`a\b`, "含不允许的字符"},
		{"a" + loneBuf.String() + "b", "不是合法的 Unicode 文本"}, // JSON 里的孤立代理转义
	} {
		if got := RefProblem(c.ref); !strings.Contains(got, c.why) {
			t.Errorf("RefProblem(%q) = %q，想要含 %q", c.ref, got, c.why)
		}
	}
	// 不允许的字符按 Python 的 repr 写出来
	if got := RefProblem("a b"); got != "含不允许的字符 ' '" {
		t.Errorf("空白的那一句是 %q", got)
	}
	if got := RefProblem("a\x00b"); got != "含不允许的字符 '\\x00'" {
		t.Errorf("控制字符的那一句是 %q", got)
	}
	// 正好 200 个字符可以
	if got := RefProblem(strings.Repeat("a", MaxRefChars)); got != "" {
		t.Errorf("200 个字符的 ref 被拒了：%q", got)
	}
}

// `@`、`{`、`[` 各自单独出现是合法的；git 只禁 `@{` 这个组合和成对的方括号通配。
func TestANameThatOnlyLooksDangerousIsFine(t *testing.T) {
	for _, ref := range []string{"user@branch", "bugfix{1}", "a]b"} {
		if got := RefProblem(ref); got != "" {
			t.Errorf("RefProblem(%q) = %q，想要没有问题", ref, got)
		}
	}
}

func TestRefProblemf(t *testing.T) {
	if got := RefProblemf(nil); got != "" {
		t.Errorf("没给 ref 时应为空串，得到 %q", got)
	}
	main := "main"
	if got := RefProblemf(&main); got != "" {
		t.Errorf("合法的 ref 应为空串，得到 %q", got)
	}
	bad := "a..b"
	if got := RefProblemf(&bad); got != "ref "+refDotsProblem {
		t.Errorf("文案是 %q", got)
	}
}
