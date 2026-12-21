package registry

// 成员可见范围的 SQL 条件（ADR-008 D3）的单元测试——不连库，只钉生成的文本。

import (
	"strings"
	"testing"
)

// TestMemberVisibleClauseIsQualifiedOnTheOuterTable：MemberVisible 生成的条件把外层的仓库表带上表名或别名限定，
// 子查询里的 rm 与外层的 repositories 不串。要钉住的回归：子查询里写不带限定的 repo_id，SQL 会把它解析成
// rm.repo_id——条件退化成「这个用户是任何一个仓库的成员」，于是任何成员都看得到全部仓库。另外前后两处用的是
// 同一个命名参数。
func TestMemberVisibleClauseIsQualifiedOnTheOuterTable(t *testing.T) {
	cases := []struct{ alias, repo string }{{"", "repositories"}, {"rp", "rp"}}
	for _, c := range cases {
		got := MemberVisible(c.alias)
		want := "(lower(" + c.repo + ".requested_by) = :viewer OR EXISTS (SELECT 1 FROM repo_members rm" +
			" WHERE rm.repo_id = " + c.repo + ".repo_id AND rm.username_lower = :viewer))"
		if got != want {
			t.Fatalf("MemberVisible(%q) = %s，应为 %s", c.alias, got, want)
		}
		// 每一处 repo_id、requested_by 都带限定：没有裸写的列名（裸写的那一个会落在子查询自己的表上）
		for _, column := range []string{"repo_id", "requested_by"} {
			if bare := strings.Count(got, column) - strings.Count(got, "."+column); bare != 0 {
				t.Errorf("MemberVisible(%q) 里有 %d 处 %s 没带表名限定：%s", c.alias, bare, column, got)
			}
		}
		// 两处比较用的是同一个命名参数：调用方只要给一次 viewer
		if n := strings.Count(got, ":viewer"); n != 2 {
			t.Errorf("MemberVisible(%q) 里 :viewer 出现 %d 次，应为 2 次：%s", c.alias, n, got)
		}
	}
}

// TestMemberVisibleIsOneParenthesizedExpression：条件是一整个加了括号的表达子句——最外层那对括号从第一个字符开到
// 最后一个字符，中间不提前闭合。与 Python 版对照的几条流程用例把它整段换回原句（visibleRepository）之后再逐字比较，
// 换掉它不会改动语句其余部分的结合方式，靠的就是这一点。
func TestMemberVisibleIsOneParenthesizedExpression(t *testing.T) {
	for _, alias := range []string{"", "rp"} {
		got := MemberVisible(alias)
		depth := 0
		closedEarly := false
		for i, r := range got {
			switch r {
			case '(':
				depth++
			case ')':
				depth--
			}
			if depth == 0 && i < len(got)-len(string(r)) {
				closedEarly = true
			}
		}
		if depth != 0 || closedEarly {
			t.Errorf("MemberVisible(%q) 应是一整个带括号的表达式（括号配对、最外层开到最后）：%s", alias, got)
		}
	}
}
