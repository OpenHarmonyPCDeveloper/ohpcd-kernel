package pyre

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// 引擎自己的单测：手写的、预期拿 Python 的 re 核过的用例（语义 + 解析的接受 / 拒绝）。
// 表按 Python 3.12 写；改了表就用 tools/pyre_check_unit_table.py 读这个文件在 Python 3.12 上再核一遍。
// 随机模式的对照（Python 的 re 对同一批模式与文本的结果）在 golden_test.go 里：金样是固定的回归基线，录自 Python 版实现。
// 文本里的特殊字符一律写 \u 转义，不往源码里放字面量（行分隔符这种落盘会出事）。

func TestSearch(t *testing.T) {
	cases := []struct {
		pattern string
		text    string
		want    [2]int
		ok      bool
	}{
		// 量词：贪婪先多后少，惰性先少后多；{,n} 就是 {0,n}
		{`a{0,2}`, "aaa", [2]int{0, 2}, true},
		{`a{0,2}?`, "aaa", [2]int{0, 0}, true},
		{`(?:ab){0,2}?c`, "ababc", [2]int{0, 5}, true},
		{`(?:ab){2,}`, "ababab", [2]int{0, 6}, true},
		{`(?:ab){,2}c`, "ababc", [2]int{0, 5}, true},
		{`[ab]{,2}c`, "abc", [2]int{0, 3}, true},
		{`a{,3}`, "xa{,3}", [2]int{0, 0}, true},
		{`a{,3}b`, "aaab", [2]int{0, 4}, true},
		{`a{,}b`, "aab", [2]int{0, 3}, true},
		{`a{00,02}b`, "aaab", [2]int{1, 4}, true},
		{`a{4294967294}b`, "ab", [2]int{}, false},
		{`a{,4294967294}b`, "aaab", [2]int{0, 4}, true},
		// 分支按书写顺序
		{`ab|a`, "ab", [2]int{0, 2}, true},
		{`a|ab`, "ab", [2]int{0, 1}, true},
		{`(a|b)+c`, "ababc", [2]int{0, 5}, true},
		// 锚点：^ 只在串首，$ 在串尾或末尾换行之前，\Z 只在串尾
		{`a$`, "a\n", [2]int{0, 1}, true},
		{`a$`, "a\nb", [2]int{}, false},
		{`^a`, "\na", [2]int{}, false},
		{`a\Z`, "a\n", [2]int{}, false},
		{`a\Z`, "a", [2]int{0, 1}, true},
		// . 不吃换行
		{`a.b`, "a\nb", [2]int{}, false},
		{`a.b`, "a\u00e9b", [2]int{0, 3}, true},
		// \b 是 Unicode 词边界：组合符号、空白不是词字符；CJK 字母是
		{`\bignore\b`, "ignore\u0301 all", [2]int{0, 6}, true},
		{`\bignore\b`, "\u00e9ignore", [2]int{}, false},
		{`\b` + "\u4e2d" + `\b`, "\u4e2d", [2]int{0, 1}, true},
		{`\b` + "\u4e2d" + `\b`, "a\u4e2d", [2]int{}, false},
		{`\Bbc`, "abc", [2]int{1, 3}, true},
		// \B 在空串上不成立（Python 3.12 的规矩；3.14 起成立）；非空串上是 \b 的否定
		{`\B`, "", [2]int{}, false},
		{`\b`, "", [2]int{}, false},
		{`\B`, "a", [2]int{}, false},
		{`\B`, "ab cd", [2]int{1, 1}, true},
		{`(?:\B)|a`, "", [2]int{}, false},
		{`a|\B`, "", [2]int{}, false},
		{`(?=\B)`, "", [2]int{}, false},
		{`(?<!\B)`, "", [2]int{0, 0}, true},
		// 八进制：首位是 0，或三位都是八进制数字，才是字面量（\123 = S、\377 = 0xFF）
		{`\123`, "xS", [2]int{1, 2}, true},
		{`\123`, "123", [2]int{}, false},
		{`\377`, "\u00ff", [2]int{0, 1}, true},
		{`\07\010`, "\u0007\u0008", [2]int{0, 2}, true},
		{`\077`, "?", [2]int{0, 1}, true},
		{`[\123]`, "s", [2]int{}, false},
		{`[\07]`, "\u0007", [2]int{0, 1}, true},
		// \s \d 按 Unicode：不换行空格、行分隔符、U+001C 是空白；阿拉伯-印度数字是数字，上标 2 不是
		{`a\sb`, "a\u00a0b", [2]int{0, 3}, true},
		{`a\sb`, "a\u2028b", [2]int{0, 3}, true},
		{`a\sb`, "a\x1cb", [2]int{0, 3}, true},
		{`\d`, "\u0663", [2]int{0, 1}, true},
		{`\d`, "\u00b2", [2]int{}, false},
		{`[^\W]`, "_", [2]int{0, 1}, true},
		// 环视
		{"\u6307\u4ee4(?![\u96c6\u7c7b\u7ec4])", "\u6307\u4ee4\u96c6", [2]int{}, false},
		{"\u6307\u4ee4(?![\u96c6\u7c7b\u7ec4])", "\u6307\u4ee4", [2]int{0, 2}, true},
		{`(?<![\w.$-])/(?:etc|root)/`, "x /etc/", [2]int{2, 7}, true},
		{`(?<![\w.$-])/(?:etc|root)/`, "a/etc/", [2]int{}, false},
		{`(?<![\w.$-])/(?:etc|root)/`, "/etc/", [2]int{0, 5}, true},
		{`(?<![A-Z0-9])[A-Z2-7]{4}={0,2}(?![A-Z0-9])`, "ABCD12", [2]int{}, false},
		{`(?<![A-Z0-9])[A-Z2-7]{4}={0,2}(?![A-Z0-9])`, "x ABCD=", [2]int{2, 7}, true},
		{`x(?=y)|x(?=z)`, "xz", [2]int{0, 1}, true},
		{`a(?<!a)b`, "ab", [2]int{}, false},
		// 向后看不限宽度（Python 只认定宽，这里宽一点）
		{`(?<=a|bc)x`, "bcx", [2]int{2, 3}, true},
		{`(?<=a|bc)x`, "ax", [2]int{1, 2}, true},
		// 字符类的边角：首位的 ] 是普通字符；- 后面是 ] 的话这个 - 是普通字符；[]-a] 是区间 ] 到 a
		{`[]a]`, "]", [2]int{0, 1}, true},
		{`[^]a]`, "b", [2]int{0, 1}, true},
		{`[^]a]`, "]", [2]int{}, false},
		{`[a-]`, "-", [2]int{0, 1}, true},
		{`[-a]`, "-", [2]int{0, 1}, true},
		{`[--/]`, ".", [2]int{0, 1}, true},
		{`[]-a]`, "^", [2]int{0, 1}, true},
		{`[]-a]`, "-", [2]int{}, false},
		{`[\x41-\x43]`, "B", [2]int{0, 1}, true},
		{`[\u00e9]`, "\u00e9", [2]int{0, 1}, true},
		{`[\u00e9-\u00eb]`, "\u00ea", [2]int{0, 1}, true},
		{`[\12-\n]`, "\n", [2]int{0, 1}, true},
		{`[\n-\x42]`, "A", [2]int{0, 1}, true},
		{`[\w-]`, "-", [2]int{0, 1}, true},
		{`[\w-]`, "5", [2]int{0, 1}, true},
		{`[\w\.-]`, ".", [2]int{0, 1}, true},
		// 花括号不是量词的时候是普通字符
		{`a{z}`, "a{z}", [2]int{0, 4}, true},
		{`a{}`, "a{}", [2]int{0, 3}, true},
		{`a{,x}`, "a{,x}", [2]int{0, 5}, true},
		{`a{,3`, "xa{,3", [2]int{1, 5}, true},
		{`a{{,3}`, "xa{{,3}", [2]int{1, 4}, true},
		// 区间按字符计，不按字节
		{"\u00e9.", "a\u00e9a", [2]int{1, 3}, true},
		// 惰性窗口 + 后面的分支
		{`[^.!?\n;]{0,40}?\b(?:secret|token)\b`, "x.y print the token now", [2]int{2, 19}, true},
		// 注释 (?#…) 不算一项：量词还是加在前一项上
		{`a(?#x)*`, "aaa", [2]int{0, 3}, true},
		{`a(?#x)+b`, "aaab", [2]int{0, 4}, true},
		{`a(?#x)?b`, "b", [2]int{0, 1}, true},
		{`x(?#y)*z`, "xxz", [2]int{0, 3}, true},
		{`a(?#x){2}b`, "aab", [2]int{0, 3}, true},
	}
	for _, c := range cases {
		start, end, ok := MustCompile(c.pattern).Search(c.text)
		if ok != c.ok || (ok && [2]int{start, end} != c.want) {
			t.Errorf("search(%q, %q) = (%d, %d, %v)，要 %v", c.pattern, c.text, start, end, ok, c.want)
		}
	}
}

func TestMatchAndFullMatch(t *testing.T) {
	re := MustCompile(`ab`)
	s, e, ok := re.Match("abc")
	if !ok || [2]int{s, e} != [2]int{0, 2} {
		t.Errorf("match(ab, abc) = (%d, %d, %v)，要 (0, 2, true)", s, e, ok)
	}
	if _, _, ok = re.Match("xab"); ok {
		t.Error("match(ab, xab) 不该成功")
	}
	if s, e, ok = re.MatchRunes([]rune("ab")); !ok || [2]int{s, e} != [2]int{0, 2} {
		t.Errorf("matchRunes(ab, ab) = (%d, %d, %v)，要 (0, 2, true)", s, e, ok)
	}

	pre := MustCompile(`sha(?:1|256|384|512)-`)
	if s, e, ok = pre.Match("sha512-abc"); !ok || [2]int{s, e} != [2]int{0, 7} {
		t.Errorf("match(sha…, sha512-abc) = (%d, %d, %v)，要 (0, 7, true)", s, e, ok)
	}
	if _, _, ok = pre.Match("xsha512-abc"); ok {
		t.Error("match(sha…, xsha512-abc) 不该成功")
	}

	seg := MustCompile(`[\w.-]+`)
	full := []struct {
		pattern string
		text    string
		want    bool
	}{
		{`[\w.-]+`, "a.b-c_d", true},
		{`[\w.-]+`, "", false},
		{`[\w.-]+`, "a/b", false},
		{`a{,3}`, "aa", true},
	}
	for _, c := range full {
		if got := MustCompile(c.pattern).FullMatch(c.text); got != c.want {
			t.Errorf("fullmatch(%q, %q) = %v，要 %v", c.pattern, c.text, got, c.want)
		}
	}
	if !seg.FullMatchRunes([]rune("a.b")) || seg.FullMatchRunes([]rune("a/b")) {
		t.Error("fullmatchRunes 与 fullmatch 结论不同")
	}
	if got := seg.FindAllRunes([]rune("a.b c")); !slices.Equal(got, [][2]int{{0, 3}, {4, 5}}) {
		t.Errorf("findallRunes = %v，要 [[0 3] [4 5]]", got)
	}
}

func TestFindAll(t *testing.T) {
	cases := []struct {
		pattern string
		text    string
		want    [][2]int
	}{
		// 空匹配之后的那个起点只认非空匹配，再往后又可以是空的；非空匹配之后紧跟的空匹配照收
		{`(?:.)??`, "a\n", [][2]int{{0, 0}, {0, 1}, {1, 1}, {2, 2}}},
		{`(?:.)??`, "A", [][2]int{{0, 0}, {0, 1}, {1, 1}}},
		{`^(?:\{){0,3}?`, "{_A_", [][2]int{{0, 0}, {0, 1}}},
		{`a*`, "baaab", [][2]int{{0, 0}, {1, 4}, {4, 4}, {5, 5}}},
		{`\d+`, "a12b345", [][2]int{{1, 3}, {4, 7}}},
		{`a{,3}`, "aaa", [][2]int{{0, 3}, {3, 3}}},
		{`a{,3}?`, "aaa", [][2]int{{0, 0}, {0, 1}, {1, 1}, {1, 2}, {2, 2}, {2, 3}, {3, 3}}},
		{`a{0,0}`, "aaa", [][2]int{{0, 0}, {1, 1}, {2, 2}, {3, 3}}},
		{`[A-Za-z0-9+/=_-]{80,}`, "ab", nil},
		{`\b`, "ab cd", [][2]int{{0, 0}, {2, 2}, {3, 3}, {5, 5}}},
		{`\B`, "ab cd", [][2]int{{1, 1}, {4, 4}}},
		{`\B`, "", nil},
		{`\07\010`, "\u0007\u0008x", [][2]int{{0, 2}}},
	}
	for _, c := range cases {
		if got := MustCompile(c.pattern).FindAll(c.text); !slices.Equal(got, c.want) {
			t.Errorf("findall(%q, %q) = %v，要 %v", c.pattern, c.text, got, c.want)
		}
	}
}

func TestCompileErrors(t *testing.T) {
	// 文案不要求与 Python 逐字相同——模式是源码里的常量，编译不过就是程序写错了；
	// 这里钉的是「Python 拒的这里都拒」，加一句说得清原因的话。
	cases := []struct {
		pattern string
		msg     string
	}{
		{`a)`, "unbalanced parenthesis"},
		{`(abc`, "missing ), unterminated subpattern"},
		{`(?<=a`, "missing ), unterminated subpattern"},
		{`[abc`, "unterminated character set"},
		{`[a-`, "unterminated character set"},
		{`[]`, "unterminated character set"},
		{`a**`, "multiple repeat"},
		{`a{2}{3}`, "multiple repeat"},
		{`a{,3}{2}`, "multiple repeat"},
		{`a{2}{,3}`, "multiple repeat"},
		{`a{1}{1}?`, "multiple repeat"},
		{`a{1}?{1}`, "multiple repeat"},
		{`a*{1}`, "multiple repeat"},
		{`a{1}*`, "multiple repeat"},
		{`a{1,2}??`, "multiple repeat"},
		{`a{**,}`, "multiple repeat"},
		{`{2}`, "nothing to repeat"},
		{`{,3}`, "nothing to repeat"},
		{`^{2}`, "nothing to repeat"},
		{`\b*`, "nothing to repeat"},
		{`a{2,1}`, "min repeat greater than max repeat"},
		{`a{3,2}?`, "min repeat greater than max repeat"},
		{`[\B]`, "bad escape"},
		{`[\A]`, "bad escape"},
		{`[\q]`, "bad escape"},
		{`[\8]`, "bad escape"},
		{`[\e]`, "bad escape"},
		{`[\p{L}]`, "bad escape"},
		{`\q`, "bad escape"},
		{`\8`, "unsupported: backreference"},
		{`\12`, "unsupported: backreference"},
		// 带数字的转义：首位是 0 或三位全是八进制数字才是八进制字面量，其余是组引用（这里不做）
		{`\10`, "unsupported: backreference"},
		{`\12x`, "unsupported: backreference"},
		{`\37`, "unsupported: backreference"},
		{`\400`, "octal escape value"},
		{`\777`, "octal escape value"},
		{`[\400]`, "octal escape value"},
		{`(?(1)a|b)`, "unsupported"},
		{`(?P=n)`, "unsupported"},
		{`(?<name>x)`, "unsupported: named groups"},
		// 注释后面的量词加在前一项上
		{`(?#x)*`, "nothing to repeat"},
		{`a*(?#x)+`, "multiple repeat"},
		{`a(?#x){2,1}`, "min repeat greater than max repeat"},
		{`\A+`, "nothing to repeat"},
		{`(?:^){2,1}`, "min repeat greater than max repeat"},
		{`[\w-a]`, "bad character range"},
		{`[a-\w]`, "bad character range"},
		{`[\w-\w]`, "bad character range"},
		{`[\d-x]`, "bad character range"},
		{`[\s-a]`, "bad character range"},
		{`[\12-\b]`, "bad character range"},
		{`[a-\n]`, "bad character range"},
		{`[b-a]`, "bad character range"},
		{`[a-^]`, "bad character range"},
		{`[\777]`, "octal escape value"},
		{`[\1-\8]`, "bad escape"},
		{`a{99999999999}`, "the repetition number is too large"},
		{`a{4294967295}`, "the repetition number is too large"},
		{`a{,99999999999}`, "the repetition number is too large"},
		{`a{0,4294967295}`, "the repetition number is too large"},
		{`a{1,99999999999}`, "the repetition number is too large"},
		{`a\`, "bad escape (end of pattern)"},
		{`[a-\`, "bad escape (end of pattern)"},
		{`(?`, "unexpected end of pattern"},
		{`(?#x`, "missing ), unterminated comment"},
		{`\x4`, "incomplete escape"},
		{`[\x{41}]`, "incomplete escape"},
		{`\x{41}`, "incomplete escape"},
		{`\U00110000`, "bad escape"},
	}
	for _, c := range cases {
		_, err := Compile(c.pattern)
		var se *SyntaxError
		if !errors.As(err, &se) {
			t.Errorf("compile(%q) 的错是 %v，要 *SyntaxError", c.pattern, err)
			continue
		}
		if !strings.Contains(se.Error(), c.msg) {
			t.Errorf("compile(%q) = %q，要含 %q", c.pattern, se.Error(), c.msg)
		}
	}
}

// Python 也收、这里也收的写法（逐条拿 Python 核过），外加一条向后看变宽的——那是这里比 Python 宽的地方。
func TestCompileOK(t *testing.T) {
	for _, pattern := range []string{
		``, `a{`, `a{,3`, `a{}`, `a{,x}`, `a{{,3}`, `a{,}`, `a{,3}`, `a{,3}?`, `a{00,02}`, `a{4294967294}`, `a{0,4294967294}`,
		`()`, `a|`, `|a`, `[\-]`, `[\]]`, `\_x`, `\#x`, `(?#comment)a`, `\08`, `[\1]`, `[\12]`, `\0`,
		`[\w-]`, `[-\w]`, `[\d]`, `[a-]`, `[--/]`, `[]-a]`, `[^-]`, `[\0-\x1f]`, `[\w.\-]`, `[\w$-]`, `[\w.\$\-]`,
		`[\12-\n]`, `[\n-\x42]`, `[\\-a]`, `[a\-z]`, `\` + "\u00e9", `(?:ab){,2}`, `a{*,}`, `a{+2}`, `a{-1}`, `a{1,,2}`,
		`a{,,}`, `a{{}`, `a{}}`, `a{},}`, `a{1,}}x`, `a{3,`, `a{ }`, `a{\t}`, `(?<=name>x)`,
		`(?:\A)|x`, `(?:a(?#x))*`, `(?#x)a`, `a(?#x)`, `(?#x)(?#y)`,
		`\123`, `\377`, `\07\010`, `\077`, `[\07]`, `[\123]`, `[\377]`, `[\37]`, `(?<=a|bc)x`,
	} {
		if _, err := Compile(pattern); err != nil {
			t.Errorf("compile(%q) 不该报错：%v", pattern, err)
		}
	}
}

// 这里有意拒绝、Python 收的写法：都是文档里写了的超集限制——要么语义没法保证（能匹配空的重复体），
// 要么用不上（占有量词、量词化环视、开关、命名分组与反向引用、\N{…}）。碰到就明确报错，不猜。
func TestEngineRefuses(t *testing.T) {
	cases := []struct {
		pattern string
		msg     string
	}{
		{`(?:a?)*`, "unsupported: the repeat body can match empty"},
		{`(a*)+`, "unsupported: the repeat body can match empty"},
		{`()*`, "unsupported: the repeat body can match empty"},
		{`(?=a)*`, "unsupported: quantified lookaround"},
		{`a*+`, "unsupported: possessive quantifier"},
		{`(?i)a`, "unsupported"},
		{`(?i:a)`, "unsupported"},
		{`(?P<n>a)`, "unsupported"},
		{`\N{EM DASH}`, "unsupported"},
		// 套了括号的断言可以加量词（Python 收，是零宽的重复）；没套括号的 ^* \b{2} 是 nothing to repeat
		{`(?:^)*`, "unsupported: the repeat body can match empty"},
		{`(?:\b){2}a`, "unsupported: the repeat body can match empty"},
		{`($)?a`, "unsupported: the repeat body can match empty"},
		{`(?:(?:^){1,2}?)+`, "unsupported: the repeat body can match empty"},
		{`(?:)*`, "unsupported: the repeat body can match empty"},
	}
	for _, c := range cases {
		_, err := Compile(c.pattern)
		var se *SyntaxError
		if !errors.As(err, &se) {
			t.Errorf("compile(%q) 的错是 %v，要 *SyntaxError", c.pattern, err)
			continue
		}
		if !strings.Contains(se.Error(), c.msg) {
			t.Errorf("compile(%q) = %q，要含 %q", c.pattern, se.Error(), c.msg)
		}
	}
}
