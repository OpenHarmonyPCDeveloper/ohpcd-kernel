package approval

import (
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pyre"
)

// re 的 \w \d \s 与 NFKC 对全部码位的结论。金样是固定的回归基线（按行为量的：Python 3.12.3，
// Unicode 15.0.0）。
// 这里拿同样的码位喂 pyre / py.IsSpace / nfkcPython，把 Go 的结论推出来对，全量比（手挑的输入表会漏字符）。
// 孤立代理字符两边的字符串里都放不下，不量。
//
// Go 标准库与 x/text 的表比金样的 Python（Unicode 15.0.0）新。逐码位比下来不一致的码位全在下面几张已知差别表里，每一段都拿官方
// UnicodeData.txt（15.0.0 / 17.0.0）对，核对脚本 tools/verify_approval_unicode_diff.py。差别只有一个方向：
// 16.0 / 17.0 新分配（或新给了分解）的字符 Go 认、Python 15.0.0 还不认；反方向必须为空。控制面里这些结论只用来
// 匹配规则与归一动作名，影响不到判定的方向。
//
// 这几张表钉在下面两个版本上。Go 标准库的表随工具链走；x/text 的表也随工具链选（norm 包里 15.0.0 与 17.0.0 两份，
// Go 1.27 起用后一份）。换工具链或升级依赖后，过时的条目测试会叫着删，新出现的会打出区间表，照着核对后改表；
// 合成表（nfkc_pairs.go）要用 tools/gen_nfkc_pairs.py 按新版重新生成。

// gaGoUnicode：已知差别表按它填的 Go 标准库 Unicode 版本（\w \d \s）。
const gaGoUnicode = "17.0.0"

// gaXTextUnicode：已知差别表按它填的 x/text Unicode 版本（NFKC 的分解表）。
const gaXTextUnicode = "17.0.0"

// gaWordNewerUnicode：16.0 / 17.0 新分配、算作 \w 的字符（字母、数字）。
var gaWordNewerUnicode = []string{
	"88f", "c5c", "cdc", "1c89-1c8a", "a7cb-a7cf", "a7d2", "a7d4", "a7da-a7dc", "a7f1",
	"105c0-105f3", "10940-10959", "10d40-10d65", "10d6f-10d85", "10ec2-10ec7",
	"11380-11389", "1138b", "1138e", "11390-113b5", "113b7", "113d1", "113d3",
	"116d0-116e3", "11bc0-11be0", "11bf0-11bf9", "11db0-11ddb", "11de0-11de9",
	"13460-143fa", "16100-1611d", "16130-16139", "16d40-16d6c", "16d70-16d79", "16ea0-16eb8",
	"16ebb-16ed3", "16ff2-16ff6", "187f8-187ff", "18cff", "18d09-18d1e", "18d80-18df2",
	"1ccf0-1ccf9", "1e5d0-1e5ed", "1e5f0-1e5fa", "1e6c0-1e6de", "1e6e0-1e6e2", "1e6e4-1e6e5",
	"1e6e7-1e6ed", "1e6f0-1e6f4", "1e6fe-1e6ff", "2b73a-2b73f", "2cea2-2cead", "2ebf0-2ee5d",
	"323b0-33479",
}

// gaDigitNewerUnicode：16.0 / 17.0 新分配的十进制数字（\d）。
var gaDigitNewerUnicode = []string{
	"10d40-10d49", "116d0-116e3", "11bf0-11bf9", "11de0-11de9", "16130-16139", "16d70-16d79",
	"1ccf0-1ccf9", "1e5f1-1e5fa",
}

// gaSpaceNewerUnicode：16.0 / 17.0 新加进空白表的字符（\s）。Python 15.0.0 与 Go 的表里都没有加，表是空的。
var gaSpaceNewerUnicode = []string{}

// gaNFKCNewerUnicode：16.0 / 17.0 才给了分解的字符——NFKC 改变它，Python 15.0.0 当它没有分解、原样保留。
var gaNFKCNewerUnicode = []string{"a7f1", "1ccd6-1ccf9"}

func TestGoldenApprovalVersions(t *testing.T) {
	if unicode.Version != gaGoUnicode {
		t.Errorf("已知差别表是按 Go 标准库的 Unicode %s 填的，当前工具链是 %s：升级后重新核对 gaWordNewerUnicode / "+
			"gaDigitNewerUnicode / gaSpaceNewerUnicode", gaGoUnicode, unicode.Version)
	}
	if norm.Version != gaXTextUnicode {
		t.Errorf("已知差别表是按 x/text 的 Unicode %s 填的，当前是 %s：升级后重新核对 gaNFKCNewerUnicode，"+
			"并用 tools/gen_nfkc_pairs.py 重新生成合成表", gaXTextUnicode, norm.Version)
	}
}

// gaParseRanges：区间表（"lo" 或 "lo-hi"，十六进制）→ 闭区间列表。
func gaParseRanges(t *testing.T, items []string, what string) [][2]rune {
	t.Helper()
	out := make([][2]rune, 0, len(items))
	for _, item := range items {
		lo, hi, ok := strings.Cut(item, "-")
		if !ok {
			hi = lo
		}
		a, err := strconv.ParseUint(lo, 16, 32)
		if err != nil {
			t.Fatalf("%s 里的区间 %q 解不开：%v", what, item, err)
		}
		b, err := strconv.ParseUint(hi, 16, 32)
		if err != nil || a > b || a > unicode.MaxRune || b > unicode.MaxRune {
			t.Fatalf("%s 里的区间 %q 不合法", what, item)
		}
		out = append(out, [2]rune{rune(a), rune(b)})
	}
	return out
}

// gaRangeList：有序码位列表 → 区间表（与金样里的区间表同一种写法）。
func gaRangeList(points []rune) []string {
	out := []string{}
	for i := 0; i < len(points); {
		j := i
		for j+1 < len(points) && points[j+1] == points[j]+1 {
			j++
		}
		if i == j {
			out = append(out, strconv.FormatInt(int64(points[i]), 16))
		} else {
			out = append(out, strconv.FormatInt(int64(points[i]), 16)+"-"+strconv.FormatInt(int64(points[j]), 16))
		}
		i = j + 1
	}
	return out
}

func gaInRanges(r rune, ranges [][2]rune) bool {
	i := sort.Search(len(ranges), func(i int) bool { return ranges[i][1] >= r })
	return i < len(ranges) && ranges[i][0] <= r
}

// gaAsker：「这个码位单写，模式认不认」。
func gaAsker(re *pyre.Regexp) func(r rune) bool {
	return func(r rune) bool {
		_, _, ok := re.Match(string(r))
		return ok
	}
}

// gaScan：对每个码位问一句 yes/no，与金样的区间表比。回「Go 认、金样不认」与「金样认、Go 不认」两组。
func gaScan(t *testing.T, want []string, ask func(r rune) bool, what string) (goOnly map[rune]bool, pyOnly []rune) {
	t.Helper()
	table := gaParseRanges(t, want, what)
	goOnly = map[rune]bool{}
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		got, listed := ask(r), gaInRanges(r, table)
		switch {
		case got && !listed:
			goOnly[r] = true
		case !got && listed:
			pyOnly = append(pyOnly, r)
		}
	}
	return goOnly, pyOnly
}

// gaKnownDiff：逐码位比出来的差别与已知差别表对。表外的差别是新出现的，表里不再有差别的是过时的——
// 已知差别表就该恰好是当前的差别。
func gaKnownDiff(t *testing.T, what string, table []string, goOnly map[rune]bool) {
	t.Helper()
	known := gaParseRanges(t, table, what)
	var fresh, stale []rune
	for r := range goOnly {
		if !gaInRanges(r, known) {
			fresh = append(fresh, r)
		}
	}
	sort.Slice(fresh, func(i, j int) bool { return fresh[i] < fresh[j] })
	for _, span := range known {
		for r := span[0]; r <= span[1]; r++ {
			if !goOnly[r] {
				stale = append(stale, r)
			}
		}
	}
	if len(fresh) > 0 {
		t.Errorf("%s：Go 与 Python 15.0.0 不一致、又不在已知差别表里的码位 %d 个：%v（拿官方 UnicodeData 核对后填进表里）",
			what, len(fresh), gaRangeList(fresh))
	}
	if len(stale) > 0 {
		t.Errorf("%s：已知差别表里已不再有差别的码位 %d 个：%v（从表里删掉）", what, len(stale), gaRangeList(stale))
	}
}

func gaReport(t *testing.T, what string, points []rune) {
	t.Helper()
	if len(points) == 0 {
		return
	}
	t.Errorf("%s：%d 个码位 %v", what, len(points), gaRangeList(points))
}

func TestGoldenApprovalWordClass(t *testing.T) {
	g := loadApprovalGolden(t)
	re := pyre.MustCompile(`\w`)
	goOnly, pyOnly := gaScan(t, g.Classes.Word, gaAsker(re), "classes.word")
	gaReport(t, `Python 15.0.0 算作 \w、Go 不算的码位（应为空）`, pyOnly)
	gaKnownDiff(t, `\w`, gaWordNewerUnicode, goOnly)
}

func TestGoldenApprovalDigitClass(t *testing.T) {
	g := loadApprovalGolden(t)
	re := pyre.MustCompile(`\d`)
	goOnly, pyOnly := gaScan(t, g.Classes.Digit, gaAsker(re), "classes.digit")
	gaReport(t, `Python 15.0.0 算作 \d、Go 不算的码位（应为空）`, pyOnly)
	gaKnownDiff(t, `\d`, gaDigitNewerUnicode, goOnly)
}

// \s 认的是 py.IsSpace；py.Strip（动作名归一用）也是拿它判的。空白表 15.0.0 之后没有变过，已知差别表是空的。
func TestGoldenApprovalSpaceClass(t *testing.T) {
	g := loadApprovalGolden(t)
	re := pyre.MustCompile(`\s`)
	goOnly, pyOnly := gaScan(t, g.Classes.Space, gaAsker(re), "classes.space")
	gaReport(t, `Python 15.0.0 算作 \s、Go 不算的码位（应为空）`, pyOnly)
	gaKnownDiff(t, `\s`, gaSpaceNewerUnicode, goOnly)
	isOnly, isMissing := gaScan(t, g.Classes.Space, py.IsSpace, "classes.space / py.IsSpace")
	gaReport(t, `py.IsSpace 与金样的 \s 表不一致（Go 认、表不认）`, gaKeys(isOnly))
	gaReport(t, `py.IsSpace 与金样的 \s 表不一致（表认、Go 不认）`, isMissing)
}

func gaKeys(set map[rune]bool) []rune {
	out := make([]rune, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	return out
}

// gaHexRunes："0041 0300" 或 "300+334" 这样的码位串 → 字符。
func gaHexRunes(t *testing.T, text, item string) []rune {
	t.Helper()
	parts := strings.FieldsFunc(text, func(r rune) bool { return r == ' ' || r == '+' })
	out := make([]rune, 0, len(parts))
	for _, part := range parts {
		v, err := strconv.ParseUint(part, 16, 32)
		if err != nil || v > unicode.MaxRune {
			t.Fatalf("全码位表的 %q 里 %q 不是码位", item, part)
		}
		out = append(out, rune(v))
	}
	return out
}

// gaSplitRow："输入>结果" → 输入与结果（结果是字面文本）。
func gaSplitRow(t *testing.T, item string) (input string, result string) {
	t.Helper()
	left, right, ok := strings.Cut(item, ">")
	if !ok {
		t.Fatalf("全码位表的 %q 里没有 >", item)
	}
	return string(gaHexRunes(t, left, item)), right
}

// 每个码位单独 NFKC：金样记了的必须得到同样的结果，没记的必须原样。
func TestGoldenApprovalNFKCChanged(t *testing.T) {
	b := loadApprovalBulk(t)
	changed := map[rune]string{}
	for _, item := range b.NFKC.Changed {
		left, right, ok := strings.Cut(item, ">")
		if !ok {
			t.Fatalf("nfkc.changed 的 %q 里没有 >", item)
		}
		cp, err := strconv.ParseUint(left, 16, 32)
		if err != nil || cp > unicode.MaxRune {
			t.Fatalf("nfkc.changed 的 %q 不是「码位>结果」", item)
		}
		changed[rune(cp)] = string(gaHexRunes(t, right, item))
	}
	goOnly, other := map[rune]bool{}, []rune{}
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		got := nfkcPython(string(r))
		want, listed := changed[r]
		if !listed {
			want = string(r)
		}
		if got != want {
			if listed {
				other = append(other, r)
			} else {
				goOnly[r] = true
			}
		}
	}
	gaReport(t, `NFKC：Python 15.0.0 改变了、Go 的结果不同（应为空）`, other)
	gaKnownDiff(t, `NFKC`, gaNFKCNewerUnicode, goOnly)
}

// gaNFKCRows：一节「码位串>结果」的行逐条对；报出前几条不同的。
func gaNFKCRows(t *testing.T, what string, rows []string) {
	t.Helper()
	bad := []int{}
	for i, item := range rows {
		input, want := gaSplitRow(t, item)
		if got := nfkcPython(input); got != want {
			bad = append(bad, i)
		}
	}
	for _, i := range bad[:min(len(bad), 5)] {
		input, want := gaSplitRow(t, rows[i])
		t.Errorf("%s 第 %d 行 %s：Go %s，Python %s", what, i, strings.Split(rows[i], ">")[0], hexOf(nfkcPython(input)), hexOf(want))
	}
	if len(bad) > 0 {
		t.Errorf("%s：Go 与 Python 结果不同的共 %d 行（共 %d 行）", what, len(bad), len(rows))
	}
}

func TestGoldenApprovalNFKCRecompose(t *testing.T) {
	b := loadApprovalBulk(t)
	gaNFKCRows(t, "规范分解拆开再规范化", b.NFKC.Recompose)
}

func TestGoldenApprovalNFKCHangul(t *testing.T) {
	b := loadApprovalBulk(t)
	if len(b.NFKC.Hangul) != 11172 {
		t.Fatalf("nfkc.hangul 有 %d 行，应为全部 11172 个谚文音节", len(b.NFKC.Hangul))
	}
	gaNFKCRows(t, "谚文音节拆开再规范化", b.NFKC.Hangul)
}

// 组合记号两两相接：规范序怎么排，两边必须一致。
func TestGoldenApprovalNFKCMarks(t *testing.T) {
	b := loadApprovalBulk(t)
	gaNFKCRows(t, "组合记号相接再规范化", b.NFKC.Marks)
}

func TestGoldenApprovalNFKCSequences(t *testing.T) {
	b := loadApprovalBulk(t)
	for i, row := range b.NFKC.Sequences {
		if got := nfkcPython(row[0]); got != row[1] {
			t.Errorf("nfkc.sequences[%d]：Go %s，Python %s", i, hexOf(got), hexOf(row[1]))
		}
	}
}

// 基本平面之外的起始字符接组合记号。Python 这边只有官方数据里有的对子才合成（这一节用的是拉丁字母加变音符、假名
// 加浊点这类参考记号，没有对子）；x/text 自带的合成会把起始字符截成低 16 位去查表，这一节的每一行它都合错过。
func TestGoldenApprovalNFKCNonBMPStarter(t *testing.T) {
	b := loadApprovalBulk(t)
	rows := b.NFKC.NonBMPStarter
	if len(rows) < 2000 {
		t.Fatalf("nfkc.nonbmp_starter 只有 %d 行，金样这一节的抽取方式变了，要人工看", len(rows))
	}
	composed := 0
	for _, item := range rows {
		if _, result := gaSplitRow(t, item); utf8.RuneCountInString(result) != 2 {
			composed++
		}
	}
	gaNFKCRows(t, "基本平面之外的起始字符接组合记号", rows)
	t.Logf("%d 行，其中 Python 自己合成了的 %d 行", len(rows), composed)
}

// 基本平面之外的组合记号：开头、接在字母后、挡在两个记号中间、连着两个、接在谚文部件前。
func TestGoldenApprovalNFKCNonBMPMark(t *testing.T) {
	b := loadApprovalBulk(t)
	if len(b.NFKC.NonBMPMark) < 500 {
		t.Fatalf("nfkc.nonbmp_mark 只有 %d 行，金样这一节的量法变了，要人工看", len(b.NFKC.NonBMPMark))
	}
	gaNFKCRows(t, "基本平面之外的组合记号", b.NFKC.NonBMPMark)
}
