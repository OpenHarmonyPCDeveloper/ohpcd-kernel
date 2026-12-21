package registry

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// py.Lower 与 Python str.lower() 的全码位对照。金样按行为量（不读属性文件），是固定的回归基线，对每个码位 c 探三句
// （SIGMA 指 U+03A3，它的词尾形式是 U+03C2）：
//
//	c                单独 lower()：结果变了样的记在 lower_map（"码位>结果"，结果多个字符时用空格隔开），没记的原样
//	"1" + c + SIGMA  以词尾形式结尾，当且仅当 c 不忽略大小写、且带大小写（前面是 1，不算挨着字母）
//	"A" + c + SIGMA  以词尾形式结尾，当且仅当 c 忽略大小写（跳过它看到 A），或 c 不忽略大小写、且带大小写
//
// 后两句推出「带大小写 / 忽略大小写」两个性质，压成区间表（lower_classes）。这里用同样的三句喂 py.Lower，把 Go 的结果
// 推出来对。孤立代理字符 Go 的字符串里放不下，两边都不量。全部码位逐个比。
//
// Go 标准库的 Unicode 表（17.0.0）比金样（Python 3.12.3，15.0.0）新。逐码位比下来不一致的码位全在下面两张表里，
// 每一段都拿官方 DerivedCoreProperties.txt / UnicodeData.txt（15.0.0 / 16.0.0 / 17.0.0）对过，核对脚本
// tools/verify_lower_unicode_diff.py。表里的码位只影响词尾判定和新字符的映射；控制面里 lower() 的结果要么再过只认
// ASCII 的正则、要么只当搜索前缀用，影响不到判定。
//
// Go 升级后：过时的条目测试会叫着删，新出现的会打出区间表，照着核对后填进来。

// rgLowerNewerUnicode：16.0 / 17.0 新分配、带大小写或忽略大小写的字符，38 段 194 个（16.0 分配 95 个、17.0 分配 99 个）。
// Python 15.0.0 当它们未分配。
var rgLowerNewerUnicode = []string{
	"0897", "1acf-1add", "1ae0-1aeb", "1c89-1c8a", "a7cb-a7cf", "a7d2", "a7d4", "a7da-a7dc", "a7f1", "10d4e",
	"10d50-10d65", "10d69-10d6d", "10d6f-10d85", "10ec5", "10efa-10efc", "113bb-113c0", "113ce", "113d0", "113d2",
	"113e1-113e2", "11b60", "11b62-11b64", "11b66", "11dd9", "11f5a", "1611e-16129", "1612d-1612f", "16d40-16d42",
	"16d6b-16d6c", "16ea0-16eb8", "16ebb-16ed3", "16ff2-16ff3", "1e5ee-1e5ef", "1e6e3", "1e6e6", "1e6ee-1e6ef",
	"1e6f5", "1e6ff",
}

// rgLowerChangedUnicode：Unicode 改过类别的字符，2 个。U+0295 在 17.0 是 Lo（15.0 是 Ll），U+1171E 在 16.0 是 Mc（15.0 是 Mn）：
// Go 的表不把它们算进来；Python 15.0.0 按旧类别算。方向与 rgLowerNewerUnicode 相反。
var rgLowerChangedUnicode = []string{"0295", "1171e"}

const (
	rgSigma      = "\u03a3"
	rgSigmaFinal = "\u03c2"
)

// rgRanges：区间表（"lo" 或 "lo-hi"，十六进制）→ 闭区间列表。
func rgRanges(t *testing.T, items []string, what string) [][2]rune {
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

// rgRangeList：有序码位列表 → 区间表（与金样 lower_classes 的区间表同一种写法）。
func rgRangeList(points []rune) []string {
	out := []string{}
	for i := 0; i < len(points); {
		j := i
		for j+1 < len(points) && points[j+1] == points[j]+1 {
			j++
		}
		if i == j {
			out = append(out, fmt.Sprintf("%04x", points[i]))
		} else {
			out = append(out, fmt.Sprintf("%04x-%04x", points[i], points[j]))
		}
		i = j + 1
	}
	return out
}

func rgIn(r rune, ranges [][2]rune) bool {
	for _, span := range ranges {
		if r < span[0] {
			return false
		}
		if r <= span[1] {
			return true
		}
	}
	return false
}

func rgExpand(ranges [][2]rune) map[rune]bool {
	out := map[rune]bool{}
	for _, span := range ranges {
		for r := span[0]; r <= span[1]; r++ {
			out[r] = true
		}
	}
	return out
}

// rgLowerClasses：按金样那两句探法推 Go 的分类。
func rgLowerClasses(c string) (cased, ignorable bool) {
	cased = strings.HasSuffix(py.Lower("1"+c+rgSigma), rgSigmaFinal)
	ignorable = !cased && strings.HasSuffix(py.Lower("A"+c+rgSigma), rgSigmaFinal)
	return cased, ignorable
}

// rgLowerMap：金样的 lower_map → 码位 → 结果。
func rgLowerMap(t *testing.T, g *rgGolden) map[rune]string {
	t.Helper()
	out := make(map[rune]string, len(g.LowerMap))
	for _, item := range g.LowerMap {
		key, result, ok := strings.Cut(item, ">")
		cp, err := strconv.ParseUint(key, 16, 32)
		if !ok || err != nil || cp > unicode.MaxRune {
			t.Fatalf("lower_map 的 %q 解不开", item)
		}
		var sb strings.Builder
		for _, part := range strings.Fields(result) {
			v, err := strconv.ParseUint(part, 16, 32)
			if err != nil || v > unicode.MaxRune {
				t.Fatalf("lower_map 的 %q 里结果解不开", item)
			}
			sb.WriteRune(rune(v))
		}
		if sb.Len() == 0 {
			t.Fatalf("lower_map 的 %q 没有结果", item)
		}
		if _, dup := out[rune(cp)]; dup {
			t.Fatalf("lower_map 里 U+%04X 重复", cp)
		}
		out[rune(cp)] = sb.String()
	}
	return out
}

// rgReport：一组不一致的码位，排序后最多报 60 条，另报总数。
func rgReport(t *testing.T, group []string, what string) {
	t.Helper()
	if len(group) == 0 {
		return
	}
	sort.Strings(group)
	for i, line := range group {
		if i >= 60 {
			t.Errorf("%s：……另有 %d 条", what, len(group)-60)
			break
		}
		t.Errorf("%s：%s", what, line)
	}
}

// 探针一：每个码位单独 lower()，与金样的 lower_map 逐一比（没记的必须原样）。
func TestGoldenRegistryLowerMap(t *testing.T) {
	g := loadRegistryGolden(t)
	if len(g.LowerMap) == 0 {
		t.Fatal("金样里没有 lower_map")
	}
	want := rgLowerMap(t, g)
	newer := rgExpand(rgRanges(t, rgLowerNewerUnicode, "rgLowerNewerUnicode"))
	var wrong, unlisted []string
	hit := 0
	for cp := 0; cp <= unicode.MaxRune; cp++ {
		if cp >= 0xD800 && cp <= 0xDFFF {
			continue
		}
		r := rune(cp)
		w, mapped := want[r]
		if !mapped {
			w = string(r)
		}
		got := py.Lower(string(r))
		if got == w {
			continue
		}
		line := fmt.Sprintf("U+%04X：Python 给 %q，Go 给 %q", r, w, got)
		_, listed := newer[r]
		switch {
		case !mapped && listed:
			hit++
		case !mapped:
			unlisted = append(unlisted, line)
		default:
			wrong = append(wrong, line)
		}
	}
	rgReport(t, wrong, "映射与 Python 不一致")
	rgReport(t, unlisted, "Go 改了、Python 原样留着，又没列进 rgLowerNewerUnicode")
	if len(unlisted) > 0 {
		// 把「金样原样、Go 改了」的全部码位列成区间表：核对过都是金样那版 Unicode（15.0.0）未分配的之后，填进已知差别表
		var all []rune
		for cp := 0; cp <= unicode.MaxRune; cp++ {
			if cp >= 0xD800 && cp <= 0xDFFF {
				continue
			}
			r := rune(cp)
			if _, mapped := want[r]; !mapped && py.Lower(string(r)) != string(r) {
				all = append(all, r)
			}
		}
		t.Logf("rgLowerNewerUnicode 里映射这一类共 %d 个码位：%q", len(all), rgRangeList(all))
	}
	t.Logf("lower_map %d 条；Python 原样留着、Go 会改的码位 %d 个，都在 rgLowerNewerUnicode 里；金样 Unicode %s / Go %s",
		len(want), hit, g.LowerClasses.Unicode, unicode.Version)
}

// 探针二、三：两个性质逐个码位与金样的区间表比。
func TestGoldenRegistryLowerClasses(t *testing.T) {
	g := loadRegistryGolden(t)
	if g.LowerClasses.Unicode == "" || len(g.LowerClasses.Cased) == 0 || len(g.LowerClasses.Ignorable) == 0 {
		t.Fatal("金样里没有 lower_classes（unicode / cased / ignorable 至少各要有一条）")
	}
	casedRanges := rgRanges(t, g.LowerClasses.Cased, "lower_classes.cased")
	ignorableRanges := rgRanges(t, g.LowerClasses.Ignorable, "lower_classes.ignorable")
	newer := rgExpand(rgRanges(t, rgLowerNewerUnicode, "rgLowerNewerUnicode"))
	changed := rgExpand(rgRanges(t, rgLowerChangedUnicode, "rgLowerChangedUnicode"))

	var wrong, unlistedNewer, unlistedChanged []string
	nCased, nIgnorable, hitNewer, hitChanged := 0, 0, 0, 0
	for cp := 0; cp <= unicode.MaxRune; cp++ {
		if cp >= 0xD800 && cp <= 0xDFFF {
			continue
		}
		r := rune(cp)
		gotCased, gotIgnorable := rgLowerClasses(string(r))
		wantCased, wantIgnorable := rgIn(r, casedRanges), rgIn(r, ignorableRanges)
		if gotCased == wantCased && gotIgnorable == wantIgnorable {
			if wantCased {
				nCased++
			}
			if wantIgnorable {
				nIgnorable++
			}
			continue
		}
		line := fmt.Sprintf("U+%04X：Python 带大小写=%t 忽略大小写=%t；Go 带大小写=%t 忽略大小写=%t",
			r, wantCased, wantIgnorable, gotCased, gotIgnorable)
		switch {
		case !wantCased && !wantIgnorable:
			// Python 不占、Go 占：只有列在 rgLowerNewerUnicode 里的才算版本差异
			if newer[r] {
				hitNewer++
				continue
			}
			unlistedNewer = append(unlistedNewer, line)
		case !gotCased && !gotIgnorable:
			// Python 占、Go 不占：只有列在 rgLowerChangedUnicode 里的才算版本差异
			if changed[r] {
				hitChanged++
				continue
			}
			unlistedChanged = append(unlistedChanged, line)
		default:
			wrong = append(wrong, line)
		}
	}
	rgReport(t, wrong, "归类错")
	rgReport(t, unlistedNewer, "Go 占、Python 不占，又没列进 rgLowerNewerUnicode")
	rgReport(t, unlistedChanged, "Python 占、Go 不占，又没列进 rgLowerChangedUnicode")
	if len(unlistedNewer) > 0 || len(unlistedChanged) > 0 {
		var newerAll, changedAll []rune
		for cp := 0; cp <= unicode.MaxRune; cp++ {
			if cp >= 0xD800 && cp <= 0xDFFF {
				continue
			}
			r := rune(cp)
			gotCased, gotIgnorable := rgLowerClasses(string(r))
			switch {
			case gotCased || gotIgnorable:
				if !rgIn(r, casedRanges) && !rgIn(r, ignorableRanges) {
					newerAll = append(newerAll, r)
				}
			default:
				if rgIn(r, casedRanges) || rgIn(r, ignorableRanges) {
					changedAll = append(changedAll, r)
				}
			}
		}
		t.Logf("已知差别表可以填——Go 占、Python 不占（%d 个码位）：%q", len(newerAll), rgRangeList(newerAll))
		t.Logf("已知差别表可以填——Python 占、Go 不占（%d 个码位）：%q", len(changedAll), rgRangeList(changedAll))
	}
	// 对上的码位数与金样两张表的码位数一致：两个集合不相交，和就是全部；差的只能是「改了类别」那几个（Python 占、Go 不占）
	total := 0
	for _, span := range append(append([][2]rune{}, casedRanges...), ignorableRanges...) {
		total += int(span[1]-span[0]) + 1
	}
	if nCased+nIgnorable+hitChanged != total {
		t.Errorf("对上的码位 %d 个 + 已知差别 %d 个，金样两张表共 %d 个", nCased+nIgnorable, hitChanged, total)
	}
	t.Logf("带大小写 %d 个码位、忽略大小写 %d 个码位，与 Python（Unicode %s）一致；已知差别：新字符 %d 个、改了类别的 %d 个",
		nCased, nIgnorable, g.LowerClasses.Unicode, hitNewer, hitChanged)
}

// 两张已知差别表的过时检查：Python 升级后认识了新字符、或两边某个码位三句都一致了，这一条就该删。
func TestGoldenRegistryKnownDifferences(t *testing.T) {
	g := loadRegistryGolden(t)
	want := rgLowerMap(t, g)
	casedRanges := rgRanges(t, g.LowerClasses.Cased, "lower_classes.cased")
	ignorableRanges := rgRanges(t, g.LowerClasses.Ignorable, "lower_classes.ignorable")
	newer := rgExpand(rgRanges(t, rgLowerNewerUnicode, "rgLowerNewerUnicode"))
	changed := rgExpand(rgRanges(t, rgLowerChangedUnicode, "rgLowerChangedUnicode"))
	if g.LowerClasses.Unicode == unicode.Version && len(newer)+len(changed) != 0 {
		t.Errorf("两边的 Unicode 版本已经一样（%s），已知差别表该清空", unicode.Version)
	}
	agree := func(r rune) bool {
		w, mapped := want[r]
		if !mapped {
			w = string(r)
		}
		if py.Lower(string(r)) != w {
			return false
		}
		gotCased, gotIgnorable := rgLowerClasses(string(r))
		return gotCased == rgIn(r, casedRanges) && gotIgnorable == rgIn(r, ignorableRanges)
	}
	var stale, direction []string
	for r := range newer {
		switch {
		case agree(r):
			stale = append(stale, fmt.Sprintf("rgLowerNewerUnicode 的 U+%04X：两边现在一致了，删掉这一条", r))
		case rgIn(r, casedRanges) || rgIn(r, ignorableRanges):
			direction = append(direction, fmt.Sprintf("rgLowerNewerUnicode 的 U+%04X：Python 现在把它算进两个性质了，删掉这一条（还不一致的归到归类错里查）", r))
		}
	}
	for r := range changed {
		switch {
		case agree(r):
			stale = append(stale, fmt.Sprintf("rgLowerChangedUnicode 的 U+%04X：两边现在一致了，删掉这一条", r))
		case !rgIn(r, casedRanges) && !rgIn(r, ignorableRanges):
			direction = append(direction, fmt.Sprintf("rgLowerChangedUnicode 的 U+%04X：Python 不把它算进任何一个性质，不在这一张表的方向上", r))
		}
	}
	rgReport(t, stale, "已知差别表过时")
	rgReport(t, direction, "已知差别表方向不对")
}

// other_cased：Python 算「带大小写」但不在 Ll / Lu / Lt 里的码位——Go 的 py.isCased 靠一张显式的表认它们。
// 上面的全量比已经盖住，这里单独再对一遍是为了报错时报得准：表的区间写吞了空档，就是在这里露出来的。
func TestGoldenRegistryLowerOtherCased(t *testing.T) {
	g := loadRegistryGolden(t)
	if len(g.LowerClasses.OtherCased) == 0 {
		t.Fatal("金样里没有 lower_classes.other_cased")
	}
	other := rgExpand(rgRanges(t, g.LowerClasses.OtherCased, "lower_classes.other_cased"))
	for r := range other {
		if cased, _ := rgLowerClasses(string(r)); !cased {
			t.Errorf("U+%04X：Python 算带大小写（不在 Ll / Lu / Lt 里的那一段），Go 没算——py 的 otherCased 表要补", r)
		}
	}
	for cp := 0; cp <= unicode.MaxRune; cp++ {
		if cp >= 0xD800 && cp <= 0xDFFF {
			continue
		}
		r := rune(cp)
		cased, _ := rgLowerClasses(string(r))
		if !cased || unicode.IsLower(r) || unicode.IsUpper(r) || unicode.Is(unicode.Lt, r) || other[r] {
			continue
		}
		t.Errorf("U+%04X：Go 靠 py 的 otherCased 表算成带大小写，Python 的 other_cased 里没有它——表里的区间写吞了码位", r)
	}
}
