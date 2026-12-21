package py

import (
	"testing"
	"unicode"
	"unicode/utf8"
)

// Upper / IsDigit 与部署的 Python（3.12.3 / Unicode 15.0.0）的全码位对照。三张表（Python 的单字符映射、已知差别、
// isdigit 非 decimal 的段）在 case_upper_table_test.go，是 Python 3.12.3 全码位导出的结果；这里逐个码位核：
//   - Python 里展开成多个字符的 102 个：必须展开（长度 ≥ 2），不能同时出现在别的表里；
//   - Python 里换成另一个字符的 1423 个：Go 给出的是单个字符、与简单大写映射一致、确实变了；全部加起来的校验和
//     要等于 Python 那边的（逐个核对映射值）；
//   - 已知差别的 55 个：Go 确实改了它们（改不动了说明表过时）；
//   - 其余码位：Go 一个都不许改。
//
// 已知差别表与两张表都钉在 Go 标准库的 Unicode 版本上，换工具链后要重核。
const pyUpperGoUnicode = "17.0.0"

func expandRunSet(t *testing.T, spec, what string) map[rune]bool {
	t.Helper()
	out := map[rune]bool{}
	for _, c := range parseRuns(t, spec) {
		for r := c.lo; r <= c.hi; r++ {
			out[r] = true
		}
	}
	if len(out) == 0 {
		t.Fatalf("%s 的区间表是空的", what)
	}
	return out
}

func TestUpperTable(t *testing.T) {
	if unicode.Version != pyUpperGoUnicode {
		t.Fatalf("已知差别表是按 Go 标准库的 Unicode %s 填的，当前工具链是 %s：升级后重新核对 pyUpperNewerRuns",
			pyUpperGoUnicode, unicode.Version)
	}
	simple := expandRunSet(t, pyUpperSimpleRuns, "Python 的单字符映射")
	newer := expandRunSet(t, pyUpperNewerRuns, "已知差别")
	other := expandRunSet(t, pyOtherDigitRuns, "isdigit 非 decimal")
	if len(upperFull) != 102 || len(simple) != 1423 || len(newer) != 55 || len(other) != 128 {
		t.Fatalf("表的大小不对：展开 %d（应为 102）、单字符 %d（应为 1423）、已知差别 %d（应为 55）、isdigit %d（应为 128）",
			len(upperFull), len(simple), len(newer), len(other))
	}
	var sum int64
	var nFull, nSimple, nNewer, nOther int
	for r := rune(0); r <= unicode.MaxRune; r++ {
		_, isFull := upperFull[r]
		got := Upper(string(r))
		switch {
		case isFull:
			nFull++
			if simple[r] || newer[r] {
				t.Fatalf("%U 同时出现在展开表和别的表里", r)
			}
			if n := utf8.RuneCountInString(got); n < 2 {
				t.Errorf("%U：upper 应展开成多个字符，得到 %q", r, got)
			}
		case simple[r]:
			nSimple++
			up := unicode.ToUpper(r)
			sum += int64(up) - int64(r)
			if up == r || got != string(up) {
				t.Errorf("%U：upper 得到 %q，Python 15.0.0 是 U+%04X", r, got, up)
			}
		case newer[r]:
			nNewer++
			if unicode.ToUpper(r) == r {
				t.Errorf("%U：在已知差别表里，但 Go 已经不改它了——升级后重新核对 pyUpperNewerRuns", r)
			}
		default:
			if got != string(r) {
				t.Errorf("%U：Go 把它大写成 %q，但既不在 Python 15.0.0 的表里，也不在已知差别表里——升级后把它填进 pyUpperNewerRuns",
					r, got)
			}
		}

		// isdigit：十进制数字（Go 的 Nd）加上 otherDigitRuns 里的那些；后者不能与 Nd 重叠
		wantDigit := unicode.Is(unicode.Nd, r) || other[r]
		if other[r] && unicode.Is(unicode.Nd, r) {
			t.Errorf("%U：isdigit 非 decimal 的码位不该是 Nd", r)
		}
		if IsDigit(r) != wantDigit {
			t.Errorf("%U：IsDigit 得到 %v，应为 %v", r, IsDigit(r), wantDigit)
		}
		if other[r] {
			nOther++
		}
	}
	if nFull != 102 || nSimple != 1423 || nNewer != 55 || nOther != 128 {
		t.Errorf("逐码位数出来的个数不对：展开 %d、单字符 %d、已知差别 %d、isdigit 非 decimal %d", nFull, nSimple, nNewer, nOther)
	}
	if sum != pyUpperSimpleSum {
		t.Errorf("单字符映射的校验和是 %d，Python 15.0.0 是 %d——有映射值与 Python 不同", sum, pyUpperSimpleSum)
	}
}

func TestUpper(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"", ""},
		{"abc", "ABC"},
		{"aÉ中 _x9", "AÉ中 _X9"},
		// SpecialCasing 的展开：strings.ToUpper 给的是 "ß"、"ﬁ"，与 Python 不同
		{"ß", "SS"},
		{"straße", "STRASSE"},
		{"ﬁle", "FILE"},
		{"ﬃ", "FFI"},
		{"ŉ", "ʼN"},
		{"ǰ", "J\u030c"},
		{"և", "ԵՒ"},
		{"ﬗ", "ՄԽ"},
		// 简单映射照常：点less i 变成 I；不带大小写的字符与带点的大写 I 原样保留
		{"ıİ", "Iİ"},
		{"中文①", "中文①"},
		{"ı", "I"},
	} {
		if got := Upper(c.in); got != c.want {
			t.Errorf("Upper(%q) = %q，应为 %q", c.in, got, c.want)
		}
	}
	// 孤立代理字符按 WTF-8 带着走，算一个字符，upper() 不动它（Python 那边同样原样）；两头的字母照常大写
	lone := "a\xed\xa0\x80b"
	if got := Upper(lone); got != "A\xed\xa0\x80B" {
		t.Errorf("带孤立代理字符的串 upper 后得到 %q，应为 \"A\\xed\\xa0\\x80B\"", got)
	}
}

func TestIsDigit(t *testing.T) {
	for _, c := range []struct {
		r    rune
		want bool
	}{
		{'0', true}, {'9', true}, {'a', false}, {' ', false}, {'_', false},
		{'٣', true}, // 阿拉伯-印度数字（Nd）
		{'５', true}, // 全角数字（Nd）
		{'²', true}, // 上标数字：isdigit 为真、isdecimal 为假
		{'①', true}, {'⓿', true},
		{'½', false}, // Numeric_Type=Numeric，不是 digit
		{'Ⅻ', false}, // 罗马数字（Nl），不是 digit
		{'〸', false}, // 同为 Nl 的算筹数字，不是 digit
		{'一', false}, // 汉字数字，不是 digit
		{'¹', true},
	} {
		if got := IsDigit(c.r); got != c.want {
			t.Errorf("IsDigit(U+%04X) = %v，应为 %v", c.r, got, c.want)
		}
	}
}
