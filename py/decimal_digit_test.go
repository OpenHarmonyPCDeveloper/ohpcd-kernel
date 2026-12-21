package py

// Unicode 十进制数字（Nd）的集合。Python 3.12.3 用的是 15.0.0 的表（680 个码位、64 段），
// Go 标准库的表随工具链走（1.27 = 17.0.0，770 个码位）。逐码位比下来，Go 与 Python 不一致的
// 码位恰好是 15.1 / 16.0 / 17.0 新增的 8 段 90 个，都在下面的已知差别表里；反方向为空；两边都认的码位数值全部相同。
//
// 后果：int()、float()、UUID 的十六进制解析收到这些字符时，Go 当它是数字、Python 3.12.3 不认（int() 报错）。这是已知
// 差别，不对齐——与审批筛查里 \d 多认的是同一批码位。两张表钉在下面的版本上，换工具链后要重核。

import (
	"strconv"
	"strings"
	"testing"
	"unicode"
)

const (
	pyNdPythonUnicode = "15.0.0"
	// 已知差别表按它填的 Go 标准库 Unicode 版本
	pyNdGoUnicode = "17.0.0"
	// Python 15.0.0 的 Nd：64 段，每段的数值从 0 起（末段 1D7CE-1D7FF 是数学用的五套，50 个）
	pythonNdRuns = "30-39 660-669 6F0-6F9 7C0-7C9 966-96F 9E6-9EF A66-A6F AE6-AEF B66-B6F BE6-BEF C66-C6F CE6-CEF " +
		"D66-D6F DE6-DEF E50-E59 ED0-ED9 F20-F29 1040-1049 1090-1099 17E0-17E9 1810-1819 1946-194F 19D0-19D9 " +
		"1A80-1A89 1A90-1A99 1B50-1B59 1BB0-1BB9 1C40-1C49 1C50-1C59 A620-A629 A8D0-A8D9 A900-A909 A9D0-A9D9 " +
		"A9F0-A9F9 AA50-AA59 ABF0-ABF9 FF10-FF19 104A0-104A9 10D30-10D39 11066-1106F 110F0-110F9 11136-1113F 111D0-111D9 " +
		"112F0-112F9 11450-11459 114D0-114D9 11650-11659 116C0-116C9 11730-11739 118E0-118E9 11950-11959 " +
		"11C50-11C59 11D50-11D59 11DA0-11DA9 11F50-11F59 16A60-16A69 16AC0-16AC9 16B50-16B59 1D7CE-1D7FF " +
		"1E140-1E149 1E2F0-1E2F9 1E4F0-1E4F9 1E950-1E959 1FBF0-1FBF9"
	// 15.1 / 16.0 / 17.0 新增的：Go 认、Python 15.0.0 不认（90 个）
	ndNewerRuns = "10D40-10D49 116D0-116E3 11BF0-11BF9 11DE0-11DE9 16130-16139 16D70-16D79 1CCF0-1CCF9 1E5F1-1E5FA"
)

type codeRange struct{ lo, hi rune }

// parseRuns："30-39 660-669 …" 这种写法 → 码位区间。
func parseRuns(t *testing.T, spec string) []codeRange {
	var out []codeRange
	for _, item := range strings.Fields(spec) {
		lo, hi, ok := strings.Cut(item, "-")
		if !ok {
			hi = lo
		}
		parse := func(s string) rune {
			n, err := strconv.ParseUint(s, 16, 32)
			if err != nil {
				t.Fatalf("区间写错了：%q（%v）", item, err)
			}
			return rune(n)
		}
		a, b := parse(lo), parse(hi)
		if a > b {
			t.Fatalf("区间首尾颠倒：%q", item)
		}
		out = append(out, codeRange{a, b})
	}
	return out
}

// valueIn：r 落在哪一段就返回「段内偏移量取个位」，不在任何一段里返回 -1。
func valueIn(ranges []codeRange, r rune) int {
	for _, c := range ranges {
		if c.lo <= r && r <= c.hi {
			return int(r-c.lo) % 10
		}
	}
	return -1
}

func TestDecimalDigitTable(t *testing.T) {
	if unicode.Version != pyNdGoUnicode {
		t.Fatalf("已知差别表是按 Go 标准库的 Unicode %s 填的，当前工具链是 %s：升级后重新核对 ndNewerRuns",
			pyNdGoUnicode, unicode.Version)
	}
	python := parseRuns(t, pythonNdRuns)
	newer := parseRuns(t, ndNewerRuns)
	pyCount, newCount := 0, 0
	for r := rune(0); r <= unicode.MaxRune; r++ {
		inPython, inNewer := valueIn(python, r) >= 0, valueIn(newer, r) >= 0
		if inPython && inNewer {
			t.Fatalf("%U 同时出现在两张表里", r)
		}
		got := DecimalDigit(r)
		switch want := valueIn(python, r); {
		case want >= 0:
			pyCount++
			if got != want {
				t.Errorf("%U：数值得到 %d，Python 15.0.0 是 %d", r, got, want)
			}
		case inNewer:
			// 已知差别：Go 认、Python 不认。数值按同一办法算（16.0 的表上核过）
			newCount++
			if got != valueIn(newer, r) {
				t.Errorf("%U：Go 认作十进制数字，数值得到 %d，应为 %d", r, got, valueIn(newer, r))
			}
		default:
			if got != -1 {
				t.Errorf("%U：Go 认作十进制数字，但既不在 Python 15.0.0 的表里，也不在已知差别表里——升级后把它填进 ndNewerRuns", r)
			}
		}
	}
	if pyCount != 680 || newCount != 90 {
		t.Errorf("码位数：Python 15.0.0 的表 %d 个（应为 680），已知差别 %d 个（应为 90）", pyCount, newCount)
	}
}

// TestIntNewerUnicodeDigits：已知差别落在 int() 上的样子——新增的这些数字 Go 收，Python 3.12.3 报
// invalid literal（Fencing 头因此是 422）。
func TestIntNewerUnicodeDigits(t *testing.T) {
	v, err := IntBigFromString("\U00010D41\U00010D42")
	if err != nil || v == nil || v.String() != "12" {
		t.Errorf("Go 这边应把新增的十进制数字当数字收下：得到 %v、%v", v, err)
	}
	// Python 15.0.0 就有的（天城文 ३５）两边都收
	if v, err = IntBigFromString("\u0969\u096B"); err != nil || v.String() != "35" {
		t.Errorf("天城文数字应收下：得到 %v、%v", v, err)
	}
}
