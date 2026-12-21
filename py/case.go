package py

import (
	"strings"
	"unicode"
)

// pyLower：str.lower()——Unicode 的完整小写映射。与 strings.ToLower 的简单映射有两处不同，都会改变结果：
//   - U+0130（带点的大写 I）展开成两个字符：i + U+0307；
//   - 希腊大写 Sigma 在词尾写成 ς（Final_Sigma：前面隔着若干「忽略大小写」的字符是字母，后面隔着这样的字符不是）。
//
// 别的字符两边用的都是简单小写映射。控制面里 lower() 的结果都要再过只认 ASCII 的正则，所以第二处只影响被拒的写法；
// 第一处会决定一个值能不能过校验。
func Lower(s string) string {
	if isASCII(s) {
		return strings.ToLower(s)
	}
	rs := Runes(s)
	out := make([]rune, 0, len(rs)+1)
	for i, r := range rs {
		switch {
		case r == 0x130:
			out = append(out, 'i', 0x307)
		case r == 0x3A3 && finalSigma(rs, i):
			out = append(out, 0x3C2)
		default:
			out = append(out, unicode.ToLower(r))
		}
	}
	return String(out)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8RuneSelf {
			return false
		}
	}
	return true
}

const utf8RuneSelf = 0x80

// finalSigma：SpecialCasing 的 Final_Sigma 条件——C 前面是「一个带大小写的字母 + 零个以上忽略大小写的字符」，
// 且 C 后面不是「零个以上忽略大小写的字符 + 一个带大小写的字母」。
func finalSigma(rs []rune, i int) bool {
	preceded := false
	for j := i - 1; j >= 0; j-- {
		if isCaseIgnorable(rs[j]) {
			continue
		}
		preceded = isCased(rs[j])
		break
	}
	if !preceded {
		return false
	}
	for j := i + 1; j < len(rs); j++ {
		if isCaseIgnorable(rs[j]) {
			continue
		}
		return !isCased(rs[j])
	}
	return true
}

// 词分割属性里的三个小集合（DerivedCoreProperties 的 Case_Ignorable 除了类别 Mn / Me / Cf / Lm / Sk 还包含它们）。
const (
	midLetter = "\u003a\u00b7\u0387\u055f\u05f4\u2027\ufe13\ufe55\uff1a"
	midNumLet = "\u002e\u2018\u2019\u2024\ufe52\uff07\uff0e"
)

// isCaseIgnorable：组合符号、格式字符、修饰字母 / 符号，以及词里的冒号、撇号、句点这类符号。
// 判定 Σ 时这种字符被跳过，它自己带不带大小写不问。
func isCaseIgnorable(r rune) bool {
	return unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) ||
		unicode.Is(unicode.Lm, r) || unicode.Is(unicode.Sk, r) ||
		r == '\'' || strings.ContainsRune(midLetter, r) || strings.ContainsRune(midNumLet, r)
}

// Lowercase / Uppercase 两个派生属性里不在 Ll / Lu / Lt 的几段（闭区间，已排序）：序数指示符、罗马数字、带圈 / 带方框的
// 拉丁字母。Python 判「带大小写」用的是这两个派生属性（islower / isupper / istitle），这些都算；unicode.IsLower /
// IsUpper 只认 Ll / Lu，查不到它们。别的带这两个属性的字符都在 Lm / Sk / Mn 里，属于上面的「忽略大小写」，判定时
// 先被跳过、轮不到问带不带大小写。全码位的对照见 registry 包的金样测试（lower_classes，Python 3.12.3 / Unicode 15.0.0）。
//
// 最后三段之间的空档（U+1F14A-U+1F14F、U+1F16A-U+1F16F）不带大小写，不能并成一段。
var otherCased = [][2]rune{
	{0x00aa, 0x00aa},   // U+00AA 阴性序数指示符
	{0x00ba, 0x00ba},   // U+00BA 阳性序数指示符
	{0x2160, 0x217f},   // 罗马数字 U+2160-U+217F
	{0x24b6, 0x24e9},   // 带圈拉丁字母 U+24B6-U+24E9
	{0x1f130, 0x1f149}, // 带方框的拉丁大写字母 U+1F130-U+1F149
	{0x1f150, 0x1f169}, // 负带圈的拉丁大写字母 U+1F150-U+1F169
	{0x1f170, 0x1f189}, // 负带方框的拉丁大写字母 U+1F170-U+1F189
}

func inOtherCased(r rune) bool {
	for _, span := range otherCased {
		if r < span[0] {
			return false
		}
		if r <= span[1] {
			return true
		}
	}
	return false
}

// isCased：带大小写——大小写字母（含 Lt 与 Other_Lowercase / Other_Uppercase）。
func isCased(r rune) bool {
	return unicode.IsLower(r) || unicode.IsUpper(r) || unicode.Is(unicode.Lt, r) || inOtherCased(r)
}
