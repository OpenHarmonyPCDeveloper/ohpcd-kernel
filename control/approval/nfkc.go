package approval

import (
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// nfkcPython：与 Python 的 unicodedata.normalize("NFKC", s) 的结果逐字符一致。
//
// 分解（兼容分解、规范分解、规范排序）交给 x/text 的 NFKD；合成这里自己做，查 nfkcPairs 与谚文算法。
// 不直接用 x/text 的 NFKC：它查合成表时把两个码位各截成 16 位（norm/forminfo.go 的 combine），基本平面之外的
// 起始字符会被当成低 16 位那个字符去合成——U+10041 接 U+0300 会变成 U+00C0，Python 保持两个字符。全码位扫下来，
// 受影响的非 BMP 起始字符有四千个左右。筛查的规则靠 \b 和词的边界定位，两个字符被粘成一个，该报的信号就可能漏掉。
//
// 合成按 Unicode 规范（UAX #15）：从左到右，每个字符只试图与它前面最近的起始字符（含那个字符已经合成的结果）
// 合成；两者之间若有组合类不小于它的字符，就被挡住、不再合成。开头就是组合记号的文本，这些记号之间不合成。
func nfkcPython(s string) string {
	d := norm.NFKD.String(s)
	ascii := true
	for i := 0; i < len(d); i++ {
		if d[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if ascii {
		// 分解结果是纯 ASCII 时没有合成可做：合成对子的第二个字符、谚文的韵母与尾音都不是 ASCII
		return d
	}
	return string(composeNFC([]rune(d)))
}

func composeNFC(rs []rune) []rune {
	out := make([]rune, 0, len(rs))
	starter, lastClass := 0, 0
	for _, r := range rs {
		class := combiningClass(r)
		// lastClass 是 out 末尾那个字符的组合类：为 0 说明它就是起始字符，否则要它的组合类小于 r 的才没被挡住
		if len(out) > 0 && (lastClass < class || lastClass == 0) {
			if c, ok := nfkcPairs[[2]rune{out[starter], r}]; ok {
				out[starter] = c
				continue
			}
			if c, ok := hangulCompose(out[starter], r); ok {
				out[starter] = c
				continue
			}
		}
		out = append(out, r)
		if class == 0 {
			starter = len(out) - 1
		}
		lastClass = class
	}
	return out
}

// 谚文音节的合成是算出来的，不在合成表里：声母 + 韵母 → 音节（无尾音），再加尾音。
// 尾音的起点 U+11A7 占着「没有尾音」的位置，所以真正参与合成的是 U+11A8 起的 27 个。
const (
	hangulSBase  = 0xAC00
	hangulLBase  = 0x1100
	hangulVBase  = 0x1161
	hangulTBase  = 0x11A7
	hangulLCount = 19
	hangulVCount = 21
	hangulTCount = 28
	hangulSCount = hangulLCount * hangulVCount * hangulTCount
)

func hangulCompose(l rune, v rune) (rune, bool) {
	switch {
	case hangulLBase <= l && l < hangulLBase+hangulLCount && hangulVBase <= v && v < hangulVBase+hangulVCount:
		return hangulSBase + ((l-hangulLBase)*hangulVCount+(v-hangulVBase))*hangulTCount, true
	case hangulSBase <= l && l < hangulSBase+hangulSCount && (l-hangulSBase)%hangulTCount == 0 &&
		hangulTBase < v && v < hangulTBase+hangulTCount:
		return l + (v - hangulTBase), true
	}
	return 0, false
}

// combiningClass：字符的组合类（canonical combining class），取自 x/text 的表；U+0300 之前的字符都是 0。
func combiningClass(r rune) int {
	if r < 0x300 {
		return 0
	}
	return int(norm.NFD.PropertiesString(string(r)).CCC())
}
