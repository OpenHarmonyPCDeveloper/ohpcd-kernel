package approval

import (
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// hx："41 30a 301" 这样的码位串 → 字符串；hexOf 是逆运算（按码位写出来，失败信息里看得清是哪个字符）。
// 夹具里不放字面文本：这些字符在编辑器与终端里大多显示不成样子，手敲也靠不住。
func hx(item string) string {
	var b strings.Builder
	for _, part := range strings.Fields(item) {
		v, err := strconv.ParseUint(part, 16, 32)
		if err != nil {
			panic("hx：" + part + " 不是十六进制码位")
		}
		b.WriteRune(rune(v))
	}
	return b.String()
}

func hexOf(s string) string {
	parts := make([]string, 0, utf8.RuneCountInString(s))
	for _, r := range s {
		parts = append(parts, strconv.FormatInt(int64(r), 16))
	}
	return strings.Join(parts, " ")
}

// 期望是 Python 的 unicodedata.normalize("NFKC", ...) 的结果，逐个码位记。前三组涉及的都是 15.0 以前就有的字符，
// 各版本的 Python 结论相同；最后一组是 16.0 / 17.0 才加进 Unicode 的合成对子，Python 15.0.0 不合成，
// Go 这边按官方数据合成（版本差，列在 README 的近似条目里）。
func TestNFKCCases(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		// 开头就是组合记号：记号之间不合成；前面有字母也不合成（这类对子的第一个字符不是起始字符）
		{"记号对在开头", "f71 f72", "f71 f72"},
		{"记号对接在字母后", "78 f71 f72", "78 f71 f72"},
		{"拆成三个再排次序", "f72 f74 f80", "f72 f80 f74"},
		// 最普通的合成
		{"字母加重音符", "41 300", "c0"},
		{"合成的结果再收一个记号", "41 345 302", "c2 345"},
		{"合成的结果收不了就留着", "41 300 301", "c0 301"},
		{"挡住之后的不合成", "61c 323 300", "61c 323 300"},
		{"兼容分解后留下的记号", "fb2a fb1e", "5e9 5c1 fb1e"},
		{"符号拆成空格加记号", "1fcd 300", "20 313 300 300"},
		{"344 拆开合不回去", "41 344", "c4 301"},
		{"单个 344", "344", "308 301"},
		// 非 BMP 的起始字符：x/text 会把它们截成低 16 位去合成，这里必须原样保留
		{"非 BMP 起始字符加重音符", "10041 300", "10041 300"},
		{"前面有字母", "61 10041 300", "61 10041 300"},
		{"低 16 位落在希腊区", "11f41 300", "11f41 300"},
		{"低 16 位落在希腊区、前面有字母", "78 11f41 300", "78 11f41 300"},
		{"表情加重音符", "1f600 300", "1f600 300"},
		{"接两个记号", "10041 30a 301", "10041 30a 301"},
		{"兼容分解成字母后才合成", "1d400 300", "c0"},
		{"Adlam 字母", "1e900 30a", "1e900 30a"},
		// 非 BMP 的组合记号：自己不与谁合成，挡在中间时按组合类挡住后面的记号
		{"非 BMP 记号在开头", "1e944 300", "1e944 300"},
		{"非 BMP 记号挡住重音符", "41 1e944 300", "41 1e944 300"},
		{"非 BMP 记号挡住另一个", "41 1e944 301", "41 1e944 301"},
		{"挡住之前的那一个照常合成", "41 30a 1e944 301", "c5 1e944 301"},
		// 基本平面之外的合成对子
		{"Kaithi（15.0 已有）", "11099 110ba", "1109a"},
		{"Todhri（16.0 加）", "105d2 307", "105c9"},
		{"Tulu-Tigalari（16.0 加）", "11382 113c9", "11383"},
		{"Kirat Rai（16.0 加）", "16d67 16d67", "16d68"},
		// 谚文：声母 + 韵母 → 音节，再加尾音；已有尾音的音节不再收
		{"声母加韵母", "1100 1161", "ac00"},
		{"再加尾音", "1100 1161 11a8", "ac01"},
		{"音节加尾音", "ac00 11a8", "ac01"},
		{"已有尾音", "ac01 11a8", "ac01 11a8"},
		{"连着两个尾音", "1100 1161 11a8 11a8", "ac01 11a8"},
	}
	for _, c := range cases {
		if got := nfkcPython(hx(c.in)); got != hx(c.want) {
			t.Errorf("%s：NFKC(%s) 得到 %s，应为 %s", c.name, c.in, hexOf(got), c.want)
		}
	}
}

// 合成表与 x/text 的分解表必须是同一版 Unicode 的，并且对得上：合成结果做 NFD，应与「两个字符各自做 NFD 再接起来」
// 相同（有的对子第一个字符自己还有分解，所以两边都拆到底再比）。
func TestNFKCPairTable(t *testing.T) {
	if norm.Version != nfkcPairTableVersion {
		t.Fatalf("合成表是按 Unicode %s 生成的，x/text 的分解表是 %s：用 tools/gen_nfkc_pairs.py 按新一版重新生成，"+
			"再重跑 golden_unicode_test.go 里的已知差别表", nfkcPairTableVersion, norm.Version)
	}
	for pair, composite := range nfkcPairs {
		if pair[0] < utf8.RuneSelf && pair[1] < utf8.RuneSelf {
			t.Errorf("两个字符都是 ASCII 的合成对子 U+%04X + U+%04X：nfkcPython 的纯 ASCII 快速路径就不成立了", pair[0], pair[1])
		}
		want := norm.NFD.String(string(pair[0])) + norm.NFD.String(string(pair[1]))
		if got := norm.NFD.String(string(composite)); got != want {
			t.Errorf("U+%04X 合成自 U+%04X + U+%04X，但 NFD 拆出来是 %s，应为 %s", composite, pair[0], pair[1], hexOf(got), hexOf(want))
		}
	}
}

// 全码位：基本平面之外、分解后不变的起始字符，后面接各种组合记号——除了官方数据里有的合成对子，都不能被合成。
func TestNFKCNonBMPStarters(t *testing.T) {
	marks := []rune{0x0300, 0x0301, 0x0308, 0x030A, 0x0323, 0x0327, 0x0345, 0x05B0, 0x3099, 0x110BA}
	composed, checked := 0, 0
	for r := rune(0x10000); r <= utf8.MaxRune; r++ {
		// 组合记号不在此列：它接在另一个记号后面会按组合类重新排序
		if norm.NFKD.String(string(r)) != string(r) || combiningClass(r) != 0 {
			continue
		}
		for _, m := range marks {
			checked++
			want := string(r) + string(m)
			if c, ok := nfkcPairs[[2]rune{r, m}]; ok {
				want, composed = string(c), composed+1
			}
			if got := nfkcPython(string(r) + string(m)); got != want {
				t.Fatalf("U+%04X + U+%04X：得到 %s，应为 %s", r, m, hexOf(got), hexOf(want))
			}
		}
	}
	if composed == 0 {
		t.Fatalf("一组都没有合成：合成表里基本平面之外起始字符的对子，第一个字符分解后应当是稳定的")
	}
	t.Logf("查了 %d 组，其中按官方对子合成的 %d 组", checked, composed)
}

// nfkcAlphabet：对拍用的字符——会合成的、会被挡住的、兼容分解的、谚文的各类部件、几个基本平面之外的字符。
var nfkcAlphabet = []rune{
	'A', 'b', 'x', 'e', '1', '_', ' ', '-', '\n',
	0x00C0, 0x00E9, 0x014C, 0x01FA, 0x0344, 0x0385, 0x03D3, 0x1E0E, 0x1E14, 0x2126, 0x212B, 0x1F01, 0x1FCD, 0x1FFE, 0xFB2A,
	0x0300, 0x0301, 0x0308, 0x030A, 0x0315, 0x0323, 0x0327, 0x0338, 0x0345, 0x05B0, 0x05C1, 0x3099, 0x309A,
	0x0F71, 0x0F72, 0x0F74, 0x0F80, 0x0591, 0x05C4, 0x093C, 0x093E, 0x09BE, 0x0BBE, 0x061C,
	0x1100, 0x1103, 0x1112, 0x1161, 0x1169, 0x1175, 0x11A8, 0x11B0, 0x11C2, 0x115F, 0x1160, 0x11A7, 0x11C3,
	0xAC00, 0xAC01, 0xAC1B, 0xB1A1, 0xD7A3, 0xD7B0, 0xD7CB,
	0x4E00, 0x9FFF, 0x3400, 0x20000,
	0x2460, 0x24B6, 0x3392, 0x00BD, 0x2153, 0xFF21, 0xFF41, 0xFF10, 0xFF70, 0xFF9E, 0xFFE0,
	0x2000, 0x00A0, 0x3000, 0xFE20, 0xFE1A, 0x200B, 0xFEFF,
}

var nfkcAlphabetNonBMP = []rune{
	0x10041, 0x11F41, 0x1D400, 0x1F600, 0x1E900, 0x1E944, 0x105D2, 0x00307, 0x11099, 0x110BA, 0x11382, 0x113C9, 0x16D67, 0x16FF0,
}

func nfkcRandom(rng *rand.Rand, alphabet []rune) string {
	var b strings.Builder
	for n := rng.IntN(12) + 1; n > 0; n-- {
		b.WriteRune(alphabet[rng.IntN(len(alphabet))])
	}
	return b.String()
}

// 与 x/text 自带的 NFKC 对拍：输入只含 BMP 字符时它查合成表不会截到码位，两边必须一致。
func TestNFKCMatchesXTextOnBMP(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261204, 1))
	for i := 0; i < 6000; i++ {
		s := nfkcRandom(rng, nfkcAlphabet)
		if got, want := nfkcPython(s), norm.NFKC.String(s); got != want {
			t.Fatalf("第 %d 个串（%s）：自己合成得到 %s，x/text 得到 %s", i, hexOf(s), hexOf(got), hexOf(want))
		}
	}
}

// 规范化之后再规范化应当不变（Unicode 对 NFKC 的要求）。
func TestNFKCIdempotent(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261204, 2))
	alphabet := append(append([]rune{}, nfkcAlphabet...), nfkcAlphabetNonBMP...)
	for i := 0; i < 6000; i++ {
		s := nfkcRandom(rng, alphabet)
		once := nfkcPython(s)
		if twice := nfkcPython(once); twice != once {
			t.Fatalf("第 %d 个串（%s）：第一次得到 %s，第二次变成 %s", i, hexOf(s), hexOf(once), hexOf(twice))
		}
	}
}
