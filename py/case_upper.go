package py

import (
	"strings"
	"unicode"
)

// str.upper() 与 str.isdigit() 的 Go 版。

// upperFull：str.upper() 里会展开成多个字符的映射——SpecialCasing.txt 的无条件条目（102 个：德语 sharp s、
// 连字、带附加符号的希腊字母……）。strings.ToUpper 只做简单映射（"ß" 还是 "ß"），与 Python 的结果不同。
// 表取自部署的 Python 3.12.3（Unicode 15.0.0），全码位对照见 case_upper_test.go。
var upperFull = map[rune]string{
	0x00DF: "SS",                 // U+00DF
	0x0149: "\u02bcN",            // U+0149
	0x01F0: "J\u030c",            // U+01F0
	0x0390: "\u0399\u0308\u0301", // U+0390
	0x03B0: "\u03a5\u0308\u0301", // U+03B0
	0x0587: "\u0535\u0552",       // U+0587
	0x1E96: "H\u0331",            // U+1E96
	0x1E97: "T\u0308",            // U+1E97
	0x1E98: "W\u030a",            // U+1E98
	0x1E99: "Y\u030a",            // U+1E99
	0x1E9A: "A\u02be",            // U+1E9A
	0x1F50: "\u03a5\u0313",       // U+1F50
	0x1F52: "\u03a5\u0313\u0300", // U+1F52
	0x1F54: "\u03a5\u0313\u0301", // U+1F54
	0x1F56: "\u03a5\u0313\u0342", // U+1F56
	0x1F80: "\u1f08\u0399",       // U+1F80
	0x1F81: "\u1f09\u0399",       // U+1F81
	0x1F82: "\u1f0a\u0399",       // U+1F82
	0x1F83: "\u1f0b\u0399",       // U+1F83
	0x1F84: "\u1f0c\u0399",       // U+1F84
	0x1F85: "\u1f0d\u0399",       // U+1F85
	0x1F86: "\u1f0e\u0399",       // U+1F86
	0x1F87: "\u1f0f\u0399",       // U+1F87
	0x1F88: "\u1f08\u0399",       // U+1F88
	0x1F89: "\u1f09\u0399",       // U+1F89
	0x1F8A: "\u1f0a\u0399",       // U+1F8A
	0x1F8B: "\u1f0b\u0399",       // U+1F8B
	0x1F8C: "\u1f0c\u0399",       // U+1F8C
	0x1F8D: "\u1f0d\u0399",       // U+1F8D
	0x1F8E: "\u1f0e\u0399",       // U+1F8E
	0x1F8F: "\u1f0f\u0399",       // U+1F8F
	0x1F90: "\u1f28\u0399",       // U+1F90
	0x1F91: "\u1f29\u0399",       // U+1F91
	0x1F92: "\u1f2a\u0399",       // U+1F92
	0x1F93: "\u1f2b\u0399",       // U+1F93
	0x1F94: "\u1f2c\u0399",       // U+1F94
	0x1F95: "\u1f2d\u0399",       // U+1F95
	0x1F96: "\u1f2e\u0399",       // U+1F96
	0x1F97: "\u1f2f\u0399",       // U+1F97
	0x1F98: "\u1f28\u0399",       // U+1F98
	0x1F99: "\u1f29\u0399",       // U+1F99
	0x1F9A: "\u1f2a\u0399",       // U+1F9A
	0x1F9B: "\u1f2b\u0399",       // U+1F9B
	0x1F9C: "\u1f2c\u0399",       // U+1F9C
	0x1F9D: "\u1f2d\u0399",       // U+1F9D
	0x1F9E: "\u1f2e\u0399",       // U+1F9E
	0x1F9F: "\u1f2f\u0399",       // U+1F9F
	0x1FA0: "\u1f68\u0399",       // U+1FA0
	0x1FA1: "\u1f69\u0399",       // U+1FA1
	0x1FA2: "\u1f6a\u0399",       // U+1FA2
	0x1FA3: "\u1f6b\u0399",       // U+1FA3
	0x1FA4: "\u1f6c\u0399",       // U+1FA4
	0x1FA5: "\u1f6d\u0399",       // U+1FA5
	0x1FA6: "\u1f6e\u0399",       // U+1FA6
	0x1FA7: "\u1f6f\u0399",       // U+1FA7
	0x1FA8: "\u1f68\u0399",       // U+1FA8
	0x1FA9: "\u1f69\u0399",       // U+1FA9
	0x1FAA: "\u1f6a\u0399",       // U+1FAA
	0x1FAB: "\u1f6b\u0399",       // U+1FAB
	0x1FAC: "\u1f6c\u0399",       // U+1FAC
	0x1FAD: "\u1f6d\u0399",       // U+1FAD
	0x1FAE: "\u1f6e\u0399",       // U+1FAE
	0x1FAF: "\u1f6f\u0399",       // U+1FAF
	0x1FB2: "\u1fba\u0399",       // U+1FB2
	0x1FB3: "\u0391\u0399",       // U+1FB3
	0x1FB4: "\u0386\u0399",       // U+1FB4
	0x1FB6: "\u0391\u0342",       // U+1FB6
	0x1FB7: "\u0391\u0342\u0399", // U+1FB7
	0x1FBC: "\u0391\u0399",       // U+1FBC
	0x1FC2: "\u1fca\u0399",       // U+1FC2
	0x1FC3: "\u0397\u0399",       // U+1FC3
	0x1FC4: "\u0389\u0399",       // U+1FC4
	0x1FC6: "\u0397\u0342",       // U+1FC6
	0x1FC7: "\u0397\u0342\u0399", // U+1FC7
	0x1FCC: "\u0397\u0399",       // U+1FCC
	0x1FD2: "\u0399\u0308\u0300", // U+1FD2
	0x1FD3: "\u0399\u0308\u0301", // U+1FD3
	0x1FD6: "\u0399\u0342",       // U+1FD6
	0x1FD7: "\u0399\u0308\u0342", // U+1FD7
	0x1FE2: "\u03a5\u0308\u0300", // U+1FE2
	0x1FE3: "\u03a5\u0308\u0301", // U+1FE3
	0x1FE4: "\u03a1\u0313",       // U+1FE4
	0x1FE6: "\u03a5\u0342",       // U+1FE6
	0x1FE7: "\u03a5\u0308\u0342", // U+1FE7
	0x1FF2: "\u1ffa\u0399",       // U+1FF2
	0x1FF3: "\u03a9\u0399",       // U+1FF3
	0x1FF4: "\u038f\u0399",       // U+1FF4
	0x1FF6: "\u03a9\u0342",       // U+1FF6
	0x1FF7: "\u03a9\u0342\u0399", // U+1FF7
	0x1FFC: "\u03a9\u0399",       // U+1FFC
	0xFB00: "FF",                 // U+FB00
	0xFB01: "FI",                 // U+FB01
	0xFB02: "FL",                 // U+FB02
	0xFB03: "FFI",                // U+FB03
	0xFB04: "FFL",                // U+FB04
	0xFB05: "ST",                 // U+FB05
	0xFB06: "ST",                 // U+FB06
	0xFB13: "\u0544\u0546",       // U+FB13
	0xFB14: "\u0544\u0535",       // U+FB14
	0xFB15: "\u0544\u053b",       // U+FB15
	0xFB16: "\u054e\u0546",       // U+FB16
	0xFB17: "\u0544\u053d",       // U+FB17
}

// Upper：str.upper()——Python 的大写映射：上面这 102 个码位按表展开，其余是简单大写映射（unicode.ToUpper）。
// 字符串按 Python 的码点处理：孤立代理字符原样保留（Python 那边 upper() 也不动它）。
//
// 已知差别（不对齐，同 DecimalDigit）：Go 标准库的 Unicode 表比部署的 Python 新（17.0.0 对 15.0.0），
// 16.0 / 17.0 新分配的 55 个小写字母 Go 会改成大写、Python 3.12.3 里它们还没有分配，原样保留。控制面里 upper()
// 的结果要么再过只认 ASCII 的名字规则，要么只是凭证标签里一个取不到任何密钥的名字，这些字符不会改变任何结论。
func Upper(s string) string {
	if isASCII(s) {
		return strings.ToUpper(s)
	}
	rs := Runes(s)
	out := make([]rune, 0, len(rs)+8)
	for _, r := range rs {
		if full, ok := upperFull[r]; ok {
			out = append(out, []rune(full)...)
			continue
		}
		out = append(out, unicode.ToUpper(r))
	}
	return String(out)
}

// otherDigitRuns：isdigit() 为真、isdecimal() 为假的码位段——Numeric_Type=Digit（上标数字、带圈数字等，
// 20 段 128 个）。unicode.IsDigit 只认 Nd，查不到它们；unicode.IsNumber 又太宽（½、Ⅻ 不是 digit）。
var otherDigitRuns = [][2]rune{
	{0x00B2, 0x00B3},   // U+00B2-U+00B3
	{0x00B9, 0x00B9},   // U+00B9
	{0x1369, 0x1371},   // U+1369-U+1371
	{0x19DA, 0x19DA},   // U+19DA
	{0x2070, 0x2070},   // U+2070
	{0x2074, 0x2079},   // U+2074-U+2079
	{0x2080, 0x2089},   // U+2080-U+2089
	{0x2460, 0x2468},   // U+2460-U+2468
	{0x2474, 0x247C},   // U+2474-U+247C
	{0x2488, 0x2490},   // U+2488-U+2490
	{0x24EA, 0x24EA},   // U+24EA
	{0x24F5, 0x24FD},   // U+24F5-U+24FD
	{0x24FF, 0x24FF},   // U+24FF
	{0x2776, 0x277E},   // U+2776-U+277E
	{0x2780, 0x2788},   // U+2780-U+2788
	{0x278A, 0x2792},   // U+278A-U+2792
	{0x10A40, 0x10A43}, // U+10A40-U+10A43
	{0x10E60, 0x10E68}, // U+10E60-U+10E68
	{0x11052, 0x1105A}, // U+11052-U+1105A
	{0x1F100, 0x1F10A}, // U+1F100-U+1F10A
}

// IsDigit：str.isdigit() 对一个字符的判定——Unicode 的十进制数字（Nd）加上 otherDigitRuns 里的那些。
// DecimalDigit 的已知差别在这里同样存在：16.0 / 17.0 新增的十进制数字 Go 认、Python 3.12.3 不认。
func IsDigit(r rune) bool {
	if DecimalDigit(r) >= 0 {
		return true
	}
	for _, span := range otherDigitRuns {
		if r < span[0] {
			return false
		}
		if r <= span[1] {
			return true
		}
	}
	return false
}
