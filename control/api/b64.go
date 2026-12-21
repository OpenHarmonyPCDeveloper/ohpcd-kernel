package api

// base64.urlsafe_b64decode 的非严格模式——门户 JWT 的三段都是经它解开的（auth.py 的 _b64url_decode）。
//
// 量的是 CPython 3.12 的 binascii.a2b_base64(strict_mode=False)（Modules/binascii.c），逐句照搬，不按「base64 应该
// 是什么样」来写——令牌是外人可以随便造的输入，哪一种写法被拒、哪一种被悄悄放过，两边必须一样：
//
//   - 不在字母表里的字符一律跳过（空白、标点、控制字符都算）；
//   - '=' 只在当前这一组已经收了 2 或 3 个数据字符、并且连着的等号凑满一组时才算收尾，收尾之后剩下的输入不再看；
//     其余位置的等号也只是跳过；
//   - 收尾时一组里只剩 1 个数据字符 → 报「数据字符数比 4 的倍数多 1」；剩 2 或 3 个 → 报「填充不完整」。
//
// 3.14 起等号之后的处置变了（收尾以后一律不再解），这里不跟，按 3.12 的做法。
// urlsafe 的写法（- 和 _）先换回标准字母表再解；输入里有非 ASCII 字符在换表之前就报错（_bytes_from_decode_data）。

import (
	"fmt"
	"strings"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// tableA2BBase64：标准字母表 → 6 位值，其余 -1。
var tableA2BBase64 = func() (t [256]int8) {
	for i := range t {
		t[i] = -1
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for i := 0; i < len(alphabet); i++ {
		t[alphabet[i]] = int8(i)
	}
	return t
}()

// b64urlDecode：base64.urlsafe_b64decode(part) 的结果。出错时返回的是 Python 的 ValueError 一族
// （binascii.Error 是它的子类；非 ASCII 是 UnicodeEncodeError）。
func b64urlDecode(part string) ([]byte, error) {
	for i := 0; i < len(part); i++ {
		if part[i] >= utf8RuneSelf {
			return nil, &py.ValueError{Msg: "string argument should contain only ASCII characters"}
		}
	}
	src := strings.NewReplacer("-", "+", "_", "/").Replace(part)
	src += strings.Repeat("=", (4-len(src)%4)%4) // "=" * (-len(part) % 4)：Python 的 % 非负

	out := make([]byte, 0, (len(src)+3)/4*3)
	quadPos, pads := 0, 0
	var leftchar byte
	for i := 0; i < len(src); i++ {
		c := src[i]
		if c == '=' {
			pads++
			if quadPos >= 2 && quadPos+pads >= 4 {
				return out, nil
			}
			continue
		}
		v := tableA2BBase64[c]
		if v < 0 {
			continue
		}
		pads = 0
		switch quadPos {
		case 0:
			quadPos, leftchar = 1, byte(v)
		case 1:
			quadPos = 2
			out = append(out, leftchar<<2|byte(v)>>4)
			leftchar = byte(v) & 0x0f
		case 2:
			quadPos = 3
			out = append(out, leftchar<<4|byte(v)>>2)
			leftchar = byte(v) & 0x03
		default:
			quadPos = 0
			out = append(out, leftchar<<6|byte(v))
			leftchar = 0
		}
	}
	if quadPos != 0 {
		if quadPos == 1 {
			return nil, &py.ValueError{Msg: fmt.Sprintf(
				"Invalid base64-encoded string: number of data characters (%d) cannot be 1 more than a multiple of 4",
				len(out)/3*4+1)}
		}
		return nil, &py.ValueError{Msg: "Incorrect padding"}
	}
	return out, nil
}

const utf8RuneSelf = 0x80
