// Package starlette 是 Starlette / uvicorn 在 HTTP 这一层的几条规矩，接入层与控制面共用：路径差一个斜杠时
// 307 跳到哪、请求的 scheme 怎么认。两个 HTTP 服务（接入层、控制面）只留这一份实现。
package starlette

import (
	"net"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// RedirectLocation：307 的 Location——只用请求路径拼出来的相对地址，不看 Host 头，也不看监听地址。
//
// 与 Starlette 的 RedirectResponse(URL(scope=…)) 有意不同：那边是 scheme://主机 + 路径，主机取自请求的 Host 头，
// 反向代理不固定 Host 时，谁都能让跳转指向别的主机（307 还保留着方法与请求体）。这里给的是只有路径的相对地址
// （RFC 7231 §7.1.2 允许），客户端在原来那个主机上接着访问，伪造的 Host 头影响不到跳转的目的地。
//
// 路径里的 ? # \ 三个字符先转义（它们在路径里有别的意思），带上查询串（原始字节，已经写成的 %XX 不动），
// 最后整体按 quote(url, safe=…) 转义一遍。以 // 开头的路径要把第一个 / 转义：不然客户端会把 // 之后的第一段
// 当成主机（RFC 3986 的网络路径引用 //主机/路径）。
func RedirectLocation(req *http.Request, altPath string) string {
	path := pathEscaper.Replace(altPath)
	if strings.HasPrefix(path, "//") {
		path = "/%2F" + path[2:]
	}
	target := path
	if query := req.URL.RawQuery; query != "" {
		if !utf8.ValidString(query) {
			// 查询串按 UTF-8 严格解码：解码失败抛 UnicodeDecodeError，没人接，回 500
			panic(&py.InternalError{Kind: "UnicodeDecodeError", Msg: "查询串不是合法的 UTF-8（拼 307 的 Location 时解码失败）"})
		}
		target += "?" + query
	}
	return quoteURL(target)
}

var pathEscaper = strings.NewReplacer("?", "%3F", "#", "%23", "\\", "%5C")

// RequestScheme：请求的 scheme。直连按 TLS 与否定；对端是可信代理（uvicorn 的缺省值：回环地址 127.0.0.1、::1）
// 带来了 X-Forwarded-Proto 时以它为准（同名头取最后一个，去首尾空白），值是 http / https / ws / wss 才算——
// 这一步不看连接本身是不是 TLS。
func RequestScheme(req *http.Request) string {
	scheme := "http"
	if req.TLS != nil {
		scheme = "https"
	}
	if host, _, err := net.SplitHostPort(req.RemoteAddr); err == nil && (host == "127.0.0.1" || host == "::1") {
		values := req.Header.Values("X-Forwarded-Proto")
		if len(values) > 0 {
			switch proto := py.Strip(py.Latin1String(values[len(values)-1])); proto {
			case "http", "https", "ws", "wss":
				return proto
			}
		}
	}
	return scheme
}

// quoteURL：urllib.parse.quote(s, safe=":/%#?=@[]!$&'()*+,;")——字母数字和 _.-~ 不转义，再加上 safe 里的；
// 其余字节按 %XX（大写）转义。
func quoteURL(s string) string {
	const safe = ":/%#?=@[]!$&'()*+,;"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9',
			c == '_', c == '.', c == '-', c == '~', strings.IndexByte(safe, c) >= 0:
			b.WriteByte(c)
		default:
			b.WriteString("%")
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0x0f])
		}
	}
	return b.String()
}

const upperHex = "0123456789ABCDEF"
