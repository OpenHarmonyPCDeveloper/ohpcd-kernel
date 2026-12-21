package py

// HTTP 这一层反复用到的几个小件，接入层与控制面共用：查询串怎么切成键值对（CPython 的 parse_qsl）、请求头
// 怎么按名字取值（Starlette 的 Headers）、Content-Type 算不算 JSON（FastAPI 照 email.message 的规矩判）、
// 网络错误对应 httpx 的哪个异常类。两边的 Python 版用的都是同一套库，Go 这边也就只留一份实现。

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

// ParseQSL：urllib.parse.parse_qsl(qs, keep_blank_values=True)——Starlette 的 QueryParams(bytes) 就是这么切的。
// 入参是原始查询串的字节（Go 字符串原样装着，没被转义的高位字节不是合法 UTF-8 也没关系）：按 & 切、空的段跳过、
// 只认第一个 =（没有 = 的段值是空串）、+ 是空格、%xx 按最大子部分规矩解（坏的换成 U+FFFD）。
// 出来的键与值是解好的字符串：ASCII 段里的 %xx 解成字节后按 UTF-8 认，没转义的高位字节各算一个码点（U+0080–U+00FF）。
func ParseQSL(raw string) [][2]string {
	var pairs [][2]string
	for _, nameValue := range strings.Split(raw, "&") {
		if nameValue == "" {
			continue
		}
		name, value, _ := strings.Cut(nameValue, "=")
		pairs = append(pairs, [2]string{UnquoteLatin1(name), UnquoteLatin1(value)})
	}
	return pairs
}

// Headers：Starlette 的 Headers(raw=…)。raw 是 (名, 值) 的列表，线上是什么字节就是什么字节（名一般已经被
// 服务器小写化，值按 latin-1 摆开），原样保存。
//
// 按名字取值是把查找名小写（Python 的 str.lower()）之后与原始键**逐字节**比较、取第一个匹配——也就是只有原始键
// 本身是小写时才等于「不分大小写、第一个优先」。键与值取出来时按 latin-1 摆成字符串（每个字节一个码点）。
type Headers struct {
	raw [][2]string
}

// NewHeaders：按原始列表构造。列表不会被复制，调用方不要再改它。
func NewHeaders(raw [][2]string) Headers { return Headers{raw: raw} }

// RawHeaders：*http.Header（键已规范化、同名按线上顺序）→ 原始列表。键小写化，值按线上顺序。
func RawHeaders(h map[string][]string) [][2]string {
	out := make([][2]string, 0, len(h))
	for name, values := range h {
		for _, value := range values {
			out = append(out, [2]string{strings.ToLower(name), value})
		}
	}
	return out
}

// Keys：原始键，按原顺序。
func (h Headers) Keys() []string {
	keys := make([]string, 0, len(h.raw))
	for _, kv := range h.raw {
		keys = append(keys, Latin1String(kv[0]))
	}
	return keys
}

// lookupKey：查找名 → 用来比较的键（小写后按 latin-1 编码，与原始键同一副样子）。小写之后还有 Latin-1 放不下的
// 字符时 Python 那边是 UnicodeEncodeError（没人接，回 500），这里 panic 出去交给顶层。
func lookupKey(name string) string {
	lowered := Runes(Lower(name))
	key := make([]byte, 0, len(lowered))
	for i, r := range lowered {
		if r >= 0x100 {
			panic(&InternalError{Kind: "UnicodeEncodeError", Msg: fmt.Sprintf(
				"'latin-1' codec can't encode character '\\u%04x' in position %d: ordinal not in range(256)", r, i)})
		}
		key = append(key, byte(r))
	}
	return string(key)
}

// Get：headers.get(name, default)；没有时 ok 为 false。
func (h Headers) Get(name string) (string, bool) {
	key := lookupKey(name)
	for _, kv := range h.raw {
		if kv[0] == key {
			return Latin1String(kv[1]), true
		}
	}
	return "", false
}

// GetList：headers.getlist(name)——同名的全部，按原顺序。
func (h Headers) GetList(name string) []string {
	key := lookupKey(name)
	var values []string
	for _, kv := range h.raw {
		if kv[0] == key {
			values = append(values, Latin1String(kv[1]))
		}
	}
	return values
}

// Has：name in headers。
func (h Headers) Has(name string) bool {
	_, ok := h.Get(name)
	return ok
}

// IsJSONContentType：FastAPI 认不认这个 Content-Type 是 JSON——按 email.message 的规矩：取第一个 ; 之前的部分、
// 去首尾空白、不分大小写；恰好一个斜杠、主类型是 application、子类型是 json 或以 +json 结尾才算。
// 没带 Content-Type 的情况调用方自己处理（FastAPI 0.165 起缺省把这种请求体当原始字节，不当 JSON）。
func IsJSONContentType(ct string) bool {
	ctype, _, _ := strings.Cut(ct, ";")
	ctype = strings.ToLower(Strip(ctype))
	if strings.Count(ctype, "/") != 1 {
		return false
	}
	major, sub, _ := strings.Cut(ctype, "/")
	return major == "application" && (sub == "json" || strings.HasSuffix(sub, "+json"))
}

// HTTPXCause：把 Go 的网络错误归到 httpx 的异常类名上（Python 那边 `type(exc).__name__`，写进错误文案与 details 的 cause）。
// 模型网关客户端与验收器的上报客户端共用这一份。Go 的错误里看不出 httpx 那些细分的边界，这里是按最接近的归类：
// 拨号阶段失败是 ConnectError、超时是 ConnectTimeout / ReadTimeout / WriteTimeout、对端没按规矩回话是
// RemoteProtocolError、其余读写失败是 ReadError / WriteError。
func HTTPXCause(err error) string {
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return "RemoteProtocolError"
	}
	var nerr net.Error
	timedOut := errors.As(err, &nerr) && nerr.Timeout()
	var op *net.OpError
	if !errors.As(err, &op) {
		if timedOut {
			return "ReadTimeout"
		}
		// DNS 解析失败、TLS 握手失败……都算连不上
		return "ConnectError"
	}
	switch op.Op {
	case "dial":
		if timedOut {
			return "ConnectTimeout"
		}
		return "ConnectError"
	case "write":
		if timedOut {
			return "WriteTimeout"
		}
		return "WriteError"
	}
	if timedOut {
		return "ReadTimeout"
	}
	return "ReadError"
}
