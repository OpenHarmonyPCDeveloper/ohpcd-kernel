package starlette

// RedirectLocation 与 RequestScheme 的用例。
//
// Location 这一组：跳转地址只用请求路径拼（相对地址），不看 Host 头、TLS、代理头、监听地址——这几样输入怎么变，
// Location 都是同一个相对地址，伪造的 Host 头到不了跳转的目的地（转义与查询串的处理照 Starlette 1.10.0 的规矩）。
// scheme 这一组核的是 uvicorn 0.55.0 proxy_headers 的规矩（可信地址取它的缺省值 127.0.0.1、::1）。

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

type redirectCase struct {
	name string
	host string // Host 头
	// 监听地址；nil = 拿不到
	server    *net.TCPAddr
	tls       bool
	forwarded string // X-Forwarded-Proto；不为空 = 对端按回环地址算
	path      string
	query     string // 原始字节
	// Location（相对地址）
	want      string
	panicKind string // 不为空 = 应当抛出这个种类的 InternalError
}

func TestRedirectLocation(t *testing.T) {
	ip := func(s string) net.IP { return net.ParseIP(s) }
	cases := []redirectCase{
		// 同一条请求，Host 头、TLS、代理头、监听地址各不相同：Location 不变，也不带主机
		{name: "plain", host: "testserver", path: "/v1/tasks/abc", want: "/v1/tasks/abc"},
		{name: "query", host: "testserver", path: "/v1/tasks/abc", query: "q=%2B", want: "/v1/tasks/abc?q=%2B"},
		{name: "host-port", host: "example.com:8080", path: "/x", want: "/x"},
		{name: "host-default-port", host: "example.com:80", path: "/x", want: "/x"},
		{name: "host-upper", host: "EXAMPLE.com", path: "/x", want: "/x"},
		{name: "host-space", host: "bad host", path: "/x", want: "/x"},
		{name: "host-empty", path: "/x", want: "/x"},
		{name: "host-port-text", host: "example.com:abc", path: "/x", want: "/x"},
		{name: "host-nonascii", host: "ex\xe4mple.com", path: "/x", want: "/x"},
		{name: "ipv6-port-tls", host: "[::1]:8443", tls: true, path: "/x", want: "/x"},
		{name: "ipv6", host: "[::1]", path: "/x", want: "/x"},
		{name: "ipvfuture", host: "[v7.example]:8080", path: "/x", want: "/x"},
		{name: "server-80", host: "testserver", server: &net.TCPAddr{IP: ip("127.0.0.1"), Port: 80}, path: "/x", want: "/x"},
		{name: "server-ipv6-https", host: "testserver", server: &net.TCPAddr{IP: ip("::1"), Port: 443}, tls: true, path: "/x", want: "/x"},
		{name: "ws-host-header", host: "example.com", forwarded: "ws", path: "/x", want: "/x"},
		{name: "wss-server", host: "example.com", server: &net.TCPAddr{IP: ip("::1"), Port: 8443}, forwarded: "wss", path: "/x", want: "/x"},
		// 伪造的 Host 头：不进 Location
		{name: "forged-host", host: "r5sec.example", path: "/healthz", want: "/healthz"},
		{name: "forged-host-with-query", host: "r5sec.example", path: "/v1/deliveries", query: "limit=1", want: "/v1/deliveries?limit=1"},
		{name: "forged-host-behind-tls-proxy", host: "r5sec.example", forwarded: "https", path: "/healthz", want: "/healthz"},
		// 路径与查询串的转义
		{name: "double-slash", host: "testserver", path: "//evil/x", want: "/%2Fevil/x"},
		{name: "double-slash-forged-host", host: "r5sec.example", path: "//evil/x", want: "/%2Fevil/x"},
		{name: "escapes", host: "testserver", path: "/a?b#c\\d", query: "x=1", want: "/a%3Fb%23c%5Cd?x=1"},
		{name: "space", host: "testserver", path: "/a b", want: "/a%20b"},
		{name: "nonascii", host: "testserver", path: "/\u00e9", want: "/%C3%A9"},
		{name: "query-nonascii", host: "testserver", path: "/x", query: "q=\u00e9", want: "/x?q=%C3%A9"},
		{name: "query-keeps-escapes", host: "testserver", path: "/x", query: "a=%2Fb&c=d%20e", want: "/x?a=%2Fb&c=d%20e"},
		// 路径里的回车换行不能原样进响应头
		{name: "crlf-in-path", host: "testserver", path: "/a\r\nLocation: http://evil.example/x", want: "/a%0D%0ALocation:%20http://evil.example/x"},
		// 查询串不是合法 UTF-8：Python 那边 query_string.decode() 抛 UnicodeDecodeError，没人接，回 500
		{name: "query-bad-utf8", host: "testserver", path: "/x", query: "q=\xff", panicKind: "UnicodeDecodeError"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := &http.Request{
				Method:     http.MethodGet,
				URL:        &url.URL{Path: c.path, RawQuery: c.query},
				Host:       c.host,
				RemoteAddr: "192.0.2.1:1234",
				Header:     make(http.Header),
			}
			if c.tls {
				req.TLS = &tls.ConnectionState{}
			}
			if c.forwarded != "" {
				req.RemoteAddr = "127.0.0.1:1234"
				req.Header.Set("X-Forwarded-Proto", c.forwarded)
			}
			ctx := context.Background()
			if c.server != nil {
				ctx = context.WithValue(ctx, http.LocalAddrContextKey, c.server)
			}
			req = req.WithContext(ctx)
			location, kind := redirectOutcome(req, c.path)
			if c.panicKind != "" {
				if kind != c.panicKind {
					t.Errorf("应当抛出 %s，得到 Location %q、种类 %q", c.panicKind, location, kind)
				}
				return
			}
			if kind != "" || location != c.want {
				t.Errorf("得到 Location %q、种类 %q，应为 %q", location, kind, c.want)
			}
			// 相对地址：没有协议、没有主机——客户端只会在原来那个主机上接着访问
			if u, err := url.Parse(location); err != nil || u.IsAbs() || u.Host != "" {
				t.Errorf("Location %q 不是不带主机的相对地址（解析结果 %+v，错误 %v）", location, u, err)
			}
		})
	}
}

func TestRequestScheme(t *testing.T) {
	cases := []struct {
		what string
		tls  bool
		// 对端地址；loopback = 127.0.0.1:5，其它按原样写
		remote    string
		loopback  bool
		forwarded []string
		want      string
	}{
		{what: "直连", loopback: true, want: "http"},
		{what: "TLS 直连", tls: true, remote: "10.0.0.1:5", forwarded: []string{"http"}, want: "https"},
		{what: "回环地址带来的 https", loopback: true, forwarded: []string{"https"}, want: "https"},
		{what: "首尾空白去掉", loopback: true, forwarded: []string{" https "}, want: "https"},
		// str.strip() 认的空白比 Go 的多四个（U+001C–U+001F）
		{what: "按 Python 的空白集合去", loopback: true, forwarded: []string{"\x1chttps\x1f"}, want: "https"},
		{what: "大写不算", loopback: true, forwarded: []string{"HTTPS"}, want: "http"},
		{what: "别的值不算", loopback: true, forwarded: []string{"ftp"}, want: "http"},
		{what: "ws / wss 也认", loopback: true, forwarded: []string{"wss"}, want: "wss"},
		{what: "同名取最后一个", loopback: true, forwarded: []string{"https", "http"}, want: "http"},
		{what: "不是回环地址发来的不信", remote: "10.0.0.1:5", forwarded: []string{"https"}, want: "http"},
		{what: "IPv6 回环", remote: "[::1]:5", forwarded: []string{"https"}, want: "https"},
		{what: "IPv4 映射的 IPv6 地址不算回环", remote: "[::ffff:127.0.0.1]:5", forwarded: []string{"https"}, want: "http"},
		// 这一步不看连接是不是 TLS：回环地址说 http，TLS 连接上的 scheme 也跟着是 http
		{what: "TLS 连接上以代理头为准", tls: true, loopback: true, forwarded: []string{"http"}, want: "http"},
		{what: "TLS 连接上不认的值不改", tls: true, loopback: true, forwarded: []string{"ftp"}, want: "https"},
		// 地址里没有端口时 Go 的 net/http 不会走到这儿（对端地址总带端口）；这里只钉住「按不可信处理」
		{what: "地址里没有端口", remote: "127.0.0.1", forwarded: []string{"https"}, want: "http"},
	}
	for _, c := range cases {
		remote := c.remote
		if c.loopback {
			remote = "127.0.0.1:5"
		}
		req := &http.Request{RemoteAddr: remote, Header: make(http.Header)}
		if c.tls {
			req.TLS = &tls.ConnectionState{}
		}
		for _, v := range c.forwarded {
			req.Header.Add("X-Forwarded-Proto", v)
		}
		if got := RequestScheme(req); got != c.want {
			t.Errorf("%s：得到 %q，应为 %q", c.what, got, c.want)
		}
	}
}

// redirectOutcome：调一次 RedirectLocation，把结果和抛出的内部错误种类一起报出来。
func redirectOutcome(req *http.Request, altPath string) (location, panicKind string) {
	defer func() {
		v := recover()
		if v == nil {
			return
		}
		err, isErr := v.(error)
		if !isErr {
			panic(v)
		}
		var internal *py.InternalError
		if !errors.As(err, &internal) {
			panic(v)
		}
		panicKind = internal.Kind
	}()
	return RedirectLocation(req, altPath), ""
}
