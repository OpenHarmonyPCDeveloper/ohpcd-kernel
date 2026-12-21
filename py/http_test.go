package py

// HTTPXCause 的归类表（模型网关客户端与验收器的上报客户端共用）。

import (
	"errors"
	"io"
	"net"
	"net/url"
	"testing"
)

type httpxTimeoutError struct{}

func (httpxTimeoutError) Error() string   { return "i/o timeout" }
func (httpxTimeoutError) Timeout() bool   { return true }
func (httpxTimeoutError) Temporary() bool { return true }

func TestHTTPXCauseClassification(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{&net.DNSError{Err: "no such host", Name: "gateway.test"}, "ConnectError"},
		{errors.New("x509: certificate signed by unknown authority"), "ConnectError"},
		{&net.OpError{Op: "dial", Net: "tcp", Err: httpxTimeoutError{}}, "ConnectTimeout"},
		{&net.OpError{Op: "read", Net: "tcp", Err: httpxTimeoutError{}}, "ReadTimeout"},
		{&net.OpError{Op: "write", Net: "tcp", Err: httpxTimeoutError{}}, "WriteTimeout"},
		{httpxTimeoutError{}, "ReadTimeout"},
		{io.EOF, "RemoteProtocolError"},
		{io.ErrUnexpectedEOF, "RemoteProtocolError"},
		{&net.OpError{Op: "read", Net: "tcp", Err: errors.New("reset")}, "ReadError"},
		{&net.OpError{Op: "write", Net: "tcp", Err: errors.New("broken pipe")}, "WriteError"},
	}
	for _, c := range cases {
		// http.Client 把传输层的错误包在 *url.Error 里，这里照原样包一层再归类
		wrapped := &url.Error{Op: "Get", URL: "http://gateway.test/key/info", Err: c.err}
		if got := HTTPXCause(wrapped); got != c.want {
			t.Errorf("%v：归到了 %s，应该是 %s", c.err, got, c.want)
		}
	}
}
