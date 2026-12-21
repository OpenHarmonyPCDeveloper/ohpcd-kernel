package api

// /result 请求体里可选的 source 对象（协议 1.2）：没给或给了 null 都是没有；取值范围按协议校验，不合规 422。

import (
	"net/http"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// /result 的 source：没给或给了 null 都是没有；取值范围按协议 1.2 校验，不合规 422。
func TestResultSource(t *testing.T) {
	if got, err := resultSource(nil); err != nil || got != nil {
		t.Errorf("没有请求体：%v, %v", got, err)
	}
	for _, raw := range []string{`{}`, `{"result_ref": "ref", "source": null}`} {
		body, err := py.DecodeJSONOrdered([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := resultSource(body.(*py.OD)); err != nil || got != nil {
			t.Errorf("%s：没有 source，得到 %v, %v", raw, got, err)
		}
	}
	for _, c := range []struct {
		raw, want string
	}{
		{`{"source": {"mode": "direct", "method": "archive", "archive_sha256": "AB0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
			"archive_bytes": 123456, "fallback": false}}`,
			`{"mode":"direct","method":"archive","fallback":false,"archive_sha256":"AB0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd","archive_bytes":123456}`},
		{`{"source": {"mode": "relay", "method": "control", "fallback": true, "error": "托管平台返回 HTTP 429"}}`,
			`{"mode":"relay","method":"control","fallback":true,"error":"托管平台返回 HTTP 429"}`},
		{`{"source": {"mode": "direct", "method": "git", "fallback": false, "archive_bytes": 0, "archive_sha256": null, "error": null}}`,
			`{"mode":"direct","method":"git","fallback":false,"archive_bytes":0}`},
		// 不认识的键不看，也不记
		{`{"source": {"mode": "direct", "method": "archive", "fallback": false, "later": 1}}`,
			`{"mode":"direct","method":"archive","fallback":false}`},
	} {
		body, err := py.DecodeJSONOrdered([]byte(c.raw))
		if err != nil {
			t.Fatal(err)
		}
		got, err := resultSource(body.(*py.OD))
		if err != nil {
			t.Fatalf("%s：%v", c.raw, err)
		}
		if text, err := py.Dumps(got); err != nil || text != c.want {
			t.Errorf("%s：得到 %s（%v）；应为 %s", c.raw, text, err, c.want)
		}
	}
	sha := strings.Repeat("a", 64)
	long := strings.Repeat("因", 200)
	for _, c := range []struct{ raw, what string }{
		{`{"source": "direct"}`, "不是对象"},
		{`{"source": []}`, "不是对象"},
		{`{"source": {"method": "archive", "fallback": false}}`, "缺 mode"},
		{`{"source": {"mode": "fast", "method": "archive", "fallback": false}}`, "mode 不在范围里"},
		{`{"source": {"mode": "direct", "fallback": false}}`, "缺 method"},
		{`{"source": {"mode": "direct", "method": "ftp", "fallback": false}}`, "method 不在范围里"},
		{`{"source": {"mode": "direct", "method": "archive"}}`, "缺 fallback"},
		{`{"source": {"mode": "direct", "method": "archive", "fallback": "false"}}`, "fallback 是字符串"},
		{`{"source": {"mode": "direct", "method": "archive", "fallback": 0}}`, "fallback 是数字"},
		{`{"source": {"mode": "direct", "method": "archive", "fallback": false, "archive_sha256": "abc"}}`, "sha256 太短"},
		{`{"source": {"mode": "direct", "method": "archive", "fallback": false, "archive_sha256": "` + strings.Repeat("g", 64) + `"}}`, "sha256 不是十六进制"},
		{`{"source": {"mode": "direct", "method": "archive", "fallback": false, "archive_sha256": "` + sha + `", "archive_bytes": -1}}`, "字节数是负的"},
		{`{"source": {"mode": "direct", "method": "archive", "fallback": false, "archive_bytes": 1.5}}`, "字节数不是整数"},
		{`{"source": {"mode": "direct", "method": "archive", "fallback": false, "archive_bytes": 1e3}}`, "字节数是浮点写法"},
		{`{"source": {"mode": "direct", "method": "archive", "fallback": false, "archive_bytes": 9223372036854775808}}`, "字节数超出 64 位"},
		{`{"source": {"mode": "direct", "method": "archive", "fallback": false, "archive_bytes": true}}`, "字节数是布尔值"},
		{`{"source": {"mode": "direct", "method": "archive", "fallback": false, "archive_bytes": "5"}}`, "字节数是字符串"},
		{`{"source": {"mode": "direct", "method": "archive", "fallback": false, "archive_bytes": "` + sha + `"}}`, "字节数是字符串"},
		{`{"source": {"mode": "relay", "method": "control", "fallback": true, "error": 42}}`, "error 不是字符串"},
		{`{"source": {"mode": "relay", "method": "control", "fallback": true, "error": "` + long + `因"}}`, "error 超过 200 个字符"},
	} {
		body, err := py.DecodeJSONOrdered([]byte(c.raw))
		if err != nil {
			t.Fatal(err)
		}
		got, err := resultSource(body.(*py.OD))
		de, ok := domain.AsError(err)
		if got != nil || !ok || de.Status != http.StatusUnprocessableEntity || de.Code != domain.CodeValidation {
			t.Errorf("%s（%s）：应当回 422 validation_error，得到 %v, %v", c.raw[:min(len(c.raw), 60)], c.what, got, err)
		}
	}
	// 恰好 200 个字符可以；大写十六进制原样保留
	body, err := py.DecodeJSONOrdered([]byte(`{"source": {"mode": "relay", "method": "control", "fallback": true, "error": "` + long + `"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := resultSource(body.(*py.OD)); err != nil || gStr(got, "error") != long {
		t.Errorf("恰好 200 个字符的 error 应当可以：%v, %v", got, err)
	}
}
