package api

// 接口层测试共用的小件：与原实现的单元测试的夹具同一套取值。

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	testNow = 1_800_000_000.0

	// unset：夹具里表示「这个环境变量删掉」。
	unset = "\x00unset"
)

// 密钥与单元测试夹具同一套取值："p" * 48 + "Q1!~"（个数照 Python 那边数着写——金样里的令牌是拿它签的）。
var (
	testSecret  = strings.Repeat("p", 48) + "Q1!~"
	otherSecret = strings.Repeat("q", 48) + "R2!~"
	svcToken    = "svc-" + strings.Repeat("S", 45)
	svcToken2   = "svc-" + strings.Repeat("T", 45)
)

func b64url(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// makeToken：与单测里的 make_token 同一个写法——头部 {"alg", "typ"}，载荷按 json.dumps 的缺省写法，HS256。
func makeToken(t *testing.T, payload *py.OD, secret, alg string) string {
	t.Helper()
	head, err := py.Dumps(py.NewOD("alg", alg, "typ", "JWT"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := py.Dumps(payload)
	if err != nil {
		t.Fatal(err)
	}
	signing := b64url([]byte(head)) + "." + b64url([]byte(body))
	return signing + "." + b64url(hmacSHA256([]byte(secret), []byte(signing)))
}

// drop：tokenPayload 的 over 里表示「这个键不要」。
var drop = &struct{}{}

// tokenPayload：单测里的 payload()；over 里给出的键覆盖缺省的。
func tokenPayload(over map[string]any) *py.OD {
	d := py.NewOD("sub", "42", "username", "alice", "role", "admin", "iat", json.Number("1799999999"),
		"exp", json.Number("1800000600"), "jti", "x")
	for _, k := range []string{"sub", "username", "role", "iat", "exp", "jti"} {
		if v, ok := over[k]; ok {
			if v == drop {
				delete(d.Vals, k)
				for i, key := range d.Keys {
					if key == k {
						d.Keys = append(d.Keys[:i], d.Keys[i+1:]...)
						break
					}
				}
				continue
			}
			d.Set(k, v)
		}
	}
	return d
}

// testSettings：单测夹具里的环境——管理员 alice / Bob，审批人 carol，缺省没有服务令牌。
func testSettings(t *testing.T, overrides map[string]string) *control.Settings {
	t.Helper()
	env := map[string]string{
		"OHPCD_CONTROL_DB_URL":             "postgresql+asyncpg://u:p@" + "127.0.0.1:5432/x",
		"OHPCD_CONTROL_PORTAL_JWT_SECRET":  testSecret,
		"OHPCD_CONTROL_ADMIN_USERNAMES":    "alice, Bob",
		"OHPCD_CONTROL_APPROVER_USERNAMES": "carol",
	}
	for k, v := range overrides {
		if v == unset {
			delete(env, k)
			continue
		}
		env[k] = v
	}
	s, err := control.SettingsFromEnv(func(key string) (string, bool) {
		val, ok := env[key]
		return val, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func testAuth(t *testing.T, overrides map[string]string) *Auth {
	return &Auth{Settings: testSettings(t, overrides), Now: func() float64 { return testNow }}
}

// wantErr：断言 err 是指定状态码与 code 的业务错误，文案包含 contains（空串不查）。
func wantErr(t *testing.T, err error, status int, code, contains string) *domain.Error {
	t.Helper()
	e, ok := domain.AsError(err)
	if !ok {
		t.Fatalf("想要业务错误 %d %s，得到 %v", status, code, err)
	}
	if e.Status != status || e.Code != code {
		t.Fatalf("想要 %d %s，得到 %d %s（%s）", status, code, e.Status, e.Code, e.Message)
	}
	if contains != "" && !strings.Contains(e.Message, contains) {
		t.Fatalf("文案里没有 %q：%s", contains, e.Message)
	}
	return e
}

func strPtr(s string) *string { return &s }
