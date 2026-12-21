package api

// 门户 JWT 验证与名单权限的单元测试（不连库）。共 22 条；
// 末尾一组是补充的——载荷里的值不是字符串、exp 的各种类型、验签过了但头 / 载荷不是对象的令牌、Bearer 头的写法。

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// ── TestDecode ────────────────────────────────────────────────────────────────

func TestDecodeValidToken(t *testing.T) {
	p, err := DecodePortalToken(makeToken(t, tokenPayload(nil), testSecret, "HS256"), testSecret, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if sub, _ := p.Get("sub"); sub != "42" {
		t.Fatalf("sub = %v", sub)
	}
	if name, _ := p.Get("username"); name != "alice" {
		t.Fatalf("username = %v", name)
	}
}

func TestDecodeWrongSecretRejected(t *testing.T) {
	_, err := DecodePortalToken(makeToken(t, tokenPayload(nil), testSecret, "HS256"), otherSecret, testNow)
	wantErr(t, err, 401, CodeAuthInvalidToken, "签名无效")
}

func TestDecodeExpiredRejectedWithDistinctCode(t *testing.T) {
	tok := makeToken(t, tokenPayload(map[string]any{"exp": json.Number("1799999999")}), testSecret, "HS256")
	_, err := DecodePortalToken(tok, testSecret, testNow)
	wantErr(t, err, 401, CodeAuthTokenExpired, "token 已过期")
}

func TestDecodeAlgNoneRejected(t *testing.T) {
	tok := makeToken(t, tokenPayload(nil), testSecret, "HS256")
	parts := strings.SplitN(tok, ".", 3)
	// 签名段留空
	if _, err := DecodePortalToken(parts[0]+"."+parts[1]+".", testSecret, testNow); err == nil {
		t.Fatal("空签名没有被拒")
	}
	// 头里写 alg=none
	noneHead := b64url([]byte(`{"alg": "none"}`))
	if _, err := DecodePortalToken(noneHead+"."+parts[1]+".", testSecret, testNow); err == nil {
		t.Fatal("alg=none 没有被拒")
	}
}

func TestDecodeTamperedPayloadRejected(t *testing.T) {
	tok := makeToken(t, tokenPayload(nil), testSecret, "HS256")
	parts := strings.SplitN(tok, ".", 3)
	if _, err := DecodePortalToken(parts[0]+"."+b64url([]byte(`{"sub": "42", "username": "bob"}`))+"."+parts[2],
		testSecret, testNow); err == nil {
		t.Fatal("改过的载荷没有被拒")
	}
}

func TestDecodeMalformed(t *testing.T) {
	for _, bad := range []string{"", "a.b", "a.b.c.d", "not-a-token"} {
		_, err := DecodePortalToken(bad, testSecret, testNow)
		wantErr(t, err, 401, CodeAuthInvalidToken, "token 格式无效")
	}
}

func TestDecodeMissingFieldsRejected(t *testing.T) {
	tok := makeToken(t, py.NewOD("exp", json.Number("1800000005")), testSecret, "HS256")
	_, err := DecodePortalToken(tok, testSecret, testNow)
	wantErr(t, err, 401, CodeAuthInvalidToken, "token 载荷缺少 sub / username")
}

// ── TestAuthorization ─────────────────────────────────────────────────────────

func TestAdminListIsCaseInsensitive(t *testing.T) {
	a := testAuth(t, nil)
	u, err := a.UserFromToken(makeToken(t, tokenPayload(map[string]any{"username": "ALICE"}), testSecret, "HS256"))
	if err != nil {
		t.Fatal(err)
	}
	if !a.IsAdmin(u) || a.IsApprover(u) {
		t.Fatalf("ALICE：管理员 %v / 审批人 %v", a.IsAdmin(u), a.IsApprover(u))
	}
}

func TestUserOutsideLists(t *testing.T) {
	a := testAuth(t, nil)
	u, err := a.UserFromToken(makeToken(t, tokenPayload(map[string]any{"username": "mallory"}), testSecret, "HS256"))
	if err != nil {
		t.Fatal(err)
	}
	if a.IsAdmin(u) || a.IsApprover(u) {
		t.Fatal("名单外的用户被当成了管理员或审批人")
	}
}

func TestMissingSecretIsUnauthorized(t *testing.T) {
	a := testAuth(t, map[string]string{"OHPCD_CONTROL_PORTAL_JWT_SECRET": unset})
	_, err := a.UserFromToken(makeToken(t, tokenPayload(nil), testSecret, "HS256"))
	wantErr(t, err, 401, CodeAuthNotConfigured, "控制面未配置门户 JWT 密钥")
}

func TestRequireAdminForbidsNonAdmin(t *testing.T) {
	_, err := testAuth(t, nil).RequireAdmin(&User{UserID: "1", Username: "mallory", Role: "admin"})
	wantErr(t, err, 403, domain.CodeForbidden, "不在控制面管理员名单内")
}

func TestRequireUserParsesBearer(t *testing.T) {
	u, err := testAuth(t, nil).RequireUser(strPtr("Bearer " + makeToken(t, tokenPayload(nil), testSecret, "HS256")))
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "alice" {
		t.Fatalf("username = %q", u.Username)
	}
}

func TestRequireUserRejectsMissingHeader(t *testing.T) {
	a := testAuth(t, nil)
	for _, bad := range []*string{nil, strPtr("Basic abc")} {
		_, err := a.RequireUser(bad)
		wantErr(t, err, 401, domain.CodeAuthRequired, "缺少 Bearer token")
	}
}

// ── TestServicePrincipal ──────────────────────────────────────────────────────
// 服务令牌：CI 接入层等服务进程的身份。与门户 JWT 是两类身份，互不串门。

func TestServiceNoServiceTokensConfigured(t *testing.T) {
	if testAuth(t, nil).ServiceFromToken(svcToken) != nil {
		t.Fatal("没配置服务令牌却认了一个")
	}
}

func TestServiceMatchIsWholeToken(t *testing.T) {
	a := testAuth(t, map[string]string{"OHPCD_CONTROL_SERVICE_TOKENS": "gateway:" + svcToken + ",Ingress:" + svcToken2})
	if s := a.ServiceFromToken(svcToken); s == nil || s.Name != "gateway" {
		t.Fatalf("第一枚：%+v", s)
	}
	if s := a.ServiceFromToken(svcToken2); s == nil || s.Name != "ingress" {
		t.Fatalf("第二枚（名字不分大小写）：%+v", s)
	}
	// 令牌大小写、少一位、多一个空格都不行
	if a.ServiceFromToken(strings.ToLower(svcToken)) != nil || a.ServiceFromToken(svcToken[:len(svcToken)-1]) != nil ||
		a.ServiceFromToken(svcToken+" ") != nil {
		t.Fatal("变形的令牌被认了")
	}
	if (&Service{Name: "gateway"}).Actor() != "service:gateway" {
		t.Fatal("actor 的写法变了")
	}
}

func TestActorNameForUserIsUsername(t *testing.T) {
	if (&User{UserID: "1", Username: "alice", Role: "admin"}).ActorName() != "alice" {
		t.Fatal("用户 actor 的写法变了")
	}
}

func TestAllThreeDependenciesAcceptAConfiguredService(t *testing.T) {
	a := testAuth(t, map[string]string{"OHPCD_CONTROL_SERVICE_TOKENS": "gateway:" + svcToken})
	header := "Bearer " + svcToken
	p1, err1 := a.RequireAdminOrService(&header)
	p2, err2 := a.RequireUserOrService(&header)
	p3, err3 := a.RequireService(&header)
	for _, got := range []struct {
		name string
		p    Principal
		err  error
	}{{"require_admin_or_service", p1, err1}, {"require_user_or_service", p2, err2}, {"require_service", p3, err3}} {
		svc, ok := got.p.(*Service)
		if got.err != nil || !ok || svc.Actor() != "service:gateway" {
			t.Fatalf("%s：得到 %+v, %v", got.name, got.p, got.err)
		}
	}
}

func TestAdminOrServiceStillAcceptsPortalAdmin(t *testing.T) {
	header := "Bearer " + makeToken(t, tokenPayload(nil), testSecret, "HS256")
	p, err := testAuth(t, nil).RequireAdminOrService(&header)
	if err != nil {
		t.Fatal(err)
	}
	if u, ok := p.(*User); !ok || u.Username != "alice" {
		t.Fatalf("得到 %+v", p)
	}
}

func TestUnknownServiceTokenIs401(t *testing.T) {
	a := testAuth(t, map[string]string{"OHPCD_CONTROL_SERVICE_TOKENS": "gateway:" + svcToken})
	// 不在配置里 → 当门户 JWT 验 → 连令牌的形状都不对
	_, err := a.RequireAdminOrService(strPtr("Bearer " + svcToken + "x"))
	wantErr(t, err, 401, CodeAuthInvalidToken, "token 格式无效")
}

func TestPlainPortalUserStillForbidden(t *testing.T) {
	header := "Bearer " + makeToken(t, tokenPayload(map[string]any{"username": "mallory"}), testSecret, "HS256")
	_, err := testAuth(t, nil).RequireAdminOrService(&header)
	wantErr(t, err, 403, domain.CodeForbidden, "不在控制面管理员名单内")
}

func TestOtherTokenKindsAreNotServiceTokens(t *testing.T) {
	a := testAuth(t, map[string]string{"OHPCD_CONTROL_SERVICE_TOKENS": "gateway:" + svcToken})
	// 门户 JWT
	portal := "Bearer " + makeToken(t, tokenPayload(nil), testSecret, "HS256")
	_, err := a.RequireService(&portal)
	wantErr(t, err, 401, CodeAuthInvalidToken, "服务令牌无效")
	// 工位令牌
	_, err = a.RequireAdminOrService(strPtr("Bearer wt-w-1"))
	wantErr(t, err, 401, CodeAuthInvalidToken, "token 格式无效")
}

func TestMissingHeaderIsAuthRequired(t *testing.T) {
	_, err := testAuth(t, map[string]string{"OHPCD_CONTROL_SERVICE_TOKENS": "gateway:" + svcToken}).RequireService(nil)
	wantErr(t, err, 401, domain.CodeAuthRequired, "缺少 Bearer 服务令牌")
}

// ── 补充的用例 ───────────────────────────────────────────────────────────────

// 载荷里的 sub / username / role 不是字符串时按 str() 写；role 缺了是 "user"，给了 null 是 "None"。
func TestUserFromTokenStringifiesPayload(t *testing.T) {
	a := testAuth(t, nil)
	for _, c := range []struct {
		over map[string]any
		want User
	}{
		{map[string]any{"sub": json.Number("7"), "username": json.Number("1800000000"), "role": json.Number("1.5")},
			User{"7", "1800000000", "1.5"}},
		{map[string]any{"sub": true, "username": "x", "role": nil}, User{"True", "x", "None"}},
		{map[string]any{"sub": "u", "username": "x", "role": []any{"a", json.Number("1")}}, User{"u", "x", `['a', 1]`}},
		{map[string]any{"sub": "u", "username": "x", "role": drop}, User{"u", "x", "user"}},
		{map[string]any{"sub": "u", "username": "x", "role": py.NewOD("b", json.Number("2"), "a", "y")},
			User{"u", "x", `{'b': 2, 'a': 'y'}`}},
	} {
		u, err := a.UserFromToken(makeToken(t, tokenPayload(c.over), testSecret, "HS256"))
		if err != nil {
			t.Fatal(err)
		}
		if *u != c.want {
			t.Fatalf("得到 %+v，想要 %+v", *u, c.want)
		}
	}
}

// exp 只认数字（布尔算数字）；过期与否见 code。
func TestDecodeExpTypes(t *testing.T) {
	for _, c := range []struct {
		exp  any
		want string // 空 = 通过
	}{
		{json.Number("1800000000"), ""}, {json.Number("1799999999"), CodeAuthTokenExpired},
		{json.Number("1800000000.5"), ""}, {json.Number("1e9"), CodeAuthTokenExpired},
		{true, CodeAuthTokenExpired}, {false, CodeAuthTokenExpired},
		{json.Number("9007199254740993"), ""}, {json.Number("-9007199254740993"), CodeAuthTokenExpired},
		{"1800000000", CodeAuthTokenExpired}, {nil, CodeAuthTokenExpired}, {[]any{}, CodeAuthTokenExpired},
	} {
		payload := py.NewOD("sub", "42", "username", "alice", "exp", c.exp)
		_, err := DecodePortalToken(makeToken(t, payload, testSecret, "HS256"), testSecret, testNow)
		if c.want == "" && err != nil {
			t.Fatalf("exp=%v：被拒了：%v", c.exp, err)
		}
		if c.want != "" {
			wantErr(t, err, 401, c.want, "")
		}
	}
}

// 整数与浮点是精确比较：2^53+1 不小于 2^53+0.5，2^53-1 小于它；超出浮点量程的大整数照样比得出大小。
func TestExpIntFloatComparisonIsExact(t *testing.T) {
	for _, c := range []struct {
		exp  string
		now  float64
		want bool // 过期
	}{
		{"9007199254740993", 9007199254740992.5, false},
		{"9007199254740991", 9007199254740992.5, true},
		{"-1" + strings.Repeat("0", 400), 1e308, true},
		{"1" + strings.Repeat("0", 400), 1e308, false},
	} {
		payload := py.NewOD("sub", "42", "username", "alice", "exp", json.Number(c.exp))
		_, err := DecodePortalToken(makeToken(t, payload, testSecret, "HS256"), testSecret, c.now)
		if (err != nil) != c.want {
			t.Fatalf("exp=%s… now=%v：过期 %v，想要 %v", c.exp[:min(len(c.exp), 20)], c.now, err != nil, c.want)
		}
	}
}

// exp 是 NaN 的令牌算「没过期」（NaN 的比较不成立）。
func TestDecodeNaNTokenNeverExpires(t *testing.T) {
	signing := b64url([]byte(`{"alg": "HS256", "typ": "JWT"}`)) + "." +
		b64url([]byte(`{"sub": "42", "username": "alice", "exp": NaN}`))
	tok := signing + "." + b64url(hmacSHA256([]byte(testSecret), []byte(signing)))
	if _, err := DecodePortalToken(tok, testSecret, testNow); err != nil {
		t.Fatalf("exp=NaN 的令牌被拒了：%v", err)
	}
}

// 验签过了、但头或载荷不是 JSON 对象：对非字典取 .get 的 AttributeError，没人接，回 500。
func TestDecodeNonObjectHeaderOrPayloadIsInternalError(t *testing.T) {
	sign := func(head, body string) string {
		h, b := b64url([]byte(head)), b64url([]byte(body))
		return h + "." + b + "." + b64url(hmacSHA256([]byte(testSecret), []byte(h+"."+b)))
	}
	for _, tok := range []string{
		sign(`{"alg": "HS256"}`, `[1]`), // 载荷不是对象
		sign(`"HS256"`, `{"exp": 1}`),   // 头不是对象
		sign(`null`, `{"exp": 1}`),      // 头是 null
	} {
		_, err := DecodePortalToken(tok, testSecret, testNow)
		var ie *py.InternalError
		if !errors.As(err, &ie) || ie.Kind != "AttributeError" {
			t.Fatalf("想要 AttributeError，得到 %v", err)
		}
	}
}

func TestBearerTokenShapes(t *testing.T) {
	for _, c := range []struct {
		header string
		want   string // 空 = 401
	}{
		{"Bearer abc", "abc"}, {"bearer abc", "abc"}, {"BEARER   abc  ", "abc"},
		{"Bearer", ""}, {"Bearer\tabc", ""}, {"bearer", ""}, {"Basic abc", ""},
	} {
		got, err := BearerToken(&c.header, "token")
		if c.want == "" {
			wantErr(t, err, 401, domain.CodeAuthRequired, "缺少 Bearer token")
			continue
		}
		if err != nil || got != c.want {
			t.Fatalf("%q：得到 %q, %v", c.header, got, err)
		}
	}
	// 「Bearer 」后面是空的：取出来是空串，不在这里拒（往下验令牌时才拒）
	if got, err := BearerToken(strPtr("Bearer "), "token"); err != nil || got != "" {
		t.Fatalf("得到 %q, %v", got, err)
	}
}
