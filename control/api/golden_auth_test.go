package api

// 鉴权金样的回放：非严格 base64 解码、门户 JWT 的验证、Bearer 头、
// 门户用户、三种配置下的名单与服务令牌、服务身份、审计名、六个 require_*。每条调用的结果与金样逐项对——正常返回
// 比值，业务错误比 code / 状态 / 文案，没被接住的异常比类名与文案。
//
// UserFromToken 与 Require* 里验门户令牌的那些看的是真实时钟（没有 now 参数）：金样里过期的用例 exp 取的是
// 早就过去的时刻，所以这里不固定时钟，每次跑出来的结果也一样。

import (
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

func TestGoldenAuthIsRecordedInDeployment(t *testing.T) {
	doc := gLoad(t, "python_auth_golden.json")
	assertGoldenRecordedInDeployment(t, doc)
}

// goldenSettings：几种配置（环境变量），叠在 testSettings 的缺省环境上——与录制金样时的配置同一套。
// names 是非 ASCII 的名单：İ 的小写是两个码位，Ⅷ / 开尔文符 / ǅ 各有小写形式；U+001C 与 U+00A0 在 Python 里算
// 空白（会被去掉），U+200B 不算。转义写法照金样，不手敲这些字符。

// goldenSettings：几种配置（环境变量），叠在 testSettings 的缺省环境上——与录制金样时的配置同一套。
// names 是非 ASCII 的名单：İ 的小写是两个码位，Ⅷ / 开尔文符 / ǅ 各有小写形式；U+001C 与 U+00A0 在 Python 里算
// 空白（会被去掉），U+200B 不算。转义写法照金样，不手敲这些字符。
var goldenSettings = map[string]map[string]string{
	"default": {},
	"svc":     {"OHPCD_CONTROL_SERVICE_TOKENS": "gateway:" + svcToken + ",Ingress:" + svcToken2},
	"nosecret": {
		"OHPCD_CONTROL_PORTAL_JWT_SECRET": unset,
	},
	"names": {
		"OHPCD_CONTROL_ADMIN_USERNAMES":    " \u0130,ALICE\x1c,Bob\u00a0,\u2167\u2167,\u212a,\u01c5,",
		"OHPCD_CONTROL_APPROVER_USERNAMES": "\u200bcarol,\u212a,  carol  ,,\u2167\u2167",
	},
	"nolists": {
		"OHPCD_CONTROL_ADMIN_USERNAMES":    unset,
		"OHPCD_CONTROL_APPROVER_USERNAMES": unset,
	},
}

// b64urlDecode 的用例：手写的边角 + 固定种子生成的随机串。金样里记的错误类是 Error 或 ValueError，这里统一是
// *py.ValueError，只比文案。

// b64urlDecode 的用例：手写的边角 + 固定种子生成的随机串。金样里记的错误类是 Error 或 ValueError，这里统一是
// *py.ValueError，只比文案。
func TestGoldenAuthB64(t *testing.T) {
	rows := gList(t, gLoad(t, "python_auth_golden.json"), "b64")
	for i, row := range rows {
		r := gOD(t, row, "b64 的元素")
		what := "b64[" + strconv.Itoa(i) + "]"
		out, err := b64urlDecode(gStr(r, "in"))
		if want, ok := gVal(r, "error").(string); ok {
			class, message, _ := strings.Cut(want, ": ")
			if class != "Error" && class != "ValueError" {
				t.Fatalf("%s：金样记的错误类是 %s", what, class)
			}
			var ve *py.ValueError
			if !errors.As(err, &ve) {
				t.Errorf("%s：得到 %v，应该报错", what, err)
			} else if ve.Msg != message {
				t.Errorf("%s：得到 %q，金样是 %q", what, ve.Msg, want)
			}
			continue
		}
		if err != nil || hex.EncodeToString(out) != gStr(r, "out") {
			t.Errorf("%s：得到 %x（%v），金样是 %s", what, out, err, gStr(r, "out"))
		}
	}
}

// goldenNow：这一次调用用的时钟——金样里 now 为 null 的行取真实时钟（结果与之无关），其余按带类型的值。

// goldenNow：这一次调用用的时钟——金样里 now 为 null 的行取真实时钟（结果与之无关），其余按带类型的值。
func goldenNow(t *testing.T, r *py.OD) float64 {
	t.Helper()
	if tag := gOptOD(r, "now"); tag != nil {
		now, ok := goldenFromTag(t, tag).(float64)
		if !ok {
			t.Fatalf("now 不是浮点：%#v", tag)
		}
		return now
	}
	return float64(time.Now().UnixNano()) / 1e9
}

// goldenAssertOutcome：一次调用的结果与金样相同。

// goldenAssertOutcome：一次调用的结果与金样相同。
func goldenAssertOutcome(t *testing.T, ok *py.OD, err error, result *py.OD, what string) {
	t.Helper()
	switch {
	case gOptOD(result, "ok") != nil:
		if err != nil {
			t.Errorf("%s：得到 %v，金样是正常返回", what, err)
			return
		}
		goldenSameJSON(t, ok, gVal(result, "ok"), what)
	case gOptOD(result, "error") != nil:
		goldenAssertError(t, err, gOptOD(result, "error"), what)
	default:
		raised := gOptOD(result, "raised")
		if raised == nil {
			t.Fatalf("%s：金样里的结果既不是 ok / error 也不是 raised", what)
		}
		goldenAssertRaised(t, err, raised, what)
	}
}

// decode_portal_token：头的各种写法、签名段的 base64 边角、载荷里 exp / sub / username 的各种取值、深嵌套、now 的取值。

// decode_portal_token：头的各种写法、签名段的 base64 边角、载荷里 exp / sub / username 的各种取值、深嵌套、now 的取值。
func TestGoldenAuthDecode(t *testing.T) {
	rows := gList(t, gLoad(t, "python_auth_golden.json"), "decode")
	for _, row := range rows {
		r := gOD(t, row, "decode 的元素")
		what := "decode[" + gStr(r, "case") + "]"
		secret := testSecret
		if gStr(r, "secret") == "other" {
			secret = otherSecret
		}
		payload, err := DecodePortalToken(gStr(r, "token"), secret, goldenNow(t, r))
		goldenAssertOutcome(t, goldenTag(t, payload), err, gOD(t, gVal(r, "result"), "result"), what)
	}
}

func TestGoldenAuthBearer(t *testing.T) {
	rows := gList(t, gLoad(t, "python_auth_golden.json"), "bearer")
	for _, row := range rows {
		r := gOD(t, row, "bearer 的元素")
		what := "bearer[" + gStr(r, "case") + "/" + gStr(r, "what") + "]"
		result := gOD(t, gVal(r, "result"), "result")
		token, err := BearerToken(goldenHeader(r), gStr(r, "what"))
		if ok, has := gVal(result, "ok").(string); has {
			if err != nil || token != ok {
				t.Errorf("%s：得到 %q（%v），金样是 %q", what, token, err, ok)
			}
			continue
		}
		goldenAssertOutcome(t, nil, err, result, what)
	}
}

// goldenHeader：金样里的 Authorization 头（null 表示没带）。

// goldenHeader：金样里的 Authorization 头（null 表示没带）。
func goldenHeader(r *py.OD) *string {
	if s, ok := gVal(r, "authorization").(string); ok {
		return &s
	}
	return nil
}

// user_from_token：载荷里的 sub / username / role 不是字符串时按 str() 写；role 缺了是 "user"；没配门户密钥时是
// auth_not_configured。

// user_from_token：载荷里的 sub / username / role 不是字符串时按 str() 写；role 缺了是 "user"；没配门户密钥时是
// auth_not_configured。
func TestGoldenAuthUser(t *testing.T) {
	rows := gList(t, gLoad(t, "python_auth_golden.json"), "user")
	for _, row := range rows {
		r := gOD(t, row, "user 的元素")
		what := "user[" + gStr(r, "variant") + "/" + gStr(r, "case") + "]"
		result := gOD(t, gVal(r, "result"), "result")
		// 真实时钟：过期用例的 exp 早就过去了
		user, err := (&Auth{Settings: testSettings(t, goldenSettings[gStr(r, "variant")])}).UserFromToken(gStr(r, "token"))
		if ok := gOptOD(result, "ok"); ok != nil {
			if err != nil {
				t.Errorf("%s：得到 %v，金样是正常返回", what, err)
				continue
			}
			goldenSameJSON(t, py.NewOD("user_id", goldenTag(t, user.UserID), "username", goldenTag(t, user.Username),
				"role", goldenTag(t, user.Role)), ok, what)
			continue
		}
		goldenAssertOutcome(t, nil, err, result, what)
	}
}

// 三种配置下的管理员名单 / 审批人名单 / 服务令牌名。

// 三种配置下的管理员名单 / 审批人名单 / 服务令牌名。
func TestGoldenAuthNames(t *testing.T) {
	rows := gList(t, gLoad(t, "python_auth_golden.json"), "names")
	for _, row := range rows {
		r := gOD(t, row, "names 的元素")
		variant := gStr(r, "variant")
		s := testSettings(t, goldenSettings[variant])
		goldenAssertNames(t, setKeys(s.AdminSet()), gList(t, r, "admin_set"), "names["+variant+"].admin_set")
		goldenAssertNames(t, setKeys(s.ApproverSet()), gList(t, r, "approver_set"), "names["+variant+"].approver_set")
		tokens, err := s.ServiceTokenMap()
		if err != nil {
			t.Fatalf("names[%s]：服务令牌配置读不出来: %v", variant, err)
		}
		goldenAssertNames(t, setKeys(tokens), gList(t, r, "service_tokens"), "names["+variant+"].service_tokens")
	}
}

func setKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// service_from_token：整串相等才算。

// service_from_token：整串相等才算。
func TestGoldenAuthService(t *testing.T) {
	rows := gList(t, gLoad(t, "python_auth_golden.json"), "service")
	for _, row := range rows {
		r := gOD(t, row, "service 的元素")
		what := "service[" + gStr(r, "variant") + "/" + gStr(r, "case") + "]"
		service := (&Auth{Settings: testSettings(t, goldenSettings[gStr(r, "variant")])}).ServiceFromToken(gStr(r, "token"))
		want, has := gVal(r, "result").(string)
		switch {
		case !has && service != nil:
			t.Errorf("%s：得到 %q，金样是认不出", what, service.Name)
		case has && (service == nil || service.Name != want):
			t.Errorf("%s：得到 %v，金样是 %q", what, service, want)
		}
	}
}

func TestGoldenAuthActor(t *testing.T) {
	rows := gList(t, gLoad(t, "python_auth_golden.json"), "actor")
	for _, row := range rows {
		r := gOD(t, row, "actor 的元素")
		var got string
		switch principal := gStr(r, "principal"); principal {
		case "user":
			got = (&User{UserID: "1", Username: "alice", Role: "user"}).ActorName()
		case "service":
			got = (&Service{Name: "gateway"}).ActorName()
		default:
			t.Fatalf("actor：金样里没有这种身份 %s", principal)
		}
		if got != gStr(r, "result") {
			t.Errorf("actor[%s]：得到 %q，金样是 %q", gStr(r, "principal"), got, gStr(r, "result"))
		}
	}
}

// 六个 require_*：四个收 Authorization 头的在 default / svc / nosecret 三种配置下各验一批头；require_admin /
// require_approver 收验过的用户，在 default / names 两种名单下各验一批用户名。

// 六个 require_*：四个收 Authorization 头的在 default / svc / nosecret 三种配置下各验一批头；require_admin /
// require_approver 收验过的用户，在 default / names 两种名单下各验一批用户名。
func TestGoldenAuthRequire(t *testing.T) {
	rows := gList(t, gLoad(t, "python_auth_golden.json"), "require")
	for _, row := range rows {
		r := gOD(t, row, "require 的元素")
		fn, variant := gStr(r, "fn"), gStr(r, "variant")
		result := gOD(t, gVal(r, "result"), "result")
		a := &Auth{Settings: testSettings(t, goldenSettings[variant])}
		var got Principal
		var err error
		if fields, ok := gVal(r, "user").([]any); ok {
			what := fn + "[" + variant + "/" + fields[1].(string) + "]"
			user := &User{UserID: fields[0].(string), Username: fields[1].(string), Role: fields[2].(string)}
			switch fn {
			case "require_admin":
				got, err = a.RequireAdmin(user)
			case "require_approver":
				got, err = a.RequireApprover(user)
			default:
				t.Fatalf("%s：收用户的函数里没有 %s", what, fn)
			}
			goldenAssertPrincipal(t, got, err, result, what)
			continue
		}
		what := fn + "[" + variant + "/" + gStr(r, "case") + "]"
		header := goldenHeader(r)
		switch fn {
		case "require_user":
			got, err = a.RequireUser(header)
		case "require_service":
			got, err = a.RequireService(header)
		case "require_admin_or_service":
			got, err = a.RequireAdminOrService(header)
		case "require_user_or_service":
			got, err = a.RequireUserOrService(header)
		default:
			t.Fatalf("%s：没有这个函数", what)
		}
		goldenAssertPrincipal(t, got, err, result, what)
	}
}

func goldenAssertPrincipal(t *testing.T, got Principal, err error, result *py.OD, what string) {
	t.Helper()
	if ok := gOptOD(result, "ok"); ok != nil {
		if err != nil {
			t.Errorf("%s：得到 %v，金样是正常返回", what, err)
			return
		}
		switch kind := gStr(ok, "kind"); kind {
		case "user":
			user, isUser := got.(*User)
			if !isUser {
				t.Errorf("%s：得到 %T，金样是用户", what, got)
				return
			}
			goldenSameJSON(t, py.NewOD("user_id", goldenTag(t, user.UserID), "username", goldenTag(t, user.Username),
				"role", goldenTag(t, user.Role)),
				py.NewOD("user_id", gVal(ok, "user_id"), "username", gVal(ok, "username"), "role", gVal(ok, "role")), what)
		case "service":
			service, isService := got.(*Service)
			if !isService {
				t.Errorf("%s：得到 %T，金样是服务身份", what, got)
				return
			}
			goldenSameJSON(t, goldenTag(t, service.Name), gVal(ok, "name"), what)
		default:
			t.Fatalf("%s：金样里的身份种类 %s", what, kind)
		}
		return
	}
	goldenAssertOutcome(t, nil, err, result, what)
}

// stranger：既不是门户用户也不是服务令牌的调用方。

// stranger：既不是门户用户也不是服务令牌的调用方。
type stranger struct{ name string }

func (s stranger) ActorName() string { return s.name }

// ViewerOf：管理员与服务令牌看全部（nil）；普通用户只看自己申请接入的仓库（用户名原文，不转大小写）。名单按配置、
// 比较不分大小写。既不是用户也不是服务令牌的对象：AttributeError（没人接，500）。

// ViewerOf：管理员与服务令牌看全部（nil）；普通用户只看自己申请接入的仓库（用户名原文，不转大小写）。名单按配置、
// 比较不分大小写。既不是用户也不是服务令牌的对象：AttributeError（没人接，500）。
func TestGoldenAuthViewer(t *testing.T) {
	rows := gList(t, gLoad(t, "python_auth_golden.json"), "viewer")
	for _, row := range rows {
		r := gOD(t, row, "viewer 的元素")
		if fields, ok := gVal(r, "user").([]any); ok {
			variant := gStr(r, "variant")
			what := "viewer[" + variant + "/" + fields[1].(string) + "]"
			a := &Auth{Settings: testSettings(t, goldenSettings[variant])}
			user := &User{UserID: fields[0].(string), Username: fields[1].(string), Role: fields[2].(string)}
			var viewer any
			if p := a.ViewerOf(user); p != nil {
				viewer = *p
			}
			goldenSameJSON(t, goldenTag(t, viewer), gVal(r, "result"), what)
			continue
		}
		if name, ok := gVal(r, "service").(string); ok {
			a := &Auth{Settings: testSettings(t, nil)}
			if viewer := a.ViewerOf(&Service{Name: name}); viewer != nil {
				t.Errorf("viewer[service %q]：得到 %q，金样是看全部", name, *viewer)
			}
			continue
		}
		what := "viewer[other/" + gStr(r, "other") + "]"
		want := gOD(t, gVal(r, "result"), "result")
		if gStr(gOptOD(want, "raised"), "class") != "AttributeError" {
			t.Fatalf("%s：金样里的结果不是 AttributeError：%v", what, want.Keys)
		}
		func() {
			defer func() {
				v := recover()
				ie, isInternal := v.(*py.InternalError)
				if !isInternal || ie.Kind != "AttributeError" {
					t.Errorf("%s：应当以 AttributeError 中断，得到 %v", what, v)
				}
			}()
			_ = (&Auth{Settings: testSettings(t, nil)}).ViewerOf(stranger{name: "x"})
			t.Errorf("%s：没有中断", what)
		}()
	}
}

// ─────────────────────────────────────────────────────────────
// ingress：手动触发入口的两项配置
// ─────────────────────────────────────────────────────────────

// goldenIngressTables：录制时 _ingress_config_rows 里的四种令牌表（夹具令牌，同 goldenSettings 的 svc 那一种）。
