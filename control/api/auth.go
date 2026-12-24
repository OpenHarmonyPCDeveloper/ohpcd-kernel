// Package api 是控制面的 HTTP 接口层：调用方身份（auth）、
// 统一响应信封（envelope）、请求体校验（schemas）、/v1 下的各条路由（v1）。
//
// 这一层不碰业务：路由只做三件事——验身份、校验入参、把结果装进信封。
package api

// 调用方身份：门户用户（门户签发的 JWT，HS256）、服务进程（服务令牌）。
//
// 控制面只**验证**、不签发用户令牌——登录态的门面在门户（旧网关）。这里没有「调试放行」：验签失败就是 401，
// 名单外的用户就是 403，与环境无关。权限不由 JWT 的 role 决定，而由配置名单决定（admin_usernames /
// approver_usernames）。服务令牌是 CI 接入层这类**服务进程**的凭证：每个调用方一枚，按名记审计（service:<名>）。
//
// 头或载荷不是 JSON 对象、而验签又过了的令牌：对非字典取字段会抛 AttributeError（用 py.InternalError 表示），
// 没人接，由 HTTP 层回 500。

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 带专属错误码的三个 401。
const (
	CodeAuthInvalidToken  = "auth_invalid_token" // scan-allow：这是应答里错误码的名字，不是取值
	CodeAuthTokenExpired  = "auth_token_expired"
	CodeAuthNotConfigured = "auth_not_configured"
)

// User：门户用户。
type User struct {
	UserID   string
	Username string
	Role     string
}

// Service：服务进程身份（CI 接入层等）：持配置里的服务令牌，按名记审计。
type Service struct {
	Name string
}

// Actor：审计用的名字。
func (s *Service) Actor() string { return "service:" + s.Name }

// Principal：调用方身份——*User 或 *Service。
type Principal interface {
	ActorName() string
}

// ActorName：审计 / created_by 用的名字——人是用户名，服务是 service:<名>。
func (u *User) ActorName() string    { return u.Username }
func (s *Service) ActorName() string { return s.Actor() }

// ViewerOf：可见范围：管理员与服务令牌看全部（nil），普通用户只看自己是成员的仓库（成员表里有他，或他就是申请人），返回用户名。
//
// 仓库接入、run、任务的读接口共用这一条约定：拿到用户名的服务层按 repositories.requested_by 过滤
// （比较不分大小写），别人的按「不存在」回答（404），不透露它确实存在。管理员名单不分大小写、由配置决定，
// 不看 JWT 里的 role。用到它的路由身份依赖是 require_user / require_user_or_service，principal 只会是
// 门户用户或服务令牌。
func (a *Auth) ViewerOf(principal Principal) *string {
	if _, ok := principal.(*Service); ok {
		return nil
	}
	user, ok := principal.(*User)
	if !ok {
		panic(&py.InternalError{Kind: "AttributeError", Msg: "'" + py.TypeName(principal) + "' object has no attribute 'is_admin'"})
	}
	if a.IsAdmin(user) {
		return nil
	}
	return &user.Username
}

// Auth：验身份要用的配置与时钟。Now 为 nil 时取当前时间（Unix 秒）。
type Auth struct {
	Settings *control.Settings
	Now      func() float64
}

func (a *Auth) nowOrClock() float64 {
	if a.Now != nil {
		return a.Now()
	}
	return float64(time.Now().UnixNano()) / 1e9
}

// IsAdmin / IsApprover：在不在配置名单里（名单与用户名都不分大小写）。
func (a *Auth) IsAdmin(u *User) bool    { return a.Settings.AdminSet()[py.Lower(u.Username)] }
func (a *Auth) IsApprover(u *User) bool { return a.Settings.ApproverSet()[py.Lower(u.Username)] }

// DecodePortalToken：验签 + 过期检查 + 字段完备性，返回载荷。任一失败返回 401（code 区分过期与无效）。
// now 是 Unix 秒。
func DecodePortalToken(token, secret string, now float64) (*py.OD, error) {
	if strings.Count(token, ".") != 2 {
		return nil, domain.UnauthorizedCode(CodeAuthInvalidToken, "token 格式无效")
	}
	parts := strings.SplitN(token, ".", 3)
	header, err := decodeJSONPart(parts[0])
	if err != nil {
		return nil, tokenParseError(err)
	}
	payload, err := decodeJSONPart(parts[1])
	if err != nil {
		return nil, tokenParseError(err)
	}
	signature, err := b64urlDecode(parts[2])
	if err != nil {
		return nil, tokenParseError(err)
	}
	head, ok := header.(*py.OD)
	if !ok {
		return nil, attributeError(header)
	}
	if alg, _ := head.Get("alg"); alg != "HS256" {
		// 只接受 HS256：alg=none / RS256 之类的降级在这里被拒
		return nil, domain.UnauthorizedCode(CodeAuthInvalidToken, "不支持的签名算法")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(mac.Sum(nil), signature) {
		return nil, domain.UnauthorizedCode(CodeAuthInvalidToken, "token 签名无效")
	}
	body, ok := payload.(*py.OD)
	if !ok {
		return nil, attributeError(payload)
	}
	if exp, _ := body.Get("exp"); !isJSONNumber(exp) || expLess(exp, now) {
		return nil, domain.UnauthorizedCode(CodeAuthTokenExpired, "token 已过期")
	}
	if !hasField(body, "sub") || !hasField(body, "username") {
		return nil, domain.UnauthorizedCode(CodeAuthInvalidToken, "token 载荷缺少 sub / username")
	}
	return body, nil
}

// hasField：payload.get(name) 为真——缺了、None、空串、0 都算没有。
func hasField(payload *py.OD, name string) bool {
	v, _ := payload.Get(name)
	return truthy(v)
}

// truthy：Python 的真值判定。py.Truthy 不认 *py.OD（空对象在 Python 里是假）。
func truthy(v any) bool {
	if od, ok := v.(*py.OD); ok {
		return od != nil && len(od.Keys) > 0
	}
	return py.Truthy(v)
}

// decodeJSONPart：json.loads(_b64url_decode(part))。解不开的 base64、不是 UTF-8、JSON 语法错都是 Python 的
// ValueError 一族（返回 *py.ValueError），调用方把它换成「token 无法解析」；别的异常（嵌套过深的 RecursionError）
// 原样往上传。
func decodeJSONPart(part string) (any, error) {
	raw, err := b64urlDecode(part)
	if err != nil {
		return nil, err
	}
	v, err := py.DecodeJSONOrdered(raw)
	if err == nil {
		return v, nil
	}
	var je *py.JSONError
	switch {
	case errors.As(err, &je), errors.Is(err, py.ErrNotUTF8): // JSONDecodeError 与 UnicodeDecodeError 都是 ValueError 的子类
		return nil, &py.ValueError{Msg: err.Error()}
	case errors.Is(err, py.ErrJSONTooDeep):
		return nil, py.RecursionError(err)
	}
	return nil, err
}

func tokenParseError(err error) error {
	var ve *py.ValueError
	if errors.As(err, &ve) {
		return domain.UnauthorizedCode(CodeAuthInvalidToken, "token 无法解析")
	}
	return err
}

func attributeError(v any) error {
	return &py.InternalError{Kind: "AttributeError", Msg: "'" + jsonTypeName(v) + "' object has no attribute 'get'"}
}

// jsonTypeName：JSON 值在 Python 里的类型名。
func jsonTypeName(v any) string {
	if _, ok := v.(*py.OD); ok {
		return "dict"
	}
	return py.TypeName(v)
}

// UserFromToken：门户 JWT → 用户。没配置门户密钥时是 401（auth_not_configured）。
func (a *Auth) UserFromToken(token string) (*User, error) {
	if a.Settings.PortalJWTSecret == nil || *a.Settings.PortalJWTSecret == "" {
		return nil, domain.UnauthorizedCode(CodeAuthNotConfigured, "控制面未配置门户 JWT 密钥")
	}
	payload, err := DecodePortalToken(token, *a.Settings.PortalJWTSecret, a.nowOrClock())
	if err != nil {
		return nil, err
	}
	sub, _ := payload.Get("sub")
	name, _ := payload.Get("username")
	role, hasRole := payload.Get("role")
	if !hasRole {
		role = "user"
	}
	return &User{UserID: pyStr(sub), Username: pyStr(name), Role: pyStr(role)}, nil
}

// BearerToken：从 Authorization 头取 Bearer token。缺失或格式不对 → 401。各类令牌共用；
// what 用在报错文案里（缺省「token」）。
func BearerToken(authorization *string, what string) (string, error) {
	if authorization == nil || *authorization == "" || !strings.HasPrefix(py.Lower(*authorization), "bearer ") {
		return "", domain.Unauthorized("缺少 Bearer " + what)
	}
	return py.Strip((*authorization)[7:]), nil
}

// ServiceFromToken：Bearer 是不是配置里的某枚服务令牌；不是（或没配置任何服务令牌）→ nil。逐个常量时间比较。
// 配置经过校验时每枚令牌只归一个名字，命中哪一个与遍历顺序无关。
func (a *Auth) ServiceFromToken(token string) *Service {
	tokens, err := a.Settings.ServiceTokenMap()
	if err != nil {
		return nil
	}
	given := []byte(token)
	for name, expected := range tokens {
		if hmac.Equal(given, []byte(expected)) {
			return &Service{Name: name}
		}
	}
	return nil
}

// 下面六个是各条路由的身份要求。require_admin / require_approver 收的是已经验过的用户。

func (a *Auth) RequireUser(authorization *string) (*User, error) {
	token, err := BearerToken(authorization, "token")
	if err != nil {
		return nil, err
	}
	return a.UserFromToken(token)
}

// RequireAdmin：管理员名单内的用户（提交 / 取消任务、打锚、审计写）。
func (a *Auth) RequireAdmin(user *User) (*User, error) {
	if !a.IsAdmin(user) {
		return nil, domain.Forbidden(user.Username + " 不在控制面管理员名单内")
	}
	return user, nil
}

// RequireApprover：审批人名单内的用户（批准 / 拒绝 waiting_human 的动作）。
func (a *Auth) RequireApprover(user *User) (*User, error) {
	if !a.IsApprover(user) {
		return nil, domain.Forbidden(user.Username + " 不在控制面审批人名单内")
	}
	return user, nil
}

// RequireService：服务令牌。没带 / 不在配置里 → 401。
func (a *Auth) RequireService(authorization *string) (*Service, error) {
	token, err := BearerToken(authorization, "服务令牌")
	if err != nil {
		return nil, err
	}
	service := a.ServiceFromToken(token)
	if service == nil {
		return nil, domain.UnauthorizedCode(CodeAuthInvalidToken, "服务令牌无效")
	}
	return service, nil
}

// RequireAdminOrService：管理员（门户 JWT）或服务令牌——提交 / 取消任务、登记仓库。
// 先按服务令牌查（整串相等），查不到再当门户 JWT 验——两类身份互不干扰：拿错种类的令牌来，得到的仍是 401 / 403，
// 不会落到另一条路径上被放行。
func (a *Auth) RequireAdminOrService(authorization *string) (Principal, error) {
	token, err := BearerToken(authorization, "token")
	if err != nil {
		return nil, err
	}
	if service := a.ServiceFromToken(token); service != nil {
		return service, nil
	}
	user, err := a.UserFromToken(token)
	if err != nil {
		return nil, err
	}
	return a.RequireAdmin(user)
}

// RequireUserOrService：任何有效登录用户，或服务令牌（接入层回写要轮询任务状态）。
func (a *Auth) RequireUserOrService(authorization *string) (Principal, error) {
	token, err := BearerToken(authorization, "token")
	if err != nil {
		return nil, err
	}
	if service := a.ServiceFromToken(token); service != nil {
		return service, nil
	}
	return a.UserFromToken(token)
}

// isJSONNumber：isinstance(exp, (int, float))——JSON 里的数字都是；bool 在 Python 里也是 int 的子类。
func isJSONNumber(v any) bool {
	switch v.(type) {
	case bool, float64, json.Number:
		return true
	}
	return false
}

// expLess：exp < now。Python 拿整数与浮点比较是精确比较（不先把整数转成浮点），所以整数这一边走任意精度；
// 任一方是 NaN 时比较不成立——exp 是 NaN 的令牌算「没过期」。
func expLess(exp any, now float64) bool {
	var n *big.Int
	switch x := exp.(type) {
	case bool:
		n = new(big.Int)
		if x {
			n.SetInt64(1)
		}
	case float64:
		return x < now
	case json.Number:
		if py.IsFloatLiteral(x.String()) {
			return py.ParseFloat(x.String()) < now
		}
		n, _ = new(big.Int).SetString(x.String(), 10)
	}
	switch {
	case math.IsNaN(now):
		return false
	case math.IsInf(now, 1):
		return true
	case math.IsInf(now, -1):
		return false
	}
	return new(big.Rat).SetInt(n).Cmp(new(big.Rat).SetFloat64(now)) < 0
}

// pyStr：Python 的 str(v)——载荷里的 sub / username / role 取出来时都过一遍。数字、布尔、None 照 Python 的写法，
// 列表与字典是 repr 的写法（字典按原键序）。
func pyStr(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case bool:
		if x {
			return "True"
		}
		return "False"
	case string:
		return x
	case json.Number:
		return py.NumberStr(x.String())
	case float64:
		return py.FloatRepr(x)
	case []any:
		parts := make([]string, len(x))
		for i, item := range x {
			parts[i] = pyReprItem(item)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case *py.OD:
		parts := make([]string, 0, len(x.Keys))
		for _, k := range x.Keys {
			parts = append(parts, py.ReprStr(k)+": "+pyReprItem(x.Vals[k]))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	return fmt.Sprint(v)
}

func pyReprItem(v any) string {
	if s, ok := v.(string); ok {
		return py.ReprStr(s)
	}
	return pyStr(v)
}
