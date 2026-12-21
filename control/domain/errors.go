// Package domain 是控制面的纯领域逻辑：业务错误、
// 任务状态机、重试退避、隔离级别、Merkle 树、审计哈希原语。这里没有任何 IO。
package domain

import "github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"

// Error 是带稳定错误码与 HTTP 状态的业务错误。
// API 层统一把它转成响应信封：
//
//	{"ok": false, "data": null, "error": {"code": ..., "message": ..., "fencing_token": 0}}
//
// 服务模块只返回这里的错误，不直接拼 HTTP 响应——这样服务层可以被 API 之外的入口（循环、脚本）复用。
type Error struct {
	Status  int            // http_status
	Code    string         // code
	Message string         // str(exc)：message 或 code
	Details map[string]any // details（只挑必要的键；信封只读 fencing_token）

	// DetailsOD：details 的保序表示，nil 表示没有（输出时按 Details 的键名排序）。details 是按插入序的字典，
	// 信封原样输出——多个键时，先后的差别会被逐字节比对看见。WithDetailsOD 设置它。
	DetailsOD *py.OD

	// Extras：协议 1.1 的字段（任务树）：业务错误可以把结构化的附加信息放进失败信封的 error 对象里
	// （线格式第 1 节：结构化的附加信息放在 error 对象里，先例是 fencing_token）。nil = 没有。不带 Extras 的错误，
	// 信封里只有 code / message / fencing_token。
	Extras *py.OD

	// AuthzDenied：一次仓库鉴权被拒的事实（ADR-008 D8；不进信封）。已登录的用户因为「不是这个仓库的
	// 成员」（按对象不存在回答，404）或「是成员但角色不够」（403）被拒时，判定处（repos 包）把原因记在这里；
	// 接口层在这次请求的事务回滚之后另开事务写一条 authz_denied 审计（见 api 包的 authzAudit）。
	// nil = 这个错误与仓库鉴权无关（对象真的不存在、入参不合法、平台级的身份检查……）。
	AuthzDenied *AuthzDenial
}

// AuthzDenial：鉴权被拒的原因（给审计用）。
type AuthzDenial struct {
	Reason             string // AuthzDeniedHidden：不是成员；AuthzDeniedRole：是成员，角色不够
	RepoID             string // 涉及的仓库编号（规范写法；拿不到时是调用方给的原文）
	RequiredPermission string // 角色不够时需要的是哪项权限；其余情况是空串
}

// 鉴权被拒的两种原因。
const (
	AuthzDeniedHidden = "hidden"
	AuthzDeniedRole   = "role"
)

func (e *Error) Error() string { return e.Message }

// 缺省错误码 / 状态。
const (
	CodeControlError = "control_error"
	CodeNotFound     = "not_found"
	CodeAuthRequired = "auth_required"
	CodeForbidden    = "forbidden"
	CodeConflict     = "conflict"
	CodeValidation   = "validation_error"
)

// New 是基类 ControlError：code = control_error、400；message 为空时用 code 当文案。
func New(message string) *Error {
	if message == "" {
		message = CodeControlError
	}
	return newErr(400, CodeControlError, message)
}

// newErr：所有构造函数都走这里。details 缺省是空字典而不是 nil——
// 错误信封里 details 永远是一个对象。
func newErr(status int, code, message string) *Error {
	return &Error{Status: status, Code: code, Message: message, Details: map[string]any{}}
}

// NewError：带自定义 code / 状态的业务错误（文案为空时用 code 当文案）。
// 基类写法（code 是 control_error、文案为空时当文案的是它而不是传进来的 code）是另一回事：用
// New("").WithCode(code).WithStatus(status)。
func NewError(status int, code, message string) *Error {
	if message == "" {
		message = code
	}
	return newErr(status, code, message)
}

// Plain：不是业务错误子类的异常（租约模块的 LeaseError 一族）。它们同样带着状态码与 code 供信封
// 使用，但文案不做任何替换（空串就是空串）。
func Plain(status int, code, message string) *Error {
	return newErr(status, code, message)
}

// subErr：五个带固定 code 的子类（NotFound、Unauthorized、Forbidden、Conflict、Validation）。文案为空时当文案的是
// **这个类**的 code（Unauthorized 传进来的 code 不参与，见 UnauthorizedCode）。
func subErr(status int, code, message string) *Error {
	if message == "" {
		message = code
	}
	return newErr(status, code, message)
}

func NotFound(message string) *Error {
	return subErr(404, CodeNotFound, message)
}

// Unauthorized：缺省 code = auth_required；带 code 的用 UnauthorizedCode。
func Unauthorized(message string) *Error {
	return subErr(401, CodeAuthRequired, message)
}

// UnauthorizedCode：带自定义 code 的 401。文案为空时当文案的是缺省的 code（auth_required），不是传进来的这个
// （同 subErr 的规矩）。
func UnauthorizedCode(code, message string) *Error {
	if message == "" {
		message = CodeAuthRequired
	}
	return newErr(401, code, message)
}

func Forbidden(message string) *Error {
	return subErr(403, CodeForbidden, message)
}

func Conflict(message string) *Error {
	return subErr(409, CodeConflict, message)
}

func Validation(message string) *Error {
	return subErr(422, CodeValidation, message)
}

// WithCode / WithStatus / WithDetails：改写 code / 状态 / details，返回自身便于链式写法。
func (e *Error) WithCode(code string) *Error  { e.Code = code; return e }
func (e *Error) WithStatus(status int) *Error { e.Status = status; return e }
func (e *Error) WithDetails(d map[string]any) *Error {
	if d != nil {
		e.Details = d
	}
	return e
}

// WithDetailsOD：同 WithDetails，键值交替着给，按给出的先后记序（Details 与 DetailsOD 指向同一张表）。
func (e *Error) WithDetailsOD(kv ...any) *Error {
	e.DetailsOD = py.NewOD(kv...)
	e.Details = e.DetailsOD.Vals
	return e
}

// WithExtrasOD：失败信封的 error 对象里要原样带出的附加信息，键值交替着给，按给出的先后记序（放在 fencing_token
// 之后）。只给带附加信息的错误用（见 Extras）。
func (e *Error) WithExtrasOD(kv ...any) *Error {
	e.Extras = py.NewOD(kv...)
	return e
}

// AsError 把 error 还原成 *Error；不是业务错误的返回 nil（调用方按 500 处理）。
func AsError(err error) (*Error, bool) {
	e, ok := err.(*Error)
	return e, ok
}
