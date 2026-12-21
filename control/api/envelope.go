package api

// 统一响应信封。
//
// 成功：{"ok": true,  "data": ..., "error": null}
// 失败：{"ok": false, "data": null, "error": {"code": "...", "message": "...", "fencing_token": 0}}
//
// HTTP 状态码由错误类型决定（ControlError.http_status；租约类错误与校验错误的映射见 ErrorEnvelope）。
// 路由只管返回数据或返回业务错误——信封在这里统一产生，避免每个端点各写一套。
//
// 成功与失败两条路写 JSON 的方式不同：失败信封走 WriteJSON（json.dumps 的写法），成功信封走 WriteOK（pydantic 的
// JSON 模式，见 pydjson）——浮点的写法相同，但时间、NaN / Inf 的处置不同。写不出来的值（含孤立代理字符的字符串）
// 两边都是 500。

import (
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydjson"
)

// OK：成功信封。
func OK(data any) *py.OD { return py.NewOD("ok", true, "data", data, "error", nil) }

// Fail：失败信封。
func Fail(code, message string, fencingToken int64) *py.OD {
	return py.NewOD("ok", false, "data", nil,
		"error", py.NewOD("code", code, "message", message, "fencing_token", fencingToken))
}

// FailExtras：失败信封，error 对象里另带结构化的附加信息（协议 1.1 的业务错误，见 domain.Error.Extras）。
// 附加信息放在 fencing_token 之后，按给出的先后。
func FailExtras(code, message string, fencingToken int64, extras *py.OD) *py.OD {
	err := py.NewOD("code", code, "message", message, "fencing_token", fencingToken)
	for _, key := range extras.Keys {
		err.Set(key, extras.Vals[key])
	}
	return py.NewOD("ok", false, "data", nil, "error", err)
}

// Response：一个算好的 JSON 应答——状态码与要写出去的值。
type Response struct {
	Status int
	Body   any
}

// ErrorResponse：失败信封的应答。
func ErrorResponse(status int, code, message string, fencingToken int64) Response {
	return Response{Status: status, Body: Fail(code, message, fencingToken)}
}

// ValidationError：请求没过校验（RequestValidationError）——路径参数、查询参数、请求体没过校验。Errors 是
// 问题清单（每条至少有 type / loc / msg）；回给调用方的 422 只取第一条的 loc 与 msg。
type ValidationError struct {
	Errors []map[string]any
}

func (e *ValidationError) Error() string {
	msg, err := ValidationMessage(e.Errors)
	if err != nil {
		return "RequestValidationError: " + err.Error()
	}
	return "RequestValidationError: " + msg
}

// ValidationMessage：422 信封里的文案——第一条问题的 loc 里去掉所有等于 "body" 的
// 元素，各段按 str() 写出来用 . 连起来，接一个冒号和 msg，最后把首尾的冒号与空格去掉。没有问题清单、或第一条
// 没有 msg 时文案是「请求参数无效」。
//
// loc 有值但不可迭代时是 TypeError（没人接，回 500），用返回的 error 表示。
func ValidationMessage(issues []map[string]any) (string, error) {
	if len(issues) == 0 {
		return "请求参数无效", nil
	}
	first := issues[0]
	loc, err := issueLoc(first)
	if err != nil {
		return "", err
	}
	var parts []string
	for _, p := range loc {
		if s, ok := p.(string); ok && s == "body" {
			continue
		}
		parts = append(parts, pyStr(p))
	}
	msg := "请求参数无效"
	if v, ok := first["msg"]; ok {
		msg = pyStr(v)
	}
	return strings.Trim(strings.Join(parts, ".")+": "+msg, ": "), nil
}

// issueLoc：first.get("loc", ())——键不在时是空元组；在的话得是可迭代的（列表、字典、字符串都行）。
func issueLoc(first map[string]any) ([]any, error) {
	raw, ok := first["loc"]
	if !ok {
		return nil, nil
	}
	switch x := raw.(type) {
	case []any:
		return x, nil
	case *py.OD:
		items := make([]any, 0, len(x.Keys))
		for _, k := range x.Keys {
			items = append(items, k)
		}
		return items, nil
	case string:
		var items []any
		for _, r := range py.Runes(x) {
			items = append(items, string(r))
		}
		return items, nil
	}
	return nil, &py.InternalError{Kind: "TypeError", Msg: "'" + py.TypeName(raw) + "' object is not iterable"}
}

// ErrorEnvelope：错误 → 信封应答。
//
//   - 租约类错误（LeaseError / FencingConflict / WorkerAtCapacity）：按各自那类的状态码回（409 / 409 / 429），
//     fencing_token 固定为 0，不看 details；
//   - 校验错误：422 validation_error，文案见 ValidationMessage；
//   - 其余 ControlError：状态码与 code 取自错误本身，fencing_token 取 details 里的那一项（没有或是假值就是 0，再转成整数）。
//
// err 不是业务错误时原样返回，调用方按 500 处理；details 里的 fencing_token 换不成整数时（ValueError / TypeError，
// 同样回 500）也是。
func ErrorEnvelope(err error) (Response, error) {
	var ve *ValidationError
	if errors.As(err, &ve) {
		msg, merr := ValidationMessage(ve.Errors)
		if merr != nil {
			return Response{}, merr
		}
		return ErrorResponse(http.StatusUnprocessableEntity, domain.CodeValidation, msg, 0), nil
	}
	e, ok := domain.AsError(err)
	if !ok {
		return Response{}, err
	}
	if lease.IsLeaseError(err) {
		status := http.StatusConflict
		if e.Code == lease.CodeWorkerAtCapacity {
			status = http.StatusTooManyRequests
		}
		return ErrorResponse(status, e.Code, e.Message, 0), nil
	}
	fencing, ferr := fencingTokenOf(e)
	if ferr != nil {
		return Response{}, ferr
	}
	if e.Extras != nil {
		return Response{Status: e.Status, Body: FailExtras(e.Code, e.Message, fencing, e.Extras)}, nil
	}
	return ErrorResponse(e.Status, e.Code, e.Message, fencing), nil
}

// fencingTokenOf：details 里的 fencing_token，没有或是假值（None / 0 / False / 空串）就是 0。
func fencingTokenOf(e *domain.Error) (int64, error) {
	v, ok := e.Details["fencing_token"]
	if !ok || !truthy(v) {
		return 0, nil
	}
	return py.Int(v)
}

// WriteJSON：按 json.dumps(ensure_ascii=False, allow_nan=False, separators=(",", ":")) 的写法写 JSON，再
// encode("utf-8")。两步都可能失败（NaN / Inf 是 ValueError，孤立代理字符是 UnicodeEncodeError），这里 panic 出去交给顶层。
func WriteJSON(w http.ResponseWriter, status int, v any) {
	text, err := py.Dumps(v)
	if err != nil {
		panic(err)
	}
	if err := py.EncodeUTF8(text); err != nil {
		panic(err)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, text)
}

// WriteResponse：写出一个信封应答。
func WriteResponse(w http.ResponseWriter, r Response) { WriteJSON(w, r.Status, r.Body) }

// WriteOK：200 + 成功信封——pydantic 的 JSON 模式在写（见 pydjson）。写不了时 panic 出去，由顶层的恢复处理器调
// WriteInternal 收尾。
func WriteOK(w http.ResponseWriter, data any) {
	body, err := pydjson.Marshal(OK(data))
	if err != nil {
		panic(err)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// WriteInternal：没预料到的异常与写不出来的应答——500（纯文本，不带信封）。
func WriteInternal(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = io.WriteString(w, "Internal Server Error")
}

// 没配上路由 / 方法不允许时的缺省文案（HTTPException 的处理器）。
const (
	DetailNotFound         = "Not Found"
	DetailMethodNotAllowed = "Method Not Allowed"
)

// WriteHTTPException：HTTPException 的处理器——{"detail": …} 的 JSON 应答，不走信封；405 带上 Allow 头
// （按这条路由配了哪些方法给）。
func WriteHTTPException(w http.ResponseWriter, status int, detail string, headers map[string]string) {
	for k, v := range headers {
		w.Header().Set(k, v)
	}
	WriteJSON(w, status, py.NewOD("detail", detail))
}
