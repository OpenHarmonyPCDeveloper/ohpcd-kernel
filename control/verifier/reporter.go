package verifier

// 独立进程形态下把验收结论交回控制面的内部接口。
//
// 验收器进程用 ohpcd_verifier 数据库角色连库：能写 verifications 与审计链，**没有** UPDATE tasks 的权限。
// 状态推进（completed / 退避重入队 / 死信）只能由控制面完成：它收到结论后，用结论里的 (worker_id, fencing_token)
// 调 lease 包的 Complete / FailVerification。fencing 校验落在控制面，和单进程形态完全一样——过期的结论
// （租约已被回收 / 重派）会被 409 拒掉。
//
// 契约（体 = 请求体模型 VerificationBody；路由 = 控制面 POST /internal/verifications）：
//
//	请求   POST {base_url}/internal/verifications
//	       Authorization: Bearer <internal_token>
//	       体   VerdictSubmission 的七个字段
//	响应   控制面统一信封：
//	      {"ok": true,  "data": ..., "error": null}
//	      {"ok": false, "data": null, "error": {"code", "message", "fencing_token"}}
//
// ok=false、响应不是信封、连不上——一律返回业务错误（*domain.Error）；绝不把「没送达」当成成功。
//
// 不变量：内部令牌只进请求头——不进日志、不进错误消息。

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	// VerificationsPath：控制面的内部接口（POST）。
	VerificationsPath = "/internal/verifications"
	// MessageLimit：控制面的拒绝理由进错误文案的上限。
	MessageLimit = 300
	// DefaultReportTimeout：每个请求各阶段（连接 / TLS / 等响应头 / 读响应体）的超时，对应 httpx.Timeout(10.0)。
	DefaultReportTimeout = 10 * time.Second
)

// 错误码（verifier_*）。
const (
	// CodeReportFailed：基类 ReporterError 的码——「结论没有被控制面采纳」。三个子类各有自己的码，
	// 没有哪个错误直接带它；留作这一家错误（verifier_report_*）的名字。
	CodeReportFailed = "verifier_report_failed"
	// CodeReportRejected：控制面明确拒绝（信封 ok=false）：错误码与状态码原样带出，如 fencing_conflict / 401。
	CodeReportRejected = "verifier_report_rejected"
	// CodeReportUnreachable：请求没发到（连接失败、超时）：控制面可能根本没收到。502。
	CodeReportUnreachable = "verifier_report_unreachable"
	// CodeReportMalformed：控制面回了东西，但不是统一信封——不能据此断定结论是否已生效。502。
	CodeReportMalformed = "verifier_report_malformed"
	// CodeTokenMissing：内部令牌没配置——验收器不该启动（422）。
	CodeTokenMissing = "verifier_token_missing"
)

// Reporter：`Report(ctx, submission)` 把一条结论 POST 给控制面，返回信封里的 data。
//
// transport 只为契约测试存在；不给就是真的 HTTP。每次 Report 用一条新连接、用完即关
// （验收器每轮只有个位数的结论，不值得维护连接池）。
type Reporter struct {
	baseURL   string // 去掉了尾斜杠
	token     string
	transport http.RoundTripper // nil = 真的 HTTP（构造后一定有值）
	timeout   time.Duration
	closeIdle func() // 自己建的传输层每次请求后关掉空闲连接；测试注入的不动
}

// NewReporter：令牌没配置（nil 或全是空白）
// 时构造即报 422 verifier_token_missing——没有令牌就交不回结论：宁可起不来，也不要一个只会堆证据的验收器。
// timeout <= 0 取 DefaultReportTimeout。
func NewReporter(baseURL string, internalToken *string, transport http.RoundTripper, timeout time.Duration) (*Reporter, error) {
	if internalToken == nil || strings.TrimSpace(*internalToken) == "" {
		return nil, domain.Validation("internal_token 未配置：验收器无法向控制面提交结论").WithCode(CodeTokenMissing)
	}
	if timeout <= 0 {
		timeout = DefaultReportTimeout
	}
	r := &Reporter{
		baseURL:   strings.TrimRight(baseURL, "/"),
		token:     *internalToken,
		transport: transport,
		timeout:   timeout,
	}
	if transport == nil {
		real := &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   timeout,
			ResponseHeaderTimeout: timeout,
			IdleConnTimeout:       90 * time.Second,
			ForceAttemptHTTP2:     true,
		}
		r.transport = real
		r.closeIdle = real.CloseIdleConnections
	}
	return r, nil
}

// Report：发一条结论，返回信封里的 data（没有 data 就是 nil）。
// 没被采纳一律返回 *domain.Error；调用方取消了请求时原样交回取消的原因。
func (r *Reporter) Report(ctx context.Context, submission *VerdictSubmission) (any, error) {
	body, err := r.body(submission)
	if err != nil {
		return nil, err
	}
	// 调用方已经取消了：不发请求
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.baseURL+VerificationsPath, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	// 令牌只进请求头
	req.Header.Set("Authorization", "Bearer "+r.token)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{
		Transport: r.transport,
		// httpx 缺省不跟随重定向：3xx 原样交给解包的那一步，按「不是信封」处理
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if r.closeIdle != nil {
		defer r.closeIdle()
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// 文案里只有异常类名：URL / 请求头都不带，令牌不会经此进日志
		return nil, reportUnreachable(py.HTTPXCause(err))
	}
	defer resp.Body.Close()
	// 响应体读不下来同样按「连不上」处理
	data, err := readBody(resp, r.timeout)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, reportUnreachable(py.HTTPXCause(err))
	}
	return unwrap(resp.StatusCode, data)
}

// Commit：把 Report 接到 RunOnce 的 commit 参数上（CommitFunc）。
func (r *Reporter) Commit(ctx context.Context, submission *VerdictSubmission) error {
	_, err := r.Report(ctx, submission)
	return err
}

// body：请求体——请求体模型 VerificationBody 的七个字段，顺序照模型。detail 从值模型换成 JSON 形状。
func (r *Reporter) body(submission *VerdictSubmission) ([]byte, error) {
	if submission.Detail == nil {
		// detail 为 nil：报错文案与对 None 做映射时的 TypeError 一致
		return nil, errors.New("TypeError: 'NoneType' object is not iterable")
	}
	detail, err := jsonShaped(submission.Detail)
	if err != nil {
		return nil, err
	}
	text, err := py.Dumps(py.NewOD(
		"task_id", submission.TaskID,
		"worker_id", submission.WorkerID,
		"fencing_token", submission.FencingToken,
		"passed", submission.Passed,
		"detail", detail,
		"attempts", submission.Attempts,
		"ruleset_version", submission.RulesetVersion,
	))
	if err != nil {
		return nil, err
	}
	return []byte(text), nil
}

// reportTimeout：读响应体超过上限时给的错误——按超时归类（py.HTTPXCause → ReadTimeout）。
type reportTimeout struct{}

func (reportTimeout) Error() string   { return "读取控制面的响应超时" }
func (reportTimeout) Timeout() bool   { return true }
func (reportTimeout) Temporary() bool { return true }

// readBody：读完响应体，整体不超过 timeout（httpx 的 read 超时是两次收到数据之间各算一次；控制面在回环地址上、
// 信封只有几十字节，两种算法没有实际差别）。到点就关掉响应体，正在进行的读以超时结束。
func readBody(resp *http.Response, timeout time.Duration) ([]byte, error) {
	timer := time.AfterFunc(timeout, func() { _ = resp.Body.Close() })
	defer timer.Stop()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		if !timer.Stop() {
			return nil, reportTimeout{}
		}
		return nil, err
	}
	return data, nil
}

// unwrap：ControlReporter._unwrap——按统一信封解读控制面的应答。
//
// ok=true：返回信封里的 data（没有就是 nil）。ok=false：业务错误，码与状态码原样带出，details 只带 fencing_token。
// 不是信封（不是 JSON、不是对象、ok 不是布尔……）：502 verifier_report_malformed——拿不到明确的 ok=true 就不能当成功：
// 结论是否生效未知，交由调用方留痕重试。
func unwrap(status int, data []byte) (any, error) {
	payload, err := py.DecodeJSONOrdered(data) // response.json()：解不出来就当没有
	if err != nil {
		payload = nil
	}
	envelope, isDict := payload.(*py.OD)
	if !isDict {
		return nil, reportMalformed(status)
	}
	ok, _ := envelope.Get("ok")
	truth, isBool := ok.(bool)
	if !isBool {
		return nil, reportMalformed(status)
	}
	if truth {
		result, _ := envelope.Get("data")
		return result, nil
	}
	errValue, _ := envelope.Get("error")
	detail, isDict := errValue.(*py.OD)
	if !isDict {
		detail = py.NewOD()
	}
	message, _ := detail.Get("message")
	code, _ := detail.Get("code")
	fencingToken, has := detail.Get("fencing_token")
	if !has {
		fencingToken = int64(0)
	}
	return nil, reportRejected(py.Trunc(py.Str(py.Or(message, "控制面拒绝了验收结论")), MessageLimit), status,
		"fencing_token", fencingToken).WithCode(py.Str(py.Or(code, CodeReportRejected)))
}

// reportRejected：控制面明确拒绝（信封 ok=false）。码取信封里的，状态码取应答的。
func reportRejected(message string, status int, kv ...any) *domain.Error {
	return domain.NewError(status, CodeReportRejected, message).WithDetailsOD(kv...)
}

// reportUnreachable：请求没发到（连接失败、超时）。文案里只有异常类名。
func reportUnreachable(cause string) *domain.Error {
	return domain.NewError(502, CodeReportUnreachable, "控制面不可达: "+cause)
}

// reportMalformed：应答不是统一信封。
func reportMalformed(status int) *domain.Error {
	return domain.NewError(502, CodeReportMalformed, fmt.Sprintf("控制面响应不是统一信封（HTTP %d）", status))
}
