package verifier

// verifier/reporter 的契约测试（原实现的单元测试的移植）：用 http.RoundTripper 的替身钉住
// 「验收器 → 控制面」的 HTTP 契约（Python 那边是 httpx.MockTransport）。不依赖真实控制面。钉的东西：方法 / 路径 /
// 鉴权头 / 请求体（= 请求体模型 VerificationBody）/ 对统一信封的解读——ok=false、非信封、连不上都必须报业务错误，
// 绝不吞成成功。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/api"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydvalid"
)

// 单测夹具值，不是真实凭证。
const (
	reporterBase   = "http://127.0.0.1:8091"
	reporterTask   = "11111111-1111-1111-1111-111111111111"
	reporterWorker = "22222222-2222-2222-2222-222222222222"
)

var reporterToken = "internal-" + strings.Repeat("k", 40)

var reporterSubmission = &VerdictSubmission{
	TaskID:         reporterTask,
	WorkerID:       reporterWorker,
	FencingToken:   3,
	Passed:         true,
	Detail:         od("checks", lst(od("name", "format", "passed", true, "detail", od("size", i(3)))), "error", nil),
	Attempts:       1,
	RulesetVersion: RulesetVersion,
}

// roundTripFunc：httpx.MockTransport(handler) 的 Go 写法——按请求给出应答，或者报一个传输层的错误。
type roundTripFunc func(req *http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// seenRequest：发出去的那一个请求（方法 / 地址 / 两个头 / 请求体），给断言用。
type seenRequest struct {
	method        string
	url           string
	authorization string
	contentType   string
	body          string
}

// makeReporter：handler 既应答、又把请求留下来（Python 的 seen）。log 记下全部请求。
func makeReporter(t *testing.T, log *[]seenRequest, respond func() (*http.Response, error)) *Reporter {
	t.Helper()
	reporter, err := NewReporter(reporterBase, ptr(reporterToken), roundTripFunc(func(req *http.Request) (*http.Response, error) {
		raw, readErr := io.ReadAll(req.Body)
		if readErr != nil {
			t.Fatalf("读请求体：%v", readErr)
		}
		*log = append(*log, seenRequest{
			method:        req.Method,
			url:           req.URL.String(),
			authorization: req.Header.Get("Authorization"),
			contentType:   req.Header.Get("Content-Type"),
			body:          string(raw),
		})
		resp, respErr := respond()
		if resp != nil {
			resp.Request = req
		}
		return resp, respErr
	}), 0)
	if err != nil {
		t.Fatalf("构造上报客户端：%v", err)
	}
	return reporter
}

func ptr(s string) *string { return &s }

// okResponse：控制面的成功信封（Python 的 ok(data)）。
func okResponse(data string) *http.Response {
	return textResponse(200, `{"ok": true, "data": `+data+`, "error": null}`)
}

// failedResponse：控制面的拒绝信封（Python 的 failed(status, code, message, fencing_token=0)）。
func failedResponse(status int, code, message string, fencingToken int64) *http.Response {
	return textResponse(status, fmt.Sprintf(
		`{"ok": false, "data": null, "error": {"code": %q, "message": %q, "fencing_token": %d}}`, code, message, fencingToken))
}

func textResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

// report：发一条结论，把结果与业务错误一起交回来。
func report(t *testing.T, r *Reporter, submission *VerdictSubmission) (any, *domain.Error) {
	t.Helper()
	data, err := r.Report(context.Background(), submission)
	if err == nil {
		return data, nil
	}
	e, ok := domain.AsError(err)
	if !ok {
		t.Fatalf("上报失败时应该是业务错误（*domain.Error），得到 %T：%v", err, err)
	}
	return data, e
}

// decodeBody：请求体解成 JSON 形状的值（数字是 json.Number、对象保序）。
func decodeBody(t *testing.T, body string) any {
	t.Helper()
	v, err := py.DecodeJSONOrdered([]byte(body))
	if err != nil {
		t.Fatalf("请求体不是 JSON：%v（%s）", err, body)
	}
	return v
}

// ─────────────────────────────────────────────────────────────
// TestRequest
// ─────────────────────────────────────────────────────────────

func TestReporterPostsToInternalVerificationsWithBearerToken(t *testing.T) {
	var log []seenRequest
	r := makeReporter(t, &log, func() (*http.Response, error) { return okResponse(`{"final_status": "completed"}`), nil })

	data, err := report(t, r, reporterSubmission)
	if err != nil {
		t.Fatalf("控制面回了 ok=true，却报了 %v", err)
	}
	expectEq(t, "data", data, od("final_status", "completed"))
	if len(log) != 1 {
		t.Fatalf("应只发 1 个请求，发了 %d 个", len(log))
	}
	req := log[0]
	if req.method != "POST" {
		t.Errorf("方法 %q，应为 POST", req.method)
	}
	if req.url != reporterBase+"/internal/verifications" {
		t.Errorf("地址 %q，应为 %s/internal/verifications", req.url, reporterBase)
	}
	if VerificationsPath != "/internal/verifications" {
		t.Errorf("VERIFICATIONS_PATH 是 %q", VerificationsPath)
	}
	if req.authorization != "Bearer "+reporterToken {
		t.Errorf("authorization 头 %q", req.authorization)
	}
	if req.contentType != "application/json" {
		t.Errorf("content-type 头 %q，应为 application/json", req.contentType)
	}
}

func TestReporterBaseURLSlashesDoNotChangeThePath(t *testing.T) {
	for _, c := range []struct {
		name string
		base string
	}{
		{"没有尾斜杠", reporterBase},
		{"一个尾斜杠", reporterBase + "/"},
		{"两个尾斜杠", reporterBase + "//"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var log []seenRequest
			r, err := NewReporter(c.base, ptr(reporterToken), roundTripFunc(func(req *http.Request) (*http.Response, error) {
				log = append(log, seenRequest{url: req.URL.String()})
				return okResponse("null"), nil
			}), 0)
			if err != nil {
				t.Fatalf("构造上报客户端：%v", err)
			}
			if _, err := r.Report(context.Background(), reporterSubmission); err != nil {
				t.Fatalf("上报：%v", err)
			}
			if len(log) != 1 || log[0].url != reporterBase+"/internal/verifications" {
				t.Errorf("base %q：请求地址是 %v，应为 %s/internal/verifications", c.base, log, reporterBase)
			}
		})
	}
}

func TestReporterBodyIsExactlyTheVerificationBodyContract(t *testing.T) {
	var log []seenRequest
	r := makeReporter(t, &log, func() (*http.Response, error) { return okResponse("null"), nil })
	if _, err := report(t, r, reporterSubmission); err != nil {
		t.Fatalf("上报：%v", err)
	}
	body := decodeBody(t, log[0].body)
	// 请求体里的 detail 是 JSON 形状（整数是 json.Number）
	expectEq(t, "请求体", body, od(
		"task_id", reporterTask,
		"worker_id", reporterWorker,
		"fencing_token", json.Number("3"),
		"passed", true,
		"detail", od("checks", lst(od("name", "format", "passed", true, "detail", od("size", json.Number("3")))), "error", nil),
		"attempts", json.Number("1"),
		"ruleset_version", "m0-1",
	))

	// 控制面那头收的就是 VerificationBody：按它的模型校验一遍，字段不多不少
	var model *pydvalid.Model
	for _, m := range api.BodyModels() {
		if m.Name == "VerificationBody" {
			model = m
		}
	}
	if model == nil {
		t.Fatal("请求体模型里没有 VerificationBody")
	}
	parsed, issues := model.Validate(body)
	if len(issues) != 0 {
		t.Fatalf("请求体过不了控制面的 VerificationBody 校验：%v", issues)
	}
	expectEq(t, "按模型校验后的值", parsed, body)
	if keys := body.(*py.OD).Keys; !reflect.DeepEqual(keys, []string{
		"task_id", "worker_id", "fencing_token", "passed", "detail", "attempts", "ruleset_version"}) {
		t.Errorf("请求体的字段是 %v", keys)
	}
}

func TestReporterFailedSubmissionIsSentAsPassedFalse(t *testing.T) {
	var log []seenRequest
	r := makeReporter(t, &log, func() (*http.Response, error) { return okResponse("null"), nil })
	submission := &VerdictSubmission{
		TaskID: reporterTask, WorkerID: reporterWorker, FencingToken: 7, Passed: false,
		Detail:         od("checks", lst(), "error", "verification failed: assertion"),
		Attempts:       2,
		RulesetVersion: RulesetVersion,
	}
	if _, err := report(t, r, submission); err != nil {
		t.Fatalf("上报：%v", err)
	}
	expectEq(t, "请求体", decodeBody(t, log[0].body), od(
		"task_id", reporterTask,
		"worker_id", reporterWorker,
		"fencing_token", json.Number("7"),
		"passed", false,
		"detail", od("checks", lst(), "error", "verification failed: assertion"),
		"attempts", json.Number("2"),
		"ruleset_version", "m0-1",
	))
}

func TestReporterTokenIsNotPutInTheBodyOrURL(t *testing.T) {
	var log []seenRequest
	r := makeReporter(t, &log, func() (*http.Response, error) { return okResponse("null"), nil })
	if _, err := report(t, r, reporterSubmission); err != nil {
		t.Fatalf("上报：%v", err)
	}
	if strings.Contains(log[0].body, reporterToken) || strings.Contains(log[0].url, reporterToken) {
		t.Error("令牌出现在请求体或地址里")
	}
}

// ─────────────────────────────────────────────────────────────
// TestEnvelope
// ─────────────────────────────────────────────────────────────

// 租约已易主：控制面回 409 fencing_conflict，原样带出。
func TestReporterOKFalseRaisesRejectedWithCodeAndStatus(t *testing.T) {
	var log []seenRequest
	r := makeReporter(t, &log, func() (*http.Response, error) {
		return failedResponse(409, "fencing_conflict", "stale token", 3), nil
	})
	_, err := report(t, r, reporterSubmission)
	if err.Code != "fencing_conflict" || err.Status != 409 || len(err.Details) != 1 {
		t.Errorf("应是 fencing_conflict / 409 / 只有 fencing_token 一个细节，得到 %s / %d / %v", err.Code, err.Status, err.Details)
	}
	expectEq(t, `err.details["fencing_token"]`, err.Details["fencing_token"], int64(3))
	if !strings.Contains(err.Error(), "stale token") {
		t.Errorf("文案 %q 里没有控制面给的理由", err.Error())
	}
}

func TestReporterUnauthorizedIsRejectedWith401(t *testing.T) {
	var log []seenRequest
	r := makeReporter(t, &log, func() (*http.Response, error) {
		return failedResponse(401, "auth_required", "bad internal token", 0), nil
	})
	_, err := report(t, r, reporterSubmission)
	if err.Code != "auth_required" || err.Status != 401 {
		t.Errorf("应是 auth_required / 401，得到 %s / %d", err.Code, err.Status)
	}
}

func TestReporterEnvelopeWithoutErrorDetailsStillRejects(t *testing.T) {
	for _, c := range []struct {
		name    string
		payload string
	}{
		{"error 为 null", `{"ok": false, "data": null, "error": null}`},
		{"没有 error 字段", `{"ok": false}`},
		{"error 是字符串", `{"ok": false, "error": "just a string"}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			var log []seenRequest
			r := makeReporter(t, &log, func() (*http.Response, error) { return textResponse(500, c.payload), nil })
			_, err := report(t, r, reporterSubmission)
			if err.Code != CodeReportRejected || err.Status != 500 {
				t.Errorf("应是 %s / 500，得到 %s / %d", CodeReportRejected, err.Code, err.Status)
			}
		})
	}
}

// 拿不到明确的 ok=true 就不能当成功：结论是否生效未知，交由调用方留痕重试。
func TestReporterResponseThatIsNotAnEnvelopeIsMalformed(t *testing.T) {
	for _, c := range []struct {
		name string
		resp *http.Response
	}{
		{"html", textResponse(200, "<html>nginx</html>")},
		{"没有 ok 字段", textResponse(200, `{"data": 1}`)},
		{"数组", textResponse(200, `[1, 2]`)},
		{"ok 是字符串", textResponse(200, `{"ok": "true", "data": 1}`)},
		{"204", textResponse(204, "")},
	} {
		t.Run(c.name, func(t *testing.T) {
			var log []seenRequest
			r := makeReporter(t, &log, func() (*http.Response, error) { return c.resp, nil })
			_, err := report(t, r, reporterSubmission)
			if err.Code != CodeReportMalformed || err.Status != 502 {
				t.Errorf("应是 %s / 502，得到 %s / %d", CodeReportMalformed, err.Code, err.Status)
			}
		})
	}
}

func TestReporterSuccessEnvelopeWithNonDictDataIsReturnedAsIs(t *testing.T) {
	var log []seenRequest
	r := makeReporter(t, &log, func() (*http.Response, error) { return okResponse(`"done"`), nil })
	data, err := report(t, r, reporterSubmission)
	if err != nil {
		t.Fatalf("控制面回了 ok=true，却报了 %v", err)
	}
	if data != "done" {
		t.Errorf("data 应原样返回 \"done\"，得到 %#v", data)
	}
}

// ─────────────────────────────────────────────────────────────
// TestTransport
// ─────────────────────────────────────────────────────────────

// httpx.ConnectError / ReadTimeout / RemoteProtocolError 三种传输错误：请求没发到，文案里带异常类名。
func TestReporterTransportErrorsAreUnreachable(t *testing.T) {
	for _, c := range []struct {
		name string
		exc  error
	}{
		{"ConnectError", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}},
		{"ReadTimeout", &net.OpError{Op: "read", Net: "tcp", Err: reportTimeout{}}},
		{"RemoteProtocolError", io.ErrUnexpectedEOF},
	} {
		t.Run(c.name, func(t *testing.T) {
			var log []seenRequest
			r := makeReporter(t, &log, func() (*http.Response, error) { return nil, c.exc })
			_, err := report(t, r, reporterSubmission)
			if err.Code != CodeReportUnreachable || err.Status != 502 {
				t.Errorf("应是 %s / 502，得到 %s / %d", CodeReportUnreachable, err.Code, err.Status)
			}
			if !strings.Contains(err.Error(), c.name) {
				t.Errorf("文案 %q 里没有异常类名 %s", err.Error(), c.name)
			}
		})
	}
}

// 调用方只需要认 *domain.Error 就能接住全部失败形态；三个子类的码互不相同。
func TestReporterErrorsAreControlErrors(t *testing.T) {
	codes := map[string]bool{}
	for _, err := range []*domain.Error{
		reportRejected("拒绝", 409, "fencing_token", int64(0)),
		reportUnreachable("ConnectError"),
		reportMalformed(200),
	} {
		codes[err.Code] = true
	}
	if len(codes) != 3 || !codes[CodeReportRejected] || !codes[CodeReportUnreachable] || !codes[CodeReportMalformed] {
		t.Errorf("三种失败的码应是 %s / %s / %s，得到 %v", CodeReportRejected, CodeReportUnreachable, CodeReportMalformed, codes)
	}
}

func TestReporterTokenNeverAppearsInMessages(t *testing.T) {
	var log []seenRequest
	r := makeReporter(t, &log, func() (*http.Response, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("cannot reach " + reporterToken)}
	})
	_, err := report(t, r, reporterSubmission)
	details, _ := py.Dumps(err.Details)
	for _, text := range []string{err.Error(), fmt.Sprintf("%#v", err), fmt.Sprintf("%+v", err), details} {
		if strings.Contains(text, reporterToken) {
			t.Error("令牌出现在错误的文案 / repr / details 里")
		}
	}
}

// ─────────────────────────────────────────────────────────────
// TestConstruction
// ─────────────────────────────────────────────────────────────

// 没有令牌的验收器只会堆积证据、永远推进不了状态：不让它启动。
func TestReporterMissingTokenRefusedAtConstruction(t *testing.T) {
	for _, c := range []struct {
		name  string
		token *string
	}{
		{"None", nil},
		{"空串", ptr("")},
		{"全是空白", ptr("   ")},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := NewReporter(reporterBase, c.token, nil, 0)
			e, ok := domain.AsError(err)
			if !ok || e.Code != CodeTokenMissing || e.Status != 422 {
				t.Fatalf("应是 %s / 422，得到 %v", CodeTokenMissing, err)
			}
		})
	}
}

// 不给 transport 就是真的 HTTP 客户端（替身只属于测试）；httpx 缺省不跟随重定向，这边也一样。
func TestReporterDefaultTransportIsRealHTTP(t *testing.T) {
	r, err := NewReporter(reporterBase, ptr(reporterToken), nil, 0)
	if err != nil {
		t.Fatalf("构造上报客户端：%v", err)
	}
	if _, ok := r.transport.(*http.Transport); !ok || r.closeIdle == nil {
		t.Errorf("不给 transport 时应该是真的 HTTP 客户端，得到 %T", r.transport)
	}
	if r.baseURL != reporterBase {
		t.Errorf("base_url 是 %q", r.baseURL)
	}

	var log []seenRequest
	redirect := makeReporter(t, &log, func() (*http.Response, error) {
		return &http.Response{StatusCode: 302, Status: "302 Found", Header: http.Header{"Location": {"http://127.0.0.1:9/elsewhere"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	_, err2 := report(t, redirect, reporterSubmission)
	if err2.Code != CodeReportMalformed || len(log) != 1 {
		t.Errorf("3xx 不该跟随、按「不是信封」处理：得到 %s / %d，请求数 %d", err2.Code, err2.Status, len(log))
	}
}
