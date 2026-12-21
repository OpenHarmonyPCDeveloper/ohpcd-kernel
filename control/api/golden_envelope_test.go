package api

// 信封金样的回放：ok / fail / error_response 三个函数的返回值、每个异常处理器把各类错误映成什么
// （test GoldenEnvelopeErrors）、校验错误文案的拼法、真实路由上 422 的样子与 FastAPI 缺省的 404 / 405，以及路由
// 声明成 -> dict 时返回值被 pydantic 序列化成的应答字节（TestGoldenEnvelopeOK——控制面的路由全部声明成 -> dict，
// 成功应答的字节是 pydantic 定的，与异常处理器那条路的 json.dumps 不是同一套写法）。

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydjson"
)

func TestGoldenEnvelopeIsRecordedInDeployment(t *testing.T) {
	doc := gLoad(t, "python_envelope_golden.json")
	assertGoldenRecordedInDeployment(t, doc)
}

// ok / fail / error_response：返回值与录下的字典逐字相同；error_response 写出去的应答逐项相同。
func TestGoldenEnvelopeFunctions(t *testing.T) {
	fns := gOD(t, gVal(gLoad(t, "python_envelope_golden.json"), "functions"), "functions")
	same := func(name string, got any) {
		t.Helper()
		goldenSameJSON(t, got, gVal(fns, name), "functions."+name)
	}
	same("ok_none", OK(nil))
	same("ok_int", OK(json.Number("1")))
	same("fail", Fail("c", "m", 0))
	same("fail_fencing", Fail("c", "m", 7))

	rows := gList(t, fns, "error_response")
	for i, row := range rows {
		r := gOD(t, row, "error_response")
		w := httptest.NewRecorder()
		WriteResponse(w, ErrorResponse(gInt(t, r, "status"), gStr(r, "code"), gStr(r, "message"),
			int64(gInt(t, r, "fencing_token"))))
		goldenAssertHTTP(t, w, gOD(t, gVal(r, "http"), "http"), "error_response["+strconv.Itoa(i)+"]")
	}
}

// 路由返回的各种值经 pydantic 的 JSON 模式写出来的应答字节。写不出来的值（含孤立代理字符的字符串、object()）在
// 序列化这一步出错——WriteOK 以 panic 出去。
func TestGoldenEnvelopeOK(t *testing.T) {
	rows := gList(t, gLoad(t, "python_envelope_golden.json"), "ok")
	for _, row := range rows {
		r := gOD(t, row, "ok 的元素")
		what := "ok[" + gStr(r, "case") + "]"
		data := goldenFromTag(t, gOD(t, gVal(r, "data"), "data"))
		if raised := gOptOD(r, "raised"); raised != nil {
			if _, err := pydjson.Marshal(OK(data)); !isSerError(err) {
				t.Errorf("%s：应该序列化失败，得到 %v", what, err)
			}
			var panicked any
			func() {
				defer func() { panicked = recover() }()
				WriteOK(httptest.NewRecorder(), data)
			}()
			if !isSerError(panicked) {
				t.Errorf("%s：WriteOK 应该以序列化错误 panic 出去，得到 %v", what, panicked)
			}
			if got := gStr(raised, "class"); got != "PydanticSerializationError" {
				t.Errorf("%s：金样记的异常类是 %s", what, got)
			}
			continue
		}
		w := httptest.NewRecorder()
		WriteOK(w, data)
		goldenAssertHTTP(t, w, gOD(t, gVal(r, "http"), "http"), what)
	}
}

// isSerError：v（返回的 error 或 panic 出来的值）是不是 pydantic 序列化不了的那个错。
func isSerError(v any) bool {
	var se *pydjson.Error
	err, _ := v.(error)
	return errors.As(err, &se)
}

// 一批有限浮点经 pydantic 写出来的原文（位模式按十六进制记，录制时核过每种排法都有行）。整数写法用到 10^16 为止，
// 小数点后补零只到 10^-5，再小或者更大的写成指数——正指数最小是 16、带 + 不补零。
func TestGoldenEnvelopeFloats(t *testing.T) {
	rows := gList(t, gLoad(t, "python_envelope_golden.json"), "floats")
	if len(rows) < 8000 {
		t.Fatalf("浮点金样只有 %d 行", len(rows))
	}
	for i, row := range rows {
		r := gOD(t, row, "floats 的元素")
		raw, err := hex.DecodeString(gStr(r, "bits"))
		if err != nil || len(raw) != 8 {
			t.Fatalf("floats[%d]：位模式 %q 不对（%v）", i, gStr(r, "bits"), err)
		}
		got, err := pydjson.MarshalString(math.Float64frombits(binary.BigEndian.Uint64(raw)))
		if err != nil {
			t.Errorf("floats[%d]：写不出来：%v", i, err)
			continue
		}
		if want := gStr(r, "text"); got != want {
			t.Errorf("floats[%d]：得到 %s，金样是 %s", i, got, want)
		}
	}
}

// 各类错误经异常处理器映成的应答。换不成整数的 fencing_token 与不是业务错误的异常，
// ErrorEnvelope 把它们原样交回调用方，这里对类名与文案。
func TestGoldenEnvelopeErrors(t *testing.T) {
	rows := gList(t, gLoad(t, "python_envelope_golden.json"), "errors")
	for _, row := range rows {
		r := gOD(t, row, "errors 的元素")
		spec := gOD(t, gVal(r, "spec"), "spec")
		what := "errors[" + gStr(spec, "kind") + "/" + gStr(spec, "class") + "/" + gStr(spec, "message") + "]"
		err := goldenErrorFromSpec(t, spec)
		resp, herr := ErrorEnvelope(err)
		if raised := gOptOD(r, "raised"); raised != nil {
			goldenAssertRaised(t, herr, raised, what)
			if resp != (Response{}) {
				t.Errorf("%s：处理器抛了异常，不该同时算出应答 %+v", what, resp)
			}
			continue
		}
		if herr != nil {
			t.Errorf("%s：不该报错，得到 %v", what, herr)
			continue
		}
		w := httptest.NewRecorder()
		WriteResponse(w, resp)
		goldenAssertHTTP(t, w, gOD(t, gVal(r, "http"), "http"), what)
	}
}

// goldenErrorFromSpec：金样里记的错误（种类、类名、文案，构造函数的关键字参数）→ Go 这边的错误。fencing_token
// 一栏记的是整个 details 字典。
func goldenErrorFromSpec(t *testing.T, spec *py.OD) error {
	t.Helper()
	class, message := gStr(spec, "class"), gStr(spec, "message")
	switch gStr(spec, "kind") {
	case "control":
		code, hasCode := gVal(spec, "code").(string)
		var e *domain.Error
		switch class {
		case "ControlError":
			e = domain.New(message)
		case "NotFound":
			e = domain.NotFound(message)
		case "Unauthorized":
			if hasCode {
				// 文案为空时当文案的是类自己的 code（auth_required），不是传进来的这个
				e = domain.UnauthorizedCode(code, message)
			} else {
				e = domain.Unauthorized(message)
			}
		case "Forbidden":
			e = domain.Forbidden(message)
		case "Conflict":
			e = domain.Conflict(message)
		case "Validation":
			e = domain.Validation(message)
		default:
			t.Fatalf("金样里没有这种业务错误：%s", class)
		}
		if hasCode {
			e.WithCode(code)
		}
		if status, ok := gVal(spec, "http_status").(json.Number); ok {
			n, err := strconv.Atoi(status.String())
			if err != nil {
				t.Fatalf("http_status 不是整数：%s", status.String())
			}
			e.WithStatus(n)
		}
		if tag := gOptOD(spec, "fencing_token"); tag != nil {
			details := goldenDict(t, gOD(t, gVal(tag, "value"), "details"))
			kv := make([]any, 0, 2*len(details.Keys))
			for _, k := range details.Keys {
				kv = append(kv, k, details.Vals[k])
			}
			e.WithDetailsOD(kv...)
		}
		return e
	case "lease":
		switch class {
		case "LeaseError":
			return lease.LeaseError(message)
		case "FencingConflict":
			return lease.FencingConflict(message)
		case "WorkerAtCapacity":
			return lease.WorkerAtCapacity(message)
		}
		t.Fatalf("金样里没有这种租约错误：%s", class)
	case "plain":
		if class == "ValueError" {
			return &py.ValueError{Msg: message}
		}
		return &py.InternalError{Kind: class, Msg: message}
	}
	t.Fatalf("金样里没有这种错误：%s", gStr(spec, "kind"))
	return nil
}

// 校验错误的文案：第一条问题的 loc 去掉所有 body 后用 . 连起来接 msg；loc 有值但不可迭代时是 TypeError。
func TestGoldenEnvelopeValidation(t *testing.T) {
	rows := gList(t, gLoad(t, "python_envelope_golden.json"), "validation")
	for _, row := range rows {
		r := gOD(t, row, "validation 的元素")
		what := "validation[" + gStr(r, "case") + "]"
		resp, err := ErrorEnvelope(&ValidationError{Errors: goldenIssues(t, gList(t, r, "errors"))})
		if raised := gOptOD(r, "raised"); raised != nil {
			goldenAssertRaised(t, err, raised, what)
			continue
		}
		if err != nil {
			t.Errorf("%s：不该报错，得到 %v", what, err)
			continue
		}
		w := httptest.NewRecorder()
		WriteResponse(w, resp)
		goldenAssertHTTP(t, w, gOD(t, gVal(r, "http"), "http"), what)
	}
}

// 真实路由上：请求没过 pydantic 校验时是 422 信封（文案取自 errors()）；没配上的路由 / 不允许的方法是 FastAPI 的
// 缺省应答，不走信封；成功应答是 ok 信封。
func TestGoldenEnvelopeRoutes(t *testing.T) {
	rows := gList(t, gLoad(t, "python_envelope_golden.json"), "routes")
	for _, row := range rows {
		r := gOD(t, row, "routes 的元素")
		what := "routes[" + gStr(r, "case") + "]"
		want := gOD(t, gVal(r, "http"), "http")
		w := httptest.NewRecorder()
		switch status := gInt(t, want, "status"); {
		case status == 422:
			resp, err := ErrorEnvelope(&ValidationError{Errors: goldenIssues(t, gList(t, r, "errors"))})
			if err != nil {
				t.Errorf("%s：不该报错，得到 %v", what, err)
				continue
			}
			WriteResponse(w, resp)
		case status == 404:
			WriteHTTPException(w, status, DetailNotFound, nil)
		case status == 405:
			WriteHTTPException(w, status, DetailMethodNotAllowed, map[string]string{"Allow": gStr(want, "allow")})
		case status == 200:
			// 成功应答：录下来的 data 再经一次 pydantic 的写法，应答字节不变
			body := gOD(t, mustDecode(t, gStr(want, "body"), what), "body")
			WriteOK(w, gVal(body, "data"))
		default:
			t.Fatalf("%s：金样里的状态 %d 没有对应的写法", what, status)
		}
		goldenAssertHTTP(t, w, want, what)
	}
}

func mustDecode(t *testing.T, text, what string) any {
	t.Helper()
	v, err := py.DecodeJSONOrdered([]byte(strings.Clone(text)))
	if err != nil {
		t.Fatalf("%s：金样的应答正文不是合法 JSON: %v", what, err)
	}
	return v
}
