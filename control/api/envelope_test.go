package api

// 原实现的单元测试：统一响应信封与错误映射（不连库）。8 条逐条移植；
// 末尾一组是 Go 这边补的——fencing_token 的各种取值、租约类错误不看 details、422 文案的拼法。

import (
	"encoding/json"
	"errors"
	"math"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// serveErr：把 err 经信封写成一个应答。
func serveErr(t *testing.T, err error) *httptest.ResponseRecorder {
	t.Helper()
	resp, ierr := ErrorEnvelope(err)
	if ierr != nil {
		t.Fatalf("信封算不出来：%v", ierr)
	}
	w := httptest.NewRecorder()
	WriteResponse(w, resp)
	return w
}

func TestEnvelopeOK(t *testing.T) {
	w := httptest.NewRecorder()
	WriteOK(w, py.NewOD("a", int64(1)))
	if got, want := w.Body.String(), `{"ok":true,"data":{"a":1},"error":null}`; got != want {
		t.Fatalf("得到 %s，想要 %s", got, want)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" || w.Code != 200 {
		t.Fatalf("Content-Type %q，状态 %d", ct, w.Code)
	}
}

func TestEnvelopeOKEmptyDataIsNull(t *testing.T) {
	w := httptest.NewRecorder()
	WriteOK(w, nil)
	if got, want := w.Body.String(), `{"ok":true,"data":null,"error":null}`; got != want {
		t.Fatalf("得到 %s，想要 %s", got, want)
	}
}

func TestEnvelopeControlErrorWithFencingToken(t *testing.T) {
	err := domain.New("租约已失").WithCode("lease_lost").WithStatus(409).WithDetailsOD("fencing_token", 7)
	w := serveErr(t, err)
	if w.Code != 409 {
		t.Fatalf("状态 %d", w.Code)
	}
	want := `{"ok":false,"data":null,"error":{"code":"lease_lost","message":"租约已失","fencing_token":7}}`
	if got := w.Body.String(); got != want {
		t.Fatalf("得到 %s，想要 %s", got, want)
	}
}

func TestEnvelopeNotFound(t *testing.T) {
	w := serveErr(t, domain.NotFound("task 不存在"))
	if w.Code != 404 || w.Body.String() != `{"ok":false,"data":null,"error":{"code":"not_found","message":"task 不存在","fencing_token":0}}` {
		t.Fatalf("状态 %d，%s", w.Code, w.Body.String())
	}
}

func TestEnvelopeFencingConflictMapsTo409(t *testing.T) {
	w := serveErr(t, lease.FencingConflict("fenced update rejected"))
	if w.Code != 409 || w.Body.String() != `{"ok":false,"data":null,"error":{"code":"fencing_conflict","message":"fenced update rejected","fencing_token":0}}` {
		t.Fatalf("状态 %d，%s", w.Code, w.Body.String())
	}
}

func TestEnvelopeCapacityMapsTo429(t *testing.T) {
	if w := serveErr(t, lease.WorkerAtCapacity("full")); w.Code != 429 {
		t.Fatalf("状态 %d", w.Code)
	}
}

func TestEnvelopeGenericLeaseErrorMapsTo409(t *testing.T) {
	w := serveErr(t, lease.LeaseError("worker not registered"))
	if w.Code != 409 || w.Body.String() != `{"ok":false,"data":null,"error":{"code":"lease_error","message":"worker not registered","fencing_token":0}}` {
		t.Fatalf("状态 %d，%s", w.Code, w.Body.String())
	}
}

func TestEnvelopeRequestValidationError(t *testing.T) {
	err := &ValidationError{Errors: []map[string]any{{"type": "missing", "loc": []any{"body"}, "msg": "Field required"}}}
	w := serveErr(t, err)
	if w.Code != 422 || w.Body.String() != `{"ok":false,"data":null,"error":{"code":"validation_error","message":"Field required","fencing_token":0}}` {
		t.Fatalf("状态 %d，%s", w.Code, w.Body.String())
	}
}

// ── Go 这边补的 ───────────────────────────────────────────────────────────────

// details 里的 fencing_token 按 int(x or 0) 取：假值是 0，浮点向零截断，数字字符串照 int(str) 解析；
// 换不成整数的（NaN、inf、非数字字符串、列表）Python 那边 int() 抛错回 500。
func TestEnvelopeFencingTokenConversions(t *testing.T) {
	base := func(v any, has bool) *domain.Error {
		e := domain.New("x").WithStatus(409)
		if has {
			e.WithDetails(map[string]any{"fencing_token": v})
		}
		return e
	}
	for _, c := range []struct {
		v    any
		has  bool
		want string
	}{
		{nil, true, `"fencing_token":0`}, {0, true, `"fencing_token":0`}, {false, true, `"fencing_token":0`},
		{"", true, `"fencing_token":0`}, {int64(7), true, `"fencing_token":7`}, {7.9, true, `"fencing_token":7`},
		{-7.9, true, `"fencing_token":-7`}, {"7", true, `"fencing_token":7`}, {true, true, `"fencing_token":1`},
		{py.NewOD(), true, `"fencing_token":0`}, // 空字典是假值
		{nil, false, `"fencing_token":0`},
	} {
		w := serveErr(t, base(c.v, c.has))
		if got := w.Body.String(); !strings.Contains(got, c.want) {
			t.Fatalf("fencing_token=%#v：得到 %s", c.v, got)
		}
	}
	for _, v := range []any{"x", "7.5", []any{int64(1)}, math.Inf(1)} {
		if _, ierr := ErrorEnvelope(base(v, true)); ierr == nil {
			t.Fatalf("fencing_token=%#v：应该换不成整数", v)
		}
	}
	if _, ierr := ErrorEnvelope(base(math.NaN(), true)); ierr == nil {
		t.Fatal("fencing_token=NaN：应该换不成整数")
	}
}

// 租约类错误走的是各自的专用处理器：状态码按类来、fencing_token 固定为 0，details 里写了也不看。
func TestEnvelopeLeaseErrorsIgnoreDetails(t *testing.T) {
	e := lease.FencingConflict("fenced").WithStatus(500).WithDetailsOD("fencing_token", 9)
	w := serveErr(t, e)
	want := `{"ok":false,"data":null,"error":{"code":"fencing_conflict","message":"fenced","fencing_token":0}}`
	if w.Code != 409 || w.Body.String() != want {
		t.Fatalf("状态 %d，%s", w.Code, w.Body.String())
	}
}

// 不是业务错误的错误原样退回，由 HTTP 层按 500 处理。
func TestEnvelopePassesThroughNonBusinessErrors(t *testing.T) {
	boom := &py.InternalError{Kind: "KeyError", Msg: "boom"}
	if resp, err := ErrorEnvelope(boom); err != boom || resp != (Response{}) {
		t.Fatalf("得到 %+v, %v", resp, err)
	}
}

// 422 的文案：第一条问题的 loc 去掉最外层的 body 用 . 连起来，接冒号和 msg；没有 loc 时只剩 msg。
func TestValidationMessageFormats(t *testing.T) {
	issue := func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	for _, c := range []struct {
		issues []map[string]any
		want   string
	}{
		{[]map[string]any{issue("loc", []any{"body", "priority"}, "msg", "Input should be greater than or equal to 1")},
			"priority: Input should be greater than or equal to 1"},
		{[]map[string]any{issue("loc", []any{"body", "capabilities", 0}, "msg", "x")}, "capabilities.0: x"},
		{[]map[string]any{issue("loc", []any{"query", "limit"}, "msg", "x")}, "query.limit: x"},
		{[]map[string]any{issue("loc", []any{"path", "task_id"}, "msg", "x")}, "path.task_id: x"},
		{[]map[string]any{issue("loc", []any{"body"}, "msg", "Field required")}, "Field required"},
		{[]map[string]any{issue("type", "missing")}, "请求参数无效"},
		{nil, "请求参数无效"},
		{[]map[string]any{issue("loc", []any{}, "msg", "")}, ""},
		{[]map[string]any{issue("loc", []any{"body", "a"}, "msg", "ends with :")}, "a: ends with"},
		// 只看第一条
		{[]map[string]any{issue("loc", []any{"body", "a"}, "msg", "first"), issue("loc", []any{"body", "b"}, "msg", "second")},
			"a: first"},
		// body 不在最外层也去掉；不是字符串的段按 str() 写
		{[]map[string]any{issue("loc", []any{"body", "a", "body", 1.5, nil, true}, "msg", "x")}, "a.1.5.None.True: x"},
		// msg 为 None 就是 None；loc 里的字典 / 字符串也能迭代
		{[]map[string]any{issue("loc", []any{"body"}, "msg", nil)}, "None"},
		{[]map[string]any{issue("loc", py.NewOD("k", 1), "msg", "x")}, "k: x"},
		{[]map[string]any{issue("loc", "ab", "msg", "x")}, "a.b: x"},
	} {
		got, err := ValidationMessage(c.issues)
		if err != nil {
			t.Fatalf("不该报错: %v", err)
		}
		if got != c.want {
			t.Fatalf("得到 %q，想要 %q", got, c.want)
		}
	}
}

// loc 有值但不可迭代：Python 那边在处理器里抛 TypeError（没人接，回 500）。
func TestValidationMessageBadLoc(t *testing.T) {
	for _, c := range []struct {
		loc  any
		want string
	}{
		{json.Number("1"), "'int' object is not iterable"},
		{nil, "'NoneType' object is not iterable"},
		{true, "'bool' object is not iterable"},
		{2.5, "'float' object is not iterable"},
	} {
		_, err := ValidationMessage([]map[string]any{{"loc": c.loc, "msg": "x"}})
		var ie *py.InternalError
		if !errors.As(err, &ie) || ie.Kind != "TypeError" || ie.Msg != c.want {
			t.Fatalf("loc %#v：得到 %v，要 TypeError %q", c.loc, err, c.want)
		}
		// ErrorEnvelope 原样把它交回去（调用方按 500 处理）
		if _, err := ErrorEnvelope(&ValidationError{Errors: []map[string]any{{"loc": c.loc}}}); err == nil {
			t.Fatalf("loc %#v：ErrorEnvelope 应该把 TypeError 交回去", c.loc)
		}
	}
}
