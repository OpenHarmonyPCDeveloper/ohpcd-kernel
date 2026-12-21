package approval

// 断言辅助、值的形状、并发——approval 包真 PG 测试共用（夹具本体在 service_pgtest_test.go）。
// 写法照 scheduler 包的 scheduler_pgtest_test.go：被测函数的返回值在 Python 那边都是 dict / list，
// Go 里是结构体——取键、比对一律对着序列化后的 JSON（数字是 json.Number、空值是 nil）。
// 错误码、状态码钉字面量，不引用被测包的常量。

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// ─────────────────────────────────────────────────────────────
// 断言辅助
// ─────────────────────────────────────────────────────────────

// faultRepr：错误的一句话形态（连接串打码）。不用在疑似注入用例的申请结果上——见 faultClass。
func faultRepr(err error) string {
	if err == nil {
		return "nil（没有报错）"
	}
	if e, ok := domain.AsError(err); ok {
		return fmt.Sprintf("(%s, %d)——%s", e.Code, e.Status, e.Message)
	}
	return fmt.Sprintf("%T：%s", err, pgtest.Redact(err.Error()))
}

// faultClass：错误的类别，不带原文——业务错误报 (code, status)，其余只报类型名。申请原文是保密的单元测试
// 夹具，会随行值进 INSERT；数据库的报错可能把整行回显出来，所以疑似注入用例只报类别。
func faultClass(err error) string {
	if err == nil {
		return "nil（没有报错）"
	}
	if e, ok := domain.AsError(err); ok {
		return fmt.Sprintf("业务错误 (%s, %d)", e.Code, e.Status)
	}
	return fmt.Sprintf("%T", err)
}

// asFault：被测函数报的错必须是领域错误，原样带回。
func asFault(t *testing.T, err error) *domain.Error {
	t.Helper()
	e, ok := domain.AsError(err)
	if !ok {
		t.Fatalf("应当是业务错误，得到 %s", faultRepr(err))
	}
	return e
}

// expectCode：Python 的 pytest.raises(某个异常类)——领域错误、状态码、错误码相符。
func expectCode(t *testing.T, err error, code string, status int) *domain.Error {
	t.Helper()
	e := asFault(t, err)
	if e.Code != code || e.Status != status {
		t.Fatalf("应为 (%s, %d)，得到 (%s, %d)——%s", code, status, e.Code, e.Status, e.Message)
	}
	return e
}

// expectValidation：pytest.raises(Validation)——422 validation_error（Python 另有 http_status == 422 的断言，
// 认的就是这个状态码）。
func expectValidation(t *testing.T, err error) *domain.Error {
	t.Helper()
	return expectCode(t, err, pyErrValidation, 422)
}

// expectNotFound：pytest.raises(NotFound)——404 not_found。
func expectNotFound(t *testing.T, err error) *domain.Error {
	t.Helper()
	return expectCode(t, err, pyErrNotFound, 404)
}

// expectFencing：pytest.raises(lease.FencingConflict)——409 fencing_conflict。
func expectFencing(t *testing.T, err error) *domain.Error {
	t.Helper()
	return expectCode(t, err, pyErrFencingConflict, 409)
}

// isConflict：是不是 Python 的 Conflict——业务错误、409，且不是租约类错误。两个都是 409，靠错误码分开：
// Python 那边 FencingConflict 不是 ControlError 的子类，Go 这边 lease.IsLeaseError 认的就是它。
// approval 的 Service 抛的 Conflict 都带自定义错误码（approval_already_pending / approval_not_pending），
// 这里不限定是哪一个。
func isConflict(err error) bool {
	e, ok := domain.AsError(err)
	return ok && e.Status == 409 && !lease.IsLeaseError(err)
}

// expectConflict：pytest.raises(Conflict)——只认异常类，不认具体错误码。
func expectConflict(t *testing.T, err error) *domain.Error {
	t.Helper()
	e := asFault(t, err)
	if !isConflict(err) {
		t.Fatalf("应当是 Conflict（业务错误、409、不是租约类错误），得到 %s", faultRepr(err))
	}
	return e
}

// expectRaised：Python 的 pytest.raises(RuntimeError, match=match)。raised 是测试自己交给桩的错：被测函数把它
// 原样带出来了（不是业务错误，文案含 match）才算数。失败信息只报错误的类别——回滚类的疑似注入用例也用它。
func expectRaised(t *testing.T, err, raised error, match string) {
	t.Helper()
	if !errors.Is(err, raised) || !strings.Contains(err.Error(), match) {
		t.Fatalf("应带出桩抛的错（文案含 %q），得到 %s", match, faultClass(err))
	}
}

// strOf：可空文本的 Python 写法——None 就是 "None"（Python 断言里的 str(x)）。
func strOf(p *string) string {
	if p == nil {
		return "None"
	}
	return *p
}

// requestIDs：Python 的 [i["request_id"] for i in items]。
func requestIDs(items []*ApprovalRequest) []string {
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = item.RequestID
	}
	return out
}

// taskStatuses：Python 的 [i["task_status"] for i in items]。
func taskStatuses(items []*ApprovalRequest) []string {
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = taskStatusOf(item)
	}
	return out
}

// taskStatusOf：Python 的 item["task_status"]（没有时是 None）。
func taskStatusOf(item *ApprovalRequest) string { return strOf(item.TaskStatus) }

// ─────────────────────────────────────────────────────────────
// 值的形状：Python 的 dict 取键与 ==（对着 JSON 值比）
// ─────────────────────────────────────────────────────────────

// jsonDict：Go 的返回值 → Python 那边的 dict。to_dict(req) 与 list_pending 的条目在 Python 里都是 dict，Go 是
// ApprovalRequest.Dict()；比对一律对着序列化后的 JSON——数字是 json.Number、空值是 nil、时间是 ISO8601 文本。
// 不要拿它去比疑似注入用例里的请求（失败信息会带出整项）。
func jsonDict(t *testing.T, v any, what string) *py.OD {
	t.Helper()
	text, err := py.Dumps(v)
	if err != nil {
		t.Fatalf("%s 写不成 JSON：%v", what, err)
	}
	out, err := py.DecodeJSONOrdered([]byte(text))
	if err != nil {
		t.Fatalf("%s 的 JSON 解不开：%v", what, err)
	}
	obj, ok := out.(*py.OD)
	if !ok {
		t.Fatalf("%s 不是 JSON 对象：%s", what, text)
	}
	return obj
}

// field：对象里必须有的一个键（Python 的 d[key]；缺键就是 KeyError）。
func field(t *testing.T, obj *py.OD, key string) any {
	t.Helper()
	if obj == nil {
		t.Fatalf("对象是 None，取不了键 %q", key)
	}
	v, ok := obj.Get(key)
	if !ok {
		t.Fatalf("对象里没有键 %q：%v", key, obj.Keys)
	}
	return v
}

// fieldText：值是字符串的键（Python 的 d[key] == "…"）。不是字符串直接点名——Python 那边是 == 比出 False，
// 同样是断言失败。
func fieldText(t *testing.T, obj *py.OD, key string) string {
	t.Helper()
	v := field(t, obj, key)
	s, ok := v.(string)
	if !ok {
		t.Fatalf("对象的 %q 不是字符串：%s", key, pyShow(v))
	}
	return s
}

// isNil：Python 的 None。JSON 解出来的空值是无类型的 nil；不经 JSON 的值可能带着类型（*py.OD(nil) 之类）。
func isNil(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}

// asNumber：数字的精确值——int / float / json.Number 不分，按数值比（Python 的 0 == 0.0）。
func asNumber(v any) (*big.Rat, bool) {
	switch x := v.(type) {
	case json.Number:
		return new(big.Rat).SetString(string(x))
	case int64:
		return new(big.Rat).SetInt64(x), true
	case int:
		return new(big.Rat).SetInt64(int64(x)), true
	case float64:
		// SetFloat64 对 NaN / Inf 回 nil——那是 Python 的 json.dumps 都写不出来的值，按「不是数字」算
		r := new(big.Rat).SetFloat64(x)
		return r, r != nil
	}
	return nil, false
}

// pyEqual：Python 的 `==`（对着 JSON 值）——None / bool / str 按值比；数字按数值比；字典按键集逐值比（不比键序）；
// 数组逐项比。别的 Go 类型一律算不等——要比的值先过 jsonDict 变成 JSON 形状。
func pyEqual(got, want any) bool {
	if gn, ok := asNumber(got); ok {
		wn, ok := asNumber(want)
		return ok && gn.Cmp(wn) == 0
	}
	if isNil(want) {
		return isNil(got)
	}
	switch w := want.(type) {
	case bool:
		g, ok := got.(bool)
		return ok && g == w
	case string:
		g, ok := got.(string)
		return ok && g == w
	case *py.OD:
		g, ok := got.(*py.OD)
		if !ok || g == nil || len(g.Keys) != len(w.Keys) {
			return false
		}
		for _, key := range w.Keys {
			have, exists := g.Get(key)
			if !exists || !pyEqual(have, w.Vals[key]) {
				return false
			}
		}
		return true
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			return false
		}
		for i := range w {
			if !pyEqual(g[i], w[i]) {
				return false
			}
		}
		return true
	}
	return false
}

// expectEqual：Python 的 `assert <表达式> == <字面量>`。what 是断言在 Python 里的写法，失败时原样报出；
// 字典对不上时先点名是哪个键。
func expectEqual(t *testing.T, what string, got, want any) {
	t.Helper()
	if pyEqual(got, want) {
		return
	}
	if g, ok := got.(*py.OD); ok && g != nil {
		if w, isDict := want.(*py.OD); isDict {
			for _, key := range w.Keys {
				have, exists := g.Get(key)
				if !exists {
					t.Fatalf("%s 里没有键 %q：%s", what, key, pyShow(g))
				}
				if !pyEqual(have, w.Vals[key]) {
					t.Fatalf("%s[%q] 是 %s，应为 %s（整项是 %s）", what, key, pyShow(have), pyShow(w.Vals[key]), pyShow(g))
				}
			}
			for _, key := range g.Keys {
				if _, exists := w.Get(key); !exists {
					t.Fatalf("%s 里多出键 %q：%s", what, key, pyShow(g))
				}
			}
		}
	}
	t.Fatalf("%s 是 %s，应为 %s", what, pyShow(got), pyShow(want))
}

// expectEqualQuiet：同 expectEqual，但失败时只报「不相等」——用来比疑似注入用例里可能带着申请原文的值。
func expectEqualQuiet(t *testing.T, what string, got, want any) {
	t.Helper()
	if !pyEqual(got, want) {
		t.Fatalf("%s 与期望不相等", what)
	}
}

// pyShow：值的一句话形态（失败信息里用）——JSON 写法；文本带引号，None 按 Python 的样子。
func pyShow(v any) string {
	if isNil(v) {
		return "None"
	}
	if s, ok := v.(string); ok {
		return `"` + s + `"`
	}
	text, err := py.Dumps(v)
	if err != nil {
		return fmt.Sprintf("%T", v)
	}
	return text
}

// ─────────────────────────────────────────────────────────────
// 并发
// ─────────────────────────────────────────────────────────────

// gather：n 个并发各在 goroutine 里跑 fn(i)，结果经 channel 回到调用方、按下标排好——Python 的
// asyncio.gather(…, return_exceptions=True)。fn 里不要断言（FailNow 只能在测试 goroutine 调）：每个并发
// 自己开事务（askAlone / decideAlone），结果与错误原样带回，断言留给调用方。连接池上限 20，n 远小于它。
func gather[T any](n int, fn func(i int) T) []T {
	out := make([]T, n)
	type item struct {
		i int
		v T
	}
	ch := make(chan item, n)
	for i := range n {
		go func() { ch <- item{i, fn(i)} }()
	}
	for range n {
		got := <-ch
		out[got.i] = got.v
	}
	return out
}
