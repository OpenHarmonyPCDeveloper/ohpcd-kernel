package py

import (
	"errors"
	"strings"
	"testing"
)

// nest：open 重复 n 次、最里层放 inner、close 重复 n 次。
func nest(open, inner, close string, n int) []byte {
	return []byte(strings.Repeat(open, n) + inner + strings.Repeat(close, n))
}

// 嵌套上限与 CPython 3.12.3 直接调用 json.loads 时一致：最多 9997 层容器，第 9998 层进不去；
// 最里层放的不是容器不算一层。
func TestJSONNestingLimit(t *testing.T) {
	limit := JSONDepthLimit
	// 数组：n 层 + 最里层（空 / null 都不增加层数）
	for _, inner := range []string{"", "null"} {
		if _, err := DecodeJSON(nest("[", inner, "]", limit)); err != nil {
			t.Fatalf("数组嵌套 %d 层（最里层 %q）应该能过: %v", limit, inner, err)
		}
	}
	for _, inner := range []string{"", "null", "1"} {
		assertTooDeep(t, "array", nest("[", inner, "]", limit+1))
	}
	// 对象：{"a": × n + null + } × n 是 n 层；最里层换成空对象多一层
	for _, c := range []struct{ n int }{{limit}, {limit - 1}} {
		inner := "null"
		if c.n == limit-1 {
			inner = "{}"
		}
		if _, err := DecodeJSON(nest(`{"a":`, inner, "}", c.n)); err != nil {
			t.Fatalf("对象嵌套 %d 层应该能过: %v", c.n, err)
		}
	}
	assertTooDeep(t, "object", nest(`{"a":`, "null", "}", limit+1))
	assertTooDeep(t, "object", nest(`{"a":`, "{}", "}", limit))
	// 对象里套数组：撞上限的是那一层数组
	assertTooDeep(t, "array", nest(`{"a":`, strings.Repeat("[", limit)+strings.Repeat("]", limit), "}", 1))
	// 数组里套对象：反过来
	assertTooDeep(t, "object", nest("[", strings.Repeat(`{"a":`, limit)+"null"+strings.Repeat("}", limit), "]", 1))
}

// assertTooDeep：过深的报错带着是哪一种容器，文案与 Python 的 RecursionError 一致。
func assertTooDeep(t *testing.T, what string, data []byte) {
	t.Helper()
	_, err := DecodeJSON(data)
	if !errors.Is(err, ErrJSONTooDeep) {
		t.Fatalf("%s 过深应该报 ErrJSONTooDeep: %v", what, err)
	}
	var td *TooDeepErr
	if !errors.As(err, &td) {
		t.Fatalf("过深要带着是哪一种容器: %v", err)
	}
	if want := "maximum recursion depth exceeded while decoding a JSON " + what + " from a unicode string"; RecursionError(err).Msg != want {
		t.Fatalf("文案不对： %q，想要 %q", RecursionError(err).Msg, want)
	}
}

// 上限随调用处给：服务进程里解析请求体时比直接调用少几层，由调用方传进来；0 仍然表示 JSONDepthLimit。
func TestJSONNestingLimitByCaller(t *testing.T) {
	for _, limit := range []int{9991, 9992, 100, 0} {
		want := limit
		if want == 0 {
			want = JSONDepthLimit
		}
		if _, err := DecodeJSONLimit(nest("[", "null", "]", want), limit); err != nil {
			t.Fatalf("上限 %d：嵌套 %d 层应该能过: %v", limit, want, err)
		}
		_, err := DecodeJSONLimit(nest("[", "null", "]", want+1), limit)
		if !errors.Is(err, ErrJSONTooDeep) {
			t.Fatalf("上限 %d：嵌套 %d 层应该报过深: %v", limit, want+1, err)
		}
		if _, err := DecodeJSONOrderedLimit(nest(`{"a":`, "null", "}", want), limit); err != nil {
			t.Fatalf("上限 %d：对象嵌套 %d 层应该能过: %v", limit, want, err)
		}
		if _, err := DecodeJSONOrderedLimit(nest(`{"a":`, "null", "}", want+1), limit); !errors.Is(err, ErrJSONTooDeep) {
			t.Fatalf("上限 %d：对象嵌套 %d 层应该报过深: %v", limit, want+1, err)
		}
	}
}
