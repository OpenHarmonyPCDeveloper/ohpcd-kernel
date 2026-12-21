package audit

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 这一组是 Go 这边特有的行为：Python 里由类型系统（dict 的键恒为 str、int 任意精度）或解释器本身
// （dict 的插入序）保证的事，Go 得自己写，也就得自己测。与 Python 的逐项对照在 golden_test.go。

func TestNormalizeKeyRemovesNoiseEverywhere(t *testing.T) {
	cases := map[string]string{
		"":                  "",
		"TOKEN":             "token",
		"a-b_c d":           "abcd",
		"_-_-":              "",
		"\x1f":              "", // \x1c–\x1f 在 Python 的 \s 里
		"\u00a0token\u00a0": "token",
		"\u3000tok\u3000en": "token",
		"a\u2011b":          "a\u2011b", // 不换行连字符不是 '-'
		"a\u00adb":          "a\u00adb", // 软连字符不是空白
		"a\u200bb":          "a\u200bb", // 零宽空格不是 White_Space
		"To ken":            "token",
	}
	for key, want := range cases {
		if got := NormalizeKey(key); got != want {
			t.Errorf("NormalizeKey(%q) = %q，应为 %q", key, got, want)
		}
	}
}

func TestKnownEventTypesAndChainKinds(t *testing.T) {
	if !KnownEventType(TaskCreated) || !KnownEventType(AnchorCreated) || !KnownEventType(TaskCredentialsPruned) ||
		!KnownEventType(WorkerRegistrantAssigned) {
		t.Error("内核自己的事件名应当被认")
	}
	for _, name := range []string{"", "task.creaed", "TASK.CREATED", "task.created ", "anchor"} {
		if KnownEventType(name) {
			t.Errorf("事件名 %q 不该被认", name)
		}
	}
	for _, kind := range []string{"task", "worker", "system", "run"} {
		if !KnownChainKind(kind) {
			t.Errorf("链种类 %q 应当被认", kind)
		}
	}
	for _, kind := range []string{"", "Task", " tasks", "leases"} {
		if KnownChainKind(kind) {
			t.Errorf("链种类 %q 不该被认", kind)
		}
	}
}

// 「第一个敏感键」跟着容器的键序走：*py.OD 是插入序（与 Python 的 dict 一致），map[string]any 是键的升序。
// Python 的 dict 是插入序，所以同一个载荷按 map 传进来时报的键可能与金样不同——只影响报错文案，拒绝与否不受影响。
func TestScanOrderFollowsContainer(t *testing.T) {
	od := py.NewOD("password", 1, "api_key", 2)
	if got, err := FindSensitiveKey(od); err != nil || got != "$.password" {
		t.Errorf("有序字典按插入序：得到 (%q, %v)，应为 ($.password, nil)", got, err)
	}
	if got, err := FindSensitiveKey(map[string]any{"password": 1, "api_key": 2}); err != nil || got != "$.api_key" {
		t.Errorf("map 按键名升序：得到 (%q, %v)，应为 ($.api_key, nil)", got, err)
	}

	// 先遇到哪个子树就先报哪个：有序字典里 "z" 排在前面，先下到它的子树；map 按键名升序，先看 "a"
	od = py.NewOD("z", py.NewOD("token", 1), "a", py.NewOD("secret", 2))
	if got, _ := FindSensitiveKey(od); got != "$.z.token" {
		t.Errorf("插入序先遇 z：得到 %q，应为 $.z.token", got)
	}
	m := map[string]any{"z": map[string]any{"token": 1}, "a": map[string]any{"secret": 2}}
	if got, _ := FindSensitiveKey(m); got != "$.a.secret" {
		t.Errorf("键名升序先遇 a：得到 %q，应为 $.a.secret", got)
	}
}

func TestFindSensitiveKeyPaths(t *testing.T) {
	cases := []struct {
		name    string
		payload any
		want    string
	}{
		{"空对象", map[string]any{}, ""},
		{"没有敏感键", map[string]any{"fencing_token": 1, "token_in": 2, "tokens": 3, "secretary": "x", "hints": map[string]any{"Bearer-Token-Count": 1}}, ""},
		{"值里的词不算", map[string]any{"l": []any{1, "token"}, "note": "the password is elsewhere"}, ""},
		{"顶层", map[string]any{"token": "x"}, "$.token"},
		{"规范化的键名", map[string]any{"PRIVATE-KEY": "x"}, "$.PRIVATE-KEY"},
		{"形似键名不算", map[string]any{"X-Private-Key": "x", "private_keys": 1}, ""},
		{"嵌套对象", map[string]any{"a": map[string]any{"b": map[string]any{" Set-Cookie ": "x"}}}, "$.a.b. Set-Cookie "},
		{"数组下标", map[string]any{"a": []any{1, "x", map[string]any{"Authorization": "Bearer y"}}}, "$.a[2].Authorization"},
		{"数组里的数组", map[string]any{"a": []any{[]string{"s"}, []any{"t", map[string]any{"JWT-Token": 1}}}}, "$.a[1][1].JWT-Token"},
		{"敏感键的值是空也算", map[string]any{"secret": ""}, "$.secret"},
		{"敏感键的值是数组也算", map[string]any{"password": []any{1, 2}}, "$.password"},
		{"空串键名不敏感", map[string]any{"": map[string]any{"": 1}}, ""},
		{"有序字典", py.NewOD("a", py.NewOD("worker_token", "x")), "$.a.worker_token"},
		{"nil 有序字典", py.NewOD("a", (*py.OD)(nil)), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := FindSensitiveKey(c.payload)
			if err != nil {
				t.Fatalf("不该报错: %v", err)
			}
			if got != c.want {
				t.Errorf("得到 %q，应为 %q", got, c.want)
			}
		})
	}
}

// 扫描途中碰到不可稳定入链的值：与 CanonicalPayload 给出同一个错误。顶层不是对象不归 FindSensitiveKey 管。
func TestFindSensitiveKeyReportsUnstableValues(t *testing.T) {
	got, err := FindSensitiveKey([]any{1, 2})
	if err != nil || got != "" {
		t.Errorf("顶层是数组：得到 (%q, %v)，应为 (\"\", nil)", got, err)
	}

	_, err = FindSensitiveKey(map[string]any{"a": "x\x00y"})
	assertBizError(t, err, CodeInvalidPayload, 422, "$.a: 字符串含 NUL 字符，JSONB 不接受", map[string]any{})

	_, err = FindSensitiveKey(map[string]any{"a": []any{math.Inf(1)}})
	assertBizError(t, err, CodeInvalidPayload, 422, "$.a[0]: 非有限浮点数 inf 不能入链", map[string]any{})
}

// Python 里进不了 payload 的类型（dict 的键不是 str、set、bytes、datetime……）在 Go 里是另一些类型：
// 这里保证它们在任何哈希 / 入库之前被拒，错误里只报位置和类型名，不报值。
func TestUnsupportedTypesAreRejectedBeforeHashing(t *testing.T) {
	values := []any{
		struct{ A int }{1}, []int{1}, map[int]any{1: "x"}, map[string]string{"k": "v"},
		float32(1.5), uint16(7), uint64(1 << 63), []byte("secret-ish"), time.Now(),
		make(chan int), func() {}, complex128(1 + 2i),
	}
	for _, v := range values {
		_, err := CanonicalPayload(map[string]any{"v": v})
		want := fmt.Sprintf("$.v: 不支持的类型 %s", fmt.Sprintf("%T", v))
		assertBizError(t, err, CodeInvalidPayload, 422, want, map[string]any{})
	}

	_, err := CanonicalPayload(map[string]any{"a": []any{1, map[string]any{"b": []any{[]int{1}}}}})
	assertBizError(t, err, CodeInvalidPayload, 422, "$.a[1].b[0]: 不支持的类型 []int", map[string]any{})
}

// 顶层不是对象：Python 的五种（list / str / int / float / bool）在 golden_test.go，这里是 Go 才有的几种。
func TestNonObjectTopLevelIsRejected(t *testing.T) {
	for _, v := range []any{[]any{}, []string{}, json.Number("1"), float64(1.5), int64(1), struct{}{}} {
		_, err := CanonicalPayload(v)
		assertBizError(t, err, CodeInvalidPayload, 422, "payload 必须是 JSON 对象，得到 "+py.TypeName(v), map[string]any{})
	}
}

func TestNilPayloadMeansEmptyObject(t *testing.T) {
	for _, payload := range []any{nil, (*py.OD)(nil)} {
		canonical, err := CanonicalPayload(payload)
		if err != nil || canonical != "{}" {
			t.Errorf("CanonicalPayload(%v) = (%q, %v)，应为 (\"{}\", nil)", payload, canonical, err)
		}
	}
}

// 服务层自己拼 payload 时会用的几种 Go 值：int / int64 / []string / 字符串数组，规范 JSON 与 Python 的写法一致。
func TestCanonicalPayloadAcceptsServiceBuiltValues(t *testing.T) {
	cases := []struct {
		payload any
		want    string
	}{
		{map[string]any{"n": 12, "big": int64(1 << 40), "neg": -3, "s": "x", "b": true, "nil": nil},
			`{"b":true,"big":1099511627776,"n":12,"neg":-3,"nil":null,"s":"x"}`},
		{map[string]any{"list": []string{"b", "a"}, "empty": []string{}}, `{"empty":[],"list":["b","a"]}`},
		{py.NewOD("z", 1, "a", py.NewOD("y", 2, "b", 3)), `{"a":{"b":3,"y":2},"z":1}`},
	}
	for _, c := range cases {
		got, err := CanonicalPayload(c.payload)
		if err != nil {
			t.Fatalf("CanonicalPayload(%v) 报错: %v", c.payload, err)
		}
		if got != c.want {
			t.Errorf("得到 %s，应为 %s", got, c.want)
		}
	}
}

// 敏感键的错误里只带键路径，不带值（Python 测试的同名不变量）。
func TestSensitiveErrorNeverCarriesTheValue(t *testing.T) {
	const value = "sk-live-NEVER-IN-CHAIN-0123456789"
	_, err := CanonicalPayload(map[string]any{"nested": map[string]any{"refresh_token": value}})
	e, ok := domain.AsError(err)
	if !ok {
		t.Fatalf("应当是业务错误: %v", err)
	}
	if e.Code != CodeSensitivePayload || e.Status != 422 {
		t.Fatalf("code / 状态：%s %d", e.Code, e.Status)
	}
	if got := e.Message + fmt.Sprint(e.Details); strings.Contains(got, value) {
		t.Errorf("错误里带出了敏感值: %s", got)
	}
	if e.Details["key_path"] != "$.nested.refresh_token" {
		t.Errorf("key_path：%v", e.Details["key_path"])
	}
}
