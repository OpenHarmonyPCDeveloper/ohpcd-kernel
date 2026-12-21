package domain

// Runner 协议版本的折算（阶段 1 乙）：工位登记与任务类型带来的版本文本 → 库里的次版本号，以及认领应答里的写法。

import (
	"testing"
)

// 认识的写法：1.0、1.1；空串是「没给」，按 1.0（老工位不带这个字段）
func TestProtocolMinorKnownVersions(t *testing.T) {
	for text, want := range map[string]int{"": ProtocolMin10, Protocol10: ProtocolMin10, Protocol11: ProtocolMin11} {
		minor, err := ProtocolMinor(text)
		if err != nil || minor != want {
			t.Errorf("ProtocolMinor(%q) = %d, %v，应为 %d", text, minor, err, want)
		}
	}
}

// 显式设置最低协议版本时（给任务类型的某个版本设）：空串不合法，其余与 ProtocolMinor 相同
func TestProtocolMinorRequired(t *testing.T) {
	if minor, err := ProtocolMinorRequired(""); err == nil || minor != 0 {
		t.Errorf("显式设置时不给值应当报入参不合法，得到 %d, %v", minor, err)
	}
	for text, want := range map[string]int{Protocol10: ProtocolMin10, Protocol11: ProtocolMin11} {
		minor, err := ProtocolMinorRequired(text)
		if err != nil || minor != want {
			t.Errorf("ProtocolMinorRequired(%q) = %d, %v，应为 %d", text, minor, err, want)
		}
	}
	for _, text := range []string{"1", "2", "v1.1"} {
		if _, err := ProtocolMinorRequired(text); err == nil {
			t.Errorf("ProtocolMinorRequired(%q) 应报入参不合法", text)
		}
	}
}

// 别的写法一律不认：不猜（"1"、"1.10"、"v1.1"、"2.0"、"1.1.0"、空白……），回答是 422 的入参不合法
func TestProtocolMinorRejectsUnknownVersions(t *testing.T) {
	for _, text := range []string{"1", "1.10", "v1.1", "2.0", "1.1.0", "1.0 ", " 1.0", "10", "0.9"} {
		minor, err := ProtocolMinor(text)
		if err == nil || minor != 0 {
			t.Errorf("ProtocolMinor(%q) = %d, %v，应报入参不合法", text, minor, err)
		}
		e, ok := AsError(err)
		if !ok || e.Status != 422 || e.Code != CodeValidation {
			t.Errorf("ProtocolMinor(%q) 的错误应是 422 %s，得到 %#v", text, CodeValidation, err)
		}
	}
}

// 认领应答里的写法：10 → 1.0，11 → 1.1（12、13 的写法见 protocol13_test.go）
func TestProtocolName(t *testing.T) {
	for minor, want := range map[int]string{ProtocolMin10: Protocol10, ProtocolMin11: Protocol11, 0: Protocol10} {
		if got := ProtocolName(minor); got != want {
			t.Errorf("ProtocolName(%d) = %q，应为 %q", minor, got, want)
		}
	}
}
