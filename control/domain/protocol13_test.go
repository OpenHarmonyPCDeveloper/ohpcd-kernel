package domain

import "testing"

// Runner 协议 1.2 / 1.3：工位登记时的 protocol_version 另认 1.2（源码直连）与 1.3（按任务的短期凭据）；
// 任务类型的最低协议版本不因此放宽。

// 工位登记：1.0、1.1、1.2、1.3 都认，空串按 1.0
func TestProtocolWorkerMinorKnownVersions(t *testing.T) {
	for text, want := range map[string]int{
		"": ProtocolMin10, Protocol10: ProtocolMin10, Protocol11: ProtocolMin11, Protocol12: ProtocolMin12,
		Protocol13: ProtocolMin13,
	} {
		minor, err := ProtocolWorkerMinor(text)
		if err != nil || minor != want {
			t.Errorf("ProtocolWorkerMinor(%q) = %d, %v，应为 %d", text, minor, err, want)
		}
	}
}

// 工位登记：别的写法都不认，回答是 422 的入参不合法（1.02、1.20 这类只差一点点的写法也不替调用方猜）
func TestProtocolWorkerMinorRejectsUnknownVersions(t *testing.T) {
	for _, text := range []string{"1", "1.02", "1.20", "1.10", "1.4", "2.0", "v1.2", "v1.3", "1.2 ", " 1.3", "10", "0.9"} {
		minor, err := ProtocolWorkerMinor(text)
		if err == nil || minor != 0 {
			t.Errorf("ProtocolWorkerMinor(%q) = %d, %v，应报入参不合法", text, minor, err)
			continue
		}
		if domainErr, ok := err.(*Error); !ok || domainErr.Status != 422 {
			t.Errorf("ProtocolWorkerMinor(%q) 的错误应是 422，得到 %#v", text, err)
		}
	}
}

// 任务类型的最低协议版本不放宽：仍只认 1.0 与 1.1，1.2 与 1.3 都不认（库里 task_types 的 CHECK 也只列了这两个值）
func TestProtocolMinorStillRejects13(t *testing.T) {
	for _, text := range []string{"1.2", Protocol13} {
		if _, err := ProtocolMinor(text); err == nil {
			t.Errorf("ProtocolMinor(%q) 应报入参不合法", text)
		}
		if _, err := ProtocolMinorRequired(text); err == nil {
			t.Errorf("ProtocolMinorRequired(%q) 应报入参不合法", text)
		}
	}
}

// 次版本号 → 文本：13 及以上写 1.3，12 写 1.2，11 写 1.1，其余 1.0
func TestProtocolNameIncludes13(t *testing.T) {
	for minor, want := range map[int]string{
		0: Protocol10, 9: Protocol10, ProtocolMin10: Protocol10, ProtocolMin11: Protocol11,
		ProtocolMin12: Protocol12, ProtocolMin13: Protocol13, 14: Protocol13,
	} {
		if got := ProtocolName(minor); got != want {
			t.Errorf("ProtocolName(%d) = %q，应为 %q", minor, got, want)
		}
	}
}
