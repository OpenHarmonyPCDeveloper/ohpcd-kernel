package registry

// 工位登记的审计事件带着协议版本。不连库的部分在这里核载荷；
// 「登记 → 重新登记成别的版本」在工位链上留下什么，在 register_protocol_audit_pg_test.go。

import (
	"slices"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// 一次登记的事实（夹具值，不是真实凭据）。
func sampleRegistration(protocolMinor int, reRegister bool) registeredEvent {
	return registeredEvent{
		tenantID: "tenant-1", hostname: "build-01", os: "linux", isolationLevel: "strong",
		capabilities: []string{"shell", "python"}, maxConcurrentTasks: 2, version: "runner-protocol/1.3",
		ticketID: "ticket-1", jti: "jti-placeholder", reRegister: reRegister, protocolMinor: protocolMinor,
	}
}

// 载荷里写的是这一次登记成的协议版本；次版本号到文本的折算与工位列表用的是同一个函数。
func TestRegisteredPayloadCarriesTheProtocolVersion(t *testing.T) {
	for minor, want := range map[int]string{
		domain.ProtocolMin10: "1.0", domain.ProtocolMin11: "1.1", domain.ProtocolMin13: "1.3",
	} {
		p := registeredPayload(sampleRegistration(minor, false))
		if got := p.Vals["protocol_version"]; got != want {
			t.Errorf("登记成次版本 %d：载荷里的 protocol_version 应是 %s，得到 %v", minor, want, got)
		}
		if domain.ProtocolName(minor) != want {
			t.Errorf("折算函数对次版本 %d 给的不是 %s", minor, want)
		}
	}
}

// 没带 protocol_version 的登记按 1.0 记；键的顺序固定，protocol_version 与 registered_by 排在最后；载荷能进审计链。
func TestRegisteredPayloadKeepsTheExistingKeysAndAppendsTheProtocol(t *testing.T) {
	p := registeredPayload(sampleRegistration(domain.ProtocolMin10, false))
	want := []string{
		"tenant_id", "hostname", "os", "isolation_level", "capabilities", "task_types",
		"max_concurrent_tasks", "version", "ticket_id", "jti", "re_registered", "worker_group_id",
		"revoked_tokens", "protocol_version", "registered_by",
	}
	if !slices.Equal(p.Keys, want) {
		t.Errorf("载荷的键应是 %v\n得到 %v", want, p.Keys)
	}
	if p.Vals["protocol_version"] != domain.Protocol10 {
		t.Errorf("没带 protocol_version 的登记应记成 %s，得到 %v", domain.Protocol10, p.Vals["protocol_version"])
	}
	if _, has := p.Vals["registered_by"]; !has {
		t.Errorf("载荷里应有登记人 registered_by（迁移 031）")
	}
	if _, err := audit.CanonicalPayload(p); err != nil {
		t.Errorf("这条载荷应当能进审计链，被拒：%v", err)
	}
}

// 登记人原样进载荷：有就是那个用户名，没有（查不到签发人的工位）就是 null。
func TestRegisteredPayloadCarriesTheRegistrant(t *testing.T) {
	issuer := "zhang-san"
	first := registeredPayload(sampleRegistration(domain.ProtocolMin13, false))
	if got := first.Vals["registered_by"]; got != nil {
		t.Errorf("没有登记人时 registered_by 应是 null，得到 %v", got)
	}
	again := sampleRegistration(domain.ProtocolMin13, true)
	again.registeredBy = &issuer
	if got := registeredPayload(again).Vals["registered_by"]; got != issuer {
		t.Errorf("重新登记应沿用原来的登记人 %q，得到 %v", issuer, got)
	}
}

// 从 1.3 重新登记成 1.1：两条载荷里的协议版本分别是 1.3 与 1.1，后一条 re_registered 为真。
func TestRegisteredPayloadShowsADowngradeOnReRegistration(t *testing.T) {
	first := registeredPayload(sampleRegistration(domain.ProtocolMin13, false))
	again := registeredPayload(sampleRegistration(domain.ProtocolMin11, true))
	if first.Vals["protocol_version"] != domain.Protocol13 || first.Vals["re_registered"] != false {
		t.Errorf("首次登记：protocol_version=%v re_registered=%v，应为 1.3 / false",
			first.Vals["protocol_version"], first.Vals["re_registered"])
	}
	if again.Vals["protocol_version"] != domain.Protocol11 || again.Vals["re_registered"] != true {
		t.Errorf("重新登记：protocol_version=%v re_registered=%v，应为 1.1 / true",
			again.Vals["protocol_version"], again.Vals["re_registered"])
	}
}
