package control

// 控制面要监听的不是回环地址时，密钥的硬性要求不管环境是 dev / test / prod 都要满足
// （ListenFault，由启动入口在拿到监听地址之后调用；这里直接调用）。回环地址上的开发部署不受这一项约束。

import (
	"strings"
	"testing"
)

// hardened：与 prodOK 同一组取值，环境换成 env。
func hardened(env string) map[string]string {
	m := prodOK()
	m["OHPCD_CONTROL_ENV"] = env
	return m
}

// remoteHosts：不算回环地址的几种监听地址（任意地址、IPv6 任意地址、空串、内网地址、主机名）。
var remoteHosts = []string{"0.0.0.0", "::", "", "192.168.0.20", "control.example.test"}

// 监听回环地址：dev / test 保持宽松（没设密钥也能启动）。
func TestListenFault_LoopbackKeepsTheLenientRules(t *testing.T) {
	for _, env := range []string{"dev", "test"} {
		s := wantOK(t, map[string]string{"OHPCD_CONTROL_ENV": env})
		for _, host := range []string{"127.0.0.1", "127.8.8.8", "localhost", "LOCALHOST", "::1"} {
			if msg := ListenFault(s, host); msg != "" {
				t.Errorf("env=%s 监听 %s：不该有硬性要求，得到 %q", env, host, msg)
			}
		}
	}
}

// 监听的不是回环地址：dev / test 也按 prod 的那一套检查，报的第一条与 prod 的第一条是同一件事，只是说法不同。
func TestListenFault_OffTheLoopbackNeedsWhatProdNeeds(t *testing.T) {
	for _, env := range []string{"dev", "test"} {
		s := wantOK(t, map[string]string{"OHPCD_CONTROL_ENV": env})
		for _, host := range remoteHosts {
			if msg := ListenFault(s, host); msg != listenFaultWhy+"必须设置 OHPCD_CONTROL_JWT_SECRET" {
				t.Errorf("env=%s 监听 %q、没设密钥：得到 %q", env, host, msg)
			}
		}
		// 该设的都设了：通过
		s = wantOK(t, hardened(env))
		for _, host := range remoteHosts {
			if msg := ListenFault(s, host); msg != "" {
				t.Errorf("env=%s 监听 %q、密钥齐全：不该报 %q", env, host, msg)
			}
		}
	}
}

// prod 的每一条硬性要求在非回环监听时同样生效：同一份配置，这里报的与 prod 报的逐条对应。
func TestListenFault_EveryProdRuleApplies(t *testing.T) {
	for _, c := range []struct {
		name string
		want string
		edit func(m map[string]string)
	}{
		{"没有凭据加密密钥", "必须设置 OHPCD_CONTROL_CREDENTIAL_ENCRYPTION_KEY",
			func(m map[string]string) { delete(m, "OHPCD_CONTROL_CREDENTIAL_ENCRYPTION_KEY") }},
		{"两把密钥相同", "jwt_secret 与 credential_encryption_key 不得相同",
			func(m map[string]string) { m["OHPCD_CONTROL_CREDENTIAL_ENCRYPTION_KEY"] = goodSec }},
		{"租约参数改过", "的租约参数固定为",
			func(m map[string]string) { m["OHPCD_CONTROL_LEASE_TTL_SECONDS"] = "600" }},
		{"没有内部令牌", "必须设置 OHPCD_CONTROL_INTERNAL_TOKEN",
			func(m map[string]string) { delete(m, "OHPCD_CONTROL_INTERNAL_TOKEN") }},
		{"没有门户密钥", "必须设置 OHPCD_CONTROL_PORTAL_JWT_SECRET",
			func(m map[string]string) { delete(m, "OHPCD_CONTROL_PORTAL_JWT_SECRET") }},
		{"内部令牌与别的密钥相同", "jwt_secret / credential_encryption_key / internal_token / portal_jwt_secret 不得相同",
			func(m map[string]string) { m["OHPCD_CONTROL_INTERNAL_TOKEN"] = goodSec }},
		{"服务令牌与别的密钥相同", "service_tokens[gw] 不得与其它密钥相同",
			func(m map[string]string) { m["OHPCD_CONTROL_SERVICE_TOKENS"] = "gw:" + goodSec }},
		{"没有管理员", "必须设置 OHPCD_CONTROL_ADMIN_USERNAMES",
			func(m map[string]string) { delete(m, "OHPCD_CONTROL_ADMIN_USERNAMES") }},
	} {
		m := hardened("dev")
		c.edit(m)
		s := wantOK(t, m) // dev 环境下配置校验本身是过的——拦住它的只能是监听地址这一步
		got := ListenFault(s, "0.0.0.0")
		if !strings.Contains(got, c.want) {
			t.Errorf("%s：得到 %q，应含 %q", c.name, got, c.want)
		}
		// 同一份配置放到 prod 下报的是同一条（「prod 环境」换成这里的说法之后逐字相同；「不得相同」那几条两边本来
		// 就不带环境的说法）
		if prod := prodFault(s); prod == "" || strings.Replace(prod, "prod 环境", listenFaultWhy, 1) != got {
			t.Errorf("%s：非回环监听报 %q，prod 报 %q，两条对不上", c.name, got, prod)
		}
		// 回环地址上同一份配置不被拦
		if msg := ListenFault(s, "127.0.0.1"); msg != "" {
			t.Errorf("%s：监听回环地址时不该报 %q", c.name, msg)
		}
	}
}
