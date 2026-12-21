package api_test

import (
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apitest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apptest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"net/http"
	"testing"
)

// 内核的测试（经接口层走 HTTP、真库）

// secRegisterAs：凭票据登记（或重新登记）一个工位，登记成的协议版本由 protocol 给。
func secRegisterAs(e *apitest.Env, secret, hostname, protocol string) apitest.Resp {
	e.T.Helper()
	return e.Call(http.MethodPost, "/v1/runners/register", nil, py.NewOD(
		"ticket_secret", secret, "hostname", hostname, "os", "linux", "capabilities", apitest.Caps,
		"max_concurrent_tasks", apitest.Num(1), "version", apitest.Version, "isolation_level", "strong",
		"protocol_version", protocol))
}

func TestSecfixReRegistrationRecordsTheProtocolVersion(t *testing.T) {
	e := apptest.New(t)
	secret := apitest.Str(secIssue(e, py.NewOD("hostname", "build-13")), "secret")

	// 登记成 1.3，再重新登记成 1.1：还是同一个工位
	first := apitest.OD(t, e.OK(secRegisterAs(e, secret, "build-13", "1.3"), 200), "register")
	second := apitest.OD(t, e.OK(secRegisterAs(e, secret, "build-13", "1.1"), 200), "register")
	workerID := apitest.Str(first, "worker_id")
	if apitest.Str(second, "worker_id") != workerID {
		t.Fatalf("重新登记换了一个工位：%s → %s", workerID, apitest.Str(second, "worker_id"))
	}

	// 审计链上看得出这次变化：两条 worker.registered 的协议版本依次是 1.3、1.1
	payloads := secRegisteredPayloads(e, workerID)
	if len(payloads) != 2 {
		t.Fatalf("工位链上 worker.registered 有 %d 条，应为 2 条", len(payloads))
	}
	if got := apitest.Val(payloads[0], "protocol_version"); got != domain.Protocol13 {
		t.Errorf("首次登记的协议版本记成了 %v，应为 1.3（%s）", got, py.Repr(payloads[0]))
	}
	if got := apitest.Val(payloads[1], "protocol_version"); got != domain.Protocol11 {
		t.Errorf("重新登记的协议版本记成了 %v，应为 1.1（%s）", got, py.Repr(payloads[1]))
	}
	if apitest.Val(payloads[1], "re_registered") != true {
		t.Errorf("重新登记的那一条应记 re_registered=true：%s", py.Repr(payloads[1]))
	}
	// 工位行上的协议版本跟着最后一次登记走（1.1 的次版本号是 11）
	rows := e.Values("SELECT protocol_minor::text FROM workers WHERE worker_id = $1", pgtest.MustUUID(e.T, workerID))
	if len(rows) != 1 || len(rows[0]) != 1 || rows[0][0] != "11" {
		t.Errorf("工位行上的协议次版本是 %v，应为 11", rows)
	}

	// 不认的版本（登记接受 1.0、1.1、1.2 与 1.3）：422，审计链上不多事件
	e.Fail(secRegisterAs(e, secret, "build-13", "1.9"), 422, domain.CodeValidation)
	if n := len(secRegisteredPayloads(e, workerID)); n != 2 {
		t.Errorf("被拒的登记不该在工位链上留事件：worker.registered 有 %d 条，应为 2 条", n)
	}
}
