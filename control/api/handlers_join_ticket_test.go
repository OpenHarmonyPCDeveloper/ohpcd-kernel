package api

// 签发票据时限定主机名（可选的 hostname 键）：处理器这一层的约定。内容的校验在服务层的 hostnameArg
// （credential 包的 ticket_hostname_test.go）；连库的那一遍在 secfix_pgtest_test.go。

import (
	"net/http"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 给了就交给服务层；没给、null 都是不限定；给了但不是字符串 → 422，不走到服务层（不能当成没给——否则管理员
// 以为票据限定了主机名，签出来的却是不限定的）。应答的形状不变。
func TestWorkerGroupJoinTicketHostname(t *testing.T) {
	admin := gwToken(t, "2", "admin")
	const args = gwTenant + `|2|1h0m0s|"admin"|null|` // 交给服务层的实参，最后一段是 hostname
	for _, c := range []struct {
		what string
		body *py.OD // 并进 {max_uses: 2} 的键；nil = 不带 hostname
		seen string // 交给服务层的实参里 hostname 那一段
		code string // 非空 = 期望的错误码
	}{
		{"给了主机名", py.NewOD("hostname", "build-01"), `"build-01"`, ""},
		{"没给", nil, `null`, ""},
		{"null", py.NewOD("hostname", nil), `null`, ""},
		{"不是字符串（整数）", py.NewOD("hostname", int64(5)), "", domain.CodeValidation},
		{"不是字符串（数组）", py.NewOD("hostname", []any{"build-01"}), "", domain.CodeValidation},
	} {
		e := newGwEnv(t)
		r := e.send(http.MethodPost, "/v1/runners/join-tickets", admin,
			runWith(py.NewOD("max_uses", int64(2)), c.body))
		if c.code != "" {
			dsWant(t, r, 422, c.code)
			if got, called := e.seen["ticket"]; called {
				t.Errorf("%s：不该走到服务层，交给它的实参却是 %s", c.what, got)
			}
			continue
		}
		reply := dsWant(t, r, 200, "")
		if want := args + c.seen; e.seen["ticket"] != want {
			t.Errorf("%s：交给服务层的实参是 %s，应为 %s", c.what, e.seen["ticket"], want)
		}
		if _, has := reply.data.Get("hostname"); has {
			t.Errorf("%s：应答里多出了 hostname（应答的形状不变）", c.what)
		}
	}
}
