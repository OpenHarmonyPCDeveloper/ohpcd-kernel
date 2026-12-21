package api_test

import (
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apitest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"net/http"
	"strings"
	"testing"
)

// 测试辅助：原来 api 包的测试文件里几个文件共用的那一些，按需要取来；在这个仓库里只在这里定义一次。

// drainTaskEnqueued：把留着的「任务入库」信号收走，免得上一个用例的叫醒串到这一个里。
func drainTaskEnqueued() {
	for {
		select {
		case <-control.TaskEnqueued():
		default:
			return
		}
	}
}

// raRegisterWith：用一张已经签好的票据经 HTTP 登记一台 strong 的工位——登记人就是签票据的那个人。
// 认 CI 作业：有 linux 能力、接 ci.actions 类型的任务；slots 是同时最多跑几个任务。
func raRegisterWith(e *apitest.Env, secret, hostname string, slots int64) *apitest.Worker {
	e.T.Helper()
	data := apitest.OD(e.T, e.OK(e.Call(http.MethodPost, "/v1/runners/register", nil, py.NewOD(
		"ticket_secret", secret, "hostname", hostname, "os", "linux",
		"capabilities", []any{"linux", "shell"}, "task_types", []any{"ci.actions"},
		"max_concurrent_tasks", apitest.Num(slots), "version", apitest.Version, "isolation_level", "strong")), 200), "register")
	if apitest.Str(data, "tenant_id") != apitest.DefaultTenant || apitest.Str(data, "worker_token") == "" {
		e.T.Fatalf("register 的应答不对：%s", py.Repr(data))
	}
	return &apitest.Worker{Env: e, WorkerID: apitest.Str(data, "worker_id"), Token: apitest.Str(data, "worker_token"),
		Hostname: hostname, Isolation: "strong"}
}

// raPublicMachine：平台运营的公共机器——平台管理员（夹具里的管理员）签一张登记票据、登记一台 strong 的工位。
// 不指定工位组，落进租户的默认组（对全部仓库可用）：登记人是平台管理员、所在的组又对全部仓库开放，按规则它就是
// 公共机器，能接各个仓库的降级任务。降最低隔离级别的前提也把它算作能接降级任务的工位。
func raPublicMachine(e *apitest.Env, hostname string) *apitest.Worker {
	e.T.Helper()
	ticket := apitest.OD(e.T, e.OK(e.Call(http.MethodPost, "/v1/runners/join-tickets", e.UserHeaders(apitest.Admin), py.NewOD()), 200),
		"平台管理员签发的登记票据")
	return raRegisterWith(e, apitest.Str(ticket, "secret"), hostname, 1)
}

// gStrList：金样里的字符串数组。
func gStrList(t *testing.T, items []any, what string) []string {
	t.Helper()
	out := make([]string, 0, len(items))
	for _, item := range items {
		text, ok := item.(string)
		if !ok {
			t.Fatalf("%s 里有一项不是字符串：%T", what, item)
		}
		out = append(out, text)
	}
	return out
}

// ciWantRole：角色不够的应答——403 repository_role_insufficient，error 对象里带着需要的那项权限。
func ciWantRole(e *apitest.Env, r apitest.Resp, perm string) {
	e.T.Helper()
	part := apitest.OptOD(r.Body, "error")
	if r.Status != http.StatusForbidden || apitest.Val(r.Body, "ok") != false || part == nil ||
		apitest.Str(part, "code") != "repository_role_insufficient" || apitest.Str(part, "required_permission") != perm {
		e.T.Fatalf("想要 403 repository_role_insufficient（需要 %s），得到 %d %s", perm, r.Status, r.Text)
	}
	for _, key := range []string{"code", "message", "fencing_token"} {
		if _, ok := part.Get(key); !ok {
			e.T.Errorf("error 对象里缺 %q：%s", key, r.Text)
		}
	}
}

// runSvcToken：接入层的服务令牌。是单元测试夹具值，不是凭证。
var runSvcToken = "run-svc-" + strings.Repeat("R", 45)

// svcHeaders：接入层（服务令牌）的请求头。
func svcHeaders(e *apitest.Env) map[string]string {
	return map[string]string{"authorization": "Bearer " + runSvcToken}
}

// runWith：把 over 里的键并进 base（值可以是 nil）。
func runWith(base, over *py.OD) *py.OD {
	if over != nil {
		for _, key := range over.Keys {
			base.Set(key, over.Vals[key])
		}
	}
	return base
}

// runPayload：审计载荷（库里是 jsonb，取出来时已转成文本）解成有序对象。
func runPayload(e *apitest.Env, v any) *py.OD {
	e.T.Helper()
	payload, err := py.DecodeJSONOrdered([]byte(accText(e.T, v, "审计载荷")))
	if err != nil {
		e.T.Fatalf("审计载荷不是 JSON：%v", err)
	}
	return apitest.OD(e.T, payload, "审计载荷")
}

// runCount：一张表里有几行。
func runCount(e *apitest.Env, table string) int64 {
	e.T.Helper()
	n, ok := apitest.Int(e.Scalar("SELECT count(*) FROM " + table))
	if !ok {
		e.T.Fatalf("%s 的行数不是整数：%v", table, e.Scalar("SELECT count(*) FROM "+table))
	}
	return n
}

// runPick：取出 od 里的几个键（做局部相等断言用；od 里没有的键不出现，断言自然对不上）。
func runPick(od *py.OD, keys ...string) *py.OD {
	out := py.NewOD()
	for _, key := range keys {
		if v, ok := od.Get(key); ok {
			out.Set(key, v)
		}
	}
	return out
}
