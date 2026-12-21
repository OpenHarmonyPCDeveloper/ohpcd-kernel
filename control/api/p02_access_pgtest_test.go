package api_test

import (
	"fmt"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apitest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apptest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"net/http"
	"testing"
)

// 内核的测试（经接口层走 HTTP、真库）

func TestP02_PG_TheFiveReadOnlyRoutesAsTheyStand(t *testing.T) {
	e := apptest.New(t)
	bare := e.Submit(nil, nil) // 一个不带仓库的任务：普通用户看不到
	// 普通用户 alice 自己申请接入的仓库，以及这个仓库上的一个任务
	mineRepo := raConnected(e, apitest.Plain, "ohpcd/p02-mine", nil)
	mine := e.Submit(nil, py.NewOD("repo_id", apitest.Str(mineRepo, "repo_id")))
	admin, plain := e.UserHeaders(apitest.Admin), e.UserHeaders(apitest.Plain)

	get := func(path string, headers map[string]string) apitest.Resp {
		return e.Send(http.MethodGet, path, headers, nil, "")
	}
	cases := []struct {
		what string
		path string
		bare int // 普通用户问不带仓库的那个任务
		mine int // 普通用户问自己仓库上的那个任务
	}{
		{"任务列表", "/v1/tasks", 200, 200},
		{"任务详情", "/v1/tasks/%s", 404, 200},
		{"任务轨迹", "/v1/audit/tasks/%s/events", 404, 200},
		{"按任务校验审计链", "/v1/audit/tasks/%s/verify", 404, 200},
		{"仓库列表", "/v1/repositories", 200, 200},
	}
	for _, c := range cases {
		path := c.path
		if c.bare != c.mine {
			path = fmt.Sprintf(c.path, bare)
		}
		if got := get(path, admin).Status; got != 200 {
			t.Errorf("%s：管理员应能访问，得到 %d", c.what, got)
		}
		if got := get(path, plain).Status; got != c.bare {
			t.Errorf("%s（不带仓库的任务）：普通用户按现行规则应得到 %d，得到 %d", c.what, c.bare, got)
		}
		if got := get(path, nil).Status; got != 401 {
			t.Errorf("%s：未登录应被拒（401），得到 %d", c.what, got)
		}
		if c.bare != c.mine {
			if got := get(fmt.Sprintf(c.path, mine), plain).Status; got != c.mine {
				t.Errorf("%s（自己仓库上的任务）：普通用户应得到 %d，得到 %d", c.what, c.mine, got)
			}
		}
	}

	// 任务列表：普通用户看到的只有自己仓库上的任务——不带仓库的那个不在里面
	tasks := apitest.OD(t, e.OK(get("/v1/tasks", plain), 200), "任务列表")
	ids := []string{}
	for _, item := range apitest.List(t, tasks, "items") {
		ids = append(ids, apitest.Str(apitest.OD(t, item, "列表项"), "task_id"))
	}
	if apitest.IntAt(t, tasks, "total") != 1 || len(ids) != 1 || ids[0] != mine {
		t.Errorf("普通用户的任务列表应只有自己仓库上的那一个任务：total=%d，task_id=%v", apitest.IntAt(t, tasks, "total"), ids)
	}
	// 仓库列表：普通用户看到的只有自己申请接入的仓库
	repos := apitest.OD(t, e.OK(get("/v1/repositories", plain), 200), "仓库列表")
	if apitest.IntAt(t, repos, "total") != 1 {
		t.Errorf("普通用户的仓库列表应只有自己申请接入的那一个仓库，得到 %d 个", apitest.IntAt(t, repos, "total"))
	}
	// 看不到的任务：应答与任务真的不存在时相同
	errPart := e.Fail(get("/v1/tasks/"+bare, plain), 404, "not_found")
	if apitest.Str(errPart, "message") == "" {
		t.Error("404 的应答应有一句说明")
	}
}
