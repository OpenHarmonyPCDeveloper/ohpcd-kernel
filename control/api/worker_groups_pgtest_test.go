package api_test

import (
	"fmt"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apitest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apptest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/worker_groups"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	pgx "github.com/jackc/pgx/v5"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
)

// 内核的测试（经接口层走 HTTP、真库）

const (
	wgBase       = "/v1/worker-groups"
	wgNoSuchUUID = "00000000-0000-4000-8000-000000000000"
	wgSHA        = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	wgGrouped = `
on: push
jobs:
  build:
    runs-on: {group: Team A}
    steps:
      - run: make build
  gated:
    needs: build
    runs-on: {group: no-such-team}
    steps:
      - run: make test
  after:
    needs: gated
    runs-on: ubuntu-latest
    steps:
      - run: make publish
`
	wgUngranted = "on: push\njobs:\n  a:\n    runs-on: {group: Builders}\n    steps:\n      - run: echo\n"
	wgHello     = "on: push\njobs:\n  hello:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n"
)

// newGroupEnv：验收套件的环境，停在「租户还没有默认组」。
func newGroupEnv(t *testing.T) *apitest.Env {
	t.Helper()
	return apptest.NewOpts(t, apitest.Options{Env: nil, EnsureTenant: false})
}

// wgGet / wgSend：不带请求体的请求（GET、DELETE）。
func wgGet(e *apitest.Env, path string, headers map[string]string) apitest.Resp {
	return e.Send(http.MethodGet, path, headers, nil, "")
}

func wgSend(e *apitest.Env, method, path string, headers map[string]string) apitest.Resp {
	return e.Send(method, path, headers, nil, "")
}

// wgAddGroup：管理员新建一个组（over 并进请求体）。
func wgAddGroup(e *apitest.Env, name string, over *py.OD) *py.OD {
	e.T.Helper()
	return apitest.OD(e.T, e.OK(e.Call(http.MethodPost, wgBase, e.UserHeaders(apitest.Admin), runWith(py.NewOD("name", name), over)), 200),
		"新建的工位组")
}

// wgListGroups：工位组列表。
func wgListGroups(e *apitest.Env) []*py.OD {
	e.T.Helper()
	data := apitest.OD(e.T, e.OK(wgGet(e, wgBase, e.UserHeaders(apitest.Admin)), 200), "工位组列表")
	return wgGroups(e.T, data)
}

func wgGroups(t *testing.T, data *py.OD) []*py.OD {
	t.Helper()
	items := apitest.List(t, data, "items")
	out := make([]*py.OD, 0, len(items))
	for _, item := range items {
		out = append(out, apitest.OD(t, item, "工位组"))
	}
	return out
}

// wgDefaults：默认组的名字（按列表的次序）。
func wgDefaults(items []*py.OD) []string {
	out := []string{}
	for _, item := range items {
		if apitest.Val(item, "is_default") == true {
			out = append(out, apitest.Str(item, "name"))
		}
	}
	return out
}

func wgNames(items []*py.OD) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, apitest.Str(item, "name"))
	}
	return out
}

// wgGroupEvents：系统链上与工位组有关的事件（按先后）。
func wgGroupEvents(e *apitest.Env) []*py.OD {
	e.T.Helper()
	rows := e.Values("SELECT event_type, actor, payload::text FROM audit_events " +
		"WHERE chain_id = 'system' AND event_type LIKE 'worker_group.%' ORDER BY seq")
	out := make([]*py.OD, 0, len(rows))
	for _, row := range rows {
		out = append(out, py.NewOD("event_type", row[0], "actor", row[1], "payload", runPayload(e, row[2])))
	}
	return out
}

func wgEventTypes(events []*py.OD) []string {
	out := make([]string, 0, len(events))
	for _, event := range events {
		out = append(out, apitest.Str(event, "event_type"))
	}
	return out
}

// wgNewTenant：建一个租户（ensure_tenant），返回 tenant_id。
func wgNewTenant(e *apitest.Env, name string) string {
	e.T.Helper()
	id, err := pgtest.Run(e.DB, func(tx pgx.Tx) (string, error) {
		return e.Svc.Registry.EnsureTenant(e.Ctx, tx, name)
	})
	e.DB.Must(err)
	return id
}

// wgNewRepo：登记一个仓库（接入平台 atomgit），返回 repo_id。
func wgNewRepo(e *apitest.Env, fullName, tenantID string) string {
	e.T.Helper()
	id, err := pgtest.Run(e.DB, func(tx pgx.Tx) (string, error) {
		repo, err := e.Svc.Registry.UpsertRepository(e.Ctx, tx, tenantID, "atomgit", fullName, "wg-test")
		if err != nil {
			return "", err
		}
		return repo.RepoID, nil
	})
	e.DB.Must(err)
	return id
}

// wgTicket：管理员签一张注册票据（max_uses 缺省 8）。over 并进请求体；模型不认识的键被忽略（同 pydantic 的缺省）。
func wgTicket(e *apitest.Env, over *py.OD) *py.OD {
	e.T.Helper()
	return apitest.OD(e.T, e.OK(e.Call(http.MethodPost, "/v1/runners/join-tickets", e.UserHeaders(apitest.Admin),
		runWith(py.NewOD("max_uses", apitest.Num(8)), over)), 200), "注册票据")
}

// wgRegisterWith：凭一张票据登记一个认 ci.actions 的工位，返回登记应答。
func wgRegisterWith(e *apitest.Env, secret, hostname string, slots int) *py.OD {
	e.T.Helper()
	body := py.NewOD("ticket_secret", secret, "hostname", hostname, "os", "linux",
		"capabilities", []any{"linux", "shell"}, "max_concurrent_tasks", apitest.Num(int64(slots)),
		"version", "wg-test", "isolation_level", "strong", "task_types", []any{"ci.actions"})
	return apitest.OD(e.T, e.OK(e.Call(http.MethodPost, "/v1/runners/register", nil, body), 200), "登记的应答")
}

// wgJoin：签一张票据并登记工位（slots 个并发位）。groupID 为空时票据不指定组，工位进租户的默认组。
func wgJoin(e *apitest.Env, hostname, groupID string, slots int) *apitest.Worker {
	e.T.Helper()
	var over *py.OD
	if groupID != "" {
		over = py.NewOD("worker_group_id", groupID)
	}
	data := wgRegisterWith(e, apitest.Str(wgTicket(e, over), "secret"), hostname, slots)
	return &apitest.Worker{Env: e, WorkerID: apitest.Str(data, "worker_id"), Token: apitest.Str(data, "worker_token"),
		Hostname: hostname, Isolation: "strong"}
}

// wgGroupOf：工位所在的组（库里记的）。
func wgGroupOf(e *apitest.Env, workerID string) string {
	e.T.Helper()
	return wgText(e, "SELECT worker_group_id::text FROM workers WHERE worker_id = $1", "工位所在的组",
		pgtest.MustUUID(e.T, workerID))
}

// wgText：只取一行一列的文本（uuid 这些先在 SQL 里 ::text）。
func wgText(e *apitest.Env, sql, what string, args ...any) string {
	e.T.Helper()
	rows := e.Values(sql, args...)
	if len(rows) != 1 || len(rows[0]) != 1 {
		e.T.Fatalf("%s：应当只有一行，得到 %d 行", what, len(rows))
	}
	text, ok := rows[0][0].(string)
	if !ok {
		e.T.Fatalf("%s 不是文本：%T", what, rows[0][0])
	}
	return text
}

// wgQueuedTask：直接提交一条认 ci.actions 的任务（不走工作流），返回 task_id。repoID / groupID 为空即不指定。
func wgQueuedTask(e *apitest.Env, repoID, groupID string) string {
	e.T.Helper()
	in := scheduler.SubmitInput{
		TenantID:             apitest.DefaultTenant,
		Payload:              py.NewOD("type", "ci.actions", "acceptance", py.NewOD()),
		CapabilitiesRequired: []any{"shell"},
	}
	if repoID != "" {
		in.RepoID = &repoID
	}
	if groupID != "" {
		in.WorkerGroupID = groupID
	}
	taskID, err := pgtest.Run(e.DB, func(tx pgx.Tx) (string, error) {
		id, _, err := e.Svc.Scheduler.SubmitEx(e.Ctx, tx, in)
		return id, err
	})
	e.DB.Must(err)
	return taskID
}

func TestWG1_LifecycleAndExactlyOneDefault(t *testing.T) {
	e := newGroupEnv(t)
	admin := e.UserHeaders(apitest.Admin)
	// 租户刚建好时还没有任何组
	if listed := wgListGroups(e); len(listed) != 0 {
		t.Fatalf("租户刚建好时不该有任何组：%s", py.Repr(listed))
	}
	a := wgAddGroup(e, "Team A", py.NewOD("description", "  构建机  "))
	apitest.Want(t, "组名", apitest.Str(a, "name"), "Team A")
	apitest.Want(t, "说明去掉了首尾空白", apitest.Str(a, "description"), "构建机")
	apitest.Want(t, "可见范围", apitest.Str(a, "visibility"), "selected")
	apitest.Want(t, "is_default", apitest.Val(a, "is_default"), false)
	apitest.Want(t, "worker_count", apitest.IntAt(t, a, "worker_count"), 0)
	apitest.Want(t, "repository_count", apitest.IntAt(t, a, "repository_count"), 0)
	apitest.Want(t, "tenant_id", apitest.Str(a, "tenant_id"), apitest.DefaultTenant)
	apitest.Want(t, "created_by", apitest.Str(a, "created_by"), apitest.Admin)
	if apitest.Str(a, "created_at") == "" {
		t.Errorf("created_at 应当有值：%s", py.Repr(a))
	}
	apitest.Want(t, "updated_by", apitest.Str(a, "updated_by"), apitest.Admin)
	// 详情带着授权的仓库清单（现在还是空的）
	shown := apitest.OD(t, e.OK(wgGet(e, wgBase+"/"+apitest.Str(a, "group_id"), admin), 200), "工位组详情")
	apitest.Want(t, "详情里的仓库清单", apitest.Val(shown, "repositories"), []any{})

	// 组名不分大小写
	e.Fail(e.Call(http.MethodPost, wgBase, admin, py.NewOD("name", "team a")), 409, "group_exists")

	// 设为默认：原来那个默认组自动不再是默认，始终只有一个
	b := wgAddGroup(e, "Team B", py.NewOD("visibility", "all", "is_default", true))
	c := wgAddGroup(e, "Team C", py.NewOD("is_default", true))
	listed := wgListGroups(e)
	apitest.Want(t, "默认组", wgDefaults(listed), []string{"Team C"})
	apitest.Want(t, "组的次序", wgNames(listed), []string{"Team C", "Team A", "Team B"})

	// 改名 / 改可见范围：没给的项保持不变
	url := wgBase + "/" + apitest.Str(a, "group_id")
	changed := apitest.OD(t, e.OK(e.Call(http.MethodPatch, url, admin, py.NewOD("name", "Team A2", "visibility", "all")), 200), "改后的组")
	apitest.Want(t, "改名", apitest.Str(changed, "name"), "Team A2")
	apitest.Want(t, "改可见范围", apitest.Str(changed, "visibility"), "all")
	apitest.Want(t, "没给的说明保持不变", apitest.Str(changed, "description"), "构建机")
	apitest.Want(t, "is_default", apitest.Val(changed, "is_default"), false)
	// 改成别的组正在用的名字 → 409；只差大小写的改名是自己，不算重名
	e.Fail(e.Call(http.MethodPatch, url, admin, py.NewOD("name", "TEAM B")), 409, "group_exists")
	renamed := apitest.OD(t, e.OK(e.Call(http.MethodPatch, wgBase+"/"+apitest.Str(b, "group_id"), admin, py.NewOD("name", "team b")), 200), "改名的组")
	apitest.Want(t, "只差大小写的改名", apitest.Str(renamed, "name"), "team b")

	// 默认组不能取消默认；把别的组设为默认后，原来那个就不再是默认
	e.Fail(e.Call(http.MethodPatch, wgBase+"/"+apitest.Str(c, "group_id"), admin, py.NewOD("is_default", false)), 422, "validation_error")
	promoted := apitest.OD(t, e.OK(e.Call(http.MethodPatch, url, admin, py.NewOD("is_default", true)), 200), "设为默认的组")
	apitest.Want(t, "设为默认", apitest.Val(promoted, "is_default"), true)
	apitest.Want(t, "默认组", wgDefaults(wgListGroups(e)), []string{"Team A2"})

	events := wgGroupEvents(e)
	// 新建 3 次；改了 3 次（A 改名与可见范围、B 只差大小写改名、A 设为默认）。
	// 「取消默认」与「改成别人的名字」都被拒绝，不留事件
	apitest.Want(t, "工位组事件的次序", wgEventTypes(events), []string{
		"worker_group.created", "worker_group.created", "worker_group.created",
		"worker_group.updated", "worker_group.updated", "worker_group.updated",
	})
	for i, event := range events {
		apitest.Want(t, fmt.Sprintf("第 %d 条事件的操作人", i+1), apitest.Str(event, "actor"), apitest.Admin)
	}
	first := apitest.OptOD(events[0], "payload")
	apitest.Want(t, "第 1 条事件的组名", apitest.Str(first, "name"), "Team A")
	apitest.Want(t, "第 1 条事件的 is_default", apitest.Val(first, "is_default"), false)
	// 谁顶替了谁是看得出来的
	second := apitest.OptOD(events[1], "payload")
	apitest.Want(t, "第 2 条事件的 is_default", apitest.Val(second, "is_default"), true)
	if _, ok := second.Get("previous_default_group_id"); ok {
		t.Errorf("第一个默认组之前没有别的默认组，事件里不该有 previous_default_group_id：%s", py.Repr(second))
	}
	apitest.Want(t, "第 3 条事件的 previous_default_group_id", apitest.Str(apitest.OptOD(events[2], "payload"), "previous_default_group_id"), apitest.Str(b, "group_id"))
	apitest.Want(t, "第 4 条事件的 changes", apitest.OptOD(apitest.OptOD(events[3], "payload"), "changes"),
		apitest.JSON(t, `{"name": ["Team A", "Team A2"], "visibility": ["selected", "all"]}`))
	apitest.Want(t, "第 5 条事件的 changes", apitest.OptOD(apitest.OptOD(events[4], "payload"), "changes"),
		apitest.JSON(t, `{"name": ["Team B", "team b"]}`))
	last := apitest.OptOD(events[5], "payload")
	apitest.Want(t, "第 6 条事件的 changes", apitest.OptOD(last, "changes"), apitest.JSON(t, `{"is_default": [false, true]}`))
	apitest.Want(t, "第 6 条事件的 previous_default_group_id", apitest.Str(last, "previous_default_group_id"), apitest.Str(c, "group_id"))
}

func TestWG2_DeleteRulesAndMovingWorkers(t *testing.T) {
	e := newGroupEnv(t)
	admin := e.UserHeaders(apitest.Admin)
	main := wgAddGroup(e, "Main", py.NewOD("is_default", true))
	spare := wgAddGroup(e, "Spare", nil)
	w := wgJoin(e, "wg-host-1", apitest.Str(spare, "group_id"), 1)
	apitest.Want(t, "工位进票据指定的组", wgGroupOf(e, w.WorkerID), apitest.Str(spare, "group_id"))

	// 默认组删不掉；组里还有工位也删不掉
	e.Fail(wgSend(e, http.MethodDelete, wgBase+"/"+apitest.Str(main, "group_id"), admin), 409, "default_group")
	e.Fail(wgSend(e, http.MethodDelete, wgBase+"/"+apitest.Str(spare, "group_id"), admin), 409, "group_not_empty")

	// 移组：工位进另一个组，工位链上留下记录
	moveURL := "/v1/workers/" + w.WorkerID
	moved := apitest.OD(t, e.OK(e.Call(http.MethodPatch, moveURL, admin, py.NewOD("worker_group_id", apitest.Str(main, "group_id"))), 200), "移组后的工位")
	apitest.Want(t, "移组后的工位编号", apitest.Str(moved, "worker_id"), w.WorkerID)
	apitest.Want(t, "移组后的组", apitest.Str(apitest.OptOD(moved, "worker_group"), "group_id"), apitest.Str(main, "group_id"))
	apitest.Want(t, "移组后的组名", apitest.Str(apitest.OptOD(moved, "worker_group"), "name"), "Main")
	apitest.Want(t, "库里记的组", wgGroupOf(e, w.WorkerID), apitest.Str(main, "group_id"))
	movedEvents := func() []*py.OD {
		trail := e.Values("SELECT event_type, actor, payload::text FROM audit_events WHERE chain_id = $1 ORDER BY seq", w.WorkerID)
		out := []*py.OD{}
		for _, row := range trail {
			if row[0] == "worker_group.moved" {
				out = append(out, py.NewOD("actor", row[1], "payload", runPayload(e, row[2])))
			}
		}
		return out
	}
	moves := movedEvents()
	if len(moves) != 1 {
		t.Fatalf("工位链上应当恰好有一条 worker_group.moved，得到 %d 条", len(moves))
	}
	apitest.Want(t, "移组的操作人", apitest.Str(moves[0], "actor"), apitest.Admin)
	apitest.Want(t, "移组的载荷", apitest.OptOD(moves[0], "payload"), apitest.JSON(t, fmt.Sprintf(
		`{"from_group_id": %q, "to_group_id": %q, "to_group_name": "Main"}`, apitest.Str(spare, "group_id"), apitest.Str(main, "group_id"))))
	// 已经在这个组里再移一次：不变，也不多一条记录
	e.OK(e.Call(http.MethodPatch, moveURL, admin, py.NewOD("worker_group_id", apitest.Str(main, "group_id"))), 200)
	if n := len(movedEvents()); n != 1 {
		t.Errorf("重复移组不该多出记录：worker_group.moved 有 %d 条", n)
	}

	// 工位列表（仅管理员）里看得到工位所在的组
	listed := apitest.OD(t, e.OK(wgGet(e, "/v1/workers", admin), 200), "工位列表")
	apitest.Want(t, "工位总数", apitest.IntAt(t, listed, "total"), 1)
	items := apitest.List(t, listed, "items")
	if len(items) != 1 {
		t.Fatalf("工位列表应当只有一项：%s", py.Repr(listed))
	}
	apitest.Want(t, "列表里的工位", apitest.Str(apitest.OD(t, items[0], "工位"), "worker_id"), w.WorkerID)
	apitest.Want(t, "列表里的工位所在的组", apitest.Str(apitest.OptOD(apitest.OD(t, items[0], "工位"), "worker_group"), "name"), "Main")

	// 组空了就能删；删除后查不到，列表里也没有
	e.OK(wgSend(e, http.MethodDelete, wgBase+"/"+apitest.Str(spare, "group_id"), admin), 200)
	e.Fail(wgGet(e, wgBase+"/"+apitest.Str(spare, "group_id"), admin), 404, "not_found")
	apitest.Want(t, "剩下的组", wgNames(wgListGroups(e)), []string{"Main"})
	events := wgGroupEvents(e)
	deleted := events[len(events)-1]
	apitest.Want(t, "最后一条事件的类型", apitest.Str(deleted, "event_type"), "worker_group.deleted")
	apitest.Want(t, "删掉的组", apitest.Str(apitest.OptOD(deleted, "payload"), "name"), "Spare")

	// 工位、组任一不存在 → 404；别的租户的组 → 422，工位留在原来的组里
	e.Fail(e.Call(http.MethodPatch, "/v1/workers/"+wgNoSuchUUID, admin, py.NewOD("worker_group_id", apitest.Str(main, "group_id"))),
		404, "not_found")
	e.Fail(e.Call(http.MethodPatch, moveURL, admin, py.NewOD("worker_group_id", wgNoSuchUUID)), 404, "not_found")
	third := wgNewTenant(e, "wg-third")
	foreign := wgAddGroup(e, "Foreign", py.NewOD("tenant_id", third))
	e.Fail(e.Call(http.MethodPatch, moveURL, admin, py.NewOD("worker_group_id", apitest.Str(foreign, "group_id"))), 422, "validation_error")
	apitest.Want(t, "移组被拒绝后工位还在原来的组里", wgGroupOf(e, w.WorkerID), apitest.Str(main, "group_id"))
}

// WG2B：两处同时把两个组改成同一个名字——预先检查没拦住、改名撞上唯一索引时，仍按重名回答 409。
// 撞了唯一索引之后事务已经坏了，所以改名的语句要在保存点里执行，回查才做得下去。
func TestWG2B_RenameThatSlipsPastThePrecheckAnswers409(t *testing.T) {
	e := newGroupEnv(t)
	a := wgAddGroup(e, "Team A", nil)
	wgAddGroup(e, "Team B", nil)
	// 模拟并发：预先检查的时候还没人占着这个名字——只有第一次「按名字找组」落空，之后的照常
	var calls atomic.Int64
	worker_groups.FindByNameMisses = func(string) bool { return calls.Add(1) == 1 }
	t.Cleanup(func() { worker_groups.FindByNameMisses = nil })

	e.Fail(e.Call(http.MethodPatch, wgBase+"/"+apitest.Str(a, "group_id"), e.UserHeaders(apitest.Admin), py.NewOD("name", "Team B")),
		409, "group_exists")
	// 没有留下半截修改，也没有多出事件
	apitest.Want(t, "改名被拒绝后的组", wgNames(wgListGroups(e)), []string{"Team A", "Team B"})
	if n := len(wgGroupEvents(e)); n != 2 {
		t.Errorf("改名被拒绝不该多出事件：工位组的事件有 %d 条", n)
	}
}

func TestWG3_WhichRepositoriesAGroupMayUse(t *testing.T) {
	e := newGroupEnv(t)
	admin := e.UserHeaders(apitest.Admin)
	builders := wgAddGroup(e, "Builders", nil)
	one := wgNewRepo(e, "acme/one", apitest.DefaultTenant)
	two := wgNewRepo(e, "acme/two", apitest.DefaultTenant)
	url := wgBase + "/" + apitest.Str(builders, "group_id") + "/repositories"
	itemNames := func(data *py.OD) []string {
		items := apitest.List(t, data, "items")
		out := make([]string, 0, len(items))
		for _, item := range items {
			out = append(out, apitest.Str(apitest.OD(t, item, "授权的仓库"), "full_name"))
		}
		return out
	}

	// 整批替换（清单按仓库名排序返回）
	both := apitest.OD(t, e.OK(e.Call(http.MethodPut, url, admin, py.NewOD("repo_ids", []any{two, one})), 200), "整批替换后的清单")
	apitest.Want(t, "授权的仓库", itemNames(both), []string{"acme/one", "acme/two"})
	first := apitest.OD(t, apitest.List(t, both, "items")[0], "授权的仓库")
	apitest.Want(t, "第一项的仓库", apitest.Str(first, "repo_id"), one)
	apitest.Want(t, "授权人", apitest.Str(first, "granted_by"), apitest.Admin)
	if apitest.Str(first, "granted_at") == "" {
		t.Errorf("granted_at 应当有值：%s", py.Repr(first))
	}
	// 加一个已经授权过的仓库不变；收回一个
	e.OK(e.Call(http.MethodPost, url, admin, py.NewOD("repo_id", one)), 200)
	left := apitest.OD(t, e.OK(wgSend(e, http.MethodDelete, url+"/"+one, admin), 200), "收回后的清单")
	apitest.Want(t, "收回后的清单", itemNames(left), []string{"acme/two"})
	shown := apitest.OD(t, e.OK(wgGet(e, wgBase+"/"+apitest.Str(builders, "group_id"), admin), 200), "工位组详情")
	apitest.Want(t, "repository_count", apitest.IntAt(t, shown, "repository_count"), 1)
	repositories := apitest.List(t, shown, "repositories")
	if len(repositories) != 1 {
		t.Fatalf("详情里应当只有一个仓库：%s", py.Repr(shown))
	}
	apitest.Want(t, "详情里的仓库", apitest.Str(apitest.OD(t, repositories[0], "仓库"), "repo_id"), two)

	// 空清单、别的租户的仓库、不存在的仓库 → 422，整批都不写
	e.Fail(e.Call(http.MethodPut, url, admin, py.NewOD("repo_ids", []any{})), 422, "validation_error")
	foreignRepo := wgNewRepo(e, "acme/theirs", wgNewTenant(e, "wg-foreign"))
	for _, bad := range []string{foreignRepo, wgNoSuchUUID} {
		e.Fail(e.Call(http.MethodPut, url, admin, py.NewOD("repo_ids", []any{bad})), 422, "validation_error")
	}
	kept := apitest.OD(t, e.OK(wgGet(e, url, admin), 200), "授权清单")
	apitest.Want(t, "被拒绝后的清单", itemNames(kept), []string{"acme/two"})

	var changes []*py.OD
	for _, event := range wgGroupEvents(e) {
		if apitest.Str(event, "event_type") == "worker_group.repositories_updated" {
			changes = append(changes, apitest.OptOD(event, "payload"))
		}
	}
	if len(changes) < 2 {
		t.Fatalf("repository_updated 事件至少两条，得到 %d 条", len(changes))
	}
	added := []string{one, two}
	slices.Sort(added)
	apitest.Want(t, "第 1 次 repository_updated 的载荷", changes[0], py.NewOD("group_id", apitest.Str(builders, "group_id"),
		"tenant_id", apitest.DefaultTenant, "added", []any{added[0], added[1]}, "removed", []any{}))
	apitest.Want(t, "最后 1 次 added", apitest.List(t, changes[len(changes)-1], "added"), []any{})
	apitest.Want(t, "最后 1 次 removed", apitest.List(t, changes[len(changes)-1], "removed"), []any{one})
	// 只留下两次真正的改动：整批替换、收回 one。重复授权 one 的那一次不留事件
	var removedLists [][]any
	for _, change := range changes {
		removedLists = append(removedLists, apitest.List(t, change, "removed"))
	}
	apitest.Want(t, "各次 removed", removedLists, [][]any{{}, {any(one)}})

	// 仓库详情列出这个仓库用得上的组：对全部仓库开放的，加上授权了这个仓库的
	wgAddGroup(e, "Everyone", py.NewOD("visibility", "all"))
	groupNames := func(repoID string) []string {
		data := apitest.OD(t, e.OK(wgGet(e, "/v1/repo-access/"+repoID, admin), 200), "仓库详情")
		items := apitest.List(t, data, "worker_groups")
		out := make([]string, 0, len(items))
		for _, item := range items {
			out = append(out, apitest.Str(apitest.OD(t, item, "用得上的工位组"), "name"))
		}
		return out
	}
	apitest.Want(t, "one 用得上的组", groupNames(one), []string{"Everyone"})
	apitest.Want(t, "two 用得上的组", groupNames(two), []string{"Builders", "Everyone"})
	data := apitest.OD(t, e.OK(wgGet(e, "/v1/repo-access/"+two, admin), 200), "仓库详情")
	apitest.Want(t, "two 用得上的第一个组", apitest.List(t, data, "worker_groups")[0], apitest.JSON(t, fmt.Sprintf(
		`{"group_id": %q, "name": "Builders", "visibility": "selected", "is_default": false}`, apitest.Str(builders, "group_id"))))
}

func TestWG4_WhoMayManageGroups(t *testing.T) {
	e := newGroupEnv(t)
	for _, who := range []string{apitest.Plain, apitest.Approver} {
		e.Fail(wgGet(e, wgBase, e.UserHeaders(who)), 403, "forbidden")
		e.Fail(e.Call(http.MethodPost, wgBase, e.UserHeaders(who), py.NewOD("name", "x")), 403, "forbidden")
	}
	e.Fail(wgGet(e, wgBase, nil), 401, "auth_required")
	// 工位列表同样只有管理员能看；看板统计也只给管理员或服务令牌（普通用户 403）
	e.Fail(wgGet(e, "/v1/workers", e.UserHeaders(apitest.Plain)), 403, "forbidden")
	e.Fail(wgGet(e, "/v1/stats", e.UserHeaders(apitest.Plain)), 403, "forbidden")
	e.OK(wgGet(e, "/v1/stats", e.UserHeaders(apitest.Admin)), 200)
	// 请求体不合法、租户不存在 → 422，什么都不建
	admin := e.UserHeaders(apitest.Admin)
	for _, body := range []*py.OD{
		py.NewOD("name", "  "),
		py.NewOD("name", "ok", "visibility", "everyone"),
		py.NewOD("name", "ok", "is_default", "yes"),
		py.NewOD("name", "ok", "tenant_id", wgNoSuchUUID),
	} {
		e.Fail(e.Call(http.MethodPost, wgBase, admin, body), 422, "validation_error")
	}
	if listed := wgListGroups(e); len(listed) != 0 {
		t.Errorf("被拒绝的请求不该建出任何组：%s", py.Repr(listed))
	}
}

func TestWG5_TicketsDecideTheGroupOfNewWorkers(t *testing.T) {
	e := newGroupEnv(t)
	admin := e.UserHeaders(apitest.Admin)
	builders := wgAddGroup(e, "Builders", nil)
	inBuilders := wgJoin(e, "wg-ticket-1", apitest.Str(builders, "group_id"), 1)
	apitest.Want(t, "工位进票据指定的组", wgGroupOf(e, inBuilders.WorkerID), apitest.Str(builders, "group_id"))

	// 没指定组的票据：工位进默认组——租户还没有默认组，这时建出来一个名叫 Default 的
	plain := wgJoin(e, "wg-ticket-2", "", 1)
	var defaults []*py.OD
	for _, group := range wgListGroups(e) {
		if apitest.Val(group, "is_default") == true {
			defaults = append(defaults, group)
		}
	}
	if len(defaults) != 1 {
		t.Fatalf("默认组应当恰好一个，得到 %d 个", len(defaults))
	}
	defaultGroup := defaults[0]
	apitest.Want(t, "自动建出来的默认组", apitest.Str(defaultGroup, "name"), "Default")
	apitest.Want(t, "默认组对全部仓库开放", apitest.Str(defaultGroup, "visibility"), "all")
	apitest.Want(t, "不带组的工位进默认组", wgGroupOf(e, plain.WorkerID), apitest.Str(defaultGroup, "group_id"))
	// 再登记一个不带组的工位：进同一个默认组，不会多出第二个默认组
	another := wgJoin(e, "wg-ticket-3", "", 1)
	apitest.Want(t, "第二个不带组的工位", wgGroupOf(e, another.WorkerID), apitest.Str(defaultGroup, "group_id"))
	apitest.Want(t, "默认组", wgDefaults(wgListGroups(e)), []string{"Default"})
	// 指定了组的票据：响应里带着组，明文只出现这一次
	issued := wgTicket(e, py.NewOD("worker_group_id", apitest.Str(builders, "group_id")))
	apitest.Want(t, "票据指定的组", apitest.Str(issued, "worker_group_id"), apitest.Str(builders, "group_id"))
	if apitest.Str(issued, "secret") == "" {
		t.Errorf("票据的应答里应当有明文：%s", py.Repr(issued))
	}
	apitest.Want(t, "票据的租户", apitest.Str(issued, "tenant_id"), apitest.DefaultTenant)
	apitest.Want(t, "票据的次数", apitest.IntAt(t, issued, "max_uses"), 8)

	// 票据指定的组必须属于票据的租户
	foreignTenant := wgNewTenant(e, "wg-foreign")
	foreign := wgAddGroup(e, "Foreign", py.NewOD("tenant_id", foreignTenant))
	e.Fail(e.Call(http.MethodPost, "/v1/runners/join-tickets", admin,
		py.NewOD("max_uses", apitest.Num(8), "worker_group_id", apitest.Str(foreign, "group_id"))), 422, "validation_error")
	// 给别的租户签的票据：登记出来的工位在那个租户的组里
	issued = wgTicket(e, py.NewOD("tenant_id", foreignTenant, "worker_group_id", apitest.Str(foreign, "group_id")))
	apitest.Want(t, "票据的租户", apitest.Str(issued, "tenant_id"), foreignTenant)
	data := wgRegisterWith(e, apitest.Str(issued, "secret"), "wg-foreign-1", 1)
	apitest.Want(t, "登记出来的工位的租户", apitest.Str(data, "tenant_id"), foreignTenant)
	apitest.Want(t, "登记出来的工位所在的组", wgGroupOf(e, apitest.Str(data, "worker_id")), apitest.Str(foreign, "group_id"))

	// 重新登记同一个主机名只更新属性：拿一张为这个主机名签发的、别的组的票据，也不会把工位挪走。
	// 已有的主机名只能用限定它的票据重新登记，不限定的票据会被拒（见 secfix_pgtest_test.go）
	otherTicket := wgTicket(e, py.NewOD("worker_group_id", apitest.Str(builders, "group_id"), "hostname", "wg-ticket-2"))
	data = wgRegisterWith(e, apitest.Str(otherTicket, "secret"), "wg-ticket-2", 1)
	apitest.Want(t, "重新登记还是原来那个工位", apitest.Str(data, "worker_id"), plain.WorkerID)
	apitest.Want(t, "重新登记不换组", wgGroupOf(e, plain.WorkerID), apitest.Str(defaultGroup, "group_id"))
	// 请求体里写了 JoinTicketBody 不认识的键 group_id（校验时忽略）：那张票据其实不带组。
	// 这里钉住「不认识的键被忽略」这件事本身
	ignored := wgTicket(e, py.NewOD("group_id", apitest.Str(builders, "group_id")))
	apitest.Want(t, "不认识的键不生效", apitest.Val(ignored, "worker_group_id"), nil)
}

func TestWG6_ClaimFollowsGroups(t *testing.T) {
	e := newGroupEnv(t)
	admin := e.UserHeaders(apitest.Admin)
	builders := wgAddGroup(e, "Builders", nil) // 只对选定的仓库开放
	everyone := wgAddGroup(e, "Everyone", py.NewOD("visibility", "all"))
	one := wgNewRepo(e, "acme/one", apitest.DefaultTenant)
	two := wgNewRepo(e, "acme/two", apitest.DefaultTenant)
	e.OK(e.Call(http.MethodPut, wgBase+"/"+apitest.Str(builders, "group_id")+"/repositories", admin, py.NewOD("repo_ids", []any{one})), 200)
	inBuilders := wgJoin(e, "wg-claim-1", apitest.Str(builders, "group_id"), 8)
	inEveryone := wgJoin(e, "wg-claim-2", apitest.Str(everyone, "group_id"), 8)
	wantClaim := func(what string, got *apitest.Claimed, wantTask string) {
		t.Helper()
		if wantTask == "" {
			if got != nil {
				t.Errorf("%s：不该领到任务，领到了 %s", what, got.TaskID)
			}
			return
		}
		if got == nil || got.TaskID != wantTask {
			t.Errorf("%s：应当领到 %s，得到 %+v", what, wantTask, got)
		}
	}

	// 没授权给 Builders 的仓库：只有对全部仓库开放的组能领
	task := wgQueuedTask(e, two, "")
	wantClaim("没授权的仓库，Builders 的工位", inBuilders.Claim(), "")
	wantClaim("没授权的仓库，Everyone 的工位", inEveryone.Claim(), task)

	// 授权给 Builders 的仓库：两个组的工位都能领
	task = wgQueuedTask(e, one, "")
	wantClaim("授权的仓库，Builders 的工位", inBuilders.Claim(), task)

	// 任务指定了组：只有这个组的工位能领
	task = wgQueuedTask(e, one, apitest.Str(builders, "group_id"))
	wantClaim("任务指定了 Builders，Everyone 的工位", inEveryone.Claim(), "")
	wantClaim("任务指定了 Builders，Builders 的工位", inBuilders.Claim(), task)
	task = wgQueuedTask(e, two, apitest.Str(everyone, "group_id"))
	wantClaim("任务指定了 Everyone，Builders 的工位", inBuilders.Claim(), "")
	wantClaim("任务指定了 Everyone，Everyone 的工位", inEveryone.Claim(), task)

	// 不属于任何仓库的任务（直接提交的）：哪个组的工位都能领
	task = wgQueuedTask(e, "", "")
	wantClaim("不属于任何仓库的任务，Builders 的工位", inBuilders.Claim(), task)

	// 收回授权之后，Builders 的工位就领不到这个仓库的任务了
	e.OK(wgSend(e, http.MethodDelete, wgBase+"/"+apitest.Str(builders, "group_id")+"/repositories/"+one, admin), 200)
	task = wgQueuedTask(e, one, "")
	wantClaim("收回授权后，Builders 的工位", inBuilders.Claim(), "")
	wantClaim("收回授权后，Everyone 的工位", inEveryone.Claim(), task)
}
