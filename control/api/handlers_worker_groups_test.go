package api

// 工位组的 11 条接口（连同只有管理员能用的工位列表）怎么接权限与服务层；不连库、不联网。
//
// 服务函数与会话都换成桩（handlers 上的 groupStore / groupTx / dashboard）：这里只盯路由层自己的事——谁调得到、
// 没有管理员身份时连会话都不开、交给服务层的实参是什么、下游的错误码怎么原样出去、请求体不合法时走不到服务层。
// 真 PG 上的端到端在 worker_groups 包的连库测试里。
//
// 「路由接进应用且只接一次」这里看的是路由表与 NewHandlers：11 个端点名各有一条路由、各有一个处理器，
// 依赖都是 require_admin。

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/registry"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/worker_groups"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	gwGroup  = "11111111-1111-4111-8111-111111111111" // 工位组
	gwTenant = "22222222-2222-4222-8222-222222222222" // 默认租户
	gwRepo   = "33333333-3333-4333-8333-333333333333" // 仓库
	gwWorker = "44444444-4444-4444-8444-444444444444" // 工位（签发票据那条里也当作票据编号）
)

// gwRoutes：11 条工位组的路由，加上只有管理员能用的工位列表。
var gwRoutes = []struct {
	method, path string
	body         *py.OD
}{
	{"GET", "/v1/worker-groups", nil},
	{"POST", "/v1/worker-groups", py.NewOD("name", "big")},
	{"GET", "/v1/worker-groups/" + gwGroup, nil},
	{"PATCH", "/v1/worker-groups/" + gwGroup, py.NewOD("visibility", "all")},
	{"DELETE", "/v1/worker-groups/" + gwGroup, nil},
	{"GET", "/v1/worker-groups/" + gwGroup + "/repositories", nil},
	{"PUT", "/v1/worker-groups/" + gwGroup + "/repositories", py.NewOD("repo_ids", []any{gwRepo})},
	{"POST", "/v1/worker-groups/" + gwGroup + "/repositories", py.NewOD("repo_id", gwRepo)},
	{"DELETE", "/v1/worker-groups/" + gwGroup + "/repositories/" + gwRepo, nil},
	{"PATCH", "/v1/workers/" + gwWorker, py.NewOD("worker_group_id", gwGroup)},
	{"POST", "/v1/runners/join-tickets", py.NewOD()},
	{"GET", "/v1/workers", nil},
}

// gwEndpointNames：11 条工位组路由在路由表里的端点名。
var gwEndpointNames = []string{
	"list_worker_groups", "create_worker_group", "get_worker_group", "update_worker_group", "delete_worker_group",
	"list_group_repositories", "set_group_repositories", "add_group_repository", "remove_group_repository",
	"move_worker", "create_join_ticket",
}

// gwJSON：一个值写成 JSON 文本（nil 是 null），用来把桩收到的实参记成一行文字。
func gwJSON(t *testing.T, v any) string {
	t.Helper()
	text, err := py.Dumps(v)
	if err != nil {
		t.Fatalf("值写不成 JSON：%v", err)
	}
	return text
}

// gwToken：门户用户的请求头（管理员名单里只有 admin）。
func gwToken(t *testing.T, sub, username string) string {
	t.Helper()
	return "Bearer " + makeToken(t, tokenPayload(map[string]any{"sub": sub, "username": username}), testSecret, "HS256")
}

// gwEnv：处理器 + 记调用的桩。opened 是开过几次会话；seen 是各服务函数收到的实参（一行文字）；err 非空时
// 服务函数报这个错。
type gwEnv struct {
	t      *testing.T
	h      *Handlers
	srv    *Server
	opened int
	seen   map[string]string
	err    error
}

func newGwEnv(t *testing.T) *gwEnv {
	t.Helper()
	auth := testAuth(t, map[string]string{
		"OHPCD_CONTROL_ADMIN_USERNAMES":   "admin",
		"OHPCD_CONTROL_DEFAULT_TENANT_ID": gwTenant,
	})
	e := &gwEnv{t: t, seen: map[string]string{}}
	h := &Handlers{Svc: &Services{Settings: auth.Settings}}
	h.groupTx = func(_ context.Context, fn func(pgx.Tx) error) error {
		e.opened++
		return fn(nil)
	}
	e.h = h
	h.groupStore = &groupStore{
		listGroups: func(_ context.Context, _ pgx.Tx, tenantID any) ([]*py.OD, error) {
			e.seen["list"] = gwJSON(t, tenantID)
			return []*py.OD{py.NewOD("group_id", gwGroup, "name", "Default")}, nil
		},
		createGroup: func(_ context.Context, _ pgx.Tx, in worker_groups.CreateInput) (*py.OD, error) {
			e.seen["create"] = strings.Join([]string{gwJSON(t, in.TenantID), gwJSON(t, in.Name), gwJSON(t, in.Description),
				gwJSON(t, in.Visibility), gwJSON(t, in.IsDefault), in.Actor}, "|")
			if e.err != nil {
				return nil, e.err
			}
			return py.NewOD("group_id", gwGroup), nil
		},
		getGroup: func(_ context.Context, _ pgx.Tx, groupID any) (*py.OD, error) {
			e.seen["get"] = gwJSON(t, groupID)
			return py.NewOD("group_id", groupID, "name", "big", "worker_count", int64(0)), nil
		},
		updateGroup: func(_ context.Context, _ pgx.Tx, in worker_groups.UpdateInput) (*py.OD, error) {
			e.seen["update"] = strings.Join([]string{gwJSON(t, in.GroupID), in.Actor, gwJSON(t, in.Name),
				gwJSON(t, in.Description), gwJSON(t, in.Visibility), gwJSON(t, in.IsDefault)}, "|")
			if e.err != nil {
				return nil, e.err
			}
			return py.NewOD("group_id", gwGroup), nil
		},
		deleteGroup: func(_ context.Context, _ pgx.Tx, groupID any, actor string) error {
			e.seen["delete"] = gwJSON(t, groupID) + "|" + actor
			return e.err
		},
		listGroupRepositories: func(_ context.Context, _ pgx.Tx, groupID any) ([]*py.OD, error) {
			e.seen["repos"] = gwJSON(t, groupID)
			return []*py.OD{py.NewOD("repo_id", gwRepo, "full_name", "ohpcd/demo")}, nil
		},
		setGroupRepositories: func(_ context.Context, _ pgx.Tx, groupID, repoIDs any, actor string) ([]*py.OD, error) {
			e.seen["set"] = strings.Join([]string{gwJSON(t, groupID), gwJSON(t, repoIDs), actor}, "|")
			return []*py.OD{}, e.err
		},
		addGroupRepository: func(_ context.Context, _ pgx.Tx, groupID, repoID any, actor string) ([]*py.OD, error) {
			e.seen["add"] = strings.Join([]string{gwJSON(t, groupID), gwJSON(t, repoID), actor}, "|")
			return []*py.OD{}, e.err
		},
		removeGroupRepository: func(_ context.Context, _ pgx.Tx, groupID, repoID any, actor string) ([]*py.OD, error) {
			e.seen["remove"] = strings.Join([]string{gwJSON(t, groupID), gwJSON(t, repoID), actor}, "|")
			return []*py.OD{}, e.err
		},
		moveWorker: func(_ context.Context, _ pgx.Tx, workerID, groupID any, actor string) (any, error) {
			e.seen["move"] = strings.Join([]string{gwJSON(t, workerID), gwJSON(t, groupID), actor}, "|")
			if e.err != nil {
				return nil, e.err
			}
			return py.NewOD("worker_id", workerID, "worker_group", py.NewOD("group_id", groupID)), nil
		},
		createJoinTicket: func(_ context.Context, _ pgx.Tx, tenantID string, maxUses int, ttl time.Duration,
			createdBy *string, workerGroupID *string, hostname *string) (*credential.JoinTicket, error) {
			var by any // 签发人
			if createdBy != nil {
				by = *createdBy
			}
			e.seen["ticket"] = fmt.Sprintf("%s|%d|%s|%s|%s|%s", tenantID, maxUses, ttl, gwJSON(t, by),
				gwJSON(t, workerGroupID), gwJSON(t, hostname))
			if e.err != nil {
				return nil, e.err
			}
			return &credential.JoinTicket{TicketID: gwWorker, TenantID: tenantID, Secret: "plain-once", MaxUses: maxUses,
				ExpiresAt: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC), WorkerGroupID: workerGroupID}, nil
		},
	}
	h.dashboard = &dashboardStubs{session: h.groupTx}
	e.srv = &Server{Auth: auth, OnPanic: func(_ *http.Request, v any) {
		t.Helper()
		t.Errorf("处理器抛了没预料到的异常：%v", v)
	}, Handlers: map[string]Handler{
		"list_worker_groups": h.listWorkerGroups, "create_worker_group": h.createWorkerGroup,
		"get_worker_group": h.getWorkerGroup, "update_worker_group": h.updateWorkerGroup,
		"delete_worker_group": h.deleteWorkerGroup, "list_group_repositories": h.listGroupRepositories,
		"set_group_repositories": h.setGroupRepositories, "add_group_repository": h.addGroupRepository,
		"remove_group_repository": h.removeGroupRepository, "move_worker": h.moveWorker,
		"create_join_ticket": h.createJoinTicket, "workers": h.workers, "stats": h.stats,
	}}
	return e
}

// gwSend：发一个请求。body 给了就按 JSON 发（Content-Type: application/json，同 httpx 的 json=）。
func (e *gwEnv) send(method, path, authorization string, body *py.OD) *httptest.ResponseRecorder {
	headers := dsHeaders(authorization)
	var raw []byte
	if body != nil {
		headers = append(headers, [2]string{"content-type", "application/json"})
		raw = []byte(gwJSON(e.t, body))
	}
	return serve(e.srv, method, path, headers, raw)
}

func TestWorkerGroupRoutesRefuseNonAdminsWithoutTouchingTheDatabase(t *testing.T) {
	bob := gwToken(t, "3", "bob")
	for _, r := range gwRoutes {
		e := newGwEnv(t)
		dsWant(t, e.send(r.method, r.path, bob, r.body), 403, domain.CodeForbidden)
		if e.opened != 0 {
			t.Errorf("%s %s：没有管理员身份就不该去开数据库会话（开了 %d 次）", r.method, r.path, e.opened)
		}
		if len(e.seen) != 0 {
			t.Errorf("%s %s：没有管理员身份就不该走到服务层：%v", r.method, r.path, e.seen)
		}
	}
}

func TestWorkerGroupRoutesRefuseAnonymous(t *testing.T) {
	for _, r := range gwRoutes {
		e := newGwEnv(t)
		dsWant(t, e.send(r.method, r.path, "", r.body), 401, domain.CodeAuthRequired)
	}
}

func TestWorkerGroupListPassesTheTenantFilterThrough(t *testing.T) {
	admin := gwToken(t, "2", "admin")
	e := newGwEnv(t)
	rec := e.send(http.MethodGet, "/v1/worker-groups?tenant_id="+gwTenant, admin, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("状态码 %d：%s", rec.Code, rec.Body.String())
	}
	want := `{"ok":true,"data":{"items":[{"group_id":"` + gwGroup + `","name":"Default"}],"total":1},"error":null}`
	if got := recJSON(t, rec); got != want {
		t.Errorf("整份应答是 %s", got)
	}
	if got := e.seen["list"]; got != `"`+gwTenant+`"` {
		t.Errorf("交给服务层的 tenant_id 是 %s", got)
	}
	reply := dsWant(t, e.send(http.MethodGet, "/v1/worker-groups", admin, nil), 200, "")
	if gInt(t, reply.data, "total") != 1 || e.seen["list"] != "null" {
		t.Errorf("没给查询参数时 tenant_id 应为空：total %d，tenant_id %s", gInt(t, reply.data, "total"), e.seen["list"])
	}
}

// recJSON：整份应答正文（压缩成一行，便于比较）。
func recJSON(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	value, err := py.DecodeJSONOrdered(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("应答不是 JSON（%d）：%s", rec.Code, rec.Body.String())
	}
	return dsJSON(t, value)
}

func TestWorkerGroupCreateUsesTheConfiguredDefaultTenantAndTheAdminsName(t *testing.T) {
	admin := gwToken(t, "2", "admin")
	e := newGwEnv(t)
	reply := dsWant(t, e.send(http.MethodPost, "/v1/worker-groups", admin, py.NewOD("name", "big")), 200, "")
	if got, _ := reply.data.Get("group_id"); got != gwGroup {
		t.Errorf("应答里的 group_id 是 %v", got)
	}
	if want := `"` + gwTenant + `"|"big"|""|"selected"|false|admin`; e.seen["create"] != want {
		t.Errorf("交给服务层的实参是 %s，应为 %s", e.seen["create"], want)
	}
}

func TestWorkerGroupUpdateOnlyForwardsWhatWasGiven(t *testing.T) {
	admin := gwToken(t, "2", "admin")
	e := newGwEnv(t)
	dsWant(t, e.send(http.MethodPatch, "/v1/worker-groups/"+gwGroup, admin, py.NewOD("visibility", "all")), 200, "")
	want := `"` + gwGroup + `"|admin|null|null|"all"|null`
	if e.seen["update"] != want {
		t.Errorf("交给服务层的实参是 %s，应为 %s", e.seen["update"], want)
	}
}

func TestWorkerGroupDetailCarriesTheRepositoryList(t *testing.T) {
	admin := gwToken(t, "2", "admin")
	e := newGwEnv(t)
	reply := dsWant(t, e.send(http.MethodGet, "/v1/worker-groups/"+gwGroup, admin, nil), 200, "")
	if got := dsJSON(t, gwKey(reply.data, "repositories")); got != `[{"repo_id":"`+gwRepo+`","full_name":"ohpcd/demo"}]` {
		t.Errorf("详情里的仓库清单是 %s", got)
	}
	if got := gInt(t, reply.data, "worker_count"); got != 0 {
		t.Errorf("详情里的 worker_count 是 %d", got)
	}
}

func gwKey(data *py.OD, key string) any {
	v, _ := data.Get(key)
	return v
}

func TestWorkerGroupRepositoryChangesAndMovesEndAtTheService(t *testing.T) {
	admin := gwToken(t, "2", "admin")
	e := newGwEnv(t)
	base := "/v1/worker-groups/" + gwGroup
	replies := []*httptest.ResponseRecorder{
		e.send(http.MethodPut, base+"/repositories", admin, py.NewOD("repo_ids", []any{gwRepo})),
		e.send(http.MethodPost, base+"/repositories", admin, py.NewOD("repo_id", gwRepo)),
		e.send(http.MethodDelete, base+"/repositories/"+gwRepo, admin, nil),
		e.send(http.MethodPatch, "/v1/workers/"+gwWorker, admin, py.NewOD("worker_group_id", gwGroup)),
		e.send(http.MethodDelete, base, admin, nil),
	}
	for i, rec := range replies {
		if rec.Code != http.StatusOK {
			t.Fatalf("第 %d 个应答是 %d：%s", i+1, rec.Code, rec.Body.String())
		}
	}
	if got := dsJSON(t, dsParse(t, replies[0]).data); got != `{"items":[],"total":0}` {
		t.Errorf("整批替换的应答是 %s", got)
	}
	if got := dsJSON(t, dsParse(t, replies[4]).data); got != `{"group_id":"`+gwGroup+`","deleted":true}` {
		t.Errorf("删除的应答是 %s", got)
	}
	if got := dsJSON(t, gwKey(dsParse(t, replies[3]).data, "worker_group")); got != `{"group_id":"`+gwGroup+`"}` {
		t.Errorf("移组的应答里 worker_group 是 %s", got)
	}
	want := map[string]string{
		"set":    `"` + gwGroup + `"|["` + gwRepo + `"]|admin`,
		"add":    `"` + gwGroup + `"|"` + gwRepo + `"|admin`,
		"remove": `"` + gwGroup + `"|"` + gwRepo + `"|admin`,
		"move":   `"` + gwWorker + `"|"` + gwGroup + `"|admin`,
		"delete": `"` + gwGroup + `"|admin`,
	}
	for key, w := range want {
		if e.seen[key] != w {
			t.Errorf("%s 收到的实参是 %s，应为 %s", key, e.seen[key], w)
		}
	}
}

func TestWorkerGroupServiceErrorsKeepTheirStatusAndCode(t *testing.T) {
	admin := gwToken(t, "2", "admin")
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{domain.Conflict("同名工位组已存在: big").WithCode("group_exists"), 409, "group_exists"},
		{domain.Conflict("默认组不能删除").WithCode("default_group"), 409, "default_group"},
		{domain.NotFound("worker group not found"), 404, domain.CodeNotFound},
		{domain.Validation("tenant_id 不存在"), 422, domain.CodeValidation},
	} {
		e := newGwEnv(t)
		e.err = c.err
		reply := dsWant(t, e.send(http.MethodPost, "/v1/worker-groups", admin, py.NewOD("name", "big")), c.status, c.code)
		if !strings.Contains(reply.message, c.err.Error()) {
			t.Errorf("文案是 %q，应含 %q", reply.message, c.err.Error())
		}
	}
}

func TestWorkerGroupBadBodiesAreRefusedBeforeTheService(t *testing.T) {
	admin := gwToken(t, "2", "admin")
	for i, body := range []*py.OD{
		py.NewOD("name", "big", "visibility", "everyone"),
		py.NewOD("name", ""),
		py.NewOD("name", "big", "is_default", "yes"),
		py.NewOD("name", "big", "description", strings.Repeat("x", 501)),
	} {
		e := newGwEnv(t)
		dsWant(t, e.send(http.MethodPost, "/v1/worker-groups", admin, body), 422, domain.CodeValidation)
		if _, called := e.seen["create"]; called {
			t.Errorf("第 %d 个请求体不合法，不该走到服务层", i+1)
		}
	}
}

func TestWorkerGroupJoinTicketReturnsTheSecretOnce(t *testing.T) {
	admin := gwToken(t, "2", "admin")
	e := newGwEnv(t)
	body := py.NewOD("worker_group_id", gwGroup, "max_uses", int64(3), "ttl_seconds", int64(90))
	reply := dsWant(t, e.send(http.MethodPost, "/v1/runners/join-tickets", admin, body), 200, "")
	want := `{"ticket_id":"` + gwWorker + `","tenant_id":"` + gwTenant + `","secret":"plain-once","max_uses":3,` +
		`"expires_at":"2026-12-08T12:00:00Z","worker_group_id":"` + gwGroup + `"}`
	if got := dsJSON(t, reply.data); got != want {
		t.Errorf("应答是 %s", got)
	}
	if want := gwTenant + `|3|1m30s|"admin"|"` + gwGroup + `"|null`; e.seen["ticket"] != want {
		t.Errorf("交给服务层的实参是 %s，应为 %s", e.seen["ticket"], want)
	}
}

func TestWorkerGroupJoinTicketBodyLimits(t *testing.T) {
	admin := gwToken(t, "2", "admin")
	for i, body := range []*py.OD{
		py.NewOD("max_uses", int64(0)),
		py.NewOD("max_uses", int64(1001)),
		py.NewOD("ttl_seconds", int64(1)),
		py.NewOD("ttl_seconds", int64(31*24*3600)),
		py.NewOD("worker_group_id", "not-a-uuid"),
	} {
		e := newGwEnv(t)
		dsWant(t, e.send(http.MethodPost, "/v1/runners/join-tickets", admin, body), 422, domain.CodeValidation)
		if _, called := e.seen["ticket"]; called {
			t.Errorf("第 %d 个请求体不合法，不该走到服务层", i+1)
		}
	}
}

// 工位列表、看板统计、审计锚点只给管理员或服务令牌读：/v1/stats 与 /v1/audit/anchors 返回的是全局数字与全部审计锚点。
// 普通用户两条都是 403，并且不去开数据库会话；管理员照常 200。服务令牌与审计锚点列表的 200 见连库测试（secfix_pgtest_test.go）。
func TestWorkerListAndGlobalReadsAreForAdmins(t *testing.T) {
	admin, bob := gwToken(t, "2", "admin"), gwToken(t, "3", "bob")
	e := newGwEnv(t)
	e.h.dashboard.listWorkers = func(_ context.Context, _ pgx.Tx, _ any, _ time.Duration) ([]registry.Worker, error) {
		return []registry.Worker{{WorkerID: gwWorker, WorkerGroup: registry.WorkerGroupRef{GroupID: gwGroup, Name: strPtr("Default")}}}, nil
	}
	e.h.dashboard.stats = func(_ context.Context, _ pgx.Tx) (*scheduler.Stats, error) {
		return &scheduler.Stats{Workers: scheduler.WorkerStats{Online: 1}}, nil
	}
	dsWant(t, e.send(http.MethodGet, "/v1/workers", bob, nil), 403, domain.CodeForbidden)
	reply := dsWant(t, e.send(http.MethodGet, "/v1/workers", admin, nil), 200, "")
	if got := gInt(t, reply.data, "total"); got != 1 {
		t.Errorf("工位列表的 total 是 %d", got)
	}
	if got := dsJSON(t, gwKey(reply.data, "items")); got != `[{"worker_id":"`+gwWorker+`","tenant_id":"","hostname":"","os":"","capabilities":null,`+
		`"task_types":null,"max_concurrent_tasks":0,"running_tasks":0,"available":false,"version":"","isolation_level":"",`+
		`"last_heartbeat_at":null,"online":false,"registered_at":null,"worker_group":{"group_id":"`+gwGroup+`","name":"Default"}}]` {
		t.Errorf("工位列表是 %s", got)
	}
	opened := e.opened
	dsWant(t, e.send(http.MethodGet, "/v1/stats", bob, nil), 403, domain.CodeForbidden)
	dsWant(t, e.send(http.MethodGet, "/v1/audit/anchors", bob, nil), 403, domain.CodeForbidden)
	if e.opened != opened {
		t.Errorf("普通用户读看板统计 / 审计锚点时不该去开数据库会话（多了 %d 次）", e.opened-opened)
	}
	reply = dsWant(t, e.send(http.MethodGet, "/v1/stats", admin, nil), 200, "")
	if got := gInt(t, gOD(t, gwKey(reply.data, "workers"), "workers"), "online"); got != 1 {
		t.Errorf("看板统计的 workers.online 是 %d", got)
	}
}

// 工位组的路由接进应用且只接一次：看路由表与处理器表。
func TestWorkerGroupRoutesAreRegisteredOnce(t *testing.T) {
	var names []string
	for _, rt := range (&Server{Auth: testAuth(t, nil)}).routes() {
		if slices.Contains(gwEndpointNames, rt.name) {
			names = append(names, rt.name)
			if !slices.Equal(rt.deps, []string{"require_admin"}) {
				t.Errorf("%s 的依赖是 %v，应为 require_admin", rt.name, rt.deps)
			}
		}
	}
	if !slices.Equal(names, gwEndpointNames) {
		t.Errorf("路由表里的工位组路由是 %v", names)
	}
	handlers := NewHandlers(&Services{})
	for _, name := range gwEndpointNames {
		if handlers[name] == nil {
			t.Errorf("端点 %s 没有处理器", name)
		}
	}
}

// dsReply：一次应答——状态码、成功时的 data、失败时的错误码与文案。
type dsReply struct {
	status  int
	data    *py.OD
	code    string
	message string
}

func dsParse(t *testing.T, rec *httptest.ResponseRecorder) dsReply {
	t.Helper()
	value, err := py.DecodeJSONOrdered(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("应答不是 JSON（%d）：%s", rec.Code, rec.Body.String())
	}
	envelope, ok := value.(*py.OD)
	if !ok {
		t.Fatalf("应答不是一个对象（%d）：%s", rec.Code, rec.Body.String())
	}
	reply := dsReply{status: rec.Code}
	data, _ := envelope.Get("data")
	if succeeded, _ := envelope.Get("ok"); succeeded == true {
		if data != nil {
			reply.data = data.(*py.OD)
		}
		return reply
	}
	if data != nil {
		t.Fatalf("失败信封的 data 应为 null：%s", rec.Body.String())
	}
	problem, _ := envelope.Get("error")
	problemDict, ok := problem.(*py.OD)
	if !ok {
		t.Fatalf("失败信封里没有 error：%s", rec.Body.String())
	}
	code, _ := problemDict.Get("code")
	reply.code, _ = code.(string)
	message, _ := problemDict.Get("message")
	reply.message, _ = message.(string)
	return reply
}

func dsHeaders(authorization string) [][2]string {
	if authorization == "" {
		return nil
	}
	return [][2]string{{"authorization", authorization}}
}

// dsWant：断言一次应答的状态码与错误码（成功时 code 留空），返回解析出来的信封。
func dsWant(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) dsReply {
	t.Helper()
	reply := dsParse(t, rec)
	if reply.status != status || reply.code != code {
		t.Fatalf("想要 %d %q，得到 %d %q（%s）：%s", status, code, reply.status, reply.code, reply.message, rec.Body.String())
	}
	return reply
}

func dsJSON(t *testing.T, v any) string {
	if t != nil {
		t.Helper()
	}
	text, err := py.Dumps(v)
	if err != nil {
		if t == nil {
			panic(err)
		}
		t.Fatal(err)
	}
	return text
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
