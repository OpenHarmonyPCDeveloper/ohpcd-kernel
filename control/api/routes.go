package api

// 路由表。表里的顺序就是匹配顺序；每一条的路径、方法、身份依赖、各类参数、请求体模型都由回放测试
// （golden_routes_test.go）拿路由金样（录下来的路由表）逐条盯着。
//
// 查询 / 路径 / 请求头参数的类型与约束写成 pydvalid.Type；校验规矩与请求体字段是同一套（pydantic 的 lax 模式）。

import (
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydvalid"
)

// Param：路径 / 查询 / 请求头里的一个参数。Alias 是线上的名字（请求头参数的下划线换成连字符），这里都与字段名相同。
// Required 的只有路径参数；其余的没带时取 Default（nil 就是 None）。
type Param struct {
	Name     string
	Alias    string
	Type     pydvalid.Type
	Required bool
	Default  any
}

// BodyParam：请求体参数。Optional 是 `body: XxxBody | None = None` 的写法（没给请求体时是 None）。
type BodyParam struct {
	Model    string
	Optional bool
}

// Handler：一条路由的业务处理。拿到的是验过身份、校验过入参的请求；
// 返回值装进成功信封，返回错误则按信封的规矩回。
type Handler func(ctx context.Context, req *Request) (any, error)

// Request：交给处理器的入参。
type Request struct {
	HTTP    *http.Request     // 原始请求（端点直接收 request 时自己取）
	Headers py.Headers        // 原始请求头
	Path    map[string]string // 路径参数（全是 str）
	Query   map[string]any    // 查询参数：给了的按类型换算，没给的是缺省值
	Body    *py.OD            // 校验后的请求体（缺省值补上、多出的键不要）；没有请求体、或可选请求体没给时是 nil
	// Given：请求体里显式给了的顶层键（pydantic 的 model_fields_set）——端点用 `**body.model_dump(exclude_unset=True)`
	// 把「给了的项」交给服务函数时靠它分清「没给」与「给了 null」（如 EnvironmentUpdateBody 的 wait_timer_min）。
	// 没有请求体时为空。
	Given map[string]bool
	// Raw：校验之前的请求体（原样，带着模型里没有的键）。只给请求体模型里没有的字段用——如工位登记时的 protocol_version
	// （协议 1.1）；它不能加进模型（模型的金样逐键钉着），所以从 Raw 里取。没有请求体时为 nil。
	Raw  *py.OD
	Auth Identity // 身份依赖解出来的东西

	// bodyGate：请求体由端点自己读的路由（上传产物、上传作业日志）的上限检查，端点核对完任务归属之后调用
	// （admitBody，见 bodylimit.go）。其余路由为 nil。
	bodyGate *bodyGate

	// ResponseHeaders：端点里往 Response 上加的应答头（FastAPI 的 `response: Response` 参数）。只在成功应答时带出去。
	ResponseHeaders http.Header
}

// SetResponseHeader：端点里往 Response 上加一个应答头。名字按给出的写法上线（不转大小写）；
// 用 Set / Add 会把名字规范成 X-Ohpcd-… 的写法，所以直接写表。
func (r *Request) SetResponseHeader(name, value string) {
	if r.ResponseHeaders == nil {
		r.ResponseHeaders = http.Header{}
	}
	r.ResponseHeaders[name] = []string{value}
}

// Identity：这条路由用到的身份依赖各解出了什么（没用到的留空）。
type Identity struct {
	Principal Principal                  // require_admin_or_service / require_user_or_service / require_user / require_admin / require_approver / require_service
	Worker    *credential.WorkerIdentity // require_worker
	Fencing   *big.Int                   // _fencing
	Scoped    *credential.ScopedIdentity // _scoped_token（/v1/credentials/resolve 的临时令牌）
	// Task：任务级接口上这一步认出来的身份（Runner 协议 1.3）——带了任务级凭据时 TaskID 是凭据只对的那个任务；
	// 带工位令牌通过时只有 Worker 那一部分。处理器照旧只看 Worker 与 Fencing。
	Task *credential.TaskIdentity // 任务级接口的 require_worker
}

// route：路由表里的一条。
//
// inSchema 只给核对用（接口文档是静态文件，不按路由表生成）：路由金样里有的路由对应录下来的原文
// （static/openapi.json），不在金样里的路由对应补充文件（static/openapi-go.json）；两份合并之后才是 /openapi.json
// 给出的文档（见 openapi_overlay.go）。
type route struct {
	path     string // 模板，{name} 是路径参数
	methods  []string
	name     string // 端点函数名
	plain    bool   // Starlette 的普通 Route（接口文档三页）：不解析入参
	inSchema bool   // 进不进接口文档（见上面的说明）
	deps     []string
	// preBody：不记在 deps 里的那一类身份核对。它与 deps 一样在读请求体之前跑，只是不进「与路由金样一致」的比对
	// （金样的依赖清单里没有它）。
	preBody      []string
	pathParams   []Param
	queryParams  []Param
	headerParams []Param
	body         *BodyParam // nil：这条路由没有请求体参数
	re           *regexp.Regexp
	goOnly       bool // 不在路由金样里：不进「与金样一致」的比对，见 isGoOnlyRoute
	// newQuery：查询参数里排在最后面的这么多个不在路由金样里：请求管线照常解析、校验，只是
	// 不进「与金样一致」的比对。加这种参数要在这里登记，并由 TestGoldenRoutes_Table 钉住。
	newQuery int
	// taskLevel：工位侧的任务级接口——require_worker 这一步认任务级凭据（Runner 协议 1.3）。路径必须在
	// protocol11WorkerPrefix 下面（TestTaskLevelRoutesAreTheTaskEndpoints 盯着）。
	taskLevel bool
	// protocolMinor：任务级接口要求的最低 Runner 协议次版本。0：协议 1.0 就有；1、2：协议 1.1、1.2 加的。
	protocolMinor int
	// limit：读请求体的上限类别（bodylimit.go）。内核自己的路由在 init 里按上限表填，功能包登记的按登记填。
	limit BodyLimit
	// readsBody：请求体由端点自己读（上传产物、上传作业日志），管线不替它读。
	readsBody bool
	// portal：登记为「门户可以转发」——浏览器经门户的请求可以转到这一条路由。门户的转发白名单按路由登记清单生成
	// （routes_document.go）。缺省不转发：要转发必须在路由上显式写出来，并且满足四个条件（见 portalProblem）。
	portal bool
	// owner：登记这条路由的功能包的名字；内核自己的路由为空。只给路由登记清单用（清单里每条路由写明所属的功能包）。
	owner string
}

// 四类参数的写法。路径参数全是必填的 str；可选字符串参数是 `str | None = None`（查询串与请求头都有）；
// 列表接口的分页是 `limit: int = Query(缺省值, ge=…, le=…)` 与 `offset: int = Query(0, ge=0)`。
func PathParam(name string) Param {
	return Param{Name: name, Alias: name, Type: TStr, Required: true}
}

func OptStr(name string) Param { return Param{Name: name, Alias: name, Type: TOptStr} }

// OptInt：`name: int | None = Query(None, ge=…, le=…)`——可带的整数查询参数（不带是 nil）。
func OptInt(name string, ge, le int64) Param {
	return Param{Name: name, Alias: name, Type: pydvalid.IntOf(pydvalid.I64(ge), pydvalid.I64(le)).Opt()}
}

// OptIntAtLeast：`name: int | None = Query(None, ge=…)`——只有下限的可选整数查询参数（不带是 nil）。
func OptIntAtLeast(name string, ge int64) Param {
	return Param{Name: name, Alias: name, Type: pydvalid.IntOf(pydvalid.I64(ge), nil).Opt()}
}

// OptBool：`name: bool | None = Query(None)`——可带的布尔查询参数（不带是 nil；带了按 FastAPI 的宽松规矩读）。
func OptBool(name string) Param {
	return Param{Name: name, Alias: name, Type: pydvalid.BoolOf().Opt()}
}

// HeaderParam：`x_ohpcd_sha256: str | None = Header(default=None)`——线上的名字是参数名里的下划线换成连字符
// （FastAPI 对请求头参数的缺省规矩）。
func HeaderParam(name string) Param {
	return Param{Name: name, Alias: strings.ReplaceAll(name, "_", "-"), Type: TOptStr}
}

func QLimit(def, ge, le int64) Param {
	return Param{Name: "limit", Alias: "limit", Type: pydvalid.IntOf(pydvalid.I64(ge), pydvalid.I64(le)),
		Default: json.Number(strconv.FormatInt(def, 10))}
}

// QAttempt：`attempt: int | None = Query(None, ge=1)`——看第几次尝试；不给是最新一次。
func QAttempt() Param {
	return Param{Name: "attempt", Alias: "attempt", Type: pydvalid.IntOf(pydvalid.I64(1), nil).Opt()}
}

func QOffset() Param {
	return Param{Name: "offset", Alias: "offset", Type: pydvalid.IntOf(pydvalid.I64(0), nil), Default: json.Number("0")}
}

// QOffsetUpTo：同 QOffset，多了上限（`offset: int = Query(0, ge=0, le=…)`）；超出的按参数校验错误回 422。
func QOffsetUpTo(le int64) Param {
	return Param{Name: "offset", Alias: "offset", Type: pydvalid.IntOf(pydvalid.I64(0), pydvalid.I64(le)),
		Default: json.Number("0")}
}

// RequiredBody：请求体是必需的（`body: XxxBody`）。
func RequiredBody(model string) *BodyParam { return &BodyParam{Model: model} }

// OptionalBody：请求体可以不给（`body: XxxBody | None = None`）。
func OptionalBody(model string) *BodyParam { return &BodyParam{Model: model, Optional: true} }

// Str：必填的字符串（路径参数之外的用法）。
func Str() pydvalid.Type { return TStr }

// 探针与接口文档之外的路由都进 openapi.json（/internal/verifications 不进）。路由金样里有的路由进的是录下来的
// 原文，不在金样里的路由（aiPrefix 下面的）进的是补充文件；两份合并之后才是 /openapi.json 给出的文档
// （见 openapi_overlay.go）。工位侧的任务级接口（协议 1.1 / 1.2 的那几条）不进文档。
const Documented = true

// routeTable：内核自己的路由（90 条）。前三条是接口文档三页（Starlette 的普通 Route，GET 自带 HEAD），只在进程环境变量
// OHPCD_DOCS_ENABLED=1 时注册（见 routes）。CI、AI 两个功能包的路由不在这里：各自登记（feature_ci.go、feature_ai.go），
// 第一次用到路由表时并进来（route_register.go）。
var routeTable = []*route{
	{path: "/openapi.json", methods: []string{"GET", "HEAD"}, plain: true},
	{path: "/docs", methods: []string{"GET", "HEAD"}, plain: true},
	{path: "/docs/oauth2-redirect", methods: []string{"GET", "HEAD"}, plain: true},

	{name: "healthz", path: "/healthz", methods: []string{"GET"}, inSchema: Documented},
	{name: "healthz_v1", portal: true, path: "/v1/healthz", methods: []string{"GET"}, inSchema: Documented},
	{name: "readyz", path: "/readyz", methods: []string{"GET"}, inSchema: Documented},

	// tasks
	{name: "submit_task", portal: true, path: "/v1/tasks", methods: []string{"POST"}, inSchema: Documented,
		deps: []string{"require_admin_or_service"}, body: RequiredBody("SubmitTaskBody")},
	// 任务列表与任务详情：登录用户或服务令牌（服务令牌是接入层回写时要轮询任务状态）。普通用户不是看全部——处理里按
	// 可见范围过滤，只看自己是成员的仓库上的任务（ViewerOf，与 run、任务轨迹、仓库登记接口同一条约定）。门户里这两条接口只有标为「超管独占」的控制台页面在用。
	{name: "list_tasks", portal: true, path: "/v1/tasks", methods: []string{"GET"}, inSchema: Documented,
		deps: []string{"require_user_or_service"},
		queryParams: []Param{OptStr("status"), OptStr("worker_id"), OptStr("tenant_id"), OptStr("q"),
			QLimit(50, 1, 200), QOffset()}},
	{name: "get_task", portal: true, path: "/v1/tasks/{task_id}", methods: []string{"GET"}, inSchema: Documented,
		deps:       []string{"require_user_or_service"},
		pathParams: []Param{PathParam("task_id")}},
	{name: "cancel_task", portal: true, path: "/v1/tasks/{task_id}/cancel", methods: []string{"POST"}, inSchema: Documented,
		deps:       []string{"require_admin_or_service"},
		pathParams: []Param{PathParam("task_id")},
		body:       OptionalBody("CancelBody")},

	// repositories
	{name: "upsert_repository", portal: true, path: "/v1/repositories", methods: []string{"POST"}, inSchema: Documented,
		deps: []string{"require_admin_or_service"}, body: RequiredBody("RepositoryBody")},
	{name: "list_repositories", portal: true, path: "/v1/repositories", methods: []string{"GET"}, inSchema: Documented,
		deps: []string{"require_user_or_service"},
		queryParams: []Param{OptStr("tenant_id"), OptStr("provider"),
			{Name: "q", Alias: "q", Type: StrMax(200).Opt()},
			QLimit(50, 1, 200), QOffset()}},
	{name: "get_repository", portal: true, path: "/v1/repositories/{repo_id}", methods: []string{"GET"}, inSchema: Documented,
		deps:       []string{"require_user_or_service"},
		pathParams: []Param{PathParam("repo_id")}},

	// repo-access（多仓接入）：申请 / 审批 / 仓库状态与设置 / 每仓 webhook 密钥 / 每仓仓库密钥
	{name: "create_access_request", portal: true, path: "/v1/repo-access-requests", methods: []string{"POST"}, inSchema: Documented,
		deps: []string{"require_user"}, body: RequiredBody("RepoAccessRequestBody")},
	{name: "list_access_requests", portal: true, path: "/v1/repo-access-requests", methods: []string{"GET"}, inSchema: Documented,
		deps:        []string{"require_user"},
		queryParams: []Param{OptStr("status"), QLimit(50, 1, 200), QOffset()}},
	{name: "get_access_request", portal: true, path: "/v1/repo-access-requests/{request_id}", methods: []string{"GET"}, inSchema: Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("request_id")}},
	{name: "cancel_access_request", portal: true, path: "/v1/repo-access-requests/{request_id}/cancel", methods: []string{"POST"}, inSchema: Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("request_id")}},
	{name: "decide_access_request", portal: true, path: "/v1/repo-access-requests/{request_id}/decide", methods: []string{"POST"}, inSchema: Documented,
		deps:       []string{"require_admin"},
		pathParams: []Param{PathParam("request_id")},
		body:       RequiredBody("RepoAccessDecideBody")},
	{name: "list_repo_access", portal: true, path: "/v1/repo-access", methods: []string{"GET"}, inSchema: Documented,
		deps: []string{"require_user_or_service"},
		queryParams: []Param{OptStr("state"),
			{Name: "q", Alias: "q", Type: StrMax(200).Opt()},
			QLimit(50, 1, 200), QOffset()}},
	{name: "get_repo_access", portal: true, path: "/v1/repo-access/{repo_id}", methods: []string{"GET"}, inSchema: Documented,
		deps:       []string{"require_user_or_service"},
		pathParams: []Param{PathParam("repo_id")}},
	{name: "update_repo_access", portal: true, path: "/v1/repo-access/{repo_id}", methods: []string{"PATCH"}, inSchema: Documented,
		deps:       []string{"require_admin"},
		pathParams: []Param{PathParam("repo_id")},
		body:       RequiredBody("RepoAccessSettingsBody")},
	{name: "renew_repo_access", portal: true, path: "/v1/repo-access/{repo_id}/renew", methods: []string{"POST"}, inSchema: Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id")},
		body:       RequiredBody("RepoAccessRenewBody")},
	{name: "suspend_repo_access", portal: true, path: "/v1/repo-access/{repo_id}/suspend", methods: []string{"POST"}, inSchema: Documented,
		deps:       []string{"require_admin"},
		pathParams: []Param{PathParam("repo_id")}},
	{name: "resume_repo_access", portal: true, path: "/v1/repo-access/{repo_id}/resume", methods: []string{"POST"}, inSchema: Documented,
		deps:       []string{"require_admin"},
		pathParams: []Param{PathParam("repo_id")}},
	{name: "create_webhook_key", portal: true, path: "/v1/repo-access/{repo_id}/webhook-keys", methods: []string{"POST"}, inSchema: Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id")},
		body:       RequiredBody("WebhookKeyBody")},
	{name: "list_webhook_keys", portal: true, path: "/v1/repo-access/{repo_id}/webhook-keys", methods: []string{"GET"}, inSchema: Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id")}},
	{name: "revoke_webhook_key", portal: true, path: "/v1/repo-access/{repo_id}/webhook-keys/{key_id}", methods: []string{"DELETE"}, inSchema: Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id"), PathParam("key_id")}},
	// 每仓仓库密钥（Actions 的 secrets 上下文）：值写入后读不回，接口只返回名字、更新时间、更新人
	{name: "list_repo_secrets", portal: true, path: "/v1/repo-access/{repo_id}/secrets", methods: []string{"GET"}, inSchema: Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id")}},
	{name: "put_repo_secret", portal: true, path: "/v1/repo-access/{repo_id}/secrets/{name}", methods: []string{"PUT"}, inSchema: Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id"), PathParam("name")},
		body:       RequiredBody("RepoSecretBody")},
	{name: "delete_repo_secret", portal: true, path: "/v1/repo-access/{repo_id}/secrets/{name}", methods: []string{"DELETE"}, inSchema: Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id"), PathParam("name")}},
	// 每仓仓库变量（Actions 的 vars 上下文的仓库一级）：值原样读写——变量是配置、不保密
	{name: "list_repo_variables", portal: true, path: "/v1/repo-access/{repo_id}/variables", methods: []string{"GET"}, inSchema: Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id")}},
	{name: "put_repo_variable", portal: true, path: "/v1/repo-access/{repo_id}/variables/{name}", methods: []string{"PUT"}, inSchema: Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id"), PathParam("name")},
		body:       RequiredBody("RepoVariableBody")},
	{name: "delete_repo_variable", portal: true, path: "/v1/repo-access/{repo_id}/variables/{name}", methods: []string{"DELETE"}, inSchema: Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id"), PathParam("name")}},
	// 接入层按密钥编号取验签密钥：不进接口文档（include_in_schema=False）
	{name: "webhook_key_for_ingress", path: "/v1/webhook-keys/{key_id}", methods: []string{"GET"},
		deps:       []string{"require_service"},
		pathParams: []Param{PathParam("key_id")}},
	// 接入层按平台与仓库名取这个仓库自己的平台访问令牌（ADR-009）。只认服务令牌、不进接口文档；它不在路由金样里，
	// 路径又不在 /v1/ai/ 下面，所以不能标 goOnly——登记在 serviceOnlyRoutes（见下面的说明）
	{name: "forge_token_for_ingress", path: "/v1/forge-token", methods: []string{"GET"},
		deps:        []string{"require_service"},
		queryParams: []Param{OptStr("provider"), OptStr("full_name")}},

	// dashboard。工位列表只有管理员能用：工位属于哪个租户、在哪个工位组、能领哪些仓库的构建，
	// 是平台层面的信息，不对外公开
	// 看板统计：只允许管理员或服务令牌——它返回的是全局数字
	// （各状态的任务数、在线工位数），不按用户隔离。保留服务令牌：比对脚本与接入层可能用它调。
	{name: "stats", portal: true, path: "/v1/stats", methods: []string{"GET"}, inSchema: Documented, deps: []string{"require_admin_or_service"}},
	{name: "workers", portal: true, path: "/v1/workers", methods: []string{"GET"}, inSchema: Documented,
		deps:        []string{"require_admin"},
		queryParams: []Param{OptStr("tenant_id"), QLimit(200, 1, 1000), QOffset()}},
	// 周期工作的健康状态（拆分以后新加，不在路由金样里；登记在下面的 kernelStatusRoutes）：各项随巡检做的周期工作
	// 连续出错的情况。与工位列表一样只许管理员——它写的是平台层面各功能包的周期工作，不按用户隔离
	{name: "tick_health", portal: true, path: "/v1/tick-health", methods: []string{"GET"}, inSchema: Documented,
		deps: []string{"require_admin"}},
	{name: "revoke_worker", portal: true, path: "/v1/workers/{worker_id}/revoke", methods: []string{"POST"}, inSchema: Documented,
		deps:       []string{"require_admin"},
		pathParams: []Param{PathParam("worker_id")},
		body:       OptionalBody("RevokeWorkerBody")},

	// audit
	{name: "verify_task_chain", portal: true, path: "/v1/audit/tasks/{task_id}/verify", methods: []string{"GET"}, inSchema: Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("task_id")}},
	{name: "task_events", portal: true, path: "/v1/audit/tasks/{task_id}/events", methods: []string{"GET"}, inSchema: Documented,
		deps:        []string{"require_user"},
		pathParams:  []Param{PathParam("task_id")},
		queryParams: []Param{QLimit(200, 1, 1000), QOffset()}},
	// 审计锚点列表：同看板统计，只允许管理员或服务令牌——锚点是整条审计链的
	// 根哈希，按时间列出全部锚点，不属于哪一个用户
	{name: "list_anchors", portal: true, path: "/v1/audit/anchors", methods: []string{"GET"}, inSchema: Documented,
		deps:        []string{"require_admin_or_service"},
		queryParams: []Param{QLimit(50, 1, 500), QOffset()}},
	{name: "create_anchor", portal: true, path: "/v1/audit/anchors", methods: []string{"POST"}, inSchema: Documented,
		deps: []string{"require_admin"}},

	// runners
	// 工位登记：不带身份依赖，凭请求体里的登记票据。不能让浏览器经门户转发，所以没有登记 portal（门户转发白名单按
	// 路由登记清单生成，见 routes_document.go）
	{name: "register_runner", path: "/v1/runners/register", methods: []string{"POST"}, inSchema: Documented,
		body: RequiredBody("WorkerRegisterBody")},
	{name: "renew_runner_token", path: "/v1/runners/renew", methods: []string{"POST"}, inSchema: Documented,
		deps: []string{"require_worker"}},
	{name: "claim", path: "/v1/runners/claim", methods: []string{"POST"}, inSchema: Documented,
		deps: []string{"require_worker"}, body: RequiredBody("ClaimBody")},
	{name: "heartbeat", path: "/v1/runners/heartbeat", methods: []string{"POST"}, inSchema: Documented,
		deps: []string{"require_worker"}, body: RequiredBody("HeartbeatBody")},
	{name: "start_task", path: "/v1/runners/tasks/{task_id}/start", methods: []string{"POST"}, inSchema: Documented,
		deps: WorkerDeps, taskLevel: true, pathParams: []Param{PathParam("task_id")}},
	{name: "report", path: "/v1/runners/tasks/{task_id}/report", methods: []string{"POST"}, inSchema: Documented,
		deps: WorkerDeps, taskLevel: true, pathParams: []Param{PathParam("task_id")}, body: RequiredBody("ProgressBody")},
	{name: "upload_artifact", path: "/v1/runners/tasks/{task_id}/artifact", methods: []string{"PUT"}, inSchema: Documented,
		deps:         WorkerDeps,
		taskLevel:    true,
		readsBody:    true,
		pathParams:   []Param{PathParam("task_id")},
		headerParams: []Param{HeaderParam("x_ohpcd_sha256")}},
	{name: "upload_job_log", path: "/v1/runners/tasks/{task_id}/logs", methods: []string{"PUT"}, inSchema: Documented,
		deps:         WorkerDeps,
		taskLevel:    true,
		readsBody:    true,
		pathParams:   []Param{PathParam("task_id")},
		headerParams: []Param{HeaderParam("x_ohpcd_sha256")}},
	{name: "report_result", path: "/v1/runners/tasks/{task_id}/result", methods: []string{"POST"}, inSchema: Documented,
		deps: WorkerDeps, taskLevel: true, pathParams: []Param{PathParam("task_id")}, body: RequiredBody("ResultBody")},
	{name: "report_failure", path: "/v1/runners/tasks/{task_id}/fail", methods: []string{"POST"}, inSchema: Documented,
		deps: WorkerDeps, taskLevel: true, pathParams: []Param{PathParam("task_id")}, body: RequiredBody("FailBody")},
	{name: "ask_approval", path: "/v1/runners/tasks/{task_id}/ask-approval", methods: []string{"POST"}, inSchema: Documented,
		deps: WorkerDeps, taskLevel: true, pathParams: []Param{PathParam("task_id")}, body: RequiredBody("AskApprovalBody")},

	// credentials / approvals / internal
	// resolve：临时令牌的校验登记成 preBody，在读请求体之前做（缺少 / 不合规格的 Bearer → 401，令牌无效 → 401）
	{name: "resolve", path: "/v1/credentials/resolve", methods: []string{"POST"}, inSchema: Documented,
		preBody:      []string{"_scoped_token"},
		headerParams: []Param{OptStr("authorization")}},
	{name: "list_approvals", portal: true, path: "/v1/approvals", methods: []string{"GET"}, inSchema: Documented,
		deps: []string{"require_approver"},
		queryParams: []Param{{Name: "status", Alias: "status", Type: TStr, Default: "pending"},
			QLimit(100, 1, 500), QOffset()}},
	{name: "get_approval", portal: true, path: "/v1/approvals/{request_id}", methods: []string{"GET"}, inSchema: Documented,
		deps:       []string{"require_approver"},
		pathParams: []Param{PathParam("request_id")}},
	{name: "decide", portal: true, path: "/v1/approvals/{request_id}/decide", methods: []string{"POST"}, inSchema: Documented,
		deps:       []string{"require_approver"},
		pathParams: []Param{PathParam("request_id")},
		body:       RequiredBody("DecideBody")},
	{name: "verification", path: "/internal/verifications", methods: []string{"POST"},
		deps: []string{"_internal"}, body: RequiredBody("VerificationBody")},

	// 工位组（处理器在 handlers_worker_groups.go）。只有管理员能用。
	{name: "list_worker_groups", portal: true, path: "/v1/worker-groups", methods: []string{"GET"}, inSchema: Documented,
		deps:        []string{"require_admin"},
		queryParams: []Param{OptStr("tenant_id")}},
	{name: "create_worker_group", portal: true, path: "/v1/worker-groups", methods: []string{"POST"}, inSchema: Documented,
		deps: []string{"require_admin"}, body: RequiredBody("WorkerGroupBody")},
	{name: "get_worker_group", portal: true, path: "/v1/worker-groups/{group_id}", methods: []string{"GET"}, inSchema: Documented,
		deps: []string{"require_admin"}, pathParams: []Param{PathParam("group_id")}},
	{name: "update_worker_group", portal: true, path: "/v1/worker-groups/{group_id}", methods: []string{"PATCH"}, inSchema: Documented,
		deps:       []string{"require_admin"},
		pathParams: []Param{PathParam("group_id")},
		body:       RequiredBody("WorkerGroupUpdateBody")},
	{name: "delete_worker_group", portal: true, path: "/v1/worker-groups/{group_id}", methods: []string{"DELETE"}, inSchema: Documented,
		deps: []string{"require_admin"}, pathParams: []Param{PathParam("group_id")}},
	{name: "list_group_repositories", portal: true, path: "/v1/worker-groups/{group_id}/repositories", methods: []string{"GET"},
		inSchema: Documented, deps: []string{"require_admin"}, pathParams: []Param{PathParam("group_id")}},
	{name: "set_group_repositories", portal: true, path: "/v1/worker-groups/{group_id}/repositories", methods: []string{"PUT"},
		inSchema: Documented, deps: []string{"require_admin"}, pathParams: []Param{PathParam("group_id")},
		body: RequiredBody("WorkerGroupRepositoriesBody")},
	{name: "add_group_repository", portal: true, path: "/v1/worker-groups/{group_id}/repositories", methods: []string{"POST"},
		inSchema: Documented, deps: []string{"require_admin"}, pathParams: []Param{PathParam("group_id")},
		body: RequiredBody("WorkerGroupRepositoryBody")},
	{name: "remove_group_repository", portal: true, path: "/v1/worker-groups/{group_id}/repositories/{repo_id}",
		methods: []string{"DELETE"}, inSchema: Documented, deps: []string{"require_admin"},
		pathParams: []Param{PathParam("group_id"), PathParam("repo_id")}},
	{name: "move_worker", portal: true, path: "/v1/workers/{worker_id}", methods: []string{"PATCH"}, inSchema: Documented,
		deps: []string{"require_admin"}, pathParams: []Param{PathParam("worker_id")},
		body: RequiredBody("WorkerMoveBody")},
	{name: "create_join_ticket", portal: true, path: "/v1/runners/join-tickets", methods: []string{"POST"}, inSchema: Documented,
		deps: []string{"require_admin"}, body: RequiredBody("JoinTicketBody")},

	// ── 门户（ADR-008：仓库成员与对外展示）──────────────────────────────────────────────────────────────
	// 这一段不在路由金样里；但它们面向登录的门户用户与匿名访客，路径不能放在 /v1/ai/ 下面，所以不带 goOnly 标记
	// （标了的只有管理员或服务令牌能调，见 Server.dependency）。做法同协议 1.1 的工位接口：在 ciPortalRoutes 里按端点名登记，
	// golden_routes_test.go 据此把它们从「与金样一致」的比对里排除，并核对鉴权依赖、路径前缀、进了接口文档三条规矩。
	// 处理器在 handlers_ci_portal.go，请求体模型在 schemas_ci.go。名单之外的新路由想不走 /v1/ai/，必须先在那里登记。

	// 我的身份：用户名、是不是管理员 / 审批人、我在每个仓库里的角色与权限
	{name: "get_me", portal: true, path: "/v1/me", methods: []string{"GET"}, inSchema: Documented, deps: []string{"require_user"}},
	// 仓库成员：只有仓库的 owner 能增删改，成员与 owner 都能看名单（申请人就是 owner，见 repos.AdoptApplicant）
	{name: "list_repo_members", portal: true, path: "/v1/repo-access/{repo_id}/members", methods: []string{"GET"}, inSchema: Documented,
		deps: []string{"require_user"}, pathParams: []Param{PathParam("repo_id")}},
	{name: "add_repo_member", portal: true, path: "/v1/repo-access/{repo_id}/members", methods: []string{"POST"}, inSchema: Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id")}, body: RequiredBody("RepoMemberBody")},
	// 用户名在路径里：按不区分大小写匹配，校验（去首尾空白、1–64 个字符、不含空白）在处理器里做
	{name: "set_repo_member_role", portal: true, path: "/v1/repo-access/{repo_id}/members/{username}", methods: []string{"PATCH"},
		inSchema:   Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id"), PathParam("username")}, body: RequiredBody("RepoMemberRoleBody")},
	{name: "remove_repo_member", portal: true, path: "/v1/repo-access/{repo_id}/members/{username}", methods: []string{"DELETE"},
		inSchema:   Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id"), PathParam("username")}},
	// 对外展示：owner 可以关闭、平台上的公开仓库才可以打开；重新识别由 owner 或管理员发起
	{name: "get_repo_visibility", portal: true, path: "/v1/repo-access/{repo_id}/visibility", methods: []string{"GET"}, inSchema: Documented,
		deps: []string{"require_user"}, pathParams: []Param{PathParam("repo_id")}},
	{name: "set_repo_visibility", portal: true, path: "/v1/repo-access/{repo_id}/visibility", methods: []string{"PUT"}, inSchema: Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id")}, body: RequiredBody("RepoVisibilityBody")},
	{name: "refresh_repo_visibility", portal: true, path: "/v1/repo-access/{repo_id}/visibility/refresh", methods: []string{"POST"},
		inSchema:   Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id")}},
	// owner 自己给仓库发登记票据（单次使用、十分钟内有效，工位只能落在这个仓库能用的工位组里）
	{name: "create_repo_join_ticket", portal: true, path: "/v1/repo-access/{repo_id}/join-tickets", methods: []string{"POST"},
		inSchema:   Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id")}, body: RequiredBody("RepoJoinTicketBody")},
	// 仓库接入概览：能用的工位（不吐主机名 / 租户 / 隔离级别）与接入进度
	{name: "list_repo_workers", portal: true, path: "/v1/repo-access/{repo_id}/workers", methods: []string{"GET"}, inSchema: Documented,
		deps: []string{"require_user"}, pathParams: []Param{PathParam("repo_id")}},
	{name: "get_repo_setup", portal: true, path: "/v1/repo-access/{repo_id}/setup", methods: []string{"GET"}, inSchema: Documented,
		deps: []string{"require_user"}, pathParams: []Param{PathParam("repo_id")}},
	// 仓库的最低隔离级别：仓库负责人（有管理权限的成员）或平台管理员改；降到 strong 以下
	// 之前，仓库要先有一台能接降级任务的工位。应答同管理后台改设置的 PATCH /v1/repo-access/{repo_id}
	{name: "set_repo_min_isolation_level", portal: true, path: "/v1/repo-access/{repo_id}/min-isolation-level", methods: []string{"PUT"},
		inSchema:   Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id")}, body: RequiredBody("RepoMinIsolationLevelBody")},

	// 仓库自己的平台访问令牌（ADR-009）：接入仓库的人填写、平台按仓库加密保存、接入层按仓库来取。申请阶段写在
	// 申请上（申请人本人，待审期间可替换），批准时转到仓库名下；之后由有 secrets 权限的成员替换或删除。
	// 应答里只有「有没有、什么时候、谁设置的」，令牌写入后读不回。
	{name: "get_repo_forge_token", portal: true, path: "/v1/repo-access/{repo_id}/forge-token", methods: []string{"GET"}, inSchema: Documented,
		deps: []string{"require_user"}, pathParams: []Param{PathParam("repo_id")}},
	{name: "set_repo_forge_token", portal: true, path: "/v1/repo-access/{repo_id}/forge-token", methods: []string{"PUT"}, inSchema: Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id")}, body: RequiredBody("RepoForgeTokenBody")},
	{name: "delete_repo_forge_token", portal: true, path: "/v1/repo-access/{repo_id}/forge-token", methods: []string{"DELETE"},
		inSchema:   Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("repo_id")}},
	{name: "get_request_forge_token", portal: true, path: "/v1/repo-access-requests/{request_id}/forge-token", methods: []string{"GET"},
		inSchema:   Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("request_id")}},
	{name: "set_request_forge_token", portal: true, path: "/v1/repo-access-requests/{request_id}/forge-token", methods: []string{"PUT"},
		inSchema:   Documented,
		deps:       []string{"require_user"},
		pathParams: []Param{PathParam("request_id")}, body: RequiredBody("RepoForgeTokenBody")},

	// 匿名只读：没有身份依赖（deps 为空 → 处理器拿到的 Principal 是 nil），只能看对外展示的仓库；不对外展示的一律 404，
	// 文案与登录用户看不到那个仓库时一字不差。日志分段的上限比登录后的小（PublicLogMaxLines）。一共四条：作业清单随
	// 构建详情一起返回（详情里的 jobs），不单独开作业列表的接口；日志的路径与登录后的那条同形。
	{name: "list_public_repos", portal: true, path: "/v1/public/repos", methods: []string{"GET"}, inSchema: Documented,
		queryParams: []Param{QLimit(50, 1, 200), QOffset()}},
	{name: "list_public_repo_runs", portal: true, path: "/v1/public/repos/{repo_id}/runs", methods: []string{"GET"}, inSchema: Documented,
		pathParams: []Param{PathParam("repo_id")},
		queryParams: []Param{OptStr("status"), OptStr("conclusion"), OptStr("workflow_path"), OptStr("branch"),
			QLimit(50, 1, 200), QOffset()}},
	{name: "get_public_run", portal: true, path: "/v1/public/runs/{run_id}", methods: []string{"GET"}, inSchema: Documented,
		pathParams:  []Param{PathParam("run_id")},
		queryParams: []Param{QAttempt()}},
	{name: "get_public_job_log", portal: true, path: "/v1/public/runs/{run_id}/jobs/{job_id}/log", methods: []string{"GET"},
		inSchema:   Documented,
		pathParams: []Param{PathParam("run_id"), PathParam("job_id")},
		queryParams: []Param{OptIntAtLeast("offset", 0), OptInt("limit", 0, PublicLogMaxLines),
			OptInt("tail", 0, PublicLogMaxLines)}},
}

// ciPortalRoutes：ADR-008 的门户接口（按端点名）。它们不在路由金样里，但不带 goOnly 标记（见路由表里的说明）；
// golden_routes_test.go 据此把它们从「与金样一致」的比对里排除，并核对鉴权依赖与路径前缀。名单之外的新路由
// 想不放进 /v1/ai/ 下面，必须先在这里登记。这份名单与路由上登记的 portal（门户可以转发，见 routes_document.go）
// 不是一回事：它只用来把不在金样里的接口分类，路由金样里的接口也有很多登记为门户可以转发。
var ciPortalRoutes = map[string]bool{
	"get_me":                  true,
	"list_repo_members":       true,
	"add_repo_member":         true,
	"set_repo_member_role":    true,
	"remove_repo_member":      true,
	"get_repo_visibility":     true,
	"set_repo_visibility":     true,
	"refresh_repo_visibility": true,
	"create_repo_join_ticket": true,
	"list_repo_workers":       true,
	"get_repo_setup":          true,
	// 仓库的最低隔离级别：负责人改自己仓库的级别，同属门户用户的接口
	"set_repo_min_isolation_level": true,
	"get_repo_forge_token":         true,
	"set_repo_forge_token":         true,
	"delete_repo_forge_token":      true,
	"get_request_forge_token":      true,
	"set_request_forge_token":      true,
	"list_public_repos":            true,
	"list_public_repo_runs":        true,
	"get_public_run":               true,
	"get_public_job_log":           true,
}

// ciPortalPublicRoutes：上面名单里不需要登录的四条匿名只读接口（身份依赖为空）。其余十九条都只认登录用户。
var ciPortalPublicRoutes = map[string]bool{
	"list_public_repos":     true,
	"list_public_repo_runs": true,
	"get_public_run":        true,
	"get_public_job_log":    true,
}

// isCIPortalRoute：这条路由是不是 ADR-008 的门户接口（见 ciPortalRoutes）。
func isCIPortalRoute(rt *route) bool { return ciPortalRoutes[rt.name] }

// routesByName：端点名 → 路由表里的那一条（审计里记「哪条路由」时按名字取路径，处理器不必各自硬编码）。
var routesByName = map[string]*route{}

// routePath：端点名对应的路径模板；没登记的名字原样返回。
func routePath(name string) string {
	if rt := routesByName[name]; rt != nil {
		return rt.path
	}
	return name
}

// protocol11WorkerPrefix：上面五条共同的路径前缀（1.0 的任务级接口也在它下面）。
const protocol11WorkerPrefix = "/v1/runners/tasks/{task_id}/"

// isProtocol11WorkerRoute：这条路由是不是协议 1.1 加的任务级接口（路由上登记了要求的最低协议次版本）。
func isProtocol11WorkerRoute(rt *route) bool { return rt.protocolMinor == 1 }

// isProtocol12WorkerRoute：这条路由是不是协议 1.2 加的任务级接口（换限时下载地址）。它与协议 1.1 的那五条同样不在
// 路由金样里，golden_routes_test.go 据此把它从「与金样一致」的比对里排除，并核对同样三条规矩。
func isProtocol12WorkerRoute(rt *route) bool { return rt.protocolMinor == 2 }

// isWorkerOnlyRoute：不在路由金样里、又不带 goOnly 标记的工位侧任务级接口（协议 1.1 的五条与协议 1.2 的）。
func isWorkerOnlyRoute(rt *route) bool {
	return isProtocol11WorkerRoute(rt) || isProtocol12WorkerRoute(rt)
}

// aiPrefix：带 goOnly 标记的接口（不在路由金样里的）全放在这个前缀下面（golden_routes_test.go 据此核对）。
const aiPrefix = "/v1/ai/"

// serviceOnlyRoutes：不在路由金样里、只认服务令牌、又不能放进 aiPrefix 下面的内部接口（按端点名）。目前一条：
// 接入层按仓库取平台访问令牌（ADR-009）。它与 webhook_key_for_ingress 是同一类机器接口，只是金样里没有它，
// 所以 golden_routes_test.go 不能拿它去和金样比——那里按这份名单认出来，另核对三条规矩（鉴权依赖只有
// require_service、路径在 /v1/ 下面而不在 aiPrefix 下面、不进接口文档）。名单之外的新路由想走这条路，必须先在这里登记。
var serviceOnlyRoutes = map[string]bool{
	"forge_token_for_ingress": true,
}

// isServiceOnlyRoute：这条路由是不是上面名单里的内部接口。
func isServiceOnlyRoute(rt *route) bool { return serviceOnlyRoutes[rt.name] }

// kernelStatusRoutes：拆分以后内核新加的、只许管理员用的接口（按端点名）。它们不在路由金样里，面向的是管理员而不是
// 机器，路径不能放进 aiPrefix 下面，所以不能标 goOnly；golden_routes_test.go 据此把它们从「与金样一致」的比对里排除，
// 并核对三条规矩（鉴权依赖只有 require_admin、路径在 /v1/ 下面而不在 aiPrefix 下面、进接口文档的补充文件）；
// route_register_test.go 比对拆分前的清单时同样跳过它们。名单之外的新路由想走这条路，必须先在这里登记。
var kernelStatusRoutes = map[string]bool{
	"tick_health": true,
}

// isKernelStatusRoute：这条路由是不是上面名单里的接口。
func isKernelStatusRoute(rt *route) bool { return kernelStatusRoutes[rt.name] }

// isGoOnlyRoute：这条路由是不是带 goOnly 标记的（不在路由金样里）。与金样一致的那些比对（路由表回放、接口文档
// 页的条数）把它排除在外。判定的依据是每条路由上显式写的 goOnly 标记，不按条数排除；回放测试另外断言
// 带标记的路由全在 aiPrefix 下面、aiPrefix 下面的路由全都带了标记。
func isGoOnlyRoute(rt *route) bool {
	return rt.goOnly
}

// WorkerDeps：工位路由的身份依赖——先验身份，再看 fencing 头。
//
// 身份那一步（require_worker）按路由分两种（Runner 协议 1.3，见 Server.dependency）：
//   - 认领、心跳、续期等不是任务级接口的路由：只认长期的工位令牌，拿任务级凭据来调是 401 auth_invalid_token；
//   - 任务级接口（路由上标了 taskLevel）：带的是任务级凭据就按它验（签名、数据库记录、任务此刻仍在这台工位手上且是同一代、
//     路径里的任务编号与请求头里的栅栏代数都与凭据里写的一致）；带的是工位令牌照旧验，但工位已登记为协议 1.3、
//     且总开关 task_credential_enforce 打开时拒绝（401 worker_token_not_allowed）。
//
// 栅栏头照旧要带：_fencing 在读完请求体之后解析，各条写操作里对归属与代数的核对一条不少。
var WorkerDeps = []string{"require_worker", "_fencing"}

// pathToken：路径模板里的 {name}。
var pathToken = regexp.MustCompile(`\{([a-zA-Z_][a-zA-Z0-9_]*)\}`)

func init() {
	for _, rt := range routeTable {
		rt.re = compilePath(rt.path)
		// 内核自己的路由读请求体的上限按上限表填（bodylimit.go）；功能包登记的路由按登记填
		rt.limit = bodyLimits[rt.name]
		routesByName[rt.name] = rt
	}
}

// compilePath：路径模板 → 匹配用的正则（Starlette 的规矩：{name} 是 `[^/]+`，其余按字面；首尾锚定）。
func compilePath(tpl string) *regexp.Regexp {
	var sb strings.Builder
	sb.WriteString("^")
	for rest := tpl; ; {
		loc := pathToken.FindStringSubmatchIndex(rest)
		if loc == nil {
			sb.WriteString(regexp.QuoteMeta(rest))
			break
		}
		sb.WriteString(regexp.QuoteMeta(rest[:loc[0]]))
		sb.WriteString("([^/]+)")
		rest = rest[loc[1]:]
	}
	sb.WriteString("$")
	return regexp.MustCompile(sb.String())
}

// routes：这个进程的路由表——内核的路由表，加上功能包登记的路由（Server.Routes，见 route_register.go）。接口文档三页
// （routeTable 的前三条）只在 DocsEnabled 时登记（进程环境变量 OHPCD_DOCS_ENABLED=1，见 control.DocsEnabled）；缺省不登记，
// 与环境是不是 prod 无关。
func (s *Server) routes() []*route {
	table := routeTable
	if len(s.Routes) > 0 {
		// 并好的那一张留着：接口文档三页在它里面，登记不登记在用到的时候按 DocsEnabled 定
		s.mergeOnce.Do(func() { s.merged = mergeRoutes(routeTable, s.Routes) })
		table = s.merged
	}
	if !s.DocsEnabled {
		return table[3:]
	}
	return table
}
