package api

// 请求体模型（字段按声明序；约束、缺省值照 Field(...) 的参数）。
// 校验由 internal/pydvalid 做；这张表钉住模型的名字、字段与顺序，金样回放测试（golden_schemas_test.go）逐个字段盯着。
//
// CI 的请求体模型（构建运行、手动触发、环境、待审的部署、重新运行）在 CI 的仓库里，经功能包登记（RegisterBodyModels）。
// 多出来的键直接忽略。

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydvalid"
)

// 三条正则的原文（报错时原样写进文案）。
const (
	PatternKey      = `^[A-Za-z0-9._:/\-]+$`
	PatternProvider = `^[A-Za-z0-9][A-Za-z0-9_-]*$`
	PatternFullName = `^[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)+$`
)

// 字段声明里反复用到的几种类型。
var (
	tAny        = pydvalid.AnyOf()
	TStr        = pydvalid.StrOf(0, 0)
	TOptStr     = TStr.Opt()
	tInt        = pydvalid.IntOf(nil, nil)
	tOptInt     = tInt.Opt()
	TStrList    = pydvalid.ListOf(TStr, 0)
	TOptStrList = TStrList.Opt()
	TAnyDict    = pydvalid.DictOf(tAny)
	TOptAnyDict = TAnyDict.Opt()
)

// StrMax：只有长度上限的字符串字段。
func StrMax(max int) pydvalid.Type { return pydvalid.StrOf(0, max) }

// StrMin：只有长度下限的字符串字段。
func StrMin(min int) pydvalid.Type { return pydvalid.StrOf(min, 0) }

// IntMin：只有下限的整数字段。
func IntMin(ge int64) pydvalid.Type { return pydvalid.IntOf(pydvalid.I64(ge), nil) }

func EmptyList() any { return []any{} }
func EmptyDict() any { return py.NewOD() }

// bodyModels：内核自己的 26 个请求体模型，顺序同金样 bases / base_dumps 的记法（录制时的 _API_BODY_MODELS）。
// 仓库变量与仓库密钥两个模型是内核的（/v1/repo-access/ 下的接口），环境密钥的接口（CI 的）也用仓库密钥那一个。
var bodyModels = []*pydvalid.Model{
	{Name: "SubmitTaskBody", Fields: []pydvalid.Field{
		pydvalid.Req("payload", TAnyDict),
		pydvalid.Def("tenant_id", TOptStr, nil),
		pydvalid.Def("repo_id", TOptStr, nil),
		pydvalid.Def("priority", tInt, json.Number("0")),
		pydvalid.Def("capabilities_required", TOptStrList, nil),
		pydvalid.Def("isolation_requirement", TOptStr, nil),
		pydvalid.Def("trusted_source", pydvalid.BoolOf(), false),
		pydvalid.DefFactory("credentials_scope", TStrList, EmptyList),
		pydvalid.Def("max_attempts", IntMin(1), json.Number("3")),
		pydvalid.Def("deadline_at", pydvalid.DatetimeOf().Opt(), nil),
		pydvalid.Def("idempotency_key", pydvalid.StrRe(PatternKey, 1, 128).Opt(), nil),
	}},
	{Name: "RepositoryBody", Fields: []pydvalid.Field{
		pydvalid.Def("tenant_id", TOptStr, nil),
		pydvalid.Req("provider", pydvalid.StrRe(PatternProvider, 1, 32)),
		pydvalid.Req("full_name", pydvalid.StrRe(PatternFullName, 3, 200)),
	}},
	// 仓库接入（多仓接入）的五个：provider / full_name 沿用仓库登记的约束，服务层再归一成小写
	{Name: "RepoAccessRequestBody", Fields: []pydvalid.Field{
		pydvalid.Req("provider", pydvalid.StrRe(PatternProvider, 1, 32)),
		pydvalid.Req("full_name", pydvalid.StrRe(PatternFullName, 3, 200)),
		pydvalid.Def("purpose", StrMax(500).Opt(), nil),
		pydvalid.Def("term_days", pydvalid.IntOf(pydvalid.I64(1), pydvalid.I64(365)), json.Number("365")),
	}},
	{Name: "RepoAccessDecideBody", Fields: []pydvalid.Field{
		pydvalid.Req("approve", pydvalid.BoolOf()),
		pydvalid.Def("note", StrMax(500).Opt(), nil),
	}},
	{Name: "RepoAccessSettingsBody", Fields: []pydvalid.Field{
		pydvalid.Def("min_isolation_level", TOptStr, nil),
	}},
	{Name: "RepoAccessRenewBody", Fields: []pydvalid.Field{
		pydvalid.Req("term_days", pydvalid.IntOf(pydvalid.I64(1), pydvalid.I64(365))),
	}},
	{Name: "WebhookKeyBody", Fields: []pydvalid.Field{
		pydvalid.Def("label", StrMax(64).Opt(), nil),
	}},
	// 新建或替换一个仓库密钥。名字在路径里；值在这里只按字符数粗拦一道——48 KB 是按 UTF-8 编码后的
	// 字节数算的，由服务层核对
	{Name: "RepoSecretBody", Fields: []pydvalid.Field{
		pydvalid.Req("value", pydvalid.StrOf(1, 48*1024)),
	}},
	// 新建或替换一个仓库变量。名字在路径里；值同环境变量——在这里只按字符数粗拦一道，
	// 48 KB 是按 UTF-8 编码后的字节数算的，由服务层核对
	{Name: "RepoVariableBody", Fields: []pydvalid.Field{
		pydvalid.Req("value", pydvalid.StrOf(0, 48*1024)),
	}},
	{Name: "RevokeWorkerBody", Fields: []pydvalid.Field{
		pydvalid.Def("reason", pydvalid.StrOf(1, 256), "revoked_by_admin"),
	}},
	// 工位组：新建、修改、整批替换授权的仓库、把一个仓库授权给组、移动工位；签发注册票据时
	// 可以指定组。is_default 只认真正的布尔值（StrictBool）：字符串 "yes" / "no" 不悄悄当成 true / false
	{Name: "WorkerGroupBody", Fields: []pydvalid.Field{
		pydvalid.Def("tenant_id", TOptStr, nil),
		pydvalid.Req("name", pydvalid.StrOf(1, 64)),
		pydvalid.Def("description", StrMax(500), ""),
		pydvalid.Def("visibility", pydvalid.LiteralOf("all", "selected"), "selected"),
		pydvalid.Def("is_default", pydvalid.StrictBoolOf(), false),
	}},
	{Name: "WorkerGroupUpdateBody", Fields: []pydvalid.Field{
		pydvalid.Def("name", pydvalid.StrOf(1, 64).Opt(), nil),
		pydvalid.Def("description", StrMax(500).Opt(), nil),
		pydvalid.Def("visibility", pydvalid.LiteralOf("all", "selected").Opt(), nil),
		pydvalid.Def("is_default", pydvalid.StrictBoolOf().Opt(), nil),
	}},
	{Name: "WorkerGroupRepositoriesBody", Fields: []pydvalid.Field{
		pydvalid.Req("repo_ids", pydvalid.ListOfRange(TStr, 1, 500)),
	}},
	{Name: "WorkerGroupRepositoryBody", Fields: []pydvalid.Field{
		pydvalid.Req("repo_id", StrMin(1)),
	}},
	{Name: "WorkerMoveBody", Fields: []pydvalid.Field{
		pydvalid.Req("worker_group_id", StrMin(1)),
	}},
	{Name: "JoinTicketBody", Fields: []pydvalid.Field{
		pydvalid.Def("tenant_id", TOptStr, nil),
		pydvalid.Def("worker_group_id", pydvalid.StrOf(36, 36).Opt(), nil).Checked(WorkerGroupIsUUID),
		pydvalid.Def("max_uses", pydvalid.IntOf(pydvalid.I64(1), pydvalid.I64(1000)), json.Number("1")),
		pydvalid.Def("ttl_seconds", pydvalid.IntOf(pydvalid.I64(60), pydvalid.I64(30*24*3600)), json.Number("3600")),
	}},
	{Name: "CancelBody", Fields: []pydvalid.Field{
		pydvalid.Def("reason", TStr, "cancelled_by_user"),
	}},
	{Name: "DecideBody", Fields: []pydvalid.Field{
		pydvalid.Req("approve", pydvalid.BoolOf()),
		pydvalid.Def("note", TOptStr, nil),
	}},
	{Name: "ProgressBody", Fields: []pydvalid.Field{
		pydvalid.DefFactory("progress", TAnyDict, EmptyDict),
		pydvalid.Def("checkpoint_ref", TOptStr, nil),
	}},
	{Name: "FailBody", Fields: []pydvalid.Field{
		pydvalid.Req("error", TStr),
		pydvalid.Def("is_infra_error", pydvalid.BoolOf(), false),
	}},
	{Name: "ResultBody", Fields: []pydvalid.Field{
		pydvalid.DefFactory("result_summary", TAnyDict, EmptyDict),
		pydvalid.Def("result_ref", TOptStr, nil),
		pydvalid.DefFactory("cost", TAnyDict, EmptyDict),
	}},
	{Name: "AskApprovalBody", Fields: []pydvalid.Field{
		pydvalid.Req("action", StrMin(1)),
		pydvalid.Def("target", TOptStr, nil),
		pydvalid.Def("reason", TOptStr, nil),
	}},
	{Name: "WorkerRegisterBody", Fields: []pydvalid.Field{
		pydvalid.Req("ticket_secret", StrMin(8)),
		pydvalid.Req("hostname", pydvalid.StrOf(1, 253)),
		pydvalid.Req("os", TStr),
		pydvalid.Req("capabilities", TStrList),
		pydvalid.Def("max_concurrent_tasks", pydvalid.IntOf(pydvalid.I64(1), pydvalid.I64(64)), json.Number("1")),
		pydvalid.Req("version", StrMin(1)),
		pydvalid.Req("isolation_level", TStr),
		pydvalid.DefFactory("task_types", TStrList, EmptyList),
	}},
	{Name: "ClaimBody", Fields: []pydvalid.Field{
		pydvalid.Def("capabilities", TOptStrList, nil),
		pydvalid.Def("isolation_level", TOptStr, nil),
		pydvalid.Def("available_slots", IntMin(1), json.Number("1")),
		// 没有可领的任务时最多等多久再回空（毫秒；PROTOCOL §3.2 长轮询）。0 = 立刻回空。
		// 实际采用的上限由控制面定（claim_wait_max_ms），写在应答的 claim_wait_ms 里
		pydvalid.Def("wait_ms", IntMin(0), json.Number("0")),
	}},
	{Name: "HeartbeatBody", Fields: []pydvalid.Field{
		pydvalid.Def("task_id", TOptStr, nil),
		pydvalid.Def("fencing_token", tOptInt, nil),
		pydvalid.Def("running_tasks", IntMin(0), json.Number("0")),
		pydvalid.Def("available", pydvalid.BoolOf(), true),
		pydvalid.Def("progress", TOptAnyDict, nil),
	}},
	{Name: "VerificationBody", Fields: []pydvalid.Field{
		pydvalid.Req("task_id", TStr),
		pydvalid.Req("worker_id", TStr),
		pydvalid.Req("fencing_token", tInt),
		pydvalid.Req("passed", pydvalid.BoolOf()),
		pydvalid.DefFactory("detail", TAnyDict, EmptyDict),
		pydvalid.Def("attempts", IntMin(0), json.Number("0")),
		pydvalid.Def("ruleset_version", TStr, "m0-1"),
	}},
}

// WorkerGroupIsUUID：JoinTicketBody 的字段级校验——票据指定的工位组必须是 UUID；
// 没给时不管，给了但不是 → 422。通过了原样保存（规范形式之外的写法也不改）。
func WorkerGroupIsUUID(v any) error {
	if v == nil {
		return nil
	}
	if _, err := control.ParseUUID(v.(string)); err != nil {
		return errors.New("worker_group_id 必须是 UUID")
	}
	return nil
}

// BodyModels：全部请求体模型（按上面那张表的顺序）。
func BodyModels() []*pydvalid.Model { return bodyModels }

// registeredBodyModels：功能包登记的请求体模型（Feature.BodyModels），按登记的先后。进程里只增不减。
var (
	bodyModelsMu         sync.Mutex
	registeredBodyModels = []registeredBodyModel{}
)

type registeredBodyModel struct {
	owner string
	model *pydvalid.Model
}

// RegisterBodyModels：登记一个功能包的请求体模型。装配时经 Feature.BodyModels 调用；功能包的测试不经过装配时自己调用
// （control/featuretest）。模型的类名是按名取模型（BodyModel）的键：不能是空的，不能与内核的或别的功能包的重名；
// 同一个功能包重复登记同一个类名不算错（装配与测试都会不止一次走到这里）。
func RegisterBodyModels(owner string, models ...*pydvalid.Model) error {
	if owner == "" {
		return errors.New("api: 登记请求体模型时没有给功能包的名字")
	}
	bodyModelsMu.Lock()
	defer bodyModelsMu.Unlock()
	for _, m := range models {
		if m == nil || m.Name == "" {
			return fmt.Errorf("api: 功能包 %s 登记了一个没有类名的请求体模型", owner)
		}
		if kernelBodyModel(m.Name) != nil {
			return fmt.Errorf("api: 功能包 %s 的请求体模型 %s 与内核的重名", owner, m.Name)
		}
		knownBy := ""
		for _, known := range registeredBodyModels {
			if known.model.Name == m.Name {
				knownBy = known.owner
				break
			}
		}
		if knownBy == owner {
			continue
		}
		if knownBy != "" {
			return fmt.Errorf("api: 功能包 %s 的请求体模型 %s 与功能包 %s 的重名", owner, m.Name, knownBy)
		}
		registeredBodyModels = append(registeredBodyModels, registeredBodyModel{owner: owner, model: m})
	}
	return nil
}

// kernelBodyModel：内核自己的请求体模型——bodyModels 里的 26 个，或仓库接入那几条接口的（schemas_repo_access.go）；
// 没有这个名字时是 nil。
func kernelBodyModel(name string) *pydvalid.Model {
	for _, list := range [][]*pydvalid.Model{bodyModels, ciPortalBodyModels} {
		for _, m := range list {
			if m.Name == name {
				return m
			}
		}
	}
	return nil
}

// BodyModel：按类名取请求体模型——内核自己的（kernelBodyModel），或功能包登记的（RegisterBodyModels）；没有这个名字时是 nil。
func BodyModel(name string) *pydvalid.Model {
	if m := kernelBodyModel(name); m != nil {
		return m
	}
	bodyModelsMu.Lock()
	defer bodyModelsMu.Unlock()
	for _, known := range registeredBodyModels {
		if known.model.Name == name {
			return known.model
		}
	}
	return nil
}

// validateBody：请求体模型的校验入口（Server.resolve 与金样回放共用）——按类名取模型（BodyModel）再核对。
// 模型自己带有补充核对的（pydvalid.Model.Check，功能包登记联合类型那类 pydvalid 表达不了的约束时用）在
// Model.Validate 里一并做了。
func validateBody(name string, obj *py.OD) (*py.OD, []pydvalid.Issue) {
	m := BodyModel(name)
	if m == nil {
		panic(&py.InternalError{Kind: "RuntimeError", Msg: "路由表里的请求体模型没有登记：" + name})
	}
	return m.Validate(obj)
}

// BodyIssues：pydvalid 报的错误 → 信封里的错误表（每条 type / loc / msg；loc 最前面是 FastAPI 给的 body）。
func BodyIssues(issues []pydvalid.Issue) []map[string]any {
	out := make([]map[string]any, 0, len(issues))
	for _, is := range issues {
		loc := make([]any, 0, len(is.Loc)+1)
		loc = append(loc, "body")
		loc = append(loc, is.Loc...)
		out = append(out, map[string]any{"type": is.Type, "loc": loc, "msg": is.Msg})
	}
	return out
}
