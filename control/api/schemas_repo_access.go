package api

// 门户「持续集成」入口用到的请求体模型（ADR-008 的 D4、D5、D7）。这几个模型不在 bodyModels 里（那 40 个模型的金样
// 逐键钉着），单独列在 ciPortalBodyModels——它们是内核仓库接入那几条接口的，按类名取模型时与 bodyModels 一起找
// （kernelBodyModel）。细则（用户名不能含空白、角色与库里一致）在服务层（repos 包），这里只粗拦类型、长度与取值范围。

import "github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydvalid"

var ciPortalBodyModels = []*pydvalid.Model{
	// POST /v1/repo-access/{repo_id}/members：加一个成员。用户名去掉首尾空白后 1–64 个字符、不含空白（服务层再核）
	{Name: "RepoMemberBody", Fields: []pydvalid.Field{
		pydvalid.Req("username", pydvalid.StrOf(1, 64)),
		pydvalid.Req("role", pydvalid.LiteralOf("owner", "maintainer", "reader")),
	}},
	// PATCH /v1/repo-access/{repo_id}/members/{username}：改角色
	{Name: "RepoMemberRoleBody", Fields: []pydvalid.Field{
		pydvalid.Req("role", pydvalid.LiteralOf("owner", "maintainer", "reader")),
	}},
	// PUT /v1/repo-access/{repo_id}/visibility：要不要对外展示
	{Name: "RepoVisibilityBody", Fields: []pydvalid.Field{
		pydvalid.Req("public_listing", pydvalid.BoolOf()),
	}},
	// POST /v1/repo-access/{repo_id}/join-tickets：负责人签发一次性登记票据。两项都可以不给（进本仓库第一个可用的组、
	// 不限定主机名）；hostname 给了就由签发票据的服务核对（非空、不含首尾空白）
	{Name: "RepoJoinTicketBody", Fields: []pydvalid.Field{
		pydvalid.Def("worker_group_id", pydvalid.StrOf(36, 36).Opt(), nil).Checked(WorkerGroupIsUUID),
		pydvalid.Def("hostname", TOptStr, nil),
	}},
	// PUT /v1/repo-access/{repo_id}/forge-token 与 PUT /v1/repo-access-requests/{request_id}/forge-token：某个仓库
	// 自己的平台访问令牌（ADR-009）。这里只按类型与长度粗拦一道（不能是空白串、中间不能有空白由服务层核对）
	{Name: "RepoForgeTokenBody", Fields: []pydvalid.Field{
		pydvalid.Req("value", pydvalid.StrOf(1, 1024)),
	}},
	// PUT /v1/repo-access/{repo_id}/min-isolation-level：仓库的最低隔离级别。三级取其一；
	// 谁能改、降到 strong 以下的前提在服务层（repos 包）
	{Name: "RepoMinIsolationLevelBody", Fields: []pydvalid.Field{
		pydvalid.Req("min_isolation_level", pydvalid.LiteralOf("strong", "workspace", "degraded")),
	}},
}
