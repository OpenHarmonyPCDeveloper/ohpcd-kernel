package api

// 仓库自己的平台访问令牌（ADR-009）。两组接口，处理器都只搬运参数，权限判定与校验在服务层（repos 包）：
//
//   - 门户（登录用户，在 ciPortalRoutes 名单里，进接口文档的补充文件）：
//       GET/PUT/DELETE /v1/repo-access/{repo_id}/forge-token          已接入的仓库：看状态、替换、删除
//       GET/PUT     /v1/repo-access-requests/{request_id}/forge-token 申请阶段：看有没有附带、写入或替换
//     应答里只有「有没有、什么时候、谁设置的、能不能改」；令牌写入后读不回。
//   - 接入层（只认服务令牌，不进接口文档，在 serviceOnlyRoutes 名单里）：
//       GET /v1/forge-token?provider=…&full_name=…                    按仓库取这个仓库自己的令牌
//     这是全进程里唯一会把令牌明文交给出去的接口；应答不写日志（与按编号取验签密钥的那条相同）。

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// get_repo_forge_token：这个仓库有没有设置自己的访问令牌 → {repo_id, forge_token_set, updated_at, updated_by, can_manage}。
// 仓库要可见（read）。
func (h *Handlers) getRepoForgeToken(ctx context.Context, req *Request) (any, error) {
	return reposOD(ctx, h, func(tx pgx.Tx) (*py.OD, error) {
		return h.Svc.Repos.ForgeTokenInfo(ctx, tx, req.Path["repo_id"], h.Viewer(req.Auth.Principal))
	})
}

// set_repo_forge_token：替换这个仓库的访问令牌（请求体 {value}）→ 同 get_repo_forge_token。有 secrets 权限的成员
// 或平台管理员。
func (h *Handlers) setRepoForgeToken(ctx context.Context, req *Request) (any, error) {
	return reposOD(ctx, h, func(tx pgx.Tx) (*py.OD, error) {
		return h.Svc.Repos.SetForgeToken(ctx, tx, req.Path["repo_id"], BodyGet(req.Body, "value"),
			h.Viewer(req.Auth.Principal), req.Auth.Principal.ActorName())
	})
}

// delete_repo_forge_token：删掉这个仓库的访问令牌 → 同 get_repo_forge_token（forge_token_set 为 false）。
func (h *Handlers) deleteRepoForgeToken(ctx context.Context, req *Request) (any, error) {
	return reposOD(ctx, h, func(tx pgx.Tx) (*py.OD, error) {
		return h.Svc.Repos.DeleteForgeToken(ctx, tx, req.Path["repo_id"], h.Viewer(req.Auth.Principal),
			req.Auth.Principal.ActorName())
	})
}

// get_request_forge_token：这条接入申请有没有附带访问令牌 → {request_id, forge_token_set}。申请人自己看自己的，
// 管理员看全部（与看申请本身相同）。
func (h *Handlers) getRequestForgeToken(ctx context.Context, req *Request) (any, error) {
	return reposOD(ctx, h, func(tx pgx.Tx) (*py.OD, error) {
		return h.Svc.Repos.RequestForgeTokenInfo(ctx, tx, req.Path["request_id"], h.Viewer(req.Auth.Principal))
	})
}

// set_request_forge_token：申请人在自己的待审申请上写入或替换访问令牌（请求体 {value}）→ 同 get_request_forge_token。
func (h *Handlers) setRequestForgeToken(ctx context.Context, req *Request) (any, error) {
	user := userOf(req)
	return reposOD(ctx, h, func(tx pgx.Tx) (*py.OD, error) {
		return h.Svc.Repos.SetRequestForgeToken(ctx, tx, req.Path["request_id"], BodyGet(req.Body, "value"),
			user.Username)
	})
}

// forge_token_for_ingress：接入层按平台与仓库名取这个仓库自己的访问令牌（服务令牌）。这个仓库没有 → data 为 null
// （200，不是 404），接入层退回配置里那一枚。
func (h *Handlers) forgeTokenForIngress(ctx context.Context, req *Request) (any, error) {
	var item *py.OD
	err := h.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		item, err = h.Svc.Repos.ForgeTokenForIngress(ctx, tx, QStr(req, "provider"), QStr(req, "full_name"))
		return err
	})
	if err != nil {
		return nil, err
	}
	return item, nil
}
