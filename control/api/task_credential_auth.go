package api

// 任务级接口的验身份（Runner 协议 1.3：按任务的短期凭据）。Server.dependency 在任务级接口（路由上标了 taskLevel）
// 的 require_worker 那一步调用 Services.AuthenticateTask；这里是不连库也能测的那一部分逻辑，数据库访问经 taskAuthHooks。
//
// 同一个 Authorization 头里可能是两种令牌，按令牌里**自称**的类型分开（credential.DeclaredType，不验签、只用来分流），
// 各自仍要用自己的类型完整验签——所以改 typ 没有用，三种令牌不能互相冒用：
//
//	自称 task（任务级凭据）：credential.Service.AuthenticateTask 依次验
//	  ① 签名正确、类型是 task、没有过期；② 数据库里的记录存在且没有吊销；③ 任务此刻仍在这台工位手上且是同一代；
//	  不过：① 401 auth_invalid_token / auth_token_expired；② 401 auth_invalid_token / auth_token_revoked；
//	  ③ 409 fencing_conflict（与租约冲突同一种应答，Runner 沿用「收到 409 就停下任务、丢弃本地状态」）。
//	  通过之后是第 ④ 步（在这里做，看得到路径与请求头）：
//	    - 请求路径里的任务编号不是凭据里写的那个任务 → 401 task_credential_mismatch；
//	    - 请求头里的栅栏代数与凭据里写的不一致 → 409 fencing_conflict。
//	其余（工位令牌、不认识的写法）：按工位令牌验（401 的三个码同 AuthenticateWorker）；验过了，再看这台工位还认不认工位令牌——
//	  总开关打开、且工位登记的协议次版本不低于 13 时 → 401 worker_token_not_allowed；否则照旧放行（旧版工位、开关关闭）。
//
// 被拒绝的请求（凭据签名有效、或验过了的工位令牌）记一条审计 task_credential.rejected（工位链，只有标识、路径与原因）；
// 同一张凭据、同一个原因只记第一次。记审计在另外的会话里做、失败不影响拒绝本身的应答。

import (
	"context"
	"fmt"
	"math/big"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// taskAuthHooks：authenticateTask 用到的四件事。实际运行时是真函数（Services.AuthenticateTask）；不连库的单测换成桩。
type taskAuthHooks struct {
	// tx：开一个会话（验身份要查库）。
	tx func(ctx context.Context, fn func(pgx.Tx) error) error
	// worker：按工位令牌验（credential.Service.AuthenticateWorker）。
	worker func(ctx context.Context, tx pgx.Tx, token string) (*credential.WorkerIdentity, error)
	// task：按任务级凭据验（credential.Service.AuthenticateTask）。
	task func(ctx context.Context, tx pgx.Tx, token string) (*credential.TaskIdentity, *credential.TaskRejection, error)
	// note：记一条 task_credential.rejected。
	note func(ctx context.Context, r credential.TaskRejection, path string)
}

// AuthenticateTask：任务级接口上 require_worker 的那一段，交给 Server.AuthenticateTask（见本文件开头的说明）。
func (s *Services) AuthenticateTask(ctx context.Context, authorization *string, scope TaskAuthScope) (
	*credential.TaskIdentity, error) {
	return authenticateTask(ctx, s.Settings.TaskCredentialEnforce, &taskAuthHooks{
		tx: func(ctx context.Context, fn func(pgx.Tx) error) error { return control.InTx(ctx, s.Pool, fn) },
		worker: func(ctx context.Context, tx pgx.Tx, token string) (*credential.WorkerIdentity, error) {
			return s.Credentials.AuthenticateWorker(ctx, tx, token)
		},
		task: s.Credentials.AuthenticateTask,
		note: func(ctx context.Context, r credential.TaskRejection, path string) {
			s.noteTaskCredentialRejected(ctx, r, path)
		},
	}, authorization, scope)
}

// authenticateTask：见本文件开头的说明。enforce 是总开关 task_credential_enforce。
func authenticateTask(ctx context.Context, enforce bool, h *taskAuthHooks, authorization *string,
	scope TaskAuthScope) (*credential.TaskIdentity, error) {
	// 缺头、不是 Bearer 的写法：与工位令牌同一个应答（不区分这里带的是哪一种令牌）
	token, err := BearerToken(authorization, "工位令牌")
	if err != nil {
		return nil, err
	}
	if credential.DeclaredType(token) != credential.TaskTyp {
		return authenticateTaskWorkerToken(ctx, enforce, h, token, scope)
	}
	var (
		identity  *credential.TaskIdentity
		rejection *credential.TaskRejection
	)
	if err := h.tx(ctx, func(tx pgx.Tx) error {
		var err error
		identity, rejection, err = h.task(ctx, tx, token)
		return err
	}); err != nil {
		if rejection != nil {
			h.note(ctx, *rejection, scope.Path)
		}
		return nil, err
	}
	// 第 ④ 步之一：路径里的任务编号。不是 UUID 的写法不在这里拒——留给处理器回答（422 / 404）。
	if pathTask, err := control.ParseUUID(scope.PathTaskID); err == nil && pathTask.String() != identity.TaskID {
		h.note(ctx, credential.TaskRejection{
			Reason: credential.CodeTaskCredentialMismatch, WorkerID: identity.Worker.WorkerID,
			TaskID: pathTask.String(), JTI: identity.JTI,
		}, scope.Path)
		return nil, domain.UnauthorizedCode(credential.CodeTaskCredentialMismatch, "任务级凭据与请求路径里的任务不一致")
	}
	// 第 ④ 步之二：请求头里的栅栏代数。没带、或不是整数写法，留给读请求体之后的 _fencing 依赖回答 422。
	if scope.FencingHeader != nil {
		if header, err := py.IntBigFromString(*scope.FencingHeader); err == nil && header.Cmp(big.NewInt(identity.Fencing)) != 0 {
			h.note(ctx, credential.TaskRejection{
				Reason: credential.CodeFencingConflict, WorkerID: identity.Worker.WorkerID,
				TaskID: identity.TaskID, JTI: identity.JTI,
			}, scope.Path)
			return nil, lease.FencingConflict(fmt.Sprintf("fenced update rejected: task=%s token=%s",
				identity.TaskID, header.String()))
		}
	}
	return identity, nil
}

// authenticateTaskWorkerToken：带的是工位令牌（或不认识的写法）——照 AuthenticateWorker 那样验；验过了再看这台工位
// 还认不认工位令牌。协议次版本低于 13 的工位、总开关关闭时照旧放行：处理器看到的身份就是工位令牌验出来的身份。
func authenticateTaskWorkerToken(ctx context.Context, enforce bool, h *taskAuthHooks, token string,
	scope TaskAuthScope) (*credential.TaskIdentity, error) {
	var worker *credential.WorkerIdentity
	if err := h.tx(ctx, func(tx pgx.Tx) error {
		var err error
		worker, err = h.worker(ctx, tx, token)
		return err
	}); err != nil {
		return nil, err
	}
	if enforce && worker.ProtocolMinor >= domain.ProtocolMin13 {
		h.note(ctx, credential.TaskRejection{
			Reason: credential.CodeWorkerTokenNotAllowed, WorkerID: worker.WorkerID,
			TaskID: scope.PathTaskID, JTI: worker.JTI,
		}, scope.Path)
		return nil, domain.UnauthorizedCode(credential.CodeWorkerTokenNotAllowed,
			"这台工位已登记为协议 1.3，任务级接口要带任务级凭据")
	}
	return &credential.TaskIdentity{Worker: *worker}, nil
}

// noteTaskCredentialRejected：把一次拒绝记进审计（另开一个会话：验身份那一个会话已经随拒绝回滚了）。记不上就算了——
// 不改变拒绝本身的应答。没有连接池（不连库的单测）时不做事。
func (s *Services) noteTaskCredentialRejected(ctx context.Context, r credential.TaskRejection, path string) {
	if s.Pool == nil {
		return
	}
	_ = control.InTx(ctx, s.Pool, func(tx pgx.Tx) error {
		_, err := s.Credentials.NoteTaskCredentialRejected(ctx, tx, r, path)
		return err
	})
}
