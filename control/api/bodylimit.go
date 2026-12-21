package api

// 请求体上限（安全加固）：每条路由读请求体的时候套 http.MaxBytesReader，超过上限回 413。
//
// 上限按路由的类别定：内核自己的路由写在下面这一张表里（bodyLimits），CI、AI 两个功能包的路由写在各自的登记里
// （Route.BodyLimit）；没有登记的按「小 JSON」处理。
// Python 版这一层没有上限；这一条是安全加固时加的。
//
// 什么时候检查（先后与应答见 README 同一节）：
//   - 身份依赖先跑，不过就应答，请求体一个字节都不读；
//   - 身份通过之后、读之前：申报的 Content-Length 已经超过上限 → 413，不读；
//   - 读的过程中超过上限 → 413。上传产物、上传作业日志两条的请求体由端点自己读，端点先核对任务归属、
//     栅栏令牌、租约，再做这两步（Request.admitBody）。
//
// 413 的错误码沿用任务日志上传已经在用的那一个（storage.CodeLogTooLarge）；上限记在错误的 details 里、也写进文案
// （失败信封照旧只带 code / message / fencing_token，同任务日志上传超限时的应答）。

import (
	"fmt"
	"net/http"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/storage"
)

// 各类上限的字节数。
const (
	bodyLimitTiny   int64 = 16 << 10  // 极小或没有请求体
	bodyLimitSmall  int64 = 64 << 10  // 小 JSON
	bodyLimitSecret int64 = 128 << 10 // 密钥与变量
	bodyLimitReport int64 = 256 << 10 // 进度、结果、失败报告；内部校验上报
	bodyLimitBig    int64 = 1 << 20   // 手动触发工作流；提交任务、AI 任务、规则集、任务类型
	bodyLimitRun    int64 = 17 << 20  // 新建构建：接入层的通知体上限最大 16 MiB，加 1 MiB 余量
	bodyLimitSlack  int64 = 1 << 20   // 产物、任务日志在自己的上限之外留的余量
)

// BodyLimit：一类路由的上限。
type BodyLimit int

const (
	LimitDefault  BodyLimit = iota // 小 JSON——表里没有登记的路由也按它处理
	LimitTiny                      // 极小或没有请求体：16 KiB
	LimitSmall                     // 小 JSON：64 KiB
	LimitSecret                    // 密钥与变量：128 KiB
	LimitReport                    // 进度、结果、失败报告；内部校验上报：256 KiB
	LimitBig                       // 手动触发工作流；提交任务、AI 任务、规则集、任务类型：1 MiB
	LimitRun                       // 新建构建：17 MiB
	LimitArtifact                  // 上传产物：产物上限（64 MiB）加 1 MiB 余量
	LimitJobLog                    // 上传作业日志：JobLogMaxBytes 加 1 MiB 余量
)

// bodyLimits：内核自己的路由（按端点函数名）→ 上限的类别。会读请求体的路由都在这里（TestBodyLimits 核对没有漏的）。
// 没有请求体参数的路由（GET、只有路径参数的 POST）不读请求体，不登记；它们与没登记的路由一样，缺省按小 JSON 算。
// 功能包登记的路由不在表里，上限写在路由的登记里（Route.BodyLimit），装配时填到路由上。
var bodyLimits = map[string]BodyLimit{
	// ── 极小或没有请求体：16 KiB ──
	"renew_runner_token":    LimitTiny, // POST /v1/runners/renew
	"claim":                 LimitTiny, // POST /v1/runners/claim
	"start_task":            LimitTiny, // POST /v1/runners/tasks/{task_id}/start
	"resolve":               LimitTiny, // POST /v1/credentials/resolve
	"suspend_repo_access":   LimitTiny, // POST /v1/repo-access/{repo_id}/suspend
	"resume_repo_access":    LimitTiny, // POST /v1/repo-access/{repo_id}/resume
	"cancel_access_request": LimitTiny, // POST /v1/repo-access-requests/{request_id}/cancel

	// ── 小 JSON：64 KiB ──
	// Runner 登记与心跳
	"register_runner": LimitSmall, // POST /v1/runners/register
	"heartbeat":       LimitSmall, // POST /v1/runners/heartbeat
	// 签发票据
	"create_join_ticket": LimitSmall, // POST /v1/runners/join-tickets
	// 工位
	"revoke_worker": LimitSmall, // POST /v1/workers/{worker_id}/revoke
	"move_worker":   LimitSmall, // PATCH /v1/workers/{worker_id}
	// 工位组
	"create_worker_group":    LimitSmall, // POST /v1/worker-groups
	"update_worker_group":    LimitSmall, // PATCH /v1/worker-groups/{group_id}
	"set_group_repositories": LimitSmall, // PUT /v1/worker-groups/{group_id}/repositories
	"add_group_repository":   LimitSmall, // POST /v1/worker-groups/{group_id}/repositories
	// 仓库登记
	"upsert_repository": LimitSmall, // POST /v1/repositories
	// 仓库接入（不含密钥、变量、手动触发）
	"create_access_request": LimitSmall, // POST /v1/repo-access-requests
	"decide_access_request": LimitSmall, // POST /v1/repo-access-requests/{request_id}/decide
	"update_repo_access":    LimitSmall, // PATCH /v1/repo-access/{repo_id}
	"renew_repo_access":     LimitSmall, // POST /v1/repo-access/{repo_id}/renew
	// 仓库成员 / 对外展示 / 仓库自己的登记票据（ADR-008）
	"add_repo_member":              LimitSmall, // POST /v1/repo-access/{repo_id}/members
	"set_repo_member_role":         LimitSmall, // PATCH /v1/repo-access/{repo_id}/members/{username}
	"set_repo_visibility":          LimitSmall, // PUT /v1/repo-access/{repo_id}/visibility
	"create_repo_join_ticket":      LimitSmall, // POST /v1/repo-access/{repo_id}/join-tickets
	"set_repo_min_isolation_level": LimitSmall, // PUT /v1/repo-access/{repo_id}/min-isolation-level
	// 仓库自己的平台访问令牌（ADR-009）：申请时附带的、之后替换的
	"set_request_forge_token": LimitSmall, // PUT /v1/repo-access-requests/{request_id}/forge-token
	"set_repo_forge_token":    LimitSmall, // PUT /v1/repo-access/{repo_id}/forge-token
	// /v1/webhook-keys
	"create_webhook_key": LimitSmall, // POST /v1/repo-access/{repo_id}/webhook-keys
	// 审批裁决
	"decide": LimitSmall, // POST /v1/approvals/{request_id}/decide
	// 审计锚点
	"create_anchor": LimitSmall, // POST /v1/audit/anchors
	// 取消任务；申请审批
	"cancel_task":  LimitSmall, // POST /v1/tasks/{task_id}/cancel
	"ask_approval": LimitSmall, // POST /v1/runners/tasks/{task_id}/ask-approval

	// ── 进度、结果、失败报告：256 KiB ──
	"report":         LimitReport, // POST /v1/runners/tasks/{task_id}/report
	"report_result":  LimitReport, // POST /v1/runners/tasks/{task_id}/result
	"report_failure": LimitReport, // POST /v1/runners/tasks/{task_id}/fail
	// 内部校验上报：256 KiB
	"verification": LimitReport, // POST /internal/verifications

	// ── 仓库的密钥与变量：128 KiB（环境密钥、环境变量在 CI 的登记里） ──
	"put_repo_secret":   LimitSecret, // PUT /v1/repo-access/{repo_id}/secrets/{name}
	"put_repo_variable": LimitSecret, // PUT /v1/repo-access/{repo_id}/variables/{name}

	// ── 提交任务：1 MiB ──
	"submit_task": LimitBig, // POST /v1/tasks

	// ── 产物、任务日志：请求体由端点自己读 ──
	"upload_artifact": LimitArtifact, // PUT /v1/runners/tasks/{task_id}/artifact
	"upload_job_log":  LimitJobLog,   // PUT /v1/runners/tasks/{task_id}/logs
}

// bodyLimit：这条路由读请求体的上限（字节）。
func (s *Server) bodyLimit(rt *route) int64 {
	switch rt.limit {
	case LimitTiny:
		return bodyLimitTiny
	case LimitSecret:
		return bodyLimitSecret
	case LimitReport:
		return bodyLimitReport
	case LimitBig:
		return bodyLimitBig
	case LimitRun:
		return bodyLimitRun
	case LimitArtifact:
		return storage.DefaultMaxBytes + bodyLimitSlack
	case LimitJobLog:
		maxLog := int64(storage.DefaultJobLogMaxBytes)
		if s.Auth != nil && s.Auth.Settings != nil && s.Auth.Settings.JobLogMaxBytes > 0 {
			maxLog = int64(s.Auth.Settings.JobLogMaxBytes)
		}
		// 申报长度没填时端点边读边计数，靠的就是这个读取上限
		return maxLog + bodyLimitSlack
	default:
		return bodyLimitSmall
	}
}

// admitBody：读请求体之前的上限检查——申报的 Content-Length 已经超过上限就直接给出 413（这时不读）；
// 否则把请求体套上 http.MaxBytesReader（读的过程中超过上限报 *http.MaxBytesError，由读的一方换成 413）。
// raw 是 net/http 给的原始 ResponseWriter（见 Server.ServeHTTP 处的说明）。返回 nil 表示可以读了。
func admitBody(raw http.ResponseWriter, r *http.Request, limit int64) error {
	if r.ContentLength > limit {
		return bodyTooLarge(limit, r.ContentLength)
	}
	r.Body = http.MaxBytesReader(raw, r.Body, limit)
	return nil
}

// bodyTooLarge：请求体超过上限的 413。declared > 0 时是申报的 Content-Length（还没读）；0 表示是读的过程中超过的。
func bodyTooLarge(limit, declared int64) error {
	message := fmt.Sprintf("请求体超过这条接口的上限 %d 字节", limit)
	if declared > 0 {
		message = fmt.Sprintf("请求体 %d 字节超过这条接口的上限 %d 字节", declared, limit)
	}
	return domain.NewError(http.StatusRequestEntityTooLarge, storage.CodeLogTooLarge, message).WithDetailsOD("limit", limit)
}

// bodyGate：留给端点自己做的上限检查（请求体由端点自己读的路由：路由上标了 readsBody）。
type bodyGate struct {
	raw   http.ResponseWriter
	limit int64
}

// tooLarge：读的过程中超过了上限（gate 已经用掉之后调）时给端的 413。
func (g *bodyGate) tooLarge() error { return bodyTooLarge(g.limit, 0) }

// admitBody：上传产物、上传作业日志的端点在核对完任务归属、栅栏令牌、租约之后、读请求体之前调用。
// 返回的错误原样交给应答那一层（是 413 的业务错误）。这条路由的请求体不是端点自己读时调用它，是接线错误。
func (r *Request) admitBody() error {
	if r.bodyGate == nil {
		return ErrWiring("请求体上限检查（这条路由的请求体不是端点自己读）")
	}
	gate := r.bodyGate
	r.bodyGate = nil
	return admitBody(gate.raw, r.HTTP, gate.limit)
}
