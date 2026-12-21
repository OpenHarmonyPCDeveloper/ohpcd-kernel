package api

// 功能包在接口层的登记（设计文档 docs/server-split.md 第 6.1、6.4 节）。
//
// 功能包的登记整体是装配层的 app.Feature（`control/app` 的 feature.go）；归接口层的这一部分（下面的 Feature）
// 由装配层从它里面取出来，经 Services.RegisterFeature 交给这里。
//
// 内核的处理器不认识任何一个功能包。功能包的路由与处理器经 Feature 登记（RoutePrefixes、Routes，装配时并进路由表，
// 见 route_register.go）；认领之后要加进应答的内容、要接管的处理、任务的改动前后要插进来的事，也都由功能包经 Feature 登记
// （Services.RegisterFeature），内核在下面固定的几处按登记的先后调用：
//
//   - 认领之后的补充（claimOnceReal）：与认领同一件事务，出错时整次认领作废。补充分三处：加进 task 对象的项、加进应答
//     顶层 grants 之后的项、加进应答末尾的项（协议 1.2 约定 source 是应答的最后一项，它在最后）；
//   - 开始执行之后的补充（startTask）：工位报告开始执行之后、提交之前，与开始执行同一件事务，出错时整次请求失败，
//     任务仍是已认领；
//   - 接管（cancelTask、reportResult）：内核动手之前先问各个功能包；回答「已处理」时内核只做与具体任务无关的收尾；
//   - 同步处理（syncFeatures）：与这一次改动同一件事务，每个功能包的处理包在各自的保存点里，出错只回滚到保存点、
//     记日志，这一次改动照常提交；
//   - 提交后的通知（notifyFeatures）：改动提交之后，功能包自己开事务；出错只记日志。
//
// 另有两样不是回调、而是登记进来的对象：构建记录的读取入口（Feature.Runs，至多一个功能包提供）与问接入层的入口
// （Services.SourceAsker）。内核的匿名只读接口与作业日志应答的组装要用它们。

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydvalid"
)

// notifyTimeout：提交后的通知最多做多久。通知另开事务、不占着任务行的锁，但不能让一次请求为它等太久。
const notifyTimeout = 15 * time.Second

// Feature：一个功能包向接口层登记的内容。没有的项留空。
type Feature struct {
	// Name：功能包的名字（ci、ai）。登记时不能与已登记的重复。
	Name string

	// Claimed：认领之后的补充。
	Claimed ClaimSupplementFunc

	// Cancel：取消的接管。
	Cancel CancelTakeoverFunc

	// Result：上报结果的接管。
	Result ResultTakeoverFunc

	// Sync：同步处理，按登记的先后。
	Sync []SyncFunc

	// Notify：提交后的通知，按登记的先后。
	Notify []NotifyFunc

	// Started：开始执行之后的补充，按登记的先后。工位报告开始执行任务之后、提交之前调用。
	Started []StartedFunc

	// Runs：构建记录的读取入口。至多有一个功能包提供；没有功能包提供时，匿名的构建列表是空的，构建详情与作业日志
	// 一律 404（见 RunReader）。
	Runs RunReader

	// RoutePrefixes：这个功能包的路由前缀。登记的路由的路径必须落在其中一个之下，工位侧的任务级接口除外
	// （它们的路径由工位协议定死，逐条标在 Route.TaskLevel 上）。不同功能包的前缀互不包含。
	RoutePrefixes []string

	// Routes：这个功能包的路由，按登记的先后；每条排在它自己的锚点（Route.After）之后，装配时并进路由表
	// （route_register.go）。
	Routes []Route

	// OpenAPI：这个功能包的接口在 /openapi.json 里那一部分——补充的写法（见 openapi_overlay.go 开头的规矩），只写这个
	// 功能包自己的接口与数据结构。装配时与录下来的原文、内核的补充文件、先登记的功能包的那一部分并成给出的文档
	// （Server.openAPIDoc）。里面登记的每一个操作都得是这个功能包登记了的路由；进不进文档由功能包自己定。
	OpenAPI []byte

	// BodyModels：这个功能包的接口用到的请求体模型（pydvalid.Model），路由的请求体按类名引用它们（Route.Body）。
	// 登记时交给 RegisterBodyModels：类名不能与内核的或别的功能包的重名。
	BodyModels []*pydvalid.Model
}

// RegisterFeature：登记一个功能包。装配时调用；名字重复、路由前缀、路由与接口文档登记得不合规都是装配错误，在这里报
// 出来（路由的核对见 route_register.go 的 checkRoutes，接口文档的核对见 checkOpenAPI）。
func (s *Services) RegisterFeature(f Feature) error {
	if f.Name == "" {
		return errors.New("api: 功能包登记时没有给名字")
	}
	for _, known := range s.features {
		if known.Name == f.Name {
			return errors.New("api: 功能包 " + f.Name + " 登记了两次")
		}
		if known.Runs != nil && f.Runs != nil {
			return fmt.Errorf("api: 功能包 %s 不能再登记构建记录的读取入口：功能包 %s 已经登记", f.Name, known.Name)
		}
	}
	if err := s.checkRoutes(f); err != nil {
		return fmt.Errorf("api: 功能包 %s：%w", f.Name, err)
	}
	if len(f.OpenAPI) > 0 {
		if err := s.checkOpenAPI(f); err != nil {
			return fmt.Errorf("api: 功能包 %s：%w", f.Name, err)
		}
	}
	if err := RegisterBodyModels(f.Name, f.BodyModels...); err != nil {
		return fmt.Errorf("api: 功能包 %s：%w", f.Name, err)
	}
	s.features = append(s.features, f)
	return nil
}

// checkOpenAPI：登记的接口文档那一部分写得对不对——
//   - 能并进文档：与它前面的几部分（录下来的原文、内核的补充文件、先登记的功能包的那一部分）合并一遍，不合规的地方
//     （见 openapi_overlay.go 开头的规矩）在这一步报出来，不留到运行中；
//   - 只写自己的接口：里面登记的每一个操作都是这个功能包登记了的路由。
func (s *Services) checkOpenAPI(f Feature) error {
	parts := kernelOpenAPI()
	for _, known := range s.features {
		// 先登记的功能包没有登记接口文档时（OpenAPI 为空）不占一份，与 FeatureDocs 的取法一致
		if len(known.OpenAPI) > 0 {
			parts = append(parts, known.OpenAPI)
		}
	}
	if _, err := MergeOpenAPI(append(parts, f.OpenAPI)...); err != nil {
		return fmt.Errorf("接口文档：%w", err)
	}
	operations, err := openapiPartOperations(f.OpenAPI)
	if err != nil {
		return fmt.Errorf("接口文档：%w", err)
	}
	routes := map[string]bool{}
	for _, r := range f.Routes {
		for _, m := range r.Methods {
			routes[m+" "+r.Path] = true
		}
	}
	for _, op := range operations {
		if !routes[op] {
			return fmt.Errorf("接口文档里的 %s 不是这个功能包登记的路由", op)
		}
	}
	return nil
}

// ClaimSupplementFunc：认领之后的补充。claimed 是认领到的任务（编号、租约、要求的最低协议次版本、载荷），task 是
// 它在任务表上的一行（租户、类型等），worker 是认领的工位（编号、登记的协议次版本）。功能包按载荷判断任务是不是自己的；
// 不是自己的返回 nil。
//
// 与认领同一件事务。返回错误时整次认领作废，任务回到认领之前的状态。
type ClaimSupplementFunc func(ctx context.Context, tx pgx.Tx, claimed *lease.ClaimedTask, task *scheduler.Task,
	worker *credential.WorkerIdentity) (*ClaimSupplement, error)

// ClaimSupplement：要加进认领应答的内容和要记的审计事件。应答的格式由协议定死，功能包只往里加自己的项。
type ClaimSupplement struct {
	// Task：加进应答里 task 对象的项，按先后。
	Task *py.OD
	// Response：加进应答顶层的项，按先后，位置在 grants 之后（协议 1.2 约定 source 是应答的最后一项，这里不碰它）。
	Response *py.OD
	// Tail：加进应答末尾的项，按登记的先后，位置在 task_credential、runner_version 之后——协议 1.2 的 source 就是
	// 这样的一项，它是应答的最后一项。
	Tail *py.OD
	// Audit：记在任务链上的审计事件，按先后，排在 task.claimed 之后。
	Audit []audit.Entry
}

// StartedFunc：开始执行之后的补充。工位报告开始执行一个任务（claimed → running）之后、提交之前调用，f 是这次
// 开始执行（任务、工位、栅栏令牌）。功能包按任务判断是不是自己的。与开始执行同一件事务；返回错误时这次请求失败，
// 任务仍是已认领。
type StartedFunc func(ctx context.Context, tx pgx.Tx, f lease.Fenced) error

// RunListInput：匿名的构建列表要的参数——一个对外展示的仓库，加上与登录后的构建列表相同的筛选与分页。
type RunListInput struct {
	RepoID        string
	Status        string // 空串 = 不筛
	Conclusion    string // 空串 = 不筛
	WorkflowPath  string // 空串 = 不筛
	Branch        string // 空串 = 不筛
	Limit, Offset int
}

// RunReader：构建记录的读取入口。内核的匿名只读接口（公开仓库的构建列表、构建详情、作业日志）与作业日志应答的组装
// 要读构建的记录，那些表由功能包带来，内核经这个入口来问；由提供构建记录的功能包登记（Feature.Runs）。三个方法都
// 拿着调用方的事务（tx）。没有功能包登记时：匿名的构建列表是空的，构建详情、作业日志一律 404。
type RunReader interface {
	// RepoRuns：一个仓库的构建列表（不按人过滤；可见范围已由调用方限定在这个对外展示的仓库里）。
	RepoRuns(ctx context.Context, tx pgx.Tx, in RunListInput) (items []*py.OD, total int64, err error)
	// Run：一次构建的详情；attempt 是第几次尝试，nil 取最近一次。构建不存在 → 404（domain.NotFound）。
	Run(ctx context.Context, tx pgx.Tx, runID string, attempt *int64) (*py.OD, error)
	// JobTask：一次构建的一个作业所对应的任务编号（作业日志按它存放）；构建或作业不存在 → 404。viewer 是登录用户
	// 的用户名（nil = 匿名，不按人过滤）。
	JobTask(ctx context.Context, tx pgx.Tx, runID, jobID string, viewer *string) (string, error)
}

// CancelRequest：一次取消请求交给功能包的内容。
type CancelRequest struct {
	TaskID string
	Actor  string // 操作人（审计里的名字）
	Reason string
	// Force：是不是强制取消。现在的取消请求都没有强制，恒为 false。
	Force bool
}

// CancelTakeoverFunc：取消的接管。内核在取消一个任务之前先交给各个功能包：任务归它管的（协议 1.1 的任务树：取消
// 要传给下级）由它处理，返回 true，内核随后只做与具体任务无关的收尾；回答 false 时内核照常取消。
// 与取消请求同一件事务；返回错误时这次取消请求按失败处理。
type CancelTakeoverFunc func(ctx context.Context, tx pgx.Tx, r CancelRequest) (bool, error)

// ResultReport：工位的一次结果上报交给功能包的内容（请求体里的三项原样）。
type ResultReport struct {
	Fenced        lease.Fenced
	ResultRef     any
	ResultSummary any
	Cost          any
}

// ResultTakeoverFunc：上报结果的接管。内核在处理一次结果上报之前先交给各个功能包：这次上报归它处理的（协议 1.1：
// 任务还有未结束的委派时，/result 的意思是交回、等子任务的结果）由它处理，返回应答里的 status 与 true；回答
// false 时内核照常处理。与这次上报同一件事务；返回错误时这次上报按失败处理。
type ResultTakeoverFunc func(ctx context.Context, tx pgx.Tx, r ResultReport) (status string, handled bool, err error)

// ChangeKind：任务的一次改动的种类。
type ChangeKind string

const (
	ChangeCancelled ChangeKind = "cancelled" // 请求取消生效，任务终结
	ChangeFailed    ChangeKind = "failed"    // 工位上报失败，任务终结
	ChangeVerified  ChangeKind = "verified"  // 验收下了结论，任务终结
	ChangeRejected  ChangeKind = "rejected"  // 审批被拒，任务终结
	ChangeWaiting   ChangeKind = "waiting"   // 任务交还了工位，停下等待
)

// TaskChange：任务的一次改动——同步处理与提交后的通知收到的内容。
type TaskChange struct {
	TaskID   string
	TenantID string
	Kind     ChangeKind
	Actor    string    // 操作人（审计里的名字）
	At       time.Time // 改动发生的时间（UTC）
	// Conclusion：调用方知道的任务结论（取消时是 "cancelled"）；没有就是 nil。
	Conclusion *string
}

// SyncFunc：同步处理。与这一次改动同一件事务；内核把它包在保存点里，返回错误时回滚到保存点、记日志，这一次改动
// 照常提交。没有同步做成的部分由功能包自己的周期工作补上。
type SyncFunc func(ctx context.Context, tx pgx.Tx, change TaskChange) error

// NotifyFunc：提交后的通知。改动已经提交，功能包自己开事务。同一件事可能通知多次，功能包按任务当前的状态处理，
// 不依赖只通知一次。返回的错误只记日志。
//
// ctx 不跟着请求走：请求方在应答之前断开，已经提交的那次改动还是要通知到。
type NotifyFunc func(ctx context.Context, change TaskChange) error

// ─────────────────────────────────────────────────────────────
// 内核调用的一侧
// ─────────────────────────────────────────────────────────────

// features：登记了的功能包，按登记的先后。不连库的单测里处理器可能连服务都没有，那时按没有登记处理。
func (h *Handlers) features() []Feature {
	if h == nil || h.Svc == nil {
		return nil
	}
	return h.Svc.features
}

// featureRoutes：登记了的功能包的路由，按登记的先后（同 FeatureRoutes）；没有服务对象时按没有登记处理。
func (s *Services) featureRoutes() []Route {
	if s == nil {
		return nil
	}
	return s.FeatureRoutes()
}

// FeatureDocs：登记了的功能包的接口文档（Feature.OpenAPI），按登记的先后。装配时交给 Server.FeatureDocs。
func (s *Services) FeatureDocs() [][]byte {
	var out [][]byte
	for _, f := range s.features {
		if len(f.OpenAPI) > 0 {
			out = append(out, f.OpenAPI)
		}
	}
	return out
}

// claimSupplements：认领之后逐个功能包要补充的内容（按登记的先后）。
func (h *Handlers) claimSupplements(ctx context.Context, tx pgx.Tx, claimed *lease.ClaimedTask, task *scheduler.Task,
	worker *credential.WorkerIdentity) ([]ClaimSupplement, error) {
	var out []ClaimSupplement
	for _, f := range h.features() {
		if f.Claimed == nil {
			continue
		}
		supplement, err := f.Claimed(ctx, tx, claimed, task, worker)
		if err != nil {
			return nil, err
		}
		if supplement != nil {
			out = append(out, *supplement)
		}
	}
	return out, nil
}

// startedFeatures：开始执行之后的补充，按登记的先后。与开始执行同一件事务；任一返回错误时交回这个错误，这次请求失败。
func (h *Handlers) startedFeatures(ctx context.Context, tx pgx.Tx, f lease.Fenced) error {
	for _, feature := range h.features() {
		for _, started := range feature.Started {
			if err := started(ctx, tx, f); err != nil {
				return err
			}
		}
	}
	return nil
}

// runReader：登记了的构建记录的读取入口；没有功能包登记时为 nil。
func (h *Handlers) runReader() RunReader {
	for _, f := range h.features() {
		if f.Runs != nil {
			return f.Runs
		}
	}
	return nil
}

// cancelTakenOver：取消的接管——有没有功能包接下了这次取消。
func (h *Handlers) cancelTakenOver(ctx context.Context, tx pgx.Tx, r CancelRequest) (bool, error) {
	for _, f := range h.features() {
		if f.Cancel == nil {
			continue
		}
		handled, err := f.Cancel(ctx, tx, r)
		if err != nil || handled {
			return handled, err
		}
	}
	return false, nil
}

// resultTakenOver：上报结果的接管——接下了的功能包给出的应答里的 status；没有人接下时是空串。
func (h *Handlers) resultTakenOver(ctx context.Context, tx pgx.Tx, r ResultReport) (string, error) {
	for _, f := range h.features() {
		if f.Result == nil {
			continue
		}
		status, handled, err := f.Result(ctx, tx, r)
		if err != nil || handled {
			return status, err
		}
	}
	return "", nil
}

// syncFeatures：同步处理。每个功能包的处理包在各自的保存点里：出错只回滚到保存点、记日志，这一次改动照常提交。
func (h *Handlers) syncFeatures(ctx context.Context, tx pgx.Tx, change TaskChange) {
	for _, f := range h.features() {
		for _, sync := range f.Sync {
			err := control.InSavepoint(ctx, tx, func(sp pgx.Tx) error { return sync(ctx, sp, change) })
			if err != nil {
				slog.Error("api: 功能包的同步处理没有做成", "feature", f.Name, "kind", string(change.Kind),
					"task_id", change.TaskID, "error", err)
			}
		}
	}
}

// notifyFeatures：提交后的通知。不跟着请求的取消走，每个功能包的通知各自计时；出错只记日志。
func (h *Handlers) notifyFeatures(ctx context.Context, change TaskChange) {
	if change.TaskID == "" || !h.notifies() {
		return
	}
	for _, f := range h.features() {
		for _, notify := range f.Notify {
			follow, cancel := notifyContext(ctx)
			err := notify(follow, change)
			cancel()
			if err != nil {
				slog.Warn("api: 功能包的提交后的通知没有做成", "feature", f.Name, "kind", string(change.Kind),
					"task_id", change.TaskID, "error", err)
			}
		}
	}
}

// notifies：有没有功能包登记了提交后的通知。
func (h *Handlers) notifies() bool {
	for _, f := range h.features() {
		if len(f.Notify) > 0 {
			return true
		}
	}
	return false
}

// notifyContext：提交后的通知用的上下文——不跟着请求的取消走，最多做 notifyTimeout。
func notifyContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), notifyTimeout)
}

// taskTenant：任务所属的租户。
var taskTenantStmt = control.MustCompile(`SELECT tenant_id FROM tasks WHERE task_id = CAST(:task_id AS uuid)`)

func taskTenant(ctx context.Context, tx pgx.Tx, taskID string) (string, error) {
	values, err := taskTenantStmt.Args(map[string]any{"task_id": taskID})
	if err != nil {
		return "", err
	}
	var tenant control.UUID
	if err = tx.QueryRow(ctx, taskTenantStmt.SQL, values...).Scan(&tenant); err != nil {
		return "", err
	}
	return tenant.String(), nil
}

// setFields：把 src 里的项按先后加进 dst（已有的键原位替换）。src 为空时不做事。
func setFields(dst, src *py.OD) {
	if src == nil {
		return
	}
	for _, key := range src.Keys {
		dst.Set(key, src.Vals[key])
	}
}
