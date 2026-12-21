package control

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// 「有任务入库」的唤醒信号——认领接口长轮询时用（PROTOCOL §3.2）。
//
// 工位带着 wait_ms 来认领、库里暂时没有它可领的任务时，认领接口不立刻回空，而是等一会儿再看：
// 有任务入库时由这里叫醒它，任务从入库到被领走的等待就不再取决于工位的轮询间隔。
//
// 信号只在同一个进程里有效，只留一份、不叠加：最多叫醒一个在等的请求；没有请求在等时留着，
// 下一回进入等待的请求先再看一眼。任务由别的进程入库（多实例部署）时这里收不到——那一种由接口进程里的
// 数据库事件监听代为转达（app.Start 用 ListenWake 听着，收到就调 NotifyTaskEnqueued，见 db_events.go）。
// 到期重新可领的任务收不到信号：认领接口自己还会隔一会儿再看一眼库。
var taskEnqueued = make(chan struct{}, 1)

// NotifyTaskEnqueued：有任务入库。不阻塞。
func NotifyTaskEnqueued() {
	select {
	case taskEnqueued <- struct{}{}:
	default:
	}
}

// TaskEnqueued：任务入库的信号，收走一回就没有了（等它的地方见 api 包的认领接口）。
func TaskEnqueued() <-chan struct{} { return taskEnqueued }

// 「有仓库登记进来」的信号——仓库「能不能让工位直连取源码」的刷新循环用（Runner 协议 1.2；见 repos 包的
// SourceRefresh）。同 taskEnqueued：只在同一个进程里有效，只留一份、不叠加。
//
// 登记仓库（registry.UpsertRepository）的事务提交之后叫一下，刷新循环就去向接入层问这个新仓库能不能直连，
// 不等下一回定时刷新。问不到不影响登记——那几列先空着，认领时按「不能直连」处理，之后由定时刷新补上。
var sourceRefreshWake = make(chan struct{}, 1)

// NotifySourceRefresh：有仓库登记进来，请刷新循环再看一眼。不阻塞。
func NotifySourceRefresh() {
	select {
	case sourceRefreshWake <- struct{}{}:
	default:
	}
}

// SourceRefreshWake：仓库登记进来的信号，收走一回就没有了（等它的地方见 repos 包的 SourceRefresh.Run）。
func SourceRefreshWake() <-chan struct{} { return sourceRefreshWake }

// 事务提交之后才做的事。
//
// 现在有两个用途：任务入库之后叫醒正在长轮询认领的工位；仓库登记之后叫醒刷新「能不能直连取源码」的循环
// （NotifySourceRefresh）。提交之前叫醒没有用——工位来认领时这一行还看不见。
// 事务由 InTx 开的才有这个机制：fn 拿到的事务对象外面套了一层，Commit 成功之后依次执行登记的事，回滚时不执行。
// 登记的事不做数据库操作（那时事务已经结束），也不返回错误。
type commitHooks interface {
	afterCommit(func())
}

type commitTx struct {
	pgx.Tx
	hooks []func()
}

func (t *commitTx) afterCommit(fn func()) { t.hooks = append(t.hooks, fn) }

func (t *commitTx) Commit(ctx context.Context) error {
	if err := t.Tx.Commit(ctx); err != nil {
		return err
	}
	for _, fn := range t.hooks {
		fn()
	}
	return nil
}

// AfterCommit：登记一件事，等 tx 提交之后再做。tx 不是 InTx 开的（测试里自己开的事务、保存点）就立刻做。
func AfterCommit(tx pgx.Tx, fn func()) {
	if h, ok := tx.(commitHooks); ok {
		h.afterCommit(fn)
		return
	}
	fn()
}
