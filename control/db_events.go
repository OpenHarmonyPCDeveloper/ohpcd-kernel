package control

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// 跨进程的事件通知（PostgreSQL 的 LISTEN / NOTIFY）。
//
// 控制面有几个常驻进程：接口进程（工位来认领任务、来报结果）、验收器（独立进程）。同一个进程里的
// 「有任务入库」用进程内的信号（NotifyTaskEnqueued）就够了；跨进程靠这里：
//
//   - NotifyWake：入库任务、上报结果的事务里各登记一条通知。PostgreSQL 到事务提交时才送达，回滚了就不发
//     （所以不必像进程内信号那样分辨是不是还在保存点里）；
//   - ListenWake：等着的进程用一条专用连接听着，收到就唤醒，不用等下一轮定时扫描。
//
// 定时扫描 / 兜底轮询照常进行：监听连接断开、重连的这段时间里退回到按间隔扫描。
// 通知里只带事件的种类，不带任何业务数据。LISTEN 与 pg_notify 都不需要特别的权限。
const (
	// WakeChannel：通道名。载荷是下面两个种类之一。
	WakeChannel = "ohpcd_wake"
	// WakeTaskEnqueued：有任务入库——接口进程里等着认领的工位关心。
	WakeTaskEnqueued = "task"
	// WakeTaskVerifying：有任务上报了结果——验收器关心。
	WakeTaskVerifying = "verifying"
)

// 连不上时先等这么久再试，每次翻倍，最长 wakeRetryMax；连上之后回到起点。听着的时候每隔 wakeProbeInterval
// 在监听连接上探一次活：对端悄悄断了（中间设备回收了空闲连接）时能及时发现。
const (
	wakeRetryFirst   = time.Second
	wakeRetryMax     = 30 * time.Second
	wakeConnectWait  = 10 * time.Second
	wakeProbeEvery   = 30 * time.Second
	wakeCloseTimeout = 5 * time.Second
)

// WakeNotifyStmt：登记通知的语句——原文与绑定名与金样逐字相同（金样里叫 db_events.notify）。
var WakeNotifyStmt = MustCompile("SELECT pg_notify(:channel, :kind)")

// NotifyWake：在当前事务里登记一条通知（听的一方见 ListenWake）。事务提交时才送达，回滚了就不发。
// kind 用 WakeTaskEnqueued / WakeTaskVerifying。
func NotifyWake(ctx context.Context, tx pgx.Tx, kind string) error {
	values, err := WakeNotifyStmt.Args(map[string]any{"channel": WakeChannel, "kind": kind})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, WakeNotifyStmt.SQL, values...)
	return err
}

// ListenWake：常驻——一条专用连接听着 WakeChannel，收到已知种类的通知就调 onEvent(种类)；ctx 结束后退出。
//
// 连不上、连接断了都只记一条不含地址与账号的告警（只有粗分类），等一会儿再连；这段时间里调用方按自己的
// 间隔扫描。onReady（可为 nil）在每次连上、开始听的时候调一次。
//
// onEvent 在本函数自己的 goroutine 里被调用，只做置位 / 入队这类不等人的事。
func ListenWake(ctx context.Context, dbURL string, onEvent func(kind string), onReady func()) {
	dsn := NormalizeDSN(dbURL)
	delay := wakeRetryFirst
	for ctx.Err() == nil {
		err := holdWake(ctx, dsn, onEvent, onReady)
		if ctx.Err() != nil {
			return
		}
		slog.Warn("db_events: 监听中断，稍后重连", "reason", wakeErrorKind(err), "retry_in", delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay = min(2*delay, wakeRetryMax)
	}
}

// holdWake：连上之后守着它，直到 ctx 结束（返回 ctx 的错误）或连接坏了（返回原因）。
func holdWake(ctx context.Context, dsn string, onEvent func(kind string), onReady func()) error {
	// 监听连接单独一条，不进连接池
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return err
	}
	connectCtx, cancel := context.WithTimeout(ctx, wakeConnectWait)
	defer cancel()
	conn, err := pgx.ConnectConfig(connectCtx, cfg)
	if err != nil {
		return err
	}
	defer closeWake(conn)
	// 通道名是上面的常量，不是外部输入
	if _, err = conn.Exec(ctx, "listen "+WakeChannel); err != nil {
		return err
	}
	if onReady != nil {
		onReady()
	}
	slog.Info("db_events: listening", "channel", WakeChannel)
	for {
		waitCtx, cancel := context.WithTimeout(ctx, wakeProbeEvery)
		notification, err := conn.WaitForNotification(waitCtx)
		cancel()
		switch {
		case err == nil:
			switch notification.Payload {
			case WakeTaskEnqueued, WakeTaskVerifying:
				onEvent(notification.Payload)
			}
		case errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil:
			// 到探活的时候了：连接已经被对端关掉的话 Ping 在这里报出来
			probeCtx, cancel := context.WithTimeout(ctx, wakeConnectWait)
			err = conn.Ping(probeCtx)
			cancel()
			if err != nil {
				return err
			}
		default:
			return err
		}
	}
}

// closeWake：关监听连接；调用时 ctx 可能已经结束，所以另给一个短的时限。关不掉就算了（进程退出时一并回收）。
func closeWake(conn *pgx.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), wakeCloseTimeout)
	defer cancel()
	_ = conn.Close(ctx)
}

// wakeErrorKind：监听中断的原因——只给粗分类，不带地址、账号、连接串（它们可能出现在错误的原文里）。
func wakeErrorKind(err error) string {
	var (
		pgErr    *pgconn.PgError
		parseErr *pgconn.ParseConfigError
	)
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &parseErr):
		return "bad dsn"
	case errors.As(err, &pgErr):
		return "postgres error " + pgErr.Code
	case errors.Is(err, pgconn.ErrConnClosed), errors.Is(err, pgx.ErrTxClosed):
		return "connection closed"
	}
	return "connection failed"
}
