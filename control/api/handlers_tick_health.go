package api

// 周期工作的健康状态（路由 tick_health，GET /v1/tick-health）。记的办法在 control/scheduler/tick_health.go：
// 各项随巡检做的周期工作从上一次完全成功以后算起连续没有完全成功的轮数、最近一次出错的类别、最近一次没有做到的部分、
// 上一次完全成功的时刻。只读内存里的几个数，不开数据库会话；只许管理员（路由表里的 require_admin）。

import "context"

// tickHealth：门槛、进程的启动时刻、每一项随巡检做的周期工作一行（按登记的先后）。
func (h *Handlers) tickHealth(_ context.Context, _ *Request) (any, error) {
	if h.Svc == nil || h.Svc.TickHealth == nil {
		return nil, ErrWiring("TickHealth")
	}
	return h.Svc.TickHealth().Dict(), nil
}
