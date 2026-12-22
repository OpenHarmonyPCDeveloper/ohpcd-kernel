package domain

import "time"

// 任务的一次改动——接口层的处理器与周期循环改了一个任务的状态之后交给功能包的内容（设计文档
// docs/server-split.md 第 6.1、6.4 节）。接口层与周期循环用同一种形状：功能包登记的同步处理与提交后的通知
// 收到的就是它（control/api 的 Feature）。

// ChangeKind：任务的一次改动的种类。
type ChangeKind string

const (
	ChangeCancelled    ChangeKind = "cancelled"     // 请求取消生效，任务终结
	ChangeFailed       ChangeKind = "failed"        // 任务失败终结：工位上报失败，或验收超时、验收器连续出错由周期循环终结
	ChangeVerified     ChangeKind = "verified"      // 验收下了结论，任务终结
	ChangeRejected     ChangeKind = "rejected"      // 审批被拒，任务终结
	ChangeWaiting      ChangeKind = "waiting"       // 任务交还了工位，停下等待
	ChangeLeaseExpired ChangeKind = "lease_expired" // 工位的租约过期，周期循环收回了任务（重新排队，或终结）
)

// TaskChange：任务的一次改动——同步处理与提交后的通知收到的内容。
type TaskChange struct {
	TaskID   string
	TenantID string
	Kind     ChangeKind
	Actor    string    // 操作人（审计里的名字）
	At       time.Time // 改动发生的时间（UTC）
	// Conclusion：调用方知道的任务结论（取消时是 "cancelled"，终结时是任务的状态）；没有就是 nil。
	Conclusion *string
}
