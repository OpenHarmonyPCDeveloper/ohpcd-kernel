package domain

import "fmt"

// 任务状态机。verifying 状态（ADR-002）：工位上报结果后、
// 独立验收器判定前。终态只有 completed / dead_letter；lease_expired 与 failed 都是瞬时状态，
// 调度器在同一事务里把它们改回 queued 或 dead_letter。
//
// 这里是内核自己的 10 个状态。功能包的状态（任务树里交还了工位的任务所处的几个状态）由功能包登记，见 status.go。

const (
	StatusQueued           = "queued"
	StatusClaimed          = "claimed"
	StatusRunning          = "running"
	StatusVerifying        = "verifying"
	StatusWaitingHuman     = "waiting_human"
	StatusCompleted        = "completed"
	StatusFailed           = "failed"
	StatusLeaseExpired     = "lease_expired"
	StatusDeadLetter       = "dead_letter"
	StatusSuspendedSession = "suspended_session" // 预留：常驻会话挂起（接口层不开放入口）
)

const (
	EventClaim        = "claim"
	EventStart        = "start"
	EventReportResult = "report_result"
	EventVerifyPass   = "verify_pass"
	EventVerifyFail   = "verify_fail"
	EventFail         = "fail"
	EventLeaseExpire  = "lease_expire"
	EventRequeue      = "requeue"
	EventExhaust      = "exhaust"
	EventAskApproval  = "ask_approval"
	EventApprove      = "approve"
	EventReject       = "reject"
	EventSuspend      = "suspend"
	EventResume       = "resume"
)

// 状态的类别（终态、持有租约、停下等待、可认领）按登记的结果判断：IsTerminal、IsLeased、IsParked、IsClaimable（status.go）。

type transitionKey struct{ from, event string }

var transitions = map[transitionKey]string{
	{StatusQueued, EventClaim}:            StatusClaimed,
	{StatusClaimed, EventStart}:           StatusRunning,
	{StatusRunning, EventReportResult}:    StatusVerifying,
	{StatusVerifying, EventVerifyPass}:    StatusCompleted,
	{StatusVerifying, EventVerifyFail}:    StatusFailed,
	{StatusRunning, EventFail}:            StatusFailed,
	{StatusClaimed, EventFail}:            StatusFailed,
	{StatusRunning, EventAskApproval}:     StatusWaitingHuman,
	{StatusWaitingHuman, EventApprove}:    StatusRunning,
	{StatusWaitingHuman, EventReject}:     StatusFailed,
	{StatusFailed, EventRequeue}:          StatusQueued, // 失败后的去向由调用方按 attempts 决定
	{StatusFailed, EventExhaust}:          StatusDeadLetter,
	{StatusLeaseExpired, EventRequeue}:    StatusQueued, // 租约过期：可被回收重派，或已到截止时间 / 重试上限则终结
	{StatusLeaseExpired, EventExhaust}:    StatusDeadLetter,
	{StatusRunning, EventSuspend}:         StatusSuspendedSession, // 预留的常驻会话路径
	{StatusSuspendedSession, EventResume}: StatusRunning,
}

// TransitionError：非法状态流转（不是业务错误，到 API 层是 500）。
type TransitionError struct{ Current, Event string }

func (e *TransitionError) Error() string {
	return fmt.Sprintf("illegal transition: %s --%s--> ?", e.Current, e.Event)
}

// Transition 返回事件后的新状态；非法流转返回 *TransitionError。
func Transition(current, event string) (string, error) {
	// 租约过期可以从任何「持有租约」的状态发生
	if event == EventLeaseExpire && IsLeased(current) {
		return StatusLeaseExpired, nil
	}
	next, ok := transitions[transitionKey{current, event}]
	if !ok {
		return "", &TransitionError{Current: current, Event: event}
	}
	return next, nil
}

func CanTransition(current, event string) bool {
	if event == EventLeaseExpire && IsLeased(current) {
		return true
	}
	_, ok := transitions[transitionKey{current, event}]
	return ok
}
