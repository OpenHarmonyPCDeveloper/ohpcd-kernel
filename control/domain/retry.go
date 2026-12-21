package domain

// 重试退避策略。参数是固定值。

var BackoffSequence = []int{30, 120, 600} // 第 1/2/3 次失败后等待
const MaxAttempts = 3

// RetryDecision：失败后的处置决定。
type RetryDecision struct {
	Requeue  bool // true = 退避后重入队；false = 进死信
	DelaySec int  // 重入队前等待秒数；进死信时无意义
	Attempts int  // 计入本次失败后的尝试次数
}

// DecideAfterFailure：失败后的处置。
//
// 基础设施错误（工位掉线、模型网关 5xx、网络抖动）不计入 attempts，总是重排——它反映的是环境问题，
// 重试同样任务通常会成功，不该因此把任务逼进死信。用户 / 任务异常计入 attempts。
// 基础设施错误不计数意味着它理论上可以无限重排；调用方（lease 模块）负责用 deadline_at 兜底。
func DecideAfterFailure(attemptsBefore int, isInfraError bool, maxAttempts int) RetryDecision {
	if isInfraError {
		return RetryDecision{Requeue: true, DelaySec: BackoffSequence[0], Attempts: attemptsBefore}
	}
	attempts := attemptsBefore + 1
	if attempts >= maxAttempts {
		return RetryDecision{Attempts: attempts}
	}
	idx := attempts
	if idx > len(BackoffSequence) {
		idx = len(BackoffSequence)
	}
	return RetryDecision{Requeue: true, DelaySec: BackoffSequence[idx-1], Attempts: attempts}
}
