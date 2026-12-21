package domain

import "testing"

// 退避策略（ADR-001：基础设施错误不计数）。

func TestBackoffSequenceIsExact(t *testing.T) {
	// 第 1/2 次失败后的等待严格是 30s / 2min；第 3 次失败直接进死信无等待。
	if len(BackoffSequence) != 3 || BackoffSequence[0] != 30 || BackoffSequence[1] != 120 || BackoffSequence[2] != 600 {
		t.Fatalf("BACKOFF_SEQUENCE = %v", BackoffSequence)
	}
	d1 := DecideAfterFailure(0, false, MaxAttempts)
	d2 := DecideAfterFailure(1, false, MaxAttempts)
	d3 := DecideAfterFailure(2, false, MaxAttempts)
	if d1.DelaySec != 30 || d2.DelaySec != 120 {
		t.Fatalf("delays = %d / %d", d1.DelaySec, d2.DelaySec)
	}
	if d3.Requeue || d3.DelaySec != 0 {
		// 进死信，不等待
		t.Fatalf("d3 = %+v", d3)
	}
}

func TestThirdFailureGoesToDeadLetter(t *testing.T) {
	d := DecideAfterFailure(2, false, MaxAttempts)
	if d.Requeue || d.Attempts != MaxAttempts {
		t.Fatalf("d = %+v", d)
	}
}

func TestAttemptsIncrement(t *testing.T) {
	if d := DecideAfterFailure(1, false, MaxAttempts); d.Attempts != 2 {
		t.Fatalf("attempts = %d", d.Attempts)
	}
}

func TestInfraErrorNeverExhausts(t *testing.T) {
	// 无论之前失败多少次，基础设施错误都不把任务逼进死信。
	for _, before := range []int{0, 1, 2, 5, 50} {
		d := DecideAfterFailure(before, true, MaxAttempts)
		if !d.Requeue || d.Attempts != before {
			t.Errorf("before=%d: %+v（应重排且不计数）", before, d)
		}
	}
}

func TestInfraErrorUsesShortestBackoff(t *testing.T) {
	// 环境抖动通常很快恢复，用最短退避。
	if d := DecideAfterFailure(3, true, MaxAttempts); d.DelaySec != BackoffSequence[0] {
		t.Fatalf("delay = %d", d.DelaySec)
	}
}

func TestExhaustedTaskStillRetriableIfInfraFlakes(t *testing.T) {
	// 已用尽用户重试次数的任务再遇基础设施错误——仍重排（死信只留给「任务本身有问题」；deadline_at 才是终点）。
	if d := DecideAfterFailure(2, true, MaxAttempts); !d.Requeue {
		t.Fatalf("d = %+v", d)
	}
}

func TestCustomMaxAttempts(t *testing.T) {
	// max_attempts 可覆盖：上限 1 时第一次失败就进死信；上限很大时退避封顶在序列末位。
	if d := DecideAfterFailure(0, false, 1); d.Requeue {
		t.Fatalf("max=1: %+v", d)
	}
	if d := DecideAfterFailure(0, false, 10); !d.Requeue || d.DelaySec != 30 {
		t.Fatalf("max=10, before=0: %+v", d)
	}
	if d := DecideAfterFailure(9, false, 100); !d.Requeue || d.DelaySec != 600 {
		t.Fatalf("max=100, before=9: %+v", d)
	}
}
