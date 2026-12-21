package scheduler

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// Every：进来先做第一轮，之后按间隔做；一轮出错只记日志、不影响下一轮；ctx 取消后返回 nil。
func TestEveryRoundsUntilCancelled(t *testing.T) {
	var rounds atomic.Int64
	step := func(context.Context) error {
		if rounds.Add(1) == 1 {
			return errors.New("第一轮出错")
		}
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	loop := Every(20*time.Millisecond, "demo", step)
	if loop.Name != "demo" {
		t.Fatalf("循环的名字是 %q，应为 demo", loop.Name)
	}
	done := make(chan error, 1)
	go func() { done <- loop.Run(ctx) }()

	// 等到第三轮做过再取消（出错的第一轮不算）
	deadline := time.Now().Add(10 * time.Second)
	for rounds.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ctx 取消后循环返回 %v，应为 nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ctx 取消后循环没有返回")
	}
	if rounds.Load() < 3 {
		t.Fatalf("只做了 %d 轮，第一轮出错后应接着做后面的", rounds.Load())
	}
}

// Every：ctx 已经取消时一轮也不做。
func TestEveryDoesNothingWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := 0
	loop := Every(time.Second, "demo", func(context.Context) error { calls++; return nil })
	if err := loop.Run(ctx); err != nil {
		t.Fatalf("循环返回 %v，应为 nil", err)
	}
	if calls != 0 {
		t.Fatalf("ctx 已取消还是做了 %d 轮", calls)
	}
}

// RunFeatureLoops：每个登记的循环一个协程，ctx 取消后都退出才返回；一个循环自己返回了错误，别的照常跑到取消。
func TestLoopsRunFeatureLoops(t *testing.T) {
	started := make(chan struct{})
	var shortReturned atomic.Bool
	l := &Loops{FeatureLoops: []FeatureLoop{
		{Name: "short", Run: func(context.Context) error {
			shortReturned.Store(true)
			return errors.New("这个循环接线不对")
		}},
		{Name: "long", Run: func(ctx context.Context) error {
			close(started)
			<-ctx.Done()
			return nil
		}},
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-started
		// 等出错的那个循环也退出之后再取消
		deadline := time.Now().Add(10 * time.Second)
		for !shortReturned.Load() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
	}()
	if err := l.RunFeatureLoops(ctx); err != nil {
		t.Fatalf("RunFeatureLoops 返回 %v，应为 nil", err)
	}
	if !shortReturned.Load() {
		t.Fatal("登记的循环 short 没有被起起来")
	}
}

// RunFeatureLoops：没有登记的循环时立即返回。
func TestLoopsRunFeatureLoopsWithoutLoops(t *testing.T) {
	l := &Loops{}
	done := make(chan error, 1)
	go func() { done <- l.RunFeatureLoops(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunFeatureLoops 返回 %v，应为 nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("没有登记的循环时 RunFeatureLoops 没有返回")
	}
}

// 周期工作的名字：小写的标识符才算合规。
func TestWorkNameProblem(t *testing.T) {
	cases := map[string]bool{"": false, "runs": true, "budget_tripped": true, "runs_admit2": true,
		"Runs": false, "_runs": false, "2runs": false, "tree sweep": false, "树": false}
	for name, ok := range cases {
		if (nameProblem(name) == "") != ok {
			t.Errorf("名字 %q 合规=%v，期望 %v", name, nameProblem(name) == "", ok)
		}
	}
}
