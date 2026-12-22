package api

// 提交后的通知（不连库）：任务的一次改动交给各个功能包登记的通知，按登记的先后；一个功能包出错只记日志，
// 后面的照常收到；ctx 已经取消也照常通知（通知不跟着请求走）；没有任务编号、或没有功能包登记通知时什么都不做。
// 处理器一侧的 notifyFeatures 与周期循环一侧的 NotifyTaskChange 走的是同一条路。

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// notifySpy：记下自己收到的任务改动。
type notifySpy struct{ got []string }

func (s *notifySpy) notify(tag string) NotifyFunc {
	return func(_ context.Context, change TaskChange) error {
		s.got = append(s.got, tag+" "+change.TaskID+" "+string(change.Kind))
		return nil
	}
}

func TestNotifyTaskChange_TellsEveryRegisteredNotifyAndSurvivesAFailingOne(t *testing.T) {
	var (
		first  notifySpy // 它的通知每次都出错
		second notifySpy
	)
	svc := &Services{features: []Feature{
		{Name: "first", Notify: []NotifyFunc{
			func(_ context.Context, change TaskChange) error {
				first.got = append(first.got, change.TaskID)
				return errors.New("这一条故意出错")
			},
		}},
		{Name: "second", Notify: []NotifyFunc{second.notify("a"), second.notify("b")}},
		{Name: "third"}, // 没有登记通知
	}}
	// 请求方已经断开（ctx 已取消）：已经提交的改动还是要通知到
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	change := TaskChange{TaskID: "task-1", Kind: ChangeLeaseExpired}

	svc.NotifyTaskChange(ctx, change)
	if !slices.Equal(first.got, []string{"task-1"}) || !slices.Equal(second.got, []string{"a task-1 lease_expired", "b task-1 lease_expired"}) {
		t.Errorf("第一个功能包收到 %v、第二个收到 %v；第一个出错不该拦住第二个", first.got, second.got)
	}

	// 处理器一侧走的是同一条路
	second.got = nil
	(&Handlers{Svc: svc}).notifyFeatures(ctx, change)
	if !slices.Equal(second.got, []string{"a task-1 lease_expired", "b task-1 lease_expired"}) {
		t.Errorf("处理器发出的通知，第二个功能包收到 %v", second.got)
	}
}

func TestNotifyTaskChange_DoesNothingWithoutATaskOrWithoutANotify(t *testing.T) {
	var spy notifySpy
	registered := &Services{features: []Feature{{Name: "f", Notify: []NotifyFunc{spy.notify("x")}}}}
	for _, svc := range []*Services{registered, {}, nil} { // 登记了通知的、没有登记任何功能包的、没有服务对象的
		svc.NotifyTaskChange(context.Background(), TaskChange{Kind: ChangeCancelled}) // 没有任务编号
	}
	if len(spy.got) != 0 {
		t.Errorf("没有任务编号时不该通知，却通知了 %v", spy.got)
	}
	registered.NotifyTaskChange(context.Background(), TaskChange{TaskID: "task-1", Kind: ChangeCancelled})
	if !slices.Equal(spy.got, []string{"x task-1 cancelled"}) {
		t.Errorf("登记了通知的功能包应收到一条 task-1 的取消，收到 %v", spy.got)
	}
	for _, h := range []*Handlers{{}, {Svc: &Services{}}, {Svc: &Services{features: []Feature{{Name: "f"}}}}} {
		h.notifyFeatures(context.Background(), TaskChange{TaskID: "task-1"})
	}
	// 没有服务对象、没有功能包、功能包没有登记通知：上面什么都不该发生（不崩溃）
}

// 接口层交给功能包的形状就是 domain.TaskChange；周期循环交来的那一种原样交给功能包。
func TestNotifyTaskChange_TakesTheShapeTheLoopsHandOver(t *testing.T) {
	var change domain.TaskChange
	svc := &Services{features: []Feature{{Name: "f", Notify: []NotifyFunc{
		func(_ context.Context, got TaskChange) error {
			change = got
			return nil
		},
	}}}}
	handed := domain.TaskChange{TaskID: "task-1", TenantID: "tenant-1", Kind: domain.ChangeLeaseExpired, Actor: "reaper"}
	svc.NotifyTaskChange(context.Background(), handed)
	if change != handed {
		t.Errorf("功能包收到 %+v，期望原样 %+v", change, handed)
	}
}
