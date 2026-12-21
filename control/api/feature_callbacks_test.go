package api

// 接口层的几种登记（不连库）：构建记录的读取入口只能有一个功能包提供、没有登记时按「没有构建记录」回答；开始执行之后的
// 补充按登记的先后调用、出错即停；问接入层的入口先取处理器上的测试口子、再取服务上接好的那一个。认领、开始执行、
// 匿名只读接口的真流程在连库用例里。

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/repos"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 下面两条用例里的任务与工位（任意取的编号）。
const (
	cbTask   = "3f2a9c4e-5b1d-4e6f-8a7b-9c0d1e2f3a4b"
	cbWorker = "0b1c2d3e-4f50-4a6b-8c7d-8e9f0a1b2c3d"
)

// runReaderSpy：记下被调到的方法。
type runReaderSpy struct{ calls []string }

func (r *runReaderSpy) RepoRuns(context.Context, pgx.Tx, RunListInput) ([]*py.OD, int64, error) {
	r.calls = append(r.calls, "runs")
	return nil, 0, nil
}

func (r *runReaderSpy) Run(context.Context, pgx.Tx, string, *int64) (*py.OD, error) {
	r.calls = append(r.calls, "run")
	return py.NewOD("run_id", "x"), nil
}

func (r *runReaderSpy) JobTask(context.Context, pgx.Tx, string, string, *string) (string, error) {
	r.calls = append(r.calls, "job")
	return cbTask, nil
}

// askerSpy：问接入层的入口（只用来认身份）。

// askerSpy：问接入层的入口（只用来认身份）。
type askerSpy struct{}

func (askerSpy) RepoSourceDirect(context.Context, string, string) (*repos.SourceDirectAnswer, error) {
	return nil, nil
}

// 构建记录的读取入口：没有功能包登记时是 nil，取日志所属的任务按「找不到构建记录」回答；登记了就是那一个。

// 构建记录的读取入口：没有功能包登记时是 nil，取日志所属的任务按「找不到构建记录」回答；登记了就是那一个。
func TestRunReader_NeedsARegisteredFeature(t *testing.T) {
	for _, h := range []*Handlers{{}, {Svc: &Services{}}} {
		if h.runReader() != nil {
			t.Fatal("没有功能包登记时不应当有构建记录的读取入口")
		}
		_, err := h.JobLogTask(context.Background(), nil, cbTask, "job-1", nil)
		if de, ok := domain.AsError(err); !ok || de.Status != http.StatusNotFound {
			t.Errorf("没有读取入口时取日志所属的任务应当是 404，得到 %v", err)
		}
	}
	spy := &runReaderSpy{}
	h := &Handlers{Svc: &Services{features: []Feature{{Name: "ai"}, {Name: "ci", Runs: spy}}}}
	if h.runReader() != spy {
		t.Fatal("登记了的读取入口没有取到")
	}
	task, err := h.JobLogTask(context.Background(), nil, cbTask, "job-1", nil)
	if err != nil || task != cbTask || strings.Join(spy.calls, ",") != "job" {
		t.Errorf("取日志所属的任务应当经读取入口：得到 %q, %v（调用 %v）", task, err, spy.calls)
	}
}

// 读取入口只能有一个功能包提供：第二个来登记的在装配时就报出来；不提供读取入口的功能包照常登记。

// 读取入口只能有一个功能包提供：第二个来登记的在装配时就报出来；不提供读取入口的功能包照常登记。
func TestRegisterFeature_RunReaderHasASingleOwner(t *testing.T) {
	svc := &Services{}
	if err := svc.RegisterFeature(Feature{Name: "ci", Runs: &runReaderSpy{}}); err != nil {
		t.Fatalf("第一个登记构建记录的读取入口：%v", err)
	}
	err := svc.RegisterFeature(Feature{Name: "other", Runs: &runReaderSpy{}})
	if err == nil || !strings.Contains(err.Error(), "不能再登记构建记录的读取入口") || !strings.Contains(err.Error(), "ci") {
		t.Fatalf("第二个功能包登记读取入口应当在装配时报错，得到 %v", err)
	}
	if err := svc.RegisterFeature(Feature{Name: "plain"}); err != nil {
		t.Fatalf("不提供读取入口的功能包应当照常登记：%v", err)
	}
}

// 开始执行之后的补充：按登记的先后、每个功能包内部按给出的先后调用，都拿着同一次开始执行；有一个出错就停在那里、
// 把错误交回去。没有服务对象时没有登记，不做任何事。

// 开始执行之后的补充：按登记的先后、每个功能包内部按给出的先后调用，都拿着同一次开始执行；有一个出错就停在那里、
// 把错误交回去。没有服务对象时没有登记，不做任何事。
func TestStartedFeatures_RunInOrderAndStopAtTheFirstError(t *testing.T) {
	var order []string
	record := func(name string) StartedFunc {
		return func(_ context.Context, _ pgx.Tx, f lease.Fenced) error {
			if f.TaskID != cbTask || f.WorkerID != cbWorker || f.FencingToken != 7 {
				t.Errorf("%s 收到的开始执行不对：%+v", name, f)
			}
			order = append(order, name)
			return nil
		}
	}
	stop := errors.New("作业的开始时间没有记上")
	h := &Handlers{Svc: &Services{features: []Feature{
		{Name: "ai", Started: []StartedFunc{record("ai-a"), record("ai-b")}},
		{Name: "ci", Started: []StartedFunc{record("ci-a"), record("ci-b")}},
	}}}
	f := lease.Fenced{TaskID: cbTask, WorkerID: cbWorker, FencingToken: 7}
	if err := h.startedFeatures(context.Background(), nil, f); err != nil {
		t.Fatalf("都成功时不应出错：%v", err)
	}
	if got := strings.Join(order, ","); got != "ai-a,ai-b,ci-a,ci-b" {
		t.Fatalf("调用先后不对：得到 %s", got)
	}
	order = nil
	h.Svc.features[1].Started[0] = func(_ context.Context, _ pgx.Tx, _ lease.Fenced) error {
		order = append(order, "ci-a")
		return stop
	}
	if err := h.startedFeatures(context.Background(), nil, f); !errors.Is(err, stop) {
		t.Fatalf("出错的那个应当把错误交回去，得到 %v", err)
	}
	if got := strings.Join(order, ","); got != "ai-a,ai-b,ci-a" {
		t.Fatalf("出错之后不应再调用：得到 %s", got)
	}
	if err := (&Handlers{}).startedFeatures(context.Background(), nil, f); err != nil {
		t.Fatalf("没有服务对象时不应出错：%v", err)
	}
}

// 认领之后加在应答末尾的项：CI 的登记（claimTail）只给可以直连取源码的 CI 作业——source 里是取法、平台与地址；
// 不是 CI 的任务、合并请求触发的作业、工位讲的是旧协议时返回 nil（应答里没有这一项）。

// 问接入层的入口：处理器上的测试口子优先，其次服务上接好的那一个；都没有时是 nil（调用方据此跳过识别）。
func TestRepoAsker_SeamThenTheWiredOne(t *testing.T) {
	if (&Handlers{}).repoAsker() != nil || (&Handlers{Svc: &Services{}}).repoAsker() != nil {
		t.Fatal("没有接线时不应当有问接入层的入口")
	}
	wired, seam := &askerSpy{}, &askerSpy{}
	h := &Handlers{Svc: &Services{SourceAsker: wired}}
	if h.repoAsker() != wired {
		t.Fatal("没有取到服务上接好的那一个")
	}
	h.repoAsk = seam
	if h.repoAsker() != seam {
		t.Fatal("处理器上的测试口子应当优先")
	}
}
