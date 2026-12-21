package app

// 仓库源码直连刷新循环的装配（不连库）：「问接入层」的入口由功能包登记在服务对象上（api.Services.SourceAsker），刷新循环用的
// 就是服务里那一个；没有功能包登记时服务上没有入口，刷新循环也就没有。入口给出的答案与错误由功能包自己的仓库核对
// （实现是 CI 的接入层出站客户端）。

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/repos"
)

// xtestAsker：测试用的「问接入层」入口。
type xtestAsker struct{}

func (xtestAsker) RepoSourceDirect(context.Context, string, string) (*repos.SourceDirectAnswer, error) {
	return nil, nil
}

// 装配出来的服务在没有功能包登记时没有「问接入层」的入口；登记之后，刷新循环用的就是服务里那一个（不连库：连接池只占个
// 位置，装配不连它）。
func TestSourceRefreshTakesTheAskerRegisteredOnTheServices(t *testing.T) {
	svc, err := services(&pgxpool.Pool{}, &control.Settings{})
	if err != nil {
		t.Fatalf("装配服务：%v", err)
	}
	if svc.SourceAsker != nil {
		t.Fatal("没有功能包登记时，装配出来的服务不该有「问接入层」的入口")
	}
	if r := sourceRefresh(nil, svc); r.Ask != nil {
		t.Fatal("服务上没有入口时，刷新循环不该有入口")
	}
	svc.SourceAsker = xtestAsker{}
	if r := sourceRefresh(nil, svc); r.Ask == nil || r.Ask != repos.SourceDirectAsker(xtestAsker{}) {
		t.Error("刷新循环应当用服务里登记的那个入口")
	}
}
