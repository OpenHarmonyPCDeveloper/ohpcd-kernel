package app

// 路由登记清单的导出（ohpcd-scheduler export-routes，见发行仓库 `ohpcd` 的 `entry/export_routes.go`）。

import (
	"fmt"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/api"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/version"
)

// RoutesDocument：这个构建登记的路由的清单（格式 ohpcd-control-routes/1，见 api.RoutesDocument）。不连库：按与控制面
// 相同的次序调用各个功能包的登记函数（features），只登记它们在接口层的路由，不登记任务状态与认领条件。所以登记函数
// 在登记的时候不能连库，要用库的事留到处理请求的时候；这里给登记函数的服务对象是空的——功能包据此只建处理器，
// 不建要用库的东西。
// 清单的 source 写明程序与版本（ohpcd-scheduler <版本号>）。
func RoutesDocument(features ...FeatureFunc) (*api.RoutesDocument, error) {
	svc := &api.Services{}
	for _, build := range features {
		f, err := build(svc)
		if err != nil {
			return nil, err
		}
		if err := svc.RegisterFeature(apiPart(f)); err != nil {
			return nil, fmt.Errorf("登记 %s 在接口层的路由与回调：%w", f.Name, err)
		}
	}
	return svc.RoutesDocument("ohpcd-scheduler " + version.Version)
}
