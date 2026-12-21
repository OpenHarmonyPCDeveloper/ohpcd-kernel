// Package apptest：给测试建控制面，接线与正式装配相同——apitest 的测试环境、内核的服务（app.NewServices）、按给出的先后
// 登记的功能包（与装配时同一个登记函数）、接口层（app.NewServer）。只被测试引用。
//
// 功能包的测试（CI、AI、发行入口）用它建环境：apptest.New(t, ci.Feature)。内核的测试不给功能包，建的是只有内核的控制面；
// 要试登记本身的用例交来自己的样例功能包（内核里的测试样例，不是任何功能包）。
package apptest

import (
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/api"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apitest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/app"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
)

// New：建一个测试环境（apitest.New），控制面按正式装配的样子接线；features 是要登记的功能包，按给出的先后。没有测试库时整组跳过。
func New(t *testing.T, features ...app.FeatureFunc) *apitest.Env {
	t.Helper()
	return NewOpts(t, apitest.Options{EnsureTenant: true}, features...)
}

// NewWith：同 New，外加几项配置项（OHPCD_ 开头的名字 → 值）。
func NewWith(t *testing.T, extra map[string]string, features ...app.FeatureFunc) *apitest.Env {
	t.Helper()
	return NewOpts(t, apitest.Options{Env: extra, EnsureTenant: true}, features...)
}

// NewOpts：建一个测试环境，选项见 apitest.Options。要登记的功能包带来的迁移（功能包的表）也交给测试库：功能包的测试
// 用它建环境，不必自己交迁移。
func NewOpts(t *testing.T, opts apitest.Options, features ...app.FeatureFunc) *apitest.Env {
	t.Helper()
	sets, err := app.MigrationSets(features...)
	if err != nil {
		t.Fatalf("取功能包的迁移失败：%v", err)
	}
	opts.Migrations = append(append([]control.MigrationSet(nil), opts.Migrations...), sets...)
	return apitest.NewOpts(t, opts, func(settings *control.Settings, db *pgtest.DB) (apitest.Wiring, error) {
		svc, err := app.NewServices(db.Pool, settings)
		if err != nil {
			return apitest.Wiring{}, err
		}
		Register(t, svc, features...)
		srv := app.NewServer(svc)
		return apitest.Wiring{Svc: svc, Auth: srv.Auth, Srv: srv}, nil
	})
}

// Register：在已有的服务对象上登记功能包（与装配时同一个登记函数；NewOpts 建环境时就调了它）。测试里自己建了内核的服务、
// 或者换了服务之后要重新登记时用。要在建接口层（app.NewServer）之前做：服务器是按当时登记的路由建起来的。
func Register(t *testing.T, svc *api.Services, features ...app.FeatureFunc) {
	t.Helper()
	for _, build := range features {
		f, err := build(svc)
		if err != nil {
			t.Fatalf("功能包登记失败：%v", err)
		}
		if err := app.Register(svc, f); err != nil {
			t.Fatalf("功能包登记失败：%v", err)
		}
	}
}
