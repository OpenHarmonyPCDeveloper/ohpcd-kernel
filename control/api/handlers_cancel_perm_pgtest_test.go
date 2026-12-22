package api

// 取消任务的接口：操作权限的核对照样管着归功能包管的任务——核对在问功能包之前（真库）。
// 这条路由的身份依赖只放平台管理员与服务令牌进来，普通用户到不了处理器；这里直接调用处理器、给它一个普通用户的身份，
// 核对的是处理器自己的次序。没给 OHPCD_CONTROL_TEST_DB_URL 时整组跳过。

import (
	"context"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// cancelPermTenant：本组用例的租户（任意取的编号）。
const cancelPermTenant = "0000cafe-0000-4000-8000-00000000c0de"

// cancelPermProbe：记下功能包被问到取消的次数；它不接下，内核照常取消。
type cancelPermProbe struct{ asked int }

func (p *cancelPermProbe) cancel(_ context.Context, _ pgx.Tx, _ CancelRequest) (bool, error) {
	p.asked++
	return false, nil
}

// cancelPermHandlers：内核的真服务接上库，登记一个样例功能包，再建一条没有所属仓库的排队任务。
func cancelPermHandlers(t *testing.T) (*Handlers, *pgtest.DB, string, *cancelPermProbe) {
	t.Helper()
	db := pgtest.Open(t)
	db.Reset(apiTables...)
	svc := apiServices(t, db, routesFixtureAuth(t, routesDoc(t)))
	probe := &cancelPermProbe{}
	svc.features = append(svc.features, Feature{Name: "probe", Cancel: probe.cancel})
	h := &Handlers{Svc: svc}
	db.ExecSQL("INSERT INTO tenants (tenant_id, name) VALUES (CAST($1 AS uuid), 'cancel-perm')", cancelPermTenant)
	var taskID string
	err := h.Tx(context.Background(), func(tx pgx.Tx) error {
		var err error
		payload := py.NewOD("type", "wish.adapt", "acceptance", py.NewOD("tests", py.NewOD("passed", true)), "goal", "适配 numpy")
		taskID, _, err = svc.Scheduler.SubmitEx(context.Background(), tx, scheduler.SubmitInput{
			TenantID: cancelPermTenant,
			Payload:  payload,
		})
		return err
	})
	if err != nil {
		t.Fatalf("建任务失败：%v", err)
	}
	return h, db, taskID, probe
}

// cancelPermAdmin：配置里管理员名单中的一个名字。
func cancelPermAdmin(t *testing.T, h *Handlers) string {
	t.Helper()
	for name := range h.Svc.Settings.AdminSet() {
		return name
	}
	t.Fatal("夹具配置里没有平台管理员")
	return ""
}

func cancelPermStatus(t *testing.T, db *pgtest.DB, taskID string) string {
	t.Helper()
	var status string
	db.Tx(func(tx pgx.Tx) {
		if err := tx.QueryRow(context.Background(), "SELECT status FROM tasks WHERE task_id = CAST($1 AS uuid)", taskID).Scan(&status); err != nil {
			t.Fatalf("读任务状态失败：%v", err)
		}
	})
	return status
}

func cancelPermRequest(taskID string, principal Principal) *Request {
	return &Request{
		Path: map[string]string{"task_id": taskID},
		Auth: Identity{Principal: principal},
	}
}

// 不是管理员的门户用户：没有所属仓库的任务对他按不存在回答（404）；功能包没有被问到，任务不变。
func TestCancelTask_OperateCheckRunsBeforeFeaturesAreAsked(t *testing.T) {
	h, db, taskID, probe := cancelPermHandlers(t)
	_, err := h.cancelTask(context.Background(), cancelPermRequest(taskID, &User{Username: "plain-user"}))
	if de, ok := domain.AsError(err); !ok || de.Status != http.StatusNotFound {
		t.Fatalf("普通用户取消没有所属仓库的任务应当是 404，得到 %v", err)
	}
	if probe.asked != 0 {
		t.Fatalf("核对没有通过时不应问功能包，被问到 %d 次", probe.asked)
	}
	if status := cancelPermStatus(t, db, taskID); status != domain.StatusQueued {
		t.Fatalf("任务状态是 %s，期望 %s", status, domain.StatusQueued)
	}
}

// 平台管理员：不核对操作权限，功能包被问到；它不接下，内核照常把没人认领的任务取消（立即终结）。
func TestCancelTask_AdminReachesTheFeaturesAndCancels(t *testing.T) {
	h, db, taskID, probe := cancelPermHandlers(t)
	_, err := h.cancelTask(context.Background(), cancelPermRequest(taskID, &User{Username: cancelPermAdmin(t, h)}))
	if err != nil {
		t.Fatalf("管理员取消任务不应出错：%v", err)
	}
	if probe.asked != 1 {
		t.Fatalf("管理员取消时功能包应当被问到 1 次，被问到 %d 次", probe.asked)
	}
	if status := cancelPermStatus(t, db, taskID); status != domain.StatusDeadLetter {
		t.Fatalf("任务状态是 %s，期望 %s", status, domain.StatusDeadLetter)
	}
}
