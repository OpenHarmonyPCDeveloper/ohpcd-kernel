package app

// 调用方带来的功能包经装配登记之后确实生效（feature.go 的 FeatureFunc）：它的路由能访问、任务状态登记了、同步处理被内核
// 调用到、认领的附加条件进了认领语句（启动时对数据库核对）。登记的同步处理出错时只回滚它那一段，任务的改动照常提交。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/api"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apitest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydjson"
)

// xtestFeature：测试用的功能包的登记函数——一条路由、两条任务状态、一段认领条件、一个同步处理（把收到的改动交给 seen）。
func xtestFeature(seen chan<- api.TaskChange) FeatureFunc {
	return func(svc *api.Services) (Feature, error) {
		return Feature{
			Name:            xtestName,
			TaskStates:      xtestStatuses,
			ClaimConditions: []string{"t.priority >= 0"},
			RoutePrefixes:   []string{"/v1/xtest/"},
			Routes:          []api.Route{xtestRoute("/v1/xtest/ping")},
			Sync: []api.SyncFunc{func(ctx context.Context, tx pgx.Tx, change api.TaskChange) error {
				seen <- change
				return nil
			}},
		}, nil
	}
}

// xtestStatusValues：把测试用的功能包登记的任务状态加进测试库的 task_status 枚举——认领语句会列出可认领的状态，枚举里没有
// 这个取值时语句对数据库核对不过。真实的功能包由它的迁移做这件事（迁移集合里登记的状态，迁移程序在执行它的文件之前加进
// 枚举）；迁移按登记做到那一步时，这里改成经登记的迁移来加。加的办法与迁移程序相同：一条一条、自动提交。
// （内核的迁移集合已经有 Statuses 这一项，测试用的功能包可以经迁移加；这里保持原来的做法。）
func xtestStatusValues(t *testing.T, db *pgtest.DB) {
	t.Helper()
	for _, st := range xtestStatuses {
		if _, err := db.Pool.Exec(db.Ctx, "ALTER TYPE task_status ADD VALUE IF NOT EXISTS '"+st.Value+"'"); err != nil {
			t.Fatalf("给 task_status 加取值 %s 失败：%v", st.Value, err)
		}
	}
}

// 经装配出来的进程：调用方带来的功能包登记之后，它的路由由内核的 HTTP 服务应答；任务被取消时内核调用它的同步处理。
func TestNew_ExtraFeatureIsRegistered(t *testing.T) {
	db := pgtest.Open(t)
	db.Reset(appTables...)
	xtestStatusValues(t, db)
	const tenant = "0000cafe-0000-4000-8000-00000000beef"
	db.ExecSQL("INSERT INTO tenants (tenant_id, name) VALUES (CAST($1 AS uuid), $2)", tenant, "app-xtest")
	seen := make(chan api.TaskChange, 8)
	a, err := New(context.Background(), testAppSettings(t, os.Getenv("OHPCD_CONTROL_TEST_DB_URL"), map[string]string{
		"CREDENTIAL_ENCRYPTION_KEY": testAppEncKey,
		"SERVICE_TOKENS":            "ingress:" + testAppSvcToken,
	}), xtestFeature(seen))
	if err != nil {
		t.Fatalf("装配失败：%v", err)
	}
	defer a.Close()

	// 路由：功能包登记的处理器由内核的服务应答（服务令牌）
	req := httptest.NewRequest(http.MethodGet, "/v1/xtest/ping", nil)
	req.Header.Set("authorization", "Bearer "+testAppSvcToken)
	rec := httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"pong"`) {
		t.Errorf("GET /v1/xtest/ping：状态 %d，正文 %s；要 200，数据里带 pong", rec.Code, rec.Body.String())
	}
	if rec := get(t, a.Handler(), "/v1/xtest/ping"); rec.Code != http.StatusUnauthorized {
		t.Errorf("不带令牌的 GET /v1/xtest/ping：状态 %d；要 401", rec.Code)
	}

	// 任务状态
	if !domain.IsClaimable("xtest_ready") || domain.StatusOwner("xtest_ready") != xtestName {
		t.Error("功能包登记的任务状态没有登记上")
	}

	// 同步处理：提交一个任务（排队中），再取消这个任务
	body, err := pydjson.MarshalString(py.NewOD("tenant_id", tenant, "payload", apitest.Wish(nil, nil)))
	if err != nil {
		t.Fatalf("提交任务的请求体写不成 JSON：%v", err)
	}
	req = httptest.NewRequest(http.MethodPost, "/v1/tasks", strings.NewReader(body))
	req.Header.Set("content-type", "application/json")
	req.Header.Set("authorization", "Bearer "+testAppSvcToken)
	rec = httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("提交任务：状态 %d，正文 %.300s", rec.Code, rec.Body.String())
	}
	var submitted struct {
		Data struct {
			TaskID string `json:"task_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &submitted); err != nil || submitted.Data.TaskID == "" {
		t.Fatalf("应建出一个任务：%.300s", rec.Body.String())
	}
	taskID := submitted.Data.TaskID
	req = httptest.NewRequest(http.MethodPost, "/v1/tasks/"+taskID+"/cancel", nil)
	req.Header.Set("authorization", "Bearer "+testAppSvcToken)
	rec = httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("取消任务：状态 %d，正文 %.300s", rec.Code, rec.Body.String())
	}
	select {
	case change := <-seen:
		if change.TaskID != taskID || change.Kind != api.ChangeCancelled {
			t.Errorf("同步处理收到的改动是 %+v；应是任务 %s 的 cancelled", change, taskID)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("取消任务之后，功能包登记的同步处理没有被调用")
	}
}

// 功能包登记的认领条件进了认领语句：条件里引用了不存在的列时，控制面启动时就报错（认领语句对数据库核对不过），
// 不是等到第一次认领。
func TestNew_ExtraFeatureClaimConditionIsChecked(t *testing.T) {
	pgtest.Open(t)
	const owner = "xtest-bad"
	bad := func(svc *api.Services) (Feature, error) {
		return Feature{Name: owner, ClaimConditions: []string{"t.no_such_column IS NULL"}}, nil
	}
	// 认领规则登记在进程里、没有撤销的办法：这条规则核对不过之后换回一条处处成立的，免得影响后面的用例
	t.Cleanup(func() {
		if err := lease.RegisterClaimRule(lease.ClaimRule{Owner: owner, Condition: "TRUE"}); err != nil {
			t.Errorf("换回认领规则失败：%v", err)
		}
	})
	_, err := New(context.Background(), testAppSettings(t, os.Getenv("OHPCD_CONTROL_TEST_DB_URL"), appSecrets()), bad)
	if err == nil || !strings.Contains(err.Error(), "认领语句核对不过") {
		t.Fatalf("认领条件引用了不存在的列，装配应报「认领语句核对不过」，得到 %v", err)
	}
}

// 登记的同步处理出了错：只回滚它自己的那一段，任务的这一次改动照常提交，日志里有记录。出错的那一段里先写成一行、再让一条
// 语句在数据库里出错——数据库里一条语句出错之后，同一个事务里后面的语句都执行不了，这一次改动还能提交靠的是回滚到保存点。
// 没有同步做成的部分由功能包自己的周期工作补上，这里不测。
func TestNew_ExtraFeatureSyncErrorKeepsTheChange(t *testing.T) {
	db := pgtest.Open(t)
	db.Reset(appTables...)
	// 测试库在各次运行之间留着：上一次运行建的表先删掉
	db.Exec("DROP TABLE IF EXISTS xtest_sync_marks", "CREATE TABLE xtest_sync_marks (task_id text NOT NULL)")
	t.Cleanup(func() { db.Exec("DROP TABLE IF EXISTS xtest_sync_marks") })
	const tenant = "0000cafe-0000-4000-8000-00000000beef"
	db.ExecSQL("INSERT INTO tenants (tenant_id, name) VALUES (CAST($1 AS uuid), $2)", tenant, "app-xtest-sync")
	called := make(chan api.TaskChange, 4)
	broken := func(svc *api.Services) (Feature, error) {
		return Feature{
			Name: "xtest-sync",
			Sync: []api.SyncFunc{func(ctx context.Context, tx pgx.Tx, change api.TaskChange) error {
				// 写成的这一行要随保存点一起回滚
				if _, err := tx.Exec(ctx, "INSERT INTO xtest_sync_marks (task_id) VALUES ($1)", change.TaskID); err != nil {
					return err
				}
				// 再让一条语句在数据库里出错（非空约束）
				if _, err := tx.Exec(ctx, "INSERT INTO xtest_sync_marks (task_id) VALUES (NULL)"); err == nil {
					return errors.New("空的 task_id 写进去了：非空约束没有起作用")
				}
				called <- change
				return errors.New("这个同步处理出错了")
			}},
		}, nil
	}
	a, err := New(context.Background(), testAppSettings(t, os.Getenv("OHPCD_CONTROL_TEST_DB_URL"), map[string]string{
		"CREDENTIAL_ENCRYPTION_KEY": testAppEncKey,
		"SERVICE_TOKENS":            "ingress:" + testAppSvcToken,
	}), broken)
	if err != nil {
		t.Fatalf("装配失败：%v", err)
	}
	defer a.Close()

	// 提交一个任务
	body, err := pydjson.MarshalString(py.NewOD("tenant_id", tenant, "payload", apitest.Wish(nil, nil)))
	if err != nil {
		t.Fatalf("提交任务的请求体写不成 JSON：%v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/tasks", strings.NewReader(body))
	req.Header.Set("content-type", "application/json")
	req.Header.Set("authorization", "Bearer "+testAppSvcToken)
	rec := httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("提交任务：状态 %d，正文 %.300s", rec.Code, rec.Body.String())
	}
	var submitted struct {
		Data struct {
			TaskID string `json:"task_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &submitted); err != nil || submitted.Data.TaskID == "" {
		t.Fatalf("应建出一个任务：%.300s", rec.Body.String())
	}
	taskID := submitted.Data.TaskID

	// 取消这个任务；这一段的日志收进缓冲区
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(prev)
	req = httptest.NewRequest(http.MethodPost, "/v1/tasks/"+taskID+"/cancel", nil)
	req.Header.Set("authorization", "Bearer "+testAppSvcToken)
	rec = httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("取消任务：状态 %d，正文 %.300s", rec.Code, rec.Body.String())
	}
	select {
	case change := <-called:
		if change.TaskID != taskID || change.Kind != api.ChangeCancelled {
			t.Errorf("同步处理收到的改动是 %+v；应是任务 %s 的 cancelled", change, taskID)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("取消任务之后，功能包登记的同步处理没有被调用")
	}

	// 这一次改动照常提交：还没人认领的任务被取消后立即终结——状态是 dead_letter，原因记在 error 里（lease.Cancel）
	var status, reason string
	if err := db.Pool.QueryRow(db.Ctx, "SELECT status, error FROM tasks WHERE task_id = $1", taskID).Scan(&status, &reason); err != nil {
		t.Fatalf("读任务 %s 的状态：%v", taskID, err)
	}
	if status != "dead_letter" || reason != "cancelled_by_user" {
		t.Errorf("同步处理出错之后任务 %s 的状态是 %s（原因 %q）；这一次改动应照常提交，状态是 dead_letter、原因是 cancelled_by_user",
			taskID, status, reason)
	}
	// 出错的那一段回滚了：它写的那一行不在
	var marks int
	if err := db.Pool.QueryRow(db.Ctx, "SELECT count(*) FROM xtest_sync_marks WHERE task_id = $1", taskID).Scan(&marks); err != nil {
		t.Fatalf("数同步处理写下的行：%v", err)
	}
	if marks != 0 {
		t.Errorf("出错的同步处理写下的行有 %d 行；应随保存点回滚", marks)
	}
	if said := logs.String(); !strings.Contains(said, "功能包的同步处理没有做成") || !strings.Contains(said, "xtest-sync") ||
		!strings.Contains(said, taskID) || !strings.Contains(said, "这个同步处理出错了") {
		t.Errorf("日志里没有记下出错的同步处理（功能包名、任务编号、错误）：%s", said)
	}
}
