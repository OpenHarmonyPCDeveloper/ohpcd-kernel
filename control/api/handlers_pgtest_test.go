package api

// 路由金样里连库的行（db. 前缀与 readyz）用真库回放：内核的处理器 + 真服务 + 连库测试用的数据库，逐行与路由金样里记下的
// 应答对账；路由属于功能包的行（CI、AI）不在这里回放。
// 没给 OHPCD_CONTROL_TEST_DB_URL 时整组跳过（本机 gate）；交叉测试带上 env 文件才跑。

import (
	"context"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/approval"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/registry"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/repos"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
)

func TestMain(m *testing.M) {
	code := m.Run()
	pgtest.Close()
	os.Exit(code)
}

// apiTables：HTTP 层的用例会碰到全部表——只清租户与审计，其余靠外键级联。
var apiTables = []string{"tenants", "audit_events", "audit_chains", "audit_anchor_leaves", "audit_anchors"}

// testJWTSecret：工位令牌的签名密钥夹具值，只在本包连库的接口测试里建凭证服务时用（apiServices）；金样数据里没有用它签出来的内容，各包单元测试的夹具（pgJWTSecret）也不是这个取值；不是凭证。
var testJWTSecret = strings.Repeat("j", 48) + "Q1!~"

// apiServices：真服务接好线。配置就是验身份用的那份夹具配置。
func apiServices(t *testing.T, db *pgtest.DB, auth *Auth) *Services {
	t.Helper()
	cred := &credential.Service{JWTSecret: testJWTSecret, MaxLineageDays: auth.Settings.WorkerTokenMaxLineageDays}
	approvals := &approval.Service{}
	sched := &scheduler.Service{
		CancelApprovals: func(ctx context.Context, tx pgx.Tx, taskID string) ([]string, error) {
			return approvals.CancelForTask(ctx, tx, taskID)
		},
		Credentials: cred,
	}
	reg := &registry.Service{Cred: cred}
	// 仓库接入服务的两项配置取自验身份用的那份配置（路由金样的夹具里都没设，与金样一致）
	repoAccess := &repos.Service{
		Registry:        reg,
		Credential:      cred,
		DefaultTenantID: raText(auth.Settings.DefaultTenantID),
		WebhookBaseURL:  auth.Settings.WebhookBaseURL,
		// 平台运营的公共机器按平台管理员名单来认（同 app.go 的装配）
		PlatformAdmins: auth.Settings.AdminSet(),
	}
	svc := &Services{
		Pool:        db.Pool,
		Settings:    auth.Settings,
		Scheduler:   sched,
		Registry:    reg,
		Approval:    approvals,
		Credentials: cred,
		ArtifactDir: t.TempDir(),
		Repos:       repoAccess,
	}
	// 接口层的测试不经过装配层，问接入层的入口不交：内核没有配置接入层时，批准接入与重新识别按「没配接入层」回答
	if err := svc.Validate(); err != nil {
		t.Fatalf("服务没有接全：%v", err)
	}
	return svc
}

// dbReplayServer：连库回放用的服务——内核的真处理器、真服务、真探活。带固定工位令牌的那几行照金样里的做法认那个
// 工位，不查令牌；其余的行照常验工位令牌。
func dbReplayServer(t *testing.T, db *pgtest.DB) *Server {
	t.Helper()
	auth := routesFixtureAuth(t, routesDoc(t))
	svc := apiServices(t, db, auth)
	return &Server{
		Auth: auth,
		Ping: func(ctx context.Context) bool { return control.Ping(ctx, db.Pool) },
		AuthenticateWorker: func(ctx context.Context, authorization *string) (*credential.WorkerIdentity, error) {
			if isFixtureWorker(authorization) {
				return fixtureWorkerIdentity(), nil
			}
			return svc.AuthenticateWorker(ctx, authorization)
		},
		// /v1/credentials/resolve 读请求体之前的那一步（临时令牌），同 app.go 的装配
		AuthenticateScoped: svc.AuthenticateScoped,
		Handlers:           NewHandlers(svc),
	}
}

// replayDBPathIDRows：连库回放里「路径里的编号不是 UUID 写法 → 进端点之前回 404」的行，按端点函数名计的行数（显式清单）。
// 这几行在金样里的应答是端点查了库之后给的（业务上的 404，取消任务的那一行是 500）；这里在进端点之前就回 404，
// 核对见 replayIntentionalPathID。
var replayDBPathIDRows = map[string]int{
	"add_group_repository":    1,
	"cancel_access_request":   1,
	"cancel_task":             1,
	"create_webhook_key":      1,
	"decide_access_request":   1,
	"delete_repo_secret":      1,
	"delete_worker_group":     1,
	"get_access_request":      1,
	"get_repo_access":         1,
	"get_worker_group":        1,
	"list_group_repositories": 1,
	"list_repo_secrets":       1,
	"list_webhook_keys":       1,
	"move_worker":             1,
	"put_repo_secret":         1,
	"renew_repo_access":       1,
	"resume_repo_access":      1,
	"revoke_webhook_key":      2,
	"set_group_repositories":  1,
	"suspend_repo_access":     1,
	"task_events":             1,
	"update_repo_access":      1,
	"update_worker_group":     1,
	"verify_task_chain":       1,
}

func TestGoldenRoutes_ReplayDB(t *testing.T) {
	db := pgtest.Open(t)
	srv := dbReplayServer(t, db)
	doc := routesDoc(t)
	rows := gList(t, doc, "rows")
	wantRows := gInt(t, gOptOD(doc, "counts"), "db_rows")
	replayed, intentionalID, featureRows := 0, 0, 0
	intentionalIDRows := map[string]int{}
	for _, item := range rows {
		row := gOD(t, item, "rows")
		name := gStr(row, "case")
		if !needsDB(name) {
			continue
		}
		// CI、AI 的路由随功能包走：这些行不在内核的回放范围内
		if !kernelServes(t, row) {
			featureRows++
			continue
		}
		db.Reset(apiTables...)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, replayRequest(t, row))
		replayed++
		want := gOptOD(row, "http")
		if diffs := replayDiff(t, rec, want); len(diffs) > 0 {
			// 与金样岔开：只有「路径里的编号不是 UUID 写法 → 404」可以不算错，逐条核对（replayIntentionalPathID）
			ok, why := replayIntentionalPathID(t, srv, row, want, rec)
			if !ok {
				for _, d := range diffs {
					t.Errorf("%s %s %s：%s", name, gStr(row, "method"), gStr(row, "path"), d)
				}
				t.Errorf("%s %s %s：不属于有意变化的行：%s", name, gStr(row, "method"), gStr(row, "path"), why)
				continue
			}
			intentionalID++
			if rt := replayRouteOf(row); rt != nil {
				intentionalIDRows[rt.name]++
			}
		}
	}
	if replayed+featureRows != wantRows {
		t.Errorf("回放了 %d 行连库的，另有 %d 行是功能包的路由，金样记的是 %d 行", replayed, featureRows, wantRows)
	}
	for name, want := range replayDBPathIDRows {
		if intentionalIDRows[name] != want {
			t.Errorf("端点 %s「路径里的编号不是 UUID 写法」的行有 %d 行，清单里记的是 %d 行", name, intentionalIDRows[name], want)
		}
	}
	for name := range intentionalIDRows {
		if _, listed := replayDBPathIDRows[name]; !listed {
			t.Errorf("端点 %s 不在「编号不是 UUID」的清单里，却有 %d 行被当成有意变化", name, intentionalIDRows[name])
		}
	}
	if want := replayDBPathIDRowCount(); intentionalID != want {
		t.Errorf("「路径里的编号不是 UUID 写法」的行共 %d 行，应为 %d 行", intentionalID, want)
	}
	if !sameRowCounts(intentionalIDRows, replayDBPathIDRows) {
		// 与清单不一致时把实际分布整个列出来（只有端点名与行数），照着更新 replayDBPathIDRows
		names := make([]string, 0, len(intentionalIDRows))
		for name := range intentionalIDRows {
			names = append(names, name)
		}
		sort.Strings(names)
		parts := make([]string, 0, len(names))
		for _, name := range names {
			parts = append(parts, name+"="+strconv.Itoa(intentionalIDRows[name]))
		}
		t.Errorf("「路径里的编号不是 UUID 写法」的行按端点计：%s", strings.Join(parts, " "))
	}
	if !t.Failed() {
		t.Logf("连库的 %d 行全部与金样相同，其中 %d 行是有意变化（路径里的编号不是 UUID 写法 → 404）", replayed-intentionalID, intentionalID)
	}
}

// sameRowCounts：两张「端点 → 行数」表是否逐项相同。
func sameRowCounts(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// replayDBPathIDRowCount：replayDBPathIDRows 里各行数之和。
func replayDBPathIDRowCount() int {
	total := 0
	for _, n := range replayDBPathIDRows {
		total += n
	}
	return total
}

// raText：配置里的可选项（*string）→ 字符串，没配置时是空串。
func raText(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
