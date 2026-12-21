package api

// Runner 协议 1.3（按任务的短期凭据）在接口层不连库的部分：
//   - 路由表：认任务级凭据的恰好是那 14 条任务级接口；
//   - authenticateTask：同一个请求头里的两种令牌怎么分开、第 ④ 步（路径里的任务、请求头里的栅栏代数）、总开关、拒绝审计；
//   - 心跳换新与认领下发在处理器这一层的条件（哪些工位才会拿到凭据）。
//
// 连库的部分（真的签发、校验、吊销、审计）在 task_credential_pgtest_test.go。这里签出来的令牌只是测试夹具。

import (
	"context"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/registry"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	tcWorkerA = "11111111-2222-4333-8444-555555555555"
	tcWorkerB = "99999999-8888-4777-8666-555555555555"
	tcTenant  = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	tcTaskA   = "12345678-1234-4234-8234-123456789abc"
	tcTaskB   = "c0000000-c111-4222-8333-444444444444"
	tcSecret  = "unit-test-task-credential-secret"
)

// tcBearer：把令牌放进 Authorization 头。
func tcBearer(token string) *string {
	header := "Bearer " + token
	return &header
}

// tcToken：签一张指定类型的令牌（测试夹具）。
func tcToken(t *testing.T, typ string) string {
	t.Helper()
	var claims *py.OD
	switch typ {
	case credential.TaskTyp:
		claims = credential.TaskClaims(tcWorkerA, tcTenant, tcTaskA, 4, "jti-task", 1_800_000_000, 1_900_000_000)
	case credential.WorkerTyp:
		claims = credential.WorkerClaims(tcWorkerA, tcTenant, "jti-worker", 1_800_000_000, 1_900_000_000)
	default:
		claims = credential.ScopedClaims(tcWorkerA, tcTenant, tcTaskA, tcTaskB, "label", "jti-scoped", 1_800_000_000, 1_900_000_000)
	}
	token, err := credential.Sign(claims, tcSecret, typ)
	if err != nil {
		t.Fatalf("sign %s token: %v", typ, err)
	}
	return token
}

// tcTaskIdentity：验过了的一张任务级凭据（任务 tcTaskA、工位 tcWorkerA、第 4 代）。
func tcTaskIdentity() *credential.TaskIdentity {
	return &credential.TaskIdentity{
		Worker: credential.WorkerIdentity{WorkerID: tcWorkerA, TenantID: tcTenant, JTI: "jti-worker", ProtocolMinor: 13},
		TaskID: tcTaskA, Fencing: 4, JTI: "jti-task", ExpiresAt: time.Unix(1_900_000_000, 0).UTC(),
	}
}

// tcHooks：不连库的口子——只记调用，按测试给的结果回答。
type tcHooks struct {
	taskCalls, workerCalls, txCalls int
	notes                           []credential.TaskRejection
	worker                          *credential.WorkerIdentity
	workerErr                       error
	task                            *credential.TaskIdentity
	taskErr                         error
	rejection                       *credential.TaskRejection
}

func (h *tcHooks) hooks() *taskAuthHooks {
	return &taskAuthHooks{
		tx: func(_ context.Context, fn func(pgx.Tx) error) error {
			h.txCalls++
			return fn(nil)
		},
		worker: func(_ context.Context, _ pgx.Tx, _ string) (*credential.WorkerIdentity, error) {
			h.workerCalls++
			return h.worker, h.workerErr
		},
		task: func(_ context.Context, _ pgx.Tx, _ string) (*credential.TaskIdentity, *credential.TaskRejection, error) {
			h.taskCalls++
			return h.task, h.rejection, h.taskErr
		},
		note: func(_ context.Context, r credential.TaskRejection, _ string) {
			h.notes = append(h.notes, r)
		},
	}
}

// tcScope：路径里的任务是 pathTask，请求头里的栅栏代数是 fencing（nil = 没带）。
func tcScope(pathTask string, fencing *string) TaskAuthScope {
	return TaskAuthScope{PathTaskID: pathTask, FencingHeader: fencing, Path: "/v1/runners/tasks/{task_id}/report"}
}

func tcStr(s string) *string { return &s }

// tcWantError：断言 err 是 status + code 的领域错误。
func tcWantError(t *testing.T, where string, err error, status int, code string) {
	t.Helper()
	domainErr, ok := err.(*domain.Error)
	if !ok || domainErr.Status != status || domainErr.Code != code {
		t.Fatalf("%s：得到 %#v，应为 %d %s", where, err, status, code)
	}
}

// ─────────────────────────────────────────────────────────────
// 路由表
// ─────────────────────────────────────────────────────────────

// 认任务级凭据的恰好是 /v1/runners/tasks/{task_id}/… 下的任务级接口：内核登记的 7 条，加内核自带的样例功能包
// 登记的 1 条，共 8 条。每一条都带 {task_id}、都是 require_worker + _fencing；认领、心跳、续期不认（它们只认
// 工位令牌）。CI 功能包另登记 2 条、AI 功能包另登记 6 条；连同功能包合起来的那一张表（15 条：协议 1.0 的
// 9 条、1.1 的 5 条、1.2 的换限时下载地址 1 条）在带功能包的入口处核对。
func TestTaskLevelRoutesAreTheTaskEndpoints(t *testing.T) {
	const prefix = "/v1/runners/tasks/{task_id}/"
	taskLevel := 0
	for _, rt := range assembledRoutes() {
		if !rt.taskLevel {
			if strings.HasPrefix(rt.path, prefix) {
				t.Errorf("%s 在 %s 下面，却没有标成任务级接口", rt.name, prefix)
			}
			continue
		}
		taskLevel++
		if !strings.HasPrefix(rt.path, prefix) {
			t.Errorf("%s 不在 %s 下面，却标成了任务级接口", rt.name, prefix)
			continue
		}
		if !slices.Equal(rt.deps, WorkerDeps) {
			t.Errorf("%s 的身份依赖是 %v，应为 %v", rt.name, rt.deps, WorkerDeps)
		}
		if !strings.Contains(rt.path, "{task_id}") {
			t.Errorf("%s 的路径里没有 {task_id}", rt.name)
		}
	}
	if taskLevel != 8 {
		t.Errorf("任务级接口有 %d 条，应为 8 条", taskLevel)
	}
	for _, name := range []string{"claim", "heartbeat", "renew_runner_token"} {
		rt := routesByName[name]
		if rt == nil {
			t.Errorf("路由表里没有 %s", name)
			continue
		}
		if rt.taskLevel {
			t.Errorf("%s 不该认任务级凭据", name)
		}
		if !slices.Contains(rt.deps, "require_worker") {
			t.Errorf("%s 应当要求工位身份", name)
		}
	}
}

// 任务级凭据的码：租约冲突与 lease 包里是同一个码（两处各写了一份常量，这里盯着它们一致）。
func TestTaskCredentialFencingCodeMatchesLease(t *testing.T) {
	if credential.CodeFencingConflict != lease.CodeFencingConflict {
		t.Fatalf("credential.CodeFencingConflict = %q，lease.CodeFencingConflict = %q", credential.CodeFencingConflict,
			lease.CodeFencingConflict)
	}
}

// ─────────────────────────────────────────────────────────────
// authenticateTask
// ─────────────────────────────────────────────────────────────

// 带的是任务级凭据：交给按任务级凭据的校验（不碰按工位令牌的那一条），通过后原样返回身份。
func TestAuthenticateTaskAcceptsTaskCredential(t *testing.T) {
	h := &tcHooks{task: tcTaskIdentity()}
	identity, err := authenticateTask(context.Background(), true, h.hooks(), tcBearer(tcToken(t, credential.TaskTyp)),
		tcScope(tcTaskA, tcStr("4")))
	if err != nil {
		t.Fatalf("authenticateTask 报错：%v", err)
	}
	if identity != h.task || identity.TaskID != tcTaskA || identity.Fencing != 4 || identity.Worker.WorkerID != tcWorkerA {
		t.Fatalf("返回的身份不对：%+v", identity)
	}
	if h.taskCalls != 1 || h.workerCalls != 0 || len(h.notes) != 0 {
		t.Fatalf("调用次数：task %d、worker %d、审计 %d，应为 1、0、0", h.taskCalls, h.workerCalls, len(h.notes))
	}
}

// 任务级凭据没验过：应答原样往外传，并记一条拒绝审计（原因、路径都是校验那一步给的）。
func TestAuthenticateTaskPassesCredentialRejectionThrough(t *testing.T) {
	rejection := &credential.TaskRejection{Reason: "auth_token_revoked", WorkerID: tcWorkerA, TaskID: tcTaskA, JTI: "jti-task"}
	h := &tcHooks{rejection: rejection, taskErr: domain.UnauthorizedCode(credential.CodeTokenRevoked, "任务级凭据已吊销")}
	_, err := authenticateTask(context.Background(), true, h.hooks(), tcBearer(tcToken(t, credential.TaskTyp)),
		tcScope(tcTaskA, tcStr("4")))
	tcWantError(t, "吊销了的凭据", err, 401, credential.CodeTokenRevoked)
	if len(h.notes) != 1 || h.notes[0] != *rejection {
		t.Fatalf("拒绝审计 = %+v，应为 %+v", h.notes, *rejection)
	}
	// 没有给出拒绝记录的失败（比如数据库出错）不记审计
	h = &tcHooks{taskErr: errors.New("database is down")}
	if _, err = authenticateTask(context.Background(), true, h.hooks(), tcBearer(tcToken(t, credential.TaskTyp)),
		tcScope(tcTaskA, tcStr("4"))); err == nil {
		t.Fatalf("数据库出错时应当报错")
	}
	if len(h.notes) != 0 {
		t.Fatalf("数据库出错也记了拒绝审计：%+v", h.notes)
	}
}

// 凭据有效，但请求路径里是另一个任务：401 task_credential_mismatch，审计里记的是凭据里的工位、签发编号与路径上的任务。
func TestAuthenticateTaskRejectsCredentialOnAnotherTasksPath(t *testing.T) {
	h := &tcHooks{task: tcTaskIdentity()}
	_, err := authenticateTask(context.Background(), true, h.hooks(), tcBearer(tcToken(t, credential.TaskTyp)),
		tcScope(tcTaskB, tcStr("4")))
	tcWantError(t, "用到别的任务的路径上", err, 401, credential.CodeTaskCredentialMismatch)
	if len(h.notes) != 1 {
		t.Fatalf("拒绝审计 %d 条，应为 1 条", len(h.notes))
	}
	note := h.notes[0]
	if note.Reason != credential.CodeTaskCredentialMismatch || note.TaskID != tcTaskB || note.JTI != "jti-task" ||
		note.WorkerID != tcWorkerA {
		t.Fatalf("拒绝审计不对：%+v", note)
	}
}

// 凭据有效，但请求头里的栅栏代数与凭据里的不一致：409 fencing_conflict（与租约冲突同一种应答）。
func TestAuthenticateTaskRejectsFencingHeaderMismatch(t *testing.T) {
	h := &tcHooks{task: tcTaskIdentity()}
	_, err := authenticateTask(context.Background(), true, h.hooks(), tcBearer(tcToken(t, credential.TaskTyp)),
		tcScope(tcTaskA, tcStr("5")))
	tcWantError(t, "栅栏代数不一致", err, 409, lease.CodeFencingConflict)
	if len(h.notes) != 1 || h.notes[0].Reason != credential.CodeFencingConflict || h.notes[0].JTI != "jti-task" {
		t.Fatalf("拒绝审计不对：%+v", h.notes)
	}
}

// 请求头里的栅栏代数没带、或不是整数的写法：这里不拒——留给读完请求体之后的 _fencing 依赖回答（422）。
// 路径里的任务编号不是 UUID 的写法同理。
func TestAuthenticateTaskLeavesMalformedHeaderAndPathToTheOldFlow(t *testing.T) {
	for name, scope := range map[string]TaskAuthScope{
		"no header":       tcScope(tcTaskA, nil),
		"empty header":    tcScope(tcTaskA, tcStr("")),
		"not an integer":  tcScope(tcTaskA, tcStr("four")),
		"float":           tcScope(tcTaskA, tcStr("4.0")),
		"path not a UUID": tcScope("not-a-task", tcStr("4")),
	} {
		h := &tcHooks{task: tcTaskIdentity()}
		identity, err := authenticateTask(context.Background(), true, h.hooks(), tcBearer(tcToken(t, credential.TaskTyp)), scope)
		if err != nil || identity == nil {
			t.Errorf("%s：得到 %v, %v，应当放行", name, identity, err)
		}
		if len(h.notes) != 0 {
			t.Errorf("%s：记了拒绝审计 %+v", name, h.notes)
		}
	}
	// 同一个代数（写法上带正号也算同一个整数）照常通过
	h := &tcHooks{task: tcTaskIdentity()}
	if _, err := authenticateTask(context.Background(), true, h.hooks(), tcBearer(tcToken(t, credential.TaskTyp)),
		tcScope(tcTaskA, tcStr("+4"))); err != nil {
		t.Fatalf("代数一致时报错：%v", err)
	}
}

// 带的是工位令牌：按工位令牌验；验过了再看这台工位还认不认工位令牌——
// 总开关打开、工位登记为 1.3 → 401 worker_token_not_allowed 并记审计；旧版工位、开关关闭时照旧放行。
func TestAuthenticateTaskWorkerTokenOnTaskEndpoints(t *testing.T) {
	worker13 := &credential.WorkerIdentity{WorkerID: tcWorkerA, TenantID: tcTenant, JTI: "jti-worker", ProtocolMinor: 13}
	worker11 := &credential.WorkerIdentity{WorkerID: tcWorkerA, TenantID: tcTenant, JTI: "jti-worker", ProtocolMinor: 11}
	token := tcToken(t, credential.WorkerTyp)

	h := &tcHooks{worker: worker13}
	_, err := authenticateTask(context.Background(), true, h.hooks(), tcBearer(token), tcScope(tcTaskA, tcStr("4")))
	tcWantError(t, "1.3 工位带工位令牌", err, 401, credential.CodeWorkerTokenNotAllowed)
	if h.taskCalls != 0 || h.workerCalls != 1 {
		t.Fatalf("调用次数：task %d、worker %d，应为 0、1", h.taskCalls, h.workerCalls)
	}
	if len(h.notes) != 1 {
		t.Fatalf("拒绝审计 %d 条，应为 1 条", len(h.notes))
	}
	note := h.notes[0]
	if note.Reason != credential.CodeWorkerTokenNotAllowed || note.WorkerID != tcWorkerA || note.TaskID != tcTaskA ||
		note.JTI != "jti-worker" {
		t.Fatalf("拒绝审计不对：%+v", note)
	}

	for name, c := range map[string]struct {
		worker  *credential.WorkerIdentity
		enforce bool
	}{"1.1 工位": {worker11, true}, "开关关闭": {worker13, false}} {
		h := &tcHooks{worker: c.worker}
		identity, err := authenticateTask(context.Background(), c.enforce, h.hooks(), tcBearer(token), tcScope(tcTaskA, tcStr("4")))
		if err != nil {
			t.Fatalf("%s：报错 %v，应当放行", name, err)
		}
		if identity.Worker.WorkerID != tcWorkerA || identity.TaskID != "" || identity.JTI != "" {
			t.Errorf("%s：返回的身份不对：%+v", name, identity)
		}
		if len(h.notes) != 0 {
			t.Errorf("%s：记了拒绝审计 %+v", name, h.notes)
		}
	}
}

// 工位令牌自己没验过：应答原样往外传，不记拒绝审计（签名不对的请求没有可记的凭据）。
func TestAuthenticateTaskDoesNotAuditFailedWorkerTokens(t *testing.T) {
	h := &tcHooks{workerErr: domain.UnauthorizedCode(credential.CodeInvalid, "token 签名无效")}
	_, err := authenticateTask(context.Background(), true, h.hooks(), tcBearer(tcToken(t, credential.WorkerTyp)),
		tcScope(tcTaskA, tcStr("4")))
	tcWantError(t, "工位令牌验不过", err, 401, credential.CodeInvalid)
	if len(h.notes) != 0 {
		t.Fatalf("验不过的工位令牌也记了拒绝审计：%+v", h.notes)
	}
}

// 分流只看令牌自称的类型，自称的类型不被签名保护：把工位令牌的载荷改成自称 task，它会被交给任务级凭据的校验
// （在那里过不了签名这一关），不会被当成工位令牌放过去。临时令牌（scoped）与解不开的写法都按工位令牌验。
func TestAuthenticateTaskRoutesByDeclaredTypeOnly(t *testing.T) {
	worker := tcToken(t, credential.WorkerTyp)
	relabelled := credential.B64URLEncode([]byte(`{"typ":"task","jti":"x","iat":1,"exp":2}`)) + "." +
		strings.SplitN(worker, ".", 2)[1]
	if credential.DeclaredType(relabelled) != credential.TaskTyp {
		t.Fatalf("夹具不对：自称的类型应是 task")
	}
	for name, token := range map[string]string{
		"relabelled worker token": relabelled,
		"task token":              tcToken(t, credential.TaskTyp),
	} {
		h := &tcHooks{task: tcTaskIdentity()}
		if _, err := authenticateTask(context.Background(), true, h.hooks(), tcBearer(token), tcScope(tcTaskA, tcStr("4"))); err != nil {
			t.Fatalf("%s：%v", name, err)
		}
		if h.taskCalls != 1 || h.workerCalls != 0 {
			t.Errorf("%s：调用次数 task %d、worker %d，应为 1、0", name, h.taskCalls, h.workerCalls)
		}
	}
	for name, token := range map[string]string{
		"worker token": tcToken(t, credential.WorkerTyp),
		"scoped token": tcToken(t, credential.ScopedTyp),
		"garbage":      "not-a-token",
	} {
		h := &tcHooks{worker: &credential.WorkerIdentity{WorkerID: tcWorkerA, TenantID: tcTenant, JTI: "jti-worker"}}
		if _, err := authenticateTask(context.Background(), true, h.hooks(), tcBearer(token), tcScope(tcTaskA, tcStr("4"))); err != nil {
			t.Fatalf("%s：%v", name, err)
		}
		if h.taskCalls != 0 || h.workerCalls != 1 {
			t.Errorf("%s：调用次数 task %d、worker %d，应为 0、1", name, h.taskCalls, h.workerCalls)
		}
	}
}

// 没带 Authorization 头：与工位令牌同一个应答（401 auth_required），不去碰数据库。
func TestAuthenticateTaskWithoutBearer(t *testing.T) {
	for _, authorization := range []*string{nil, tcStr(""), tcStr("Basic abc")} {
		h := &tcHooks{}
		_, err := authenticateTask(context.Background(), true, h.hooks(), authorization, tcScope(tcTaskA, tcStr("4")))
		tcWantError(t, "没有 Bearer", err, 401, domain.CodeAuthRequired)
		if h.txCalls != 0 {
			t.Fatalf("没有 Bearer 时开了 %d 次数据库会话", h.txCalls)
		}
	}
}

// ─────────────────────────────────────────────────────────────
// 处理器：哪些工位才会拿到任务级凭据
// ─────────────────────────────────────────────────────────────

// taskCredentialFor：总开关打开、且工位登记的协议次版本不低于 13 才发；1.1 及更早的工位、开关关闭时都不发。
func TestTaskCredentialForRequiresEnforceAndProtocol13(t *testing.T) {
	for _, c := range []struct {
		enforce bool
		minor   int
		want    bool
	}{
		{true, 13, true}, {true, 14, true}, {true, 11, false}, {true, 0, false}, {false, 13, false}, {false, 11, false},
	} {
		h := &Handlers{Svc: &Services{Settings: &control.Settings{TaskCredentialEnforce: c.enforce}}}
		if got := h.taskCredentialFor(credential.WorkerIdentity{ProtocolMinor: c.minor}); got != c.want {
			t.Errorf("enforce=%v minor=%d：taskCredentialFor = %v，应为 %v", c.enforce, c.minor, got, c.want)
		}
	}
	// 不连库的单测里 handlers 没有 svc：当作不发
	if (&Handlers{}).taskCredentialFor(credential.WorkerIdentity{ProtocolMinor: 13}) {
		t.Errorf("没有 svc 时也发任务级凭据")
	}
}

// tcHeartbeatHandlers：心跳用的 handlers——工位身份的身份由请求里的 Auth 给出，数据库那几步换成桩。
func tcHeartbeatHandlers(minor int, enforce bool, hook *runnerStubs) (*Handlers, *Request) {
	h := &Handlers{
		Svc:    &Services{Settings: &control.Settings{TaskCredentialEnforce: enforce}},
		runner: hook,
	}
	body := py.NewOD("task_id", tcTaskA, "fencing_token", int64(4))
	req := &Request{
		Body: body,
		Path: map[string]string{"task_id": tcTaskA},
		Auth: Identity{
			Worker:  &credential.WorkerIdentity{WorkerID: tcWorkerA, TenantID: tcTenant, JTI: "jti-worker", ProtocolMinor: minor},
			Fencing: big.NewInt(4),
		},
	}
	return h, req
}

// 带任务的心跳：登记为 1.3 的工位（总开关打开）在需要换新时从应答里得到新的 task_credential
// （token 与 expires_at 两个键）；旧版工位、开关关闭时不查也不带这个键。
func TestHeartbeatCarriesRenewedTaskCredentialFor13Workers(t *testing.T) {
	expires := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name     string
		minor    int
		enforce  bool
		renewed  bool // 桩这次有没有换新
		wantKey  bool // 应答里有没有 task_credential
		wantCall int  // 签发 / 换新那一步被调用几次
	}{
		{"1.3 工位，换新了", 13, true, true, true, 1},
		{"1.3 工位，还不用换", 13, true, false, false, 1},
		{"1.1 工位", 11, true, true, false, 0},
		{"开关关闭", 13, false, true, false, 0},
	} {
		calls := 0
		h, req := tcHeartbeatHandlers(c.minor, c.enforce, &runnerStubs{
			tx: func(_ context.Context, fn func(pgx.Tx) error) error { return fn(nil) },
			get: func(_ context.Context, _ pgx.Tx, _ string) (*scheduler.Task, error) {
				return &scheduler.Task{Status: domain.StatusRunning}, nil
			},
			renew:           func(_ context.Context, _ pgx.Tx, _ lease.Fenced) (time.Time, error) { return expires, nil },
			heartbeatWorker: func(context.Context, pgx.Tx, string, bool) error { return nil },
			taskCredential: func(_ context.Context, _ pgx.Tx, taskID, workerID string, fencing int64, renew bool) (*credential.TaskCredential, error) {
				calls++
				if !renew {
					t.Errorf("%s：心跳里调用了签发而不是换新", c.name)
				}
				if taskID != tcTaskA || workerID != tcWorkerA || fencing != 4 {
					t.Errorf("%s：换新用的参数不对：%s %s %d", c.name, taskID, workerID, fencing)
				}
				if !c.renewed {
					return nil, nil
				}
				return &credential.TaskCredential{Token: "renewed-" + strings.Repeat("r", 40), JTI: "jti-renewed", ExpiresAt: expires}, nil
			},
		})
		got, err := h.heartbeat(context.Background(), req)
		if err != nil {
			t.Fatalf("%s：心跳报错 %v", c.name, err)
		}
		data := got.(*py.OD)
		cred, present := data.Get("task_credential")
		if c.wantKey {
			dict, ok := cred.(*py.OD)
			if !ok {
				t.Fatalf("%s：应答里没有 task_credential（%#v）", c.name, cred)
			}
			if keys := strings.Join(dict.Keys, ","); keys != "token,expires_at" {
				t.Errorf("%s：task_credential 的键是 %s", c.name, keys)
			}
			if token, _ := dict.Get("token"); token == "" {
				t.Errorf("%s：task_credential.token 是空的", c.name)
			}
			if at, _ := dict.Get("expires_at"); at == nil || at == "" {
				t.Errorf("%s：task_credential.expires_at 是空的", c.name)
			}
		} else if present {
			t.Errorf("%s：应答里不该有 task_credential（%#v）", c.name, cred)
		}
		if calls != c.wantCall {
			t.Errorf("%s：签发 / 换新那一步调用了 %d 次，应为 %d 次", c.name, calls, c.wantCall)
		}
	}
}

// 不带任务的心跳不涉及任务级凭据。
func TestHeartbeatWithoutTaskNeverTouchesTaskCredentials(t *testing.T) {
	h := &Handlers{
		Svc: &Services{Settings: &control.Settings{TaskCredentialEnforce: true}},
		runner: &runnerStubs{
			tx:              func(_ context.Context, fn func(pgx.Tx) error) error { return fn(nil) },
			heartbeatWorker: func(context.Context, pgx.Tx, string, bool) error { return nil },
			taskCredential: func(context.Context, pgx.Tx, string, string, int64, bool) (*credential.TaskCredential, error) {
				t.Fatalf("不带任务的心跳调用了任务级凭据")
				return nil, nil
			},
		},
	}
	got, err := h.heartbeat(context.Background(), &Request{
		Body: py.NewOD("available", true),
		Auth: Identity{Worker: &credential.WorkerIdentity{WorkerID: tcWorkerA, TenantID: tcTenant, ProtocolMinor: 13}},
	})
	if err != nil {
		t.Fatalf("心跳报错 %v", err)
	}
	if _, present := got.(*py.OD).Get("task_credential"); present {
		t.Fatalf("不带任务的心跳应答里出现了 task_credential")
	}
}

// 换新时出错：整个心跳报错（不悄悄回一个没有凭据的应答）。
func TestHeartbeatFailsWhenTaskCredentialRenewalFails(t *testing.T) {
	h, req := tcHeartbeatHandlers(13, true, &runnerStubs{
		tx: func(_ context.Context, fn func(pgx.Tx) error) error { return fn(nil) },
		get: func(_ context.Context, _ pgx.Tx, _ string) (*scheduler.Task, error) {
			return &scheduler.Task{Status: domain.StatusRunning}, nil
		},
		renew:           func(_ context.Context, _ pgx.Tx, _ lease.Fenced) (time.Time, error) { return time.Now(), nil },
		heartbeatWorker: func(context.Context, pgx.Tx, string, bool) error { return nil },
		taskCredential: func(context.Context, pgx.Tx, string, string, int64, bool) (*credential.TaskCredential, error) {
			return nil, errors.New("renewal failed")
		},
	})
	if _, err := h.heartbeat(context.Background(), req); err == nil {
		t.Fatalf("换新出错时心跳应当报错")
	}
}

// ─────────────────────────────────────────────────────────────
// 工位列表里的协议版本
// ─────────────────────────────────────────────────────────────

// workersWithProtocol：每台工位还是 registry.Worker 那些键、那个顺序，最后多一个 protocol_version；查不到的不加这个键。
func TestWorkersWithProtocolAppendsTheProtocolVersion(t *testing.T) {
	worker := registry.Worker{
		WorkerID: tcWorkerA, Hostname: "build-01", MaxConcurrentTasks: 3, Version: "runner-protocol/1.3",
		WorkerGroup: registry.WorkerGroupRef{GroupID: tcTaskB, Name: tcStr("Default")},
	}
	page := []registry.Worker{worker, worker}
	page[1].WorkerID = tcWorkerB
	list, err := workersWithProtocol(page, map[string]string{tcWorkerA: "1.3"})
	if err != nil {
		t.Fatalf("workersWithProtocol 报错 %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("列表有 %d 项，应为 2 项", len(list))
	}
	plain, _ := py.Dumps(worker)
	withVersion, _ := py.Dumps(list[0])
	if want := plain[:len(plain)-1] + `,"protocol_version":"1.3"}`; withVersion != want {
		t.Errorf("第一项：%s，应为 %s", withVersion, want)
	}
	second, _ := py.Dumps(list[1])
	if plainSecond, _ := py.Dumps(page[1]); second != plainSecond {
		t.Errorf("查不到协议版本的工位应当与原来的写法逐字节相同：%s", second)
	}
	if keys := strings.Join(list[0].Keys, ","); !strings.HasSuffix(keys, "worker_group,protocol_version") {
		t.Errorf("键序不对：%s", keys)
	}
	// 空页是 []，不是 null
	empty, err := workersWithProtocol(nil, nil)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Errorf("空页：%v, %v", empty, err)
	}
}

// 工位列表接口：列表里每台工位带着它登记的协议版本（查协议版本与列工位在同一个会话里）。
func TestWorkerListCarriesProtocolVersion(t *testing.T) {
	var queried []string
	h := &Handlers{dashboard: &dashboardStubs{
		session: func(_ context.Context, fn func(pgx.Tx) error) error { return fn(nil) },
		listWorkers: func(context.Context, pgx.Tx, any, time.Duration) ([]registry.Worker, error) {
			return []registry.Worker{
				{WorkerID: tcWorkerA, Hostname: "build-01", MaxConcurrentTasks: 1},
				{WorkerID: tcWorkerB, Hostname: "build-02", MaxConcurrentTasks: 1},
			}, nil
		},
		protocolNames: func(_ context.Context, _ pgx.Tx, items []registry.Worker) (map[string]string, error) {
			for _, w := range items {
				queried = append(queried, w.WorkerID)
			}
			return map[string]string{tcWorkerA: "1.3", tcWorkerB: "1.1"}, nil
		},
	}}
	got, err := h.workers(context.Background(), &Request{
		Query: map[string]any{"limit": int64(50), "offset": int64(0)},
	})
	if err != nil {
		t.Fatalf("工位列表报错 %v", err)
	}
	data := got.(*py.OD)
	items, _ := data.Get("items")
	list := items.([]*py.OD)
	if len(list) != 2 || len(queried) != 2 {
		t.Fatalf("列表 %d 项、查了 %d 台工位", len(list), len(queried))
	}
	for i, want := range []string{"1.3", "1.1"} {
		if version, _ := list[i].Get("protocol_version"); version != want {
			t.Errorf("第 %d 台工位的协议版本是 %v，应为 %s", i+1, version, want)
		}
	}
	text, _ := py.Dumps(data)
	if strings.Contains(text, "protocol_minor") {
		t.Errorf("应答里出现了 protocol_minor：%s", text)
	}
}
