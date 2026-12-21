package api_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apitest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/apptest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/scheduler"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 内核的测试（经接口层走 HTTP、真库）

const (
	tcrIssued   = "task_credential.issued"
	tcrRevoked  = "task_credential.revoked"
	tcrRejected = "task_credential.rejected"

	tcrInvalid    = "auth_invalid_token"
	tcrExpired    = "auth_token_expired"
	tcrRevoked401 = "auth_token_revoked"
	tcrMismatch   = "task_credential_mismatch"
	tcrNotAllowed = "worker_token_not_allowed"
	tcrFencing    = "fencing_conflict"
)

// tcrEnv：验收套件的环境，接上任务级凭据（与 app.go 的装配一致）。enforce 是总开关 task_credential_enforce。
func tcrEnv(t *testing.T, enforce bool) *apitest.Env {
	t.Helper()
	extra := map[string]string{}
	if !enforce {
		extra["OHPCD_CONTROL_TASK_CREDENTIAL_ENFORCE"] = "false"
	}
	e := apptest.NewWith(t, extra)
	e.Svc.Credentials.TaskCredentialTTL = time.Duration(e.Svc.Settings.TaskCredentialTTLSeconds) * time.Second
	e.Srv.AuthenticateTask = e.Svc.AuthenticateTask
	// 任务树也接上（与 app.go 的装配一致）。委派、交还工位、取子任务产物这三条接口在没有任务树时是接线错误，
	// 而且那个错误抛在事务里面：这里的用例要的是它们验过身份之后的真实应答，不要那种 500。

	return e
}

// tcrRegister：登记工位的参数（验收夹具的 register 不带 protocol_version）。
type tcrRegister struct {
	protocol      string // Runner 协议版本；空串 = 不带这个键（按 1.0）
	capabilities  []any
	taskTypes     []any
	maxConcurrent int
}

// tcrRegister：经 HTTP 登记一个工位，拿到 worker_token。
func tcrRegisterOf(e *apitest.Env, hostname string, r tcrRegister) *apitest.Worker {
	e.T.Helper()
	body := py.NewOD("ticket_secret", e.Ticket(8), "hostname", hostname, "os", "linux", "capabilities", r.capabilities,
		"max_concurrent_tasks", apitest.Num(int64(r.maxConcurrent)), "version", apitest.Version, "isolation_level", "strong")
	if len(r.taskTypes) > 0 {
		body.Set("task_types", r.taskTypes)
	}
	if r.protocol != "" {
		body.Set("protocol_version", r.protocol)
	}
	data := apitest.OD(e.T, e.OK(e.Call(http.MethodPost, "/v1/runners/register", nil, body), 200), "register")
	if apitest.Str(data, "tenant_id") != apitest.DefaultTenant || apitest.Str(data, "worker_token") == "" {
		e.T.Fatalf("register 的应答不对")
	}
	return &apitest.Worker{Env: e, WorkerID: apitest.Str(data, "worker_id"), Token: apitest.Str(data, "worker_token"),
		Hostname: hostname, Isolation: "strong"}
}

// tcr13：登记一台讲协议 1.3 的工位（验收夹具的能力，并发 n）。
func tcr13(e *apitest.Env, hostname string, maxConcurrent int) *apitest.Worker {
	e.T.Helper()
	return tcrRegisterOf(e, hostname, tcrRegister{protocol: "1.3", capabilities: apitest.Caps, maxConcurrent: maxConcurrent})
}

// tcrClaim：一次认领——验收夹具的 accClaim，加上认领应答的整个 data 与下发的任务级凭据（没下发时 credential 为空）。
type tcrClaim struct {
	*apitest.Claimed
	data       *py.OD
	credential string // 任务级凭据的明文；没下发时为空
	jti        string // 凭据里的签发编号
}

func tcrClaimOf(w *apitest.Worker, t *testing.T) *tcrClaim {
	t.Helper()
	r := w.ClaimRaw()
	// 没领到时只报状态码与错误码：认领应答的原文里带凭据明文，不进失败信息
	if r.Status != 200 || r.Body == nil {
		t.Fatalf("工位 %s 应当领到任务，却得到 %d %s", w.Hostname, r.Status, tcrErrorCode(r))
	}
	c := w.Env.ParseClaim(r)
	if c == nil {
		t.Fatalf("工位 %s 应当领到任务，却没领到", w.Hostname)
	}
	out := &tcrClaim{Claimed: c, data: apitest.OD(t, apitest.Val(r.Body, "data"), "claim")}
	if issued := apitest.OptOD(out.data, "task_credential"); issued != nil {
		out.credential = apitest.Str(issued, "token")
		out.jti = apitest.Str(apitest.Claims(t, out.credential), "jti")
	}
	return out
}

// cred：任务级凭据的请求头——凭据，加上这一代任务的栅栏代数。
func (c *tcrClaim) cred() map[string]string {
	return map[string]string{"authorization": "Bearer " + c.credential, "x-ohpcd-fencing-token": strconv.FormatInt(c.Fencing, 10)}
}

// path：这条任务的任务级接口路径。
func (c *tcrClaim) path(suffix string) string { return "/v1/runners/tasks/" + c.TaskID + suffix }

// tcrHeld：提交一个任务，让一台讲 1.3 的工位（并发 4）认领它；应答里必须带任务级凭据。
func tcrHeld(t *testing.T, e *apitest.Env, hostname string) (*apitest.Worker, *tcrClaim) {
	t.Helper()
	w := tcr13(e, hostname, 4)
	e.Submit(nil, nil)
	c := tcrClaimOf(w, t)
	if c.credential == "" {
		t.Fatalf("讲 1.3 的工位认领时应答里带 task_credential")
	}
	return w, c
}

// tcrRow：task_credentials 的一行（直接查库）。
type tcrRow struct {
	status, reason, issuedFor, jti, tokenHash, workerID string
	fencing                                             int64
	revoked                                             bool
}

// tcrRows：一个任务名下全部任务级凭据，按签发时间排序。
func tcrRows(e *apitest.Env, taskID string) []tcrRow {
	e.T.Helper()
	var out []tcrRow
	for _, v := range e.Values("SELECT status, revoke_reason::text, revoked_at IS NOT NULL, fencing_token::int8, "+
		"issued_for, jti, token_hash, worker_id::text FROM task_credentials WHERE task_id = $1 ORDER BY issued_at",
		pgtest.MustUUID(e.T, taskID)) {
		row := tcrRow{status: v[0].(string), revoked: v[2].(bool), issuedFor: v[4].(string), jti: v[5].(string),
			tokenHash: v[6].(string), workerID: v[7].(string)}
		row.reason, _ = v[1].(string)
		row.fencing, _ = apitest.Int(v[3])
		out = append(out, row)
	}
	return out
}

// tcrTaskEvents：任务链上的事件（整个对象），按 seq。
func tcrTaskEvents(e *apitest.Env, taskID string) []*py.OD {
	e.T.Helper()
	data := apitest.OD(e.T, e.OK(e.Send(http.MethodGet, "/v1/audit/tasks/"+taskID+"/events", e.UserHeaders(apitest.Admin), nil, ""), 200),
		"events")
	items := apitest.List(e.T, data, "items")
	out := make([]*py.OD, 0, len(items))
	for _, item := range items {
		out = append(out, apitest.OD(e.T, item, "items"))
	}
	return out
}

// tcrTaskEventsOf：任务链上某一类事件的载荷。
func tcrTaskEventsOf(e *apitest.Env, taskID, eventType string) []*py.OD {
	e.T.Helper()
	var out []*py.OD
	for _, event := range tcrTaskEvents(e, taskID) {
		if apitest.Str(event, "event_type") == eventType {
			out = append(out, apitest.OptOD(event, "payload"))
		}
	}
	return out
}

// tcrWorkerRejected：工位链上的 task_credential.rejected 事件（载荷），按 seq。
func tcrWorkerRejected(e *apitest.Env, workerID string) []*py.OD {
	e.T.Helper()
	var out []*py.OD
	for _, row := range e.Values("SELECT payload::text FROM audit_events WHERE chain_id = $1 AND event_type = $2 "+
		"ORDER BY seq", pgtest.MustUUID(e.T, workerID), tcrRejected) {
		v, err := py.DecodeJSONOrdered([]byte(row[0].(string)))
		if err != nil {
			e.T.Fatalf("拒绝事件的载荷不是 JSON：%v", err)
		}
		payload, ok := v.(*py.OD)
		if !ok {
			e.T.Fatalf("拒绝事件的载荷不是对象")
		}
		out = append(out, payload)
	}
	return out
}

// tcrNoPlaintext：凭据明文不出现在凭证表与审计表的任何一列里。
func tcrNoPlaintext(t *testing.T, e *apitest.Env, token string) {
	t.Helper()
	for _, sql := range []string{"SELECT t::text FROM task_credentials t", "SELECT payload::text FROM audit_events"} {
		for _, row := range e.Values(sql) {
			if strings.Contains(row[0].(string), token) {
				t.Fatalf("库里出现了凭据明文（%s）", sql)
			}
		}
	}
}

// tcrErrorCode：失败信封的 error.code（不是失败信封时为空）。
func tcrErrorCode(r apitest.Resp) string {
	if errPart := apitest.OptOD(r.Body, "error"); errPart != nil {
		return apitest.Str(errPart, "code")
	}
	return ""
}

// tcrProgress：上报进度的请求体。
func tcrProgress() *py.OD {
	return py.NewOD("progress", py.NewOD("step", "build", "percent", apitest.Num(50)), "checkpoint_ref", nil)
}

// tcrStart / tcrReport：用给定的请求头报告开始 / 上报进度，断言成功。
func tcrStart(t *testing.T, e *apitest.Env, c *tcrClaim, headers map[string]string) {
	t.Helper()
	apitest.Want(t, "报告开始", e.OK(e.Send(http.MethodPost, c.path("/start"), headers, nil, ""), 200),
		apitest.JSON(t, `{"status": "running"}`))
}

func tcrReport(t *testing.T, e *apitest.Env, c *tcrClaim, headers map[string]string) {
	t.Helper()
	apitest.Want(t, "上报进度", e.OK(e.Call(http.MethodPost, c.path("/report"), headers, tcrProgress()), 200),
		apitest.JSON(t, `{"accepted": true}`))
}

// tcrOK：成功信封 → data（同 accEnv.ok）。应答里带凭据（换新的心跳）的请求走这里：状态码不对时只报
// 状态码与错误码，不回显正文。
func tcrOK(e *apitest.Env, r apitest.Resp, status int) any {
	e.T.Helper()
	if r.Status != status || r.Body == nil {
		e.T.Fatalf("想要成功信封 %d：得到 %d %s", status, r.Status, tcrErrorCode(r))
	}
	return e.OK(r, status)
}

// tcrHeartbeat：带任务的工位心跳（工位令牌），返回应答的 data。
func tcrHeartbeat(t *testing.T, e *apitest.Env, w *apitest.Worker, c *tcrClaim) *py.OD {
	t.Helper()
	return apitest.OD(t, tcrOK(e, e.Call(http.MethodPost, "/v1/runners/heartbeat", w.Headers(),
		py.NewOD("task_id", c.TaskID, "fencing_token", apitest.Num(c.Fencing))), 200), "heartbeat")
}

// tcrTick：手动跑一轮周期循环（夹具的 tick 少接了「作废审批」这一个钩子）。
// 过了宽限期被控制面直接收回的任务要作废它名下的审批，所以这里把它接上。
func tcrTick(e *apitest.Env) scheduler.TickStats {
	e.T.Helper()
	loops := &scheduler.Loops{
		Pool:            e.DB.Pool,
		ReapInterval:    time.Duration(e.Svc.Settings.ReaperIntervalSeconds) * time.Second,
		AnchorInterval:  time.Duration(e.Svc.Settings.AnchorIntervalSeconds) * time.Second,
		Credentials:     e.Svc.Credentials,
		CancelApprovals: e.Svc.Scheduler.CancelApprovals,
	}
	out, err := loops.Tick(e.Ctx, false)
	e.DB.Must(err)
	return out
}

// 讲 1.3 的工位认领时应答带 task_credential（与 grants 平级）；令牌里的声明、库里的那一行（只有摘要）、任务链上的
// 签发事件都对；讲 1.1 的工位与不带 protocol_version 的工位应答里没有 task_credential。
func TestTaskCredentialIsIssuedTo13WorkersOnClaim(t *testing.T) {
	e := tcrEnv(t, true)
	w13 := tcr13(e, "w-13", 1)
	w11 := tcrRegisterOf(e, "w-11", tcrRegister{protocol: "1.1", capabilities: apitest.Caps, maxConcurrent: 1})
	w10 := tcrRegisterOf(e, "w-10", tcrRegister{capabilities: apitest.Caps, maxConcurrent: 1})
	for range 3 {
		e.Submit(nil, nil)
	}

	c := tcrClaimOf(w13, t)
	if c.credential == "" {
		t.Fatalf("讲 1.3 的工位认领时应答里带 task_credential")
	}
	// 认领应答里的 runner_version（协议 1.4）：工位登记的 Runner 版本号，所有认到任务的工位都带
	if !apitest.HasKeys(c.data, "task", "lease", "grants", "task_credential", "runner_version") {
		t.Fatalf("认领应答的键是 %s，应恰为 task / lease / grants / task_credential / runner_version", strings.Join(c.data.Keys, ","))
	}
	if apitest.Str(c.data, "runner_version") != apitest.Version {
		t.Errorf("认领应答的 runner_version = %s，应为工位登记的版本号 %s", apitest.Str(c.data, "runner_version"), apitest.Version)
	}
	issued := apitest.OptOD(c.data, "task_credential")
	if !apitest.HasKeys(issued, "token", "expires_at") {
		t.Fatalf("task_credential 的键是 %s，应恰为 token / expires_at", strings.Join(issued.Keys, ","))
	}
	expires, err := time.Parse(time.RFC3339, apitest.Str(issued, "expires_at"))
	if err != nil {
		t.Fatalf("task_credential.expires_at 不是 RFC 3339 时间：%v", err)
	}
	if left := time.Until(expires); left < 23*time.Hour+59*time.Minute || left > 24*time.Hour+time.Minute {
		t.Fatalf("task_credential 的到期时间在 %s 之后，应为 24 小时左右", left)
	}
	claims := apitest.Claims(t, c.credential)
	for key, want := range map[string]string{"typ": "task", "wid": w13.WorkerID, "tid": apitest.DefaultTenant, "task": c.TaskID} {
		if got := apitest.Str(claims, key); got != want {
			t.Errorf("凭据的载荷 %s = %s，应为 %s", key, got, want)
		}
	}
	if got := apitest.Val(claims, "fence"); got != apitest.Num(c.Fencing) {
		t.Errorf("凭据的载荷 fence = %s，应为 %d", py.Repr(got), c.Fencing)
	}
	if c.jti == "" {
		t.Fatalf("凭据的载荷里没有签发编号")
	}

	// 库里一行：只有摘要
	sum := sha256.Sum256([]byte(c.credential))
	rows := tcrRows(e, c.TaskID)
	if len(rows) != 1 {
		t.Fatalf("任务名下有 %d 行凭据记录，应为 1 行", len(rows))
	}
	row := rows[0]
	if row.status != "active" || row.issuedFor != "claim" || row.revoked || row.reason != "" ||
		row.workerID != w13.WorkerID || row.fencing != c.Fencing || row.jti != c.jti {
		t.Errorf("凭据记录 = %s / %s / 已吊销 %v / 原因 %q / 代数 %d，应为 active / claim / 否 / 空 / 认领时的那一代",
			row.status, row.issuedFor, row.revoked, row.reason, row.fencing)
	}
	if row.tokenHash != hex.EncodeToString(sum[:]) {
		t.Errorf("库里的令牌摘要不是凭据的 sha256")
	}
	tcrNoPlaintext(t, e, c.credential)

	// 审计：任务链上一条签发事件，只记标识、时间与原因；工位链上没有
	events := tcrTaskEventsOf(e, c.TaskID, tcrIssued)
	if len(events) != 1 {
		t.Fatalf("任务链上签发事件 %d 条，应为 1 条：%v", len(events), e.EventTypes(c.TaskID))
	}
	for key, want := range map[string]string{
		"task_id": c.TaskID, "worker_id": w13.WorkerID, "jti": c.jti, "issued_for": "claim",
	} {
		if got := apitest.Str(events[0], key); got != want {
			t.Errorf("签发事件的 %s = %s，应为 %s", key, got, want)
		}
	}
	if got := apitest.Val(events[0], "fencing_token"); got != apitest.Num(c.Fencing) {
		t.Errorf("签发事件的 fencing_token = %s，应为 %d", py.Repr(got), c.Fencing)
	}
	for _, key := range []string{"issued_at", "expires_at"} {
		if _, err := time.Parse("2006-01-02T15:04:05+00:00", apitest.Str(events[0], key)); err != nil {
			t.Errorf("签发事件的 %s = %q，不是 ISO 时间", key, apitest.Str(events[0], key))
		}
	}
	if n := e.Scalar("SELECT count(*) FROM audit_events WHERE chain_id = $1 AND event_type = $2",
		pgtest.MustUUID(t, w13.WorkerID), tcrIssued); n != int64(0) {
		t.Errorf("工位链上出现了 %v 条签发事件", n)
	}

	// 讲 1.1 的工位、不带 protocol_version 的工位（按 1.0）：应答里没有 task_credential
	// （runner_version 是协议 1.4 的字段，不分协议版本，所有认到任务的工位都带）
	for _, w := range []*apitest.Worker{w11, w10} {
		other := tcrClaimOf(w, t)
		if other.credential != "" || !apitest.HasKeys(other.data, "task", "lease", "grants", "runner_version") {
			t.Errorf("工位 %s 的认领应答带了 task_credential（键：%s）", w.Hostname, strings.Join(other.data.Keys, ","))
		}
		if n := len(tcrRows(e, other.TaskID)); n != 0 {
			t.Errorf("工位 %s 认领后库里多了 %d 行凭据记录", w.Hostname, n)
		}
	}

	// 凭据立刻可用
	tcrStart(t, e, c, c.cred())
}

// 总开关关闭：讲 1.3 的工位认领应答里也没有 task_credential，库里不落记录，心跳也不换新。
func TestTaskCredentialIsNotIssuedWhenTheSwitchIsOff(t *testing.T) {
	e := tcrEnv(t, false)
	w := tcr13(e, "w-13", 4)
	e.Submit(nil, nil)
	c := tcrClaimOf(w, t)
	if c.credential != "" || !apitest.HasKeys(c.data, "task", "lease", "grants", "runner_version") {
		t.Fatalf("开关关闭时认领应答的键是 %s，应恰为 task / lease / grants / runner_version", strings.Join(c.data.Keys, ","))
	}
	if n := e.Scalar("SELECT count(*) FROM task_credentials"); n != int64(0) {
		t.Fatalf("开关关闭时库里有 %v 行凭据记录", n)
	}
	for _, kind := range []string{tcrIssued, tcrRevoked, tcrRejected} {
		if n := e.Scalar("SELECT count(*) FROM audit_events WHERE event_type = $1", kind); n != int64(0) {
			t.Errorf("开关关闭时出现了 %v 条 %s 事件", n, kind)
		}
	}
	tcrStart(t, e, c, w.FencedHeaders(c.Fencing))
	if hb := tcrHeartbeat(t, e, w, c); !apitest.HasKeys(hb, "lease_expires_at", "renewed", "task_status") {
		t.Fatalf("开关关闭时心跳应答的键是 %s，不应有 task_credential", strings.Join(hb.Keys, ","))
	}
}

// 任务级凭据不能当工位令牌用：认领、心跳、续期只认长期的工位令牌（401 auth_invalid_token），被拒的请求不改动任何状态。
func TestTaskCredentialIsRejectedOnWorkerOnlyEndpoints(t *testing.T) {
	e := tcrEnv(t, true)
	w, c := tcrHeld(t, e, "w-13")
	auth := map[string]string{"authorization": "Bearer " + c.credential}
	e.Fail(e.Call(http.MethodPost, "/v1/runners/claim", auth, py.NewOD("available_slots", apitest.Num(1))), 401, tcrInvalid)
	e.Fail(e.Call(http.MethodPost, "/v1/runners/heartbeat", auth,
		py.NewOD("task_id", c.TaskID, "fencing_token", apitest.Num(c.Fencing))), 401, tcrInvalid)
	e.Fail(e.Send(http.MethodPost, "/v1/runners/renew", auth, nil, ""), 401, tcrInvalid)
	// 什么都没变：还是这一个任务在这一台工位手上，工位令牌也还是原来那一张
	if n := e.Scalar("SELECT count(*) FROM tasks WHERE status IN ('claimed', 'running')"); n != int64(1) {
		t.Fatalf("被拒的认领改动了任务：持有中的任务有 %v 个", n)
	}
	e.OK(e.Call(http.MethodPost, "/v1/runners/heartbeat", w.Headers(), py.NewOD("running_tasks", apitest.Num(1))), 200)
	// 工位链上没有留下拒绝事件（任务级凭据在这三条接口上只是「验不过的工位令牌」）
	if n := len(tcrWorkerRejected(e, w.WorkerID)); n != 0 {
		t.Errorf("工位链上出现了 %d 条拒绝事件", n)
	}
}

// 把一个任务的凭据用到另一个任务的接口路径上：401 task_credential_mismatch；路径对得上、请求头里的栅栏代数不对：
// 409 fencing_conflict；不带栅栏代数是 422。同一张凭据、同一个原因的拒绝只记一次，拒绝事件里只有标识。
func TestTaskCredentialOnAnotherTasksPathIsRejected(t *testing.T) {
	e := tcrEnv(t, true)
	w := tcr13(e, "w-13", 2)
	for range 2 {
		e.Submit(nil, nil)
	}
	first, second := tcrClaimOf(w, t), tcrClaimOf(w, t)

	misuse := func() apitest.Resp { return e.Send(http.MethodPost, second.path("/start"), first.cred(), nil, "") }
	for range 3 {
		e.Fail(misuse(), 401, tcrMismatch)
	}
	// 凭据本身没有作废：用它访问自己那个任务照常
	tcrStart(t, e, first, first.cred())

	// 路径与凭据对得上、栅栏代数是别的数：与租约冲突同一种应答
	wrongFence := second.cred()
	wrongFence["x-ohpcd-fencing-token"] = strconv.FormatInt(second.Fencing+1, 10)
	e.Fail(e.Send(http.MethodPost, second.path("/start"), wrongFence, nil, ""), 409, tcrFencing)
	// 不带栅栏代数：由入参校验拒绝（422）
	e.Fail(e.Send(http.MethodPost, second.path("/start"),
		map[string]string{"authorization": "Bearer " + second.credential}, nil, ""), 422, "validation_error")
	// 第二条任务还没开始：上面被拒的请求没有推进它
	if got := e.Scalar("SELECT status FROM tasks WHERE task_id = $1", pgtest.MustUUID(t, second.TaskID)); got != "claimed" {
		t.Fatalf("被拒的请求推进了任务：状态是 %v", got)
	}

	// 拒绝审计：mismatch 一次（第一次），fencing_conflict 一次
	rejected := tcrWorkerRejected(e, w.WorkerID)
	if len(rejected) != 2 {
		t.Fatalf("工位链上拒绝事件 %d 条，应为 2 条", len(rejected))
	}
	for _, c := range []struct {
		payload *py.OD
		reason  string
		jti     string
		taskID  string
	}{
		{rejected[0], tcrMismatch, first.jti, second.TaskID},
		{rejected[1], tcrFencing, second.jti, second.TaskID},
	} {
		for key, want := range map[string]string{
			"reason": c.reason, "jti": c.jti, "task_id": c.taskID, "worker_id": w.WorkerID,
			"path": "/v1/runners/tasks/{task_id}/start",
		} {
			if got := apitest.Str(c.payload, key); got != want {
				t.Errorf("拒绝事件的 %s = %s，应为 %s", key, got, want)
			}
		}
		for _, key := range c.payload.Keys {
			if key == "token" || strings.Contains(apitest.Str(c.payload, key), first.credential) {
				t.Errorf("拒绝事件里出现了凭据明文")
			}
		}
	}
	tcrNoPlaintext(t, e, first.credential)
	tcrNoPlaintext(t, e, second.credential)
}

// 伪造的凭据（换一个签名）、被改过载荷的凭据（任务编号换了、签名没换）：401 auth_invalid_token。
// 签名都验不过，凭据里的工位是冒充的——不记拒绝审计。真凭据不受影响。
// 记录被清掉的真凭据（签名是对的）也是 401 auth_invalid_token，应答与伪造的凭据逐字相同：
// 不能从应答里看出「这张凭据曾经是真的」。它是验过了签名却被拒，所以记一条拒绝审计。
func TestTaskCredentialForgedOrAlteredIsRejected(t *testing.T) {
	e := tcrEnv(t, true)
	w, c := tcrHeld(t, e, "w-13")
	payload, signature, _ := strings.Cut(c.credential, ".")
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		t.Fatalf("夹具：凭据的载荷段解不开")
	}
	altered := strings.Replace(string(raw), c.TaskID, pgtest.NewIDOrPanic(), 1)
	if altered == string(raw) {
		t.Fatalf("夹具：载荷里找不到任务编号")
	}
	first := "A"
	if signature[:1] == first {
		first = "B"
	}
	// 自称 task、但验不了的凭据：签名被改、载荷被改。应答彼此逐字相同
	var forgedText string
	for _, forged := range []string{
		payload + "." + first + signature[1:],                                   // 签名被改
		base64.RawURLEncoding.EncodeToString([]byte(altered)) + "." + signature, // 载荷被改
	} {
		h := map[string]string{"authorization": "Bearer " + forged, "x-ohpcd-fencing-token": strconv.FormatInt(c.Fencing, 10)}
		r := e.Send(http.MethodPost, c.path("/start"), h, nil, "")
		e.Fail(r, 401, tcrInvalid)
		if forgedText != "" && r.Text != forgedText {
			t.Errorf("签名被改与载荷被改的凭据，应答应当逐字相同")
		}
		forgedText = r.Text
	}
	// 根本不是令牌的写法：也按工位令牌那一套验，同样是 401 auth_invalid_token
	e.Fail(e.Send(http.MethodPost, c.path("/start"),
		map[string]string{"authorization": "Bearer not-a-token", "x-ohpcd-fencing-token": strconv.FormatInt(c.Fencing, 10)}, nil, ""), 401, tcrInvalid)
	if n := len(tcrWorkerRejected(e, w.WorkerID)); n != 0 {
		t.Errorf("签名验不过的请求在工位链上留下了 %d 条拒绝事件", n)
	}
	e.Submit(nil, nil)
	gone := tcrClaimOf(w, t)
	e.Exec("DELETE FROM task_credentials WHERE jti = $1", gone.jti)
	r := e.Send(http.MethodPost, gone.path("/start"), gone.cred(), nil, "")
	e.Fail(r, 401, tcrInvalid)
	if r.Text != forgedText {
		t.Errorf("记录不在库里的凭据与签名不对的凭据，应答应当逐字相同")
	}
	if n := len(tcrWorkerRejected(e, w.WorkerID)); n != 1 {
		t.Errorf("记录不在库里的凭据被拒，工位链上应当有 1 条拒绝事件，得到 %d", n)
	}
	tcrNoPlaintext(t, e, gone.credential)
	tcrStart(t, e, c, c.cred())
}

// 总开关关闭：讲 1.3 的工位带工位令牌照样能用任务级接口；此前已经下发的任务级凭据在有效期内也仍然认
// （开关是在任务执行途中关掉时，手里有凭据的工位不能因此卡住）。重新打开，工位令牌又被拒。
func TestTaskCredentialSwitchOffLetsWorkerTokensThrough(t *testing.T) {
	e := tcrEnv(t, true)
	w, c := tcrHeld(t, e, "w-13")
	e.Fail(e.Send(http.MethodPost, c.path("/start"), w.FencedHeaders(c.Fencing), nil, ""), 401, tcrNotAllowed)

	e.Svc.Settings.TaskCredentialEnforce = false
	tcrStart(t, e, c, w.FencedHeaders(c.Fencing))
	tcrReport(t, e, c, c.cred())
	tcrReport(t, e, c, w.FencedHeaders(c.Fencing))
	// 工位令牌仍然只对这台工位持有的任务有效
	other := tcr13(e, "w-other", 1)
	e.Fail(e.Call(http.MethodPost, c.path("/report"), other.FencedHeaders(c.Fencing), tcrProgress()), 409, tcrFencing)

	e.Svc.Settings.TaskCredentialEnforce = true
	e.Fail(e.Call(http.MethodPost, c.path("/report"), w.FencedHeaders(c.Fencing), tcrProgress()), 401, tcrNotAllowed)
}

// 总开关是在任务执行途中才打开的：认领时没有下发凭据，此后工位令牌被任务级接口拒收（401 worker_token_not_allowed）；
// 带任务的下一次心跳补发一张（签发起因 renew），拿到之后照常可用——任务不会卡住。
func TestTaskCredentialSwitchedOnMidTaskIsSuppliedByTheHeartbeat(t *testing.T) {
	e := tcrEnv(t, false)
	w := tcr13(e, "w-13", 1)
	e.Submit(nil, nil)
	c := tcrClaimOf(w, t)
	if c.credential != "" || apitest.OptOD(c.data, "task_credential") != nil {
		t.Fatalf("总开关关闭时认领应答不应带 task_credential")
	}
	tcrStart(t, e, c, w.FencedHeaders(c.Fencing))
	if rows := tcrRows(e, c.TaskID); len(rows) != 0 {
		t.Fatalf("总开关关闭时不应签发任务级凭据，库里却有 %d 行", len(rows))
	}

	e.Svc.Settings.TaskCredentialEnforce = true
	e.Fail(e.Call(http.MethodPost, c.path("/report"), w.FencedHeaders(c.Fencing), tcrProgress()), 401, tcrNotAllowed)
	hb := tcrHeartbeat(t, e, w, c)
	issued := apitest.OptOD(hb, "task_credential")
	if issued == nil {
		t.Fatalf("开关打开之后带任务的心跳应补发 task_credential（应答的键是 %s）", strings.Join(hb.Keys, ","))
	}
	c.credential, c.jti = apitest.Str(issued, "token"), apitest.Str(apitest.Claims(t, apitest.Str(issued, "token")), "jti")
	if c.credential == "" || c.jti == "" {
		t.Fatalf("心跳补发的凭据不全")
	}
	rows := tcrRows(e, c.TaskID)
	if len(rows) != 1 || rows[0].status != "active" || rows[0].issuedFor != "renew" || rows[0].jti != c.jti ||
		rows[0].fencing != c.Fencing {
		t.Fatalf("心跳补发之后应恰有一张有效的凭据：这一代、签发起因是 renew")
	}
	if events := tcrTaskEventsOf(e, c.TaskID, tcrIssued); len(events) != 1 || apitest.Str(events[0], "issued_for") != "renew" {
		t.Fatalf("任务链上应恰有一条签发事件，签发起因是 renew")
	}
	// 拿到之后照常可用；刚补发过，再心跳不重复下发
	tcrReport(t, e, c, c.cred())
	if again := tcrHeartbeat(t, e, w, c); apitest.OptOD(again, "task_credential") != nil {
		t.Fatalf("刚补发之后的心跳不应再下发凭据")
	}
	tcrNoPlaintext(t, e, c.credential)
}

// 任务离开工位之后，库里的凭据记录都是已吊销，凭据随即不能用（401 auth_token_revoked）。
// 这些动作各是一条真路径：上报结果、上报失败、被取消后工位收尾上报、过了宽限期被控制面直接取消、
// 租约过期被收回、校验通过。
func TestTaskCredentialStopsWorkingWhenTheTaskLeavesTheWorker(t *testing.T) {
	report := func(t *testing.T, e *apitest.Env, c *tcrClaim) apitest.Resp {
		t.Helper()
		return e.Call(http.MethodPost, c.path("/report"), c.cred(), tcrProgress())
	}
	for _, c := range []struct {
		name   string
		reason string // 吊销原因；空串 = 这条路径的原因不在此断言
		act    func(t *testing.T, e *apitest.Env, w *apitest.Worker, c *tcrClaim)
	}{
		{name: "上报结果", reason: "result_reported", act: func(t *testing.T, e *apitest.Env, w *apitest.Worker, c *tcrClaim) {
			tcrStart(t, e, c, c.cred())
			e.OK(e.Call(http.MethodPost, c.path("/result"), c.cred(), py.NewOD("result_summary", apitest.JSON(t, apitest.Good),
				"result_ref", "ref", "cost", py.NewOD())), 200)
		}},
		{name: "上报失败", reason: "failed", act: func(t *testing.T, e *apitest.Env, w *apitest.Worker, c *tcrClaim) {
			tcrStart(t, e, c, c.cred())
			e.OK(e.Call(http.MethodPost, c.path("/fail"), c.cred(), py.NewOD("error", "boom", "is_infra_error", false)), 200)
		}},
		{name: "被取消后工位收尾上报", reason: "failed", act: func(t *testing.T, e *apitest.Env, w *apitest.Worker, c *tcrClaim) {
			tcrStart(t, e, c, c.cred())
			// 请求取消：任务还在工位手上，凭据在工位收尾期间照常可用
			e.OK(e.Call(http.MethodPost, "/v1/tasks/"+c.TaskID+"/cancel", e.UserHeaders(apitest.Admin), py.NewOD("reason", "不需要了")), 200)
			tcrReport(t, e, c, c.cred())
			if got := apitest.Str(tcrHeartbeat(t, e, w, c), "task_status"); got != "cancel_requested" {
				t.Fatalf("请求取消后心跳里的任务状态 = %s", got)
			}
			e.OK(e.Call(http.MethodPost, c.path("/fail"), c.cred(), py.NewOD("error", "cancelled", "is_infra_error", false)), 200)
		}},
		{name: "过了宽限期被控制面直接取消", reason: "cancelled", act: func(t *testing.T, e *apitest.Env, w *apitest.Worker, c *tcrClaim) {
			tcrStart(t, e, c, c.cred())
			e.OK(e.Call(http.MethodPost, "/v1/tasks/"+c.TaskID+"/cancel", e.UserHeaders(apitest.Admin), py.NewOD()), 200)
			// 请求取消的时刻拨到宽限期之前，让周期循环按「过了宽限期」直接收回
			e.Exec("UPDATE tasks SET cancel_requested_at = now() - interval '1 hour' WHERE task_id = $1", pgtest.MustUUID(t, c.TaskID))
			tcrTick(e)
			if got := e.Scalar("SELECT status FROM tasks WHERE task_id = $1", pgtest.MustUUID(t, c.TaskID)); got != "dead_letter" {
				t.Fatalf("过了宽限期的取消应收回任务：状态是 %v", got)
			}
		}},
		{name: "租约过期被收回", reason: "lease_expired", act: func(t *testing.T, e *apitest.Env, w *apitest.Worker, c *tcrClaim) {
			tcrStart(t, e, c, c.cred())
			e.Exec("UPDATE tasks SET lease_expires_at = now() - interval '1 second' WHERE task_id = $1", pgtest.MustUUID(t, c.TaskID))
			tcrTick(e)
			if got := e.Scalar("SELECT status FROM tasks WHERE task_id = $1", pgtest.MustUUID(t, c.TaskID)); got != "queued" {
				t.Fatalf("租约过期的任务应被收回并重新排队：状态是 %v", got)
			}
		}},
		// 经接口上报结果的任务：凭据在上报结果那一步已经按 result_reported 吊销，验收通过时名下没有可吊销的，
		// 记录上的原因不变（没有经过上报结果、由验收器直接终结的任务才是 verified——credential 包的连库用例里有）
		{name: "校验通过", reason: "result_reported", act: func(t *testing.T, e *apitest.Env, w *apitest.Worker, c *tcrClaim) {
			tcrStart(t, e, c, c.cred())
			ref := apitest.Str(apitest.OD(t, e.OK(e.Send(http.MethodPut, c.path("/artifact"), c.cred(), apitest.Artifact, ""), 200), "上传产物"), "result_ref")
			e.OK(e.Call(http.MethodPost, c.path("/result"), c.cred(), py.NewOD("result_summary", apitest.JSON(t, apitest.Good),
				"result_ref", ref, "cost", py.NewOD())), 200)
			apitest.Want(t, "验收的统计", accVerifyOut(verify(e)), apitest.JSON(t, `{"checked": 1, "passed": 1, "failed": 0, "errors": 0}`))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := tcrEnv(t, true)
			w, claim := tcrHeld(t, e, "w-13")
			c.act(t, e, w, claim)

			rows := tcrRows(e, claim.TaskID)
			if len(rows) != 1 || rows[0].status != "revoked" || !rows[0].revoked {
				t.Fatalf("任务离开工位之后凭据记录应为已吊销，得到 %+v", rows)
			}
			if c.reason != "" && rows[0].reason != c.reason {
				t.Fatalf("吊销原因 = %q，应为 %q", rows[0].reason, c.reason)
			}
			// 任务链上一条吊销事件，原因相同
			events := tcrTaskEventsOf(e, claim.TaskID, tcrRevoked)
			if len(events) != 1 || apitest.Str(events[0], "reason") != rows[0].reason {
				t.Fatalf("任务链上吊销事件 %d 条，应恰为 1 条、原因与记录一致", len(events))
			}
			e.Fail(report(t, e, claim), 401, tcrRevoked401)
		})
	}
}

// 租约过期被收回之后，任务被另一台工位重新认领：旧凭据不能用，新一轮的凭据是另一张、可以用。
func TestTaskCredentialOfThePreviousRoundIsDeadAfterAReclaim(t *testing.T) {
	e := tcrEnv(t, true)
	_, first := tcrHeld(t, e, "w-1")
	tcrStart(t, e, first, first.cred())
	// 租约过期 → 周期循环收回
	e.Exec("UPDATE tasks SET lease_expires_at = now() - interval '1 second' WHERE task_id = $1", pgtest.MustUUID(t, first.TaskID))
	tcrTick(e)
	// 重新排队后要过 30 秒才可领：拨过去，让另一台讲 1.3 的工位领到它
	e.Exec("UPDATE tasks SET next_retry_at = NULL WHERE task_id = $1", pgtest.MustUUID(t, first.TaskID))
	w2 := tcr13(e, "w-2", 1)
	second := tcrClaimOf(w2, t)
	if second.TaskID != first.TaskID || second.Fencing <= first.Fencing || second.jti == first.jti {
		t.Fatalf("重新认领应拿到同一个任务、新的一代、另一张凭据")
	}
	// 上一轮的凭据：已吊销
	e.Fail(e.Send(http.MethodPost, first.path("/start"), first.cred(), nil, ""), 401, tcrRevoked401)
	// 新一轮的凭据可用；上一台工位上一轮的工位令牌所对应的授权也已随收回作废（grants），
	// 上一轮的任务级凭据在上面已经验过：已吊销
	e.OK(e.Send(http.MethodPost, second.path("/start"), second.cred(), nil, ""), 200)
	tcrReport(t, e, second, second.cred())
	rows := tcrRows(e, first.TaskID)
	if len(rows) != 2 || rows[0].status != "revoked" || rows[0].reason != "lease_expired" || rows[1].status != "active" ||
		rows[1].workerID != w2.WorkerID {
		t.Fatalf("两轮的凭据记录应为「上一轮 lease_expired 已吊销、这一轮有效」")
	}
}

// 管理员吊销工位：这台工位名下的任务级凭据全部作废（原因是管理员填的那一个），工位令牌同时作废。
func TestTaskCredentialIsRevokedWithTheWorker(t *testing.T) {
	e := tcrEnv(t, true)
	w, c := tcrHeld(t, e, "w-13")
	tcrStart(t, e, c, c.cred())
	const reason = "工位失联，管理员吊销"
	e.OK(e.Call(http.MethodPost, "/v1/workers/"+w.WorkerID+"/revoke", e.UserHeaders(apitest.Admin), py.NewOD("reason", reason)), 200)

	rows := tcrRows(e, c.TaskID)
	if len(rows) != 1 || rows[0].status != "revoked" || !rows[0].revoked || rows[0].reason != reason {
		t.Fatalf("管理员吊销工位之后凭据记录应为已吊销、原因是管理员填的那一个")
	}
	if events := tcrTaskEventsOf(e, c.TaskID, tcrRevoked); len(events) != 1 || apitest.Str(events[0], "reason") != reason {
		t.Fatalf("任务链上应恰有一条吊销事件、原因是管理员填的那一个")
	}
	// 任务级凭据与工位令牌都不能再用了
	e.Fail(e.Call(http.MethodPost, c.path("/report"), c.cred(), tcrProgress()), 401, tcrRevoked401)
	e.Fail(e.Call(http.MethodPost, "/v1/runners/heartbeat", w.Headers(), py.NewOD("running_tasks", apitest.Num(1))), 401, tcrRevoked401)
}

// 带任务的心跳（工位令牌）：凭据剩余有效期不足三分之一时换一枚新的随应答下发；刚签发的不换。
// 换新之后旧的在到期之前仍然可用，新的可用；旧的不作废（库里两张都有效）。
func TestTaskCredentialIsRenewedByTheHeartbeat(t *testing.T) {
	e := tcrEnv(t, true)
	w, c := tcrHeld(t, e, "w-13")
	tcrStart(t, e, c, c.cred())

	// 刚签发：不换，应答里没有这个键
	if hb := tcrHeartbeat(t, e, w, c); !apitest.HasKeys(hb, "lease_expires_at", "renewed", "task_status") {
		t.Fatalf("不需要换新时心跳应答的键是 %s，不应有 task_credential", strings.Join(hb.Keys, ","))
	}
	// 把这张凭据拨到「签发了 17 小时、还剩 7 小时」（有效期 24 小时，剩余不足三分之一）
	e.Exec("UPDATE task_credentials SET issued_at = now() - interval '17 hours', expires_at = now() + interval '7 hours' "+
		"WHERE jti = $1", c.jti)
	hb := tcrHeartbeat(t, e, w, c)
	renewed := apitest.OptOD(hb, "task_credential")
	if renewed == nil || !apitest.HasKeys(hb, "lease_expires_at", "renewed", "task_status", "task_credential") {
		t.Fatalf("剩余不足三分之一时心跳应答的键是 %s，应带上 task_credential", strings.Join(hb.Keys, ","))
	}
	if !apitest.HasKeys(renewed, "token", "expires_at") {
		t.Fatalf("心跳下发的 task_credential 的键是 %s，应恰为 token / expires_at", strings.Join(renewed.Keys, ","))
	}
	token := apitest.Str(renewed, "token")
	jti := apitest.Str(apitest.Claims(t, token), "jti")
	if token == "" || token == c.credential || jti == c.jti {
		t.Fatalf("心跳换新的凭据应与原来的不是同一张")
	}
	rows := tcrRows(e, c.TaskID)
	if len(rows) != 2 || rows[0].status != "active" || rows[1].status != "active" || rows[1].issuedFor != "renew" ||
		rows[1].jti != jti || rows[1].fencing != c.Fencing {
		t.Fatalf("换新之后应有两张都有效的凭据，第二张的签发起因是 renew")
	}
	if n := len(tcrTaskEventsOf(e, c.TaskID, tcrIssued)); n != 2 {
		t.Fatalf("任务链上签发事件 %d 条，应为 2 条", n)
	}
	// 旧的在到期之前仍然可用，新的可用
	tcrReport(t, e, c, c.cred())
	tcrReport(t, e, c, map[string]string{"authorization": "Bearer " + token,
		"x-ohpcd-fencing-token": strconv.FormatInt(c.Fencing, 10)})
	// 刚换过：再心跳不再换
	if again := tcrHeartbeat(t, e, w, c); apitest.OptOD(again, "task_credential") != nil {
		t.Fatalf("刚换新之后的心跳不应再下发凭据")
	}
	if n := e.Scalar("SELECT count(*) FROM task_credentials WHERE task_id = $1", pgtest.MustUUID(t, c.TaskID)); n != int64(2) {
		t.Fatalf("库里的凭据记录有 %v 行，应为 2 行", n)
	}
	tcrNoPlaintext(t, e, c.credential)
	tcrNoPlaintext(t, e, token)
}

// GET /v1/workers 的每一项带 protocol_version（工位登记的 Runner 协议版本）：门户据此区分讲 1.3 的工位。
func TestWorkersListCarriesTheRegisteredProtocolVersion(t *testing.T) {
	e := tcrEnv(t, true)
	w13 := tcr13(e, "w-13", 1)
	w11 := tcrRegisterOf(e, "w-11", tcrRegister{protocol: "1.1", capabilities: apitest.Caps, maxConcurrent: 1})
	w10 := tcrRegisterOf(e, "w-10", tcrRegister{capabilities: apitest.Caps, maxConcurrent: 1})
	data := apitest.OD(t, e.OK(e.Send(http.MethodGet, "/v1/workers", e.UserHeaders(apitest.Admin), nil, ""), 200), "工位列表")
	got := map[string]string{}
	for _, item := range apitest.List(t, data, "items") {
		worker := apitest.OD(t, item, "items")
		got[apitest.Str(worker, "worker_id")] = apitest.Str(worker, "protocol_version")
	}
	for workerID, want := range map[string]string{w13.WorkerID: "1.3", w11.WorkerID: "1.1", w10.WorkerID: "1.0"} {
		if got[workerID] != want {
			t.Errorf("工位登记的协议版本 = %q，应为 %q", got[workerID], want)
		}
	}
}
