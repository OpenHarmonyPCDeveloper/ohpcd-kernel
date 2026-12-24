// Package apitest：控制面接口层的测试小件——一个走 HTTP、连真库的测试环境。
//
// 只被测试引用。一个环境（Env）是：清过的测试库、按夹具配置建好的控制面、发请求与读应答的几个方法、一个按工位协议
// 走完「登记 → 认领 → 开始 → 上报 → 传产物 → 报结果」的工位模拟，以及几项直接查库的方法。断言只看信封（ok / data /
// error.code 与 HTTP 状态）。
//
// 服务怎么装配由调用方交进来（Wiring）：内核的测试按自己的需要接线，功能包的测试按正式装配的样子登记功能包
// （apptest.New）。没有 OHPCD_CONTROL_TEST_DB_URL 时环境建不起来，用它的测试在入口处整组跳过（Skip）。
//
// 夹具取值都是单元测试夹具值，不是凭证。
package apitest

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/api"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 夹具取值都是单元测试夹具值，不是凭证。四把密钥互不相同、够长——配置的质量校验在
// 建服务时就会跑。
const (
	DefaultTenant = "0000cafe-0000-4000-8000-000000000001" // 提交任务不带 tenant_id 时用；夹具用同一个 uuid 建租户行
	TenantName    = "acc-acceptance"
	Admin         = "admin"
	Approver      = "approver"
	Plain         = "alice"
	GitLabel      = "git:read"
	GitSecret     = "glp" + "at-ACCeptance-PlainSecr" + "et-0123456789abcdefXYZ"
	Version       = "runner-protocol/1.0"
)

var (
	JWTSecret     = "acc-jwt-" + strings.Repeat("J", 40)
	EncKey        = "acc-enc-" + strings.Repeat("E", 40)
	InternalToken = "acc-internal-" + strings.Repeat("I", 40)
	PortalSecret  = "acc-portal-" + strings.Repeat("P", 40)
	Caps          = []any{"shell", "python"}
	Artifact      = []byte(`{"packages": [{"name": "numpy", "version": "1.26.4"}]}`)
)

// ── 工位侧的样本：验收依据、自报结果 ───────────────────────────────────────────

// Acceptance：acceptance(**over)。
func Acceptance(budget *py.OD) *py.OD {
	acc := py.NewOD(
		"assertions", []any{py.NewOD("path", "packages[0].name", "op", "eq", "value", "numpy")},
		"artifact", py.NewOD("required", true),
		"tests", py.NewOD("required", true),
	)
	if budget != nil {
		acc.Set("budget", budget)
	}
	return acc
}

// Wish：wish_payload()——带不带预算、带不带 llm.required。
func Wish(budget *py.OD, llmRequired *bool) *py.OD {
	payload := py.NewOD("type", "wish.adapt", "acceptance", Acceptance(budget), "goal", "适配 numpy")
	if llmRequired != nil {
		payload.Set("llm", py.NewOD("required", *llmRequired))
	}
	return payload
}

// 自报成功且断言通过
var Good = `{"success": true, "tests": {"passed": true, "failed": 0},
	"result": {"packages": [{"name": "numpy", "version": "1.26.4"}]}}`

// 执行侧的谎言：自称 success=True、测试全过，结果里装的却是别的包
var Liar = `{"success": true, "tests": {"passed": true, "failed": 0},
	"result": {"packages": [{"name": "scipy", "version": "1.14.0"}]}}`

// Num：请求体里的整数。
func Num(n int64) json.Number { return json.Number(strconv.FormatInt(n, 10)) }

// JSON：把 JSON 原文解成与应答正文同样的形态（对象不看键序、整数是 json.Number），
// 拿来做相等断言的期望值。
func JSON(t *testing.T, literal string) any {
	t.Helper()
	v, err := py.DecodeJSONTextOrdered(literal)
	if err != nil {
		t.Fatalf("期望值不是合法 JSON：%v\n%s", err, literal)
	}
	return v
}

// Eq：比较 JSON 形状的值是否相等——对象不看键序，数组看顺序，1 与 1.0 不相等。
func Eq(a, b any) bool {
	switch x := a.(type) {
	case *py.OD:
		y, ok := b.(*py.OD)
		if !ok || len(x.Keys) != len(y.Keys) {
			return false
		}
		for _, k := range x.Keys {
			got, ok := y.Vals[k]
			if !ok || !Eq(x.Vals[k], got) {
				return false
			}
		}
		return true
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, v := range x {
			got, ok := y[k]
			if !ok || !Eq(v, got) {
				return false
			}
		}
		return true
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !Eq(x[i], y[i]) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(a, b)
}

// Want：断言 got == want（want 的写法见 Eq）。
func Want(t *testing.T, what string, got, want any) {
	t.Helper()
	if !Eq(got, want) {
		t.Errorf("%s：得到 %s，应为 %s", what, py.Repr(got), py.Repr(want))
	}
}

// HasKeys：od 的键集（不看顺序）恰为 keys。
func HasKeys(od *py.OD, keys ...string) bool {
	if od == nil || len(od.Keys) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := od.Vals[k]; !ok {
			return false
		}
	}
	return true
}

// ── 环境 ─────────────────────────────────────────────────────────────────────

// Env：一个用例的环境：清库、建默认租户、放一枚凭证、装配好的控制面。令牌是门户签的三枚 JWT（管理员 / 审批人 / 普通用户）。
type Env struct {
	T      *testing.T
	Ctx    context.Context
	DB     *pgtest.DB
	Svc    *api.Services
	Auth   *api.Auth
	Srv    *api.Server
	Tokens map[string]string
}

// Wiring：调用方装配好的控制面——内核的服务、验身份用的配置、HTTP 服务。
type Wiring struct {
	Svc  *api.Services
	Auth *api.Auth
	Srv  *api.Server
}

// Options：建环境时的几项选择。零值可用。
type Options struct {
	// Env：额外的配置项（服务令牌表这类只有个别用例要的）。
	Env map[string]string
	// EnsureTenant：收尾时建默认租户（缺省建）。为假时只放凭证——要的是「租户还没有默认组」的白纸时关掉
	// （夹具直接插租户行；默认组在第一个工位登记时才建）。
	EnsureTenant bool
	// Migrations：测试要用的功能包的迁移。内核的迁移总是先补上；功能包的测试把自己那一份交进来（同 pgtest.Open），
	// 不交就是只装内核的库。
	Migrations []control.MigrationSet
}

// New：按缺省的选项建环境（建默认租户）。wire 在测试库清好之后调用：按给出的配置与连接池装配控制面。
// 没有测试库时整组跳过。
func New(t *testing.T, wire func(settings *control.Settings, db *pgtest.DB) (Wiring, error)) *Env {
	t.Helper()
	return NewOpts(t, Options{EnsureTenant: true}, wire)
}

// NewWith：同 New，外加几项配置项。
func NewWith(t *testing.T, extra map[string]string, wire func(settings *control.Settings, db *pgtest.DB) (Wiring, error)) *Env {
	t.Helper()
	return NewOpts(t, Options{Env: extra, EnsureTenant: true}, wire)
}

// NewOpts：建环境。wire 在测试库清好之后调用；返回的 Svc 要已经接全（api.Services.Validate）。
func NewOpts(t *testing.T, opts Options, wire func(settings *control.Settings, db *pgtest.DB) (Wiring, error)) *Env {
	t.Helper()
	db := pgtest.Open(t, opts.Migrations...)
	db.Reset(Tables...)
	// 默认租户必须是配置里那个固定 uuid：HTTP 提交不带 tenant_id 时全靠它
	db.ExecSQL("INSERT INTO tenants (tenant_id, name) VALUES (CAST($1 AS uuid), $2)", DefaultTenant, TenantName)
	dir := t.TempDir()
	env := map[string]string{
		"OHPCD_CONTROL_ENV":                       "test",
		"OHPCD_CONTROL_DB_URL":                    "postgresql+asyncpg://u:p@" + "127.0.0.1:5432/x",
		"OHPCD_CONTROL_JWT_SECRET":                JWTSecret,
		"OHPCD_CONTROL_CREDENTIAL_ENCRYPTION_KEY": EncKey,
		"OHPCD_CONTROL_INTERNAL_TOKEN":            InternalToken,
		"OHPCD_CONTROL_PORTAL_JWT_SECRET":         PortalSecret,
		"OHPCD_CONTROL_ADMIN_USERNAMES":           Admin,
		"OHPCD_CONTROL_APPROVER_USERNAMES":        Approver,
		"OHPCD_CONTROL_LOOPS_ENABLED":             "false",
		"OHPCD_CONTROL_ARTIFACT_DIR":              dir,
		"OHPCD_CONTROL_DEFAULT_TENANT_ID":         DefaultTenant,
	}
	for key, value := range opts.Env {
		env[key] = value
		// 功能包各读各的配置项（control.Lookup：进程环境变量优先），所以这里给出的配置项也放进进程的环境变量，
		// 让登记的功能包读到同一份；测试结束由 testing 恢复
		t.Setenv(key, value)
	}
	settings, err := control.SettingsFromEnv(func(key string) (string, bool) {
		v, ok := env[key]
		return v, ok
	})
	if err != nil {
		t.Fatalf("夹具配置没过质量校验：%v", err)
	}
	w, err := wire(settings, db)
	if err != nil {
		t.Fatalf("装配控制面：%v", err)
	}
	if err := w.Svc.Validate(); err != nil {
		t.Fatalf("服务没有接全：%v", err)
	}
	e := &Env{
		T:      t,
		Ctx:    db.Ctx,
		DB:     db,
		Tokens: map[string]string{},
		Auth:   w.Auth,
		Svc:    w.Svc,
		Srv:    w.Srv,
	}
	if e.Auth == nil {
		e.Auth = &api.Auth{Settings: settings}
	}
	ensureTenant := opts.EnsureTenant
	by := "acc-test"
	_, err = pgtest.Run(db, func(tx pgx.Tx) (struct{}, error) {
		if ensureTenant {
			id, err := w.Svc.Registry.EnsureTenant(e.Ctx, tx, TenantName)
			if err != nil {
				return struct{}{}, err
			}
			if id != DefaultTenant {
				return struct{}{}, fmt.Errorf("ensure_tenant 给出的租户是 %s，应为 %s", id, DefaultTenant)
			}
		}
		_, err := w.Svc.Credentials.PutSecret(e.Ctx, tx, DefaultTenant, GitLabel, GitSecret, nil, &by)
		return struct{}{}, err
	})
	db.Must(err)
	for _, who := range []string{Admin, Approver, Plain} {
		e.Tokens[who] = MakeToken(t, who, PortalSecret, 3600)
	}
	return e
}

// Tables：环境开头清掉的表——只清租户与审计，其余靠外键级联（HTTP 层的用例会碰到全部表）。
var Tables = []string{"tenants", "audit_events", "audit_chains", "audit_anchor_leaves", "audit_anchors"}

// MakeToken：门户 JWT（HS256）：载荷 {"sub","username","role","exp"}，密钥 = PORTAL_JWT_SECRET。
func MakeToken(t *testing.T, username, secret string, ttl int64) string {
	t.Helper()
	now := time.Now().Unix()
	jti := strings.ReplaceAll(pgtest.NewIDOrPanic(), "-", "")
	payload := py.NewOD("sub", "u-"+username, "username", username, "role", "user",
		"iat", Num(now), "exp", Num(now+ttl), "jti", jti)
	token, err := makeToken(payload, secret, "HS256")
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// Claims：只解令牌的载荷（不验签），用来断言令牌的种类与绑定字段。令牌是「载荷.签名」两段，
// 载荷是不带填充的 base64url。
func Claims(t *testing.T, token string) *py.OD {
	t.Helper()
	seg, _, _ := strings.Cut(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		t.Fatalf("令牌的载荷不是 base64url：%v", err)
	}
	// 解成有序对象（与 OD 约定的形状一致）：令牌载荷里的键序要原样留着
	v, err := py.DecodeJSONOrdered(raw)
	if err != nil {
		t.Fatalf("令牌的载荷不是 JSON：%v", err)
	}
	return OD(t, v, "令牌载荷")
}

// UserHeaders：某个用户的请求头。
func (e *Env) UserHeaders(who string) map[string]string {
	return map[string]string{"authorization": "Bearer " + e.Tokens[who]}
}

// Internal：内部令牌的请求头。
func (e *Env) Internal() map[string]string {
	return map[string]string{"authorization": "Bearer " + InternalToken}
}

// ── HTTP ─────────────────────────────────────────────────────────────────────

// Resp：一条应答——HTTP 状态、原文、解出来的 JSON（不是对象时为 nil）与应答头。
type Resp struct {
	Status int
	Text   string
	Body   *py.OD
	Header http.Header // 应答头（端点加的重投头这类断言用）
}

// Send：发一条请求。content 为 nil 时不带请求体；给了 contentType 才设 Content-Type。
func (e *Env) Send(method, path string, headers map[string]string, content []byte, contentType string) Resp {
	return SendTo(e.Srv, method, path, headers, content, contentType)
}

// SendTo：发一条请求给指定的服务端（不是环境自己的那一个——要试另一种装配的用例用它），应答的形态同 Env.Send。
func SendTo(srv *api.Server, method, path string, headers map[string]string, content []byte, contentType string) Resp {
	var hdrs [][2]string
	for k, v := range headers {
		hdrs = append(hdrs, [2]string{k, v})
	}
	if content != nil && contentType != "" {
		hdrs = append(hdrs, [2]string{"content-type", contentType})
	}
	rec := Serve(srv, method, path, hdrs, content)
	r := Resp{Status: rec.Code, Text: rec.Body.String(), Header: rec.Header()}
	if v, err := py.DecodeJSONOrdered(rec.Body.Bytes()); err == nil {
		r.Body, _ = v.(*py.OD)
	}
	return r
}

// Serve：发一条请求给指定的服务端，原样交回应答的记录（应答头、正文都从这里读）。headers 的每一项是名字与值。
func Serve(srv *api.Server, method, path string, headers [][2]string, content []byte) *httptest.ResponseRecorder {
	return serve(srv, method, path, headers, content)
}

// Call：JSON 请求体。
func (e *Env) Call(method, path string, headers map[string]string, body any) Resp {
	data, err := py.Dumps(body)
	if err != nil {
		e.T.Fatalf("%s %s：请求体编码不了：%v", method, path, err)
	}
	return e.Send(method, path, headers, []byte(data), "application/json")
}

// OK：成功信封 → data。状态码、ok / error 两个键、信封的键集（ok / data / error）都要对。
func (e *Env) OK(r Resp, status int) any {
	e.T.Helper()
	if r.Body == nil {
		e.T.Fatalf("想要成功信封 %d：得到 %d %s", status, r.Status, r.Text)
	}
	if r.Status != status || Val(r.Body, "ok") != true || Val(r.Body, "error") != nil || !HasKeys(r.Body, "ok", "data", "error") {
		e.T.Fatalf("想要成功信封 %d：得到 %d %s", status, r.Status, r.Text)
	}
	return Val(r.Body, "data")
}

// Fail：失败信封 → error。状态码、ok / data 两个键、error.code、error 的键集都要对。
func (e *Env) Fail(r Resp, status int, code string) *py.OD {
	e.T.Helper()
	if r.Body == nil {
		e.T.Fatalf("想要失败信封 %d %s：得到 %d %s", status, code, r.Status, r.Text)
	}
	errPart := OptOD(r.Body, "error")
	if r.Status != status || Val(r.Body, "ok") != false || Val(r.Body, "data") != nil ||
		!HasKeys(r.Body, "ok", "data", "error") {
		e.T.Fatalf("想要失败信封 %d %s：得到 %d %s", status, code, r.Status, r.Text)
	}
	if errPart == nil || Str(errPart, "code") != code {
		e.T.Fatalf("想要 %d %s：得到 %s", status, code, r.Text)
	}
	if !HasKeys(errPart, "code", "message", "fencing_token") {
		e.T.Fatalf("error 的键集不对：%s", r.Text)
	}
	return errPart
}

// ── 工位模拟 ─────────────────────────────────────────────────────────────────

// Worker：登记出来的一个工位（工位模拟）。
type Worker struct {
	Env       *Env
	WorkerID  string
	Token     string
	Hostname  string
	Isolation string
}

// Claimed：认领到的一个任务。
type Claimed struct {
	TaskID  string
	Fencing int64
	Grants  []any
	Task    *py.OD
	Lease   *py.OD
}

// RegisterOptions：Env.RegisterWorker 的可选参数。
type RegisterOptions struct {
	Isolation     string
	OSName        string
	Capabilities  []any
	MaxConcurrent int
	TaskTypes     []any // nil = 不传这个键（缺省 []，即不限类型）
}

// Ticket：服务层开一张 join ticket，返回 secret（只在这里出现这一次）。
func (e *Env) Ticket(maxUses int) string {
	e.T.Helper()
	by := "acc-test"
	secret, err := pgtest.Run(e.DB, func(tx pgx.Tx) (string, error) {
		tk, err := e.Svc.Credentials.CreateJoinTicket(e.Ctx, tx, DefaultTenant, maxUses, credential.DefaultTicketTTL, &by, nil, nil)
		if err != nil {
			return "", err
		}
		return tk.Secret, nil
	})
	e.DB.Must(err)
	return secret
}

// RegisterWorker：开一张 join ticket，经 HTTP 注册工位，拿到 worker_token。
func (e *Env) RegisterWorker(hostname string, mod ...func(*RegisterOptions)) *Worker {
	e.T.Helper()
	r := RegisterOptions{Isolation: "strong", OSName: "linux", Capabilities: Caps, MaxConcurrent: 1}
	for _, f := range mod {
		f(&r)
	}
	body := py.NewOD("ticket_secret", e.Ticket(8), "hostname", hostname, "os", r.OSName,
		"capabilities", r.Capabilities, "max_concurrent_tasks", Num(int64(r.MaxConcurrent)),
		"version", Version, "isolation_level", r.Isolation)
	// task_types 为 nil 时不带这个键（字段缺省 = []，即不限类型）
	if r.TaskTypes != nil {
		body.Set("task_types", r.TaskTypes)
	}
	data := OD(e.T, e.OK(e.Call(http.MethodPost, "/v1/runners/register", nil, body), 200), "register")
	if Str(data, "tenant_id") != DefaultTenant || Str(data, "worker_token") == "" ||
		IntAt(e.T, data, "heartbeat_interval_sec") <= 0 {
		e.T.Fatalf("register 的应答不对：%s", py.Repr(data))
	}
	return &Worker{
		Env: e, WorkerID: Str(data, "worker_id"), Token: Str(data, "worker_token"),
		Hostname: hostname, Isolation: r.Isolation,
	}
}

// Headers：工位令牌的请求头。
func (w *Worker) Headers() map[string]string {
	return map[string]string{"authorization": "Bearer " + w.Token}
}

// FencedHeaders：任务级写操作的鉴权头：工位令牌 + fencing token。
func (w *Worker) FencedHeaders(fencing int64) map[string]string {
	return map[string]string{"authorization": "Bearer " + w.Token, "x-ohpcd-fencing-token": strconv.FormatInt(fencing, 10)}
}

// Submit：管理员提交一个任务（不带 tenant_id → 用默认租户），返回 task_id。payload 为 nil 时是 wish_payload()；
// extra 并进请求体（max_attempts、capabilities_required 这些），可以为 nil。
func (e *Env) Submit(payload any, extra *py.OD) string {
	e.T.Helper()
	if payload == nil {
		payload = Wish(nil, nil)
	}
	body := py.NewOD("payload", payload)
	if extra != nil {
		for _, k := range extra.Keys {
			body.Set(k, extra.Vals[k])
		}
	}
	data := OD(e.T, e.OK(e.Call(http.MethodPost, "/v1/tasks", e.UserHeaders(Admin), body), 200), "submit")
	if Str(data, "status") != "queued" || Str(data, "tenant_id") != DefaultTenant {
		e.T.Fatalf("submit 的应答不对：%s", py.Repr(data))
	}
	return Str(data, "task_id")
}

// ClaimRaw：只发认领请求、收回来的应答（并发认领的用例要先收齐再逐个断言）。
func (w *Worker) ClaimRaw() Resp {
	return w.Env.Call(http.MethodPost, "/v1/runners/claim", w.Headers(), py.NewOD("available_slots", Num(1)))
}

// ParseClaim：认领的应答 → Claim；没领到 → nil。不依赖是哪个工位发的（并发认领的用例收齐应答后逐个解析）。
func (e *Env) ParseClaim(r Resp) *Claimed {
	e.T.Helper()
	data := OD(e.T, e.OK(r, 200), "claim")
	if Val(data, "task") == nil {
		if Val(data, "lease") != nil || len(List(e.T, data, "grants")) != 0 {
			e.T.Fatalf("没领到任务时 lease / grants 也该是空的：%s", py.Repr(data))
		}
		return nil
	}
	lease := OptOD(data, "lease")
	if IntAt(e.T, lease, "lease_ttl_sec") <= 0 || IntAt(e.T, lease, "fencing_token") < 1 {
		e.T.Fatalf("认领的应答不对：%s", py.Repr(data))
	}
	task := OptOD(data, "task")
	return &Claimed{
		TaskID: Str(task, "task_id"), Fencing: int64(IntAt(e.T, lease, "fencing_token")),
		Grants: List(e.T, data, "grants"), Task: task, Lease: lease,
	}
}

// Claim：认领一个任务；没领到 → nil。
func (w *Worker) Claim() *Claimed { return w.Env.ParseClaim(w.ClaimRaw()) }

// StartRaw：claimed → running（先 start(fencing_token)，再 mark_running）。
func (w *Worker) StartRaw(c *Claimed) Resp {
	return w.Env.Send(http.MethodPost, "/v1/runners/tasks/"+c.TaskID+"/start", w.FencedHeaders(c.Fencing), nil, "")
}

func (w *Worker) Start(c *Claimed) any { return w.Env.OK(w.StartRaw(c), 200) }

// ReportRaw：上报进度。checkpointRef 为 nil 时请求体里是 null。
func (w *Worker) ReportRaw(c *Claimed, progress *py.OD, checkpointRef *string) Resp {
	var ref any
	if checkpointRef != nil {
		ref = *checkpointRef
	}
	return w.Env.Call(http.MethodPost, "/v1/runners/tasks/"+c.TaskID+"/report", w.FencedHeaders(c.Fencing),
		py.NewOD("progress", progress, "checkpoint_ref", ref))
}

func (w *Worker) Report(c *Claimed, progress *py.OD) any {
	return w.Env.OK(w.ReportRaw(c, progress, nil), 200)
}

// UploadRaw：传产物（原始字节，不带 Content-Type；declaredSHA256 为 nil 时不带 X-Ohpcd-Sha256）。
func (w *Worker) UploadRaw(c *Claimed, data []byte, declaredSHA256 *string) Resp {
	headers := w.FencedHeaders(c.Fencing)
	if declaredSHA256 != nil {
		headers["x-ohpcd-sha256"] = *declaredSHA256
	}
	return w.Env.Send(http.MethodPut, "/v1/runners/tasks/"+c.TaskID+"/artifact", headers, data, "")
}

// Upload：传产物，返回 result_ref。
func (w *Worker) Upload(c *Claimed, data []byte) string {
	w.Env.T.Helper()
	if data == nil {
		data = Artifact
	}
	stored := OD(w.Env.T, w.Env.OK(w.UploadRaw(c, data, nil), 200), "artifact")
	sum := sha256.Sum256(data)
	if Str(stored, "sha256") != hex.EncodeToString(sum[:]) || IntAt(w.Env.T, stored, "bytes") != len(data) ||
		!strings.HasSuffix(Str(stored, "result_ref"), "/artifact.bin") {
		w.Env.T.Fatalf("上传产物的应答不对：%s", py.Repr(stored))
	}
	return Str(stored, "result_ref")
}

// ResultRaw：报结果（cost 为 nil 时是 {}）。
func (w *Worker) ResultRaw(c *Claimed, summary any, ref string, cost any) Resp {
	if cost == nil {
		cost = py.NewOD()
	}
	return w.Env.Call(http.MethodPost, "/v1/runners/tasks/"+c.TaskID+"/result", w.FencedHeaders(c.Fencing),
		py.NewOD("result_summary", summary, "result_ref", ref, "cost", cost))
}

func (w *Worker) Result(c *Claimed, summary any, ref string, cost any) any {
	return w.Env.OK(w.ResultRaw(c, summary, ref, cost), 200)
}

// Execute：一个任务的完整执行：start → 上报进度 → 传产物 → 报结果（→ verifying）。返回 result_ref。
// summary 为 nil 时是 GOOD；artifact 为 nil 时是 ARTIFACT；progress 为 nil 时是 {"step": "build", "percent": 50}。
func (w *Worker) Execute(c *Claimed, summary any, artifact []byte, cost any, progress *py.OD) string {
	w.Env.T.Helper()
	if summary == nil {
		summary = JSON(w.Env.T, Good)
	}
	if progress == nil {
		progress = py.NewOD("step", "build", "percent", Num(50))
	}
	w.Start(c)
	w.Report(c, progress)
	ref := w.Upload(c, artifact)
	Want(w.Env.T, "报结果的应答", w.Result(c, summary, ref, cost), JSON(w.Env.T, `{"status": "verifying"}`))
	return ref
}

// ── 管理端点 ─────────────────────────────────────────────────────────────────

// TaskDetail：任务详情（who 缺省是管理员；空串同）。
func (e *Env) TaskDetail(taskID string, who string) *py.OD {
	e.T.Helper()
	if who == "" {
		who = Admin
	}
	return OD(e.T, e.OK(e.Send(http.MethodGet, "/v1/tasks/"+taskID, e.UserHeaders(who), nil, ""), 200), "task")
}

func (e *Env) Stats() *py.OD {
	e.T.Helper()
	return OD(e.T, e.OK(e.Send(http.MethodGet, "/v1/stats", e.UserHeaders(Admin), nil, ""), 200), "stats")
}

// EventTypes：一条任务链上的事件类型（按 seq 升序；顺带钉住 seq 从 1 起连续）。
func (e *Env) EventTypes(taskID string) []string {
	e.T.Helper()
	data := OD(e.T, e.OK(e.Send(http.MethodGet, "/v1/audit/tasks/"+taskID+"/events", e.UserHeaders(Admin), nil, ""), 200), "events")
	items := List(e.T, data, "items")
	out := make([]string, 0, len(items))
	for i, item := range items {
		event := OD(e.T, item, "items")
		if IntAt(e.T, event, "seq") != i+1 {
			e.T.Fatalf("轨迹没有按 seq 升序且从 1 起连续：第 %d 项的 seq 是 %s", i, Val(event, "seq"))
		}
		out = append(out, Str(event, "event_type"))
	}
	return out
}

func (e *Env) ChainVerify(taskID string) *py.OD {
	e.T.Helper()
	return OD(e.T, e.OK(e.Send(http.MethodGet, "/v1/audit/tasks/"+taskID+"/verify", e.UserHeaders(Admin), nil, ""), 200), "verify")
}

// ── 直接查库 ─────────────────────────────────────────────────────────────────

// Values：直接查库（占位符用 $1）。值的类型是 pgx 的原生类型——整数是 int64 / int32、浮点是 float64、
// 文本是 string；uuid、时间、numeric 这些先在 SQL 里 ::text / ::float8 转成好比的。
func (e *Env) Values(sql string, args ...any) [][]any {
	e.T.Helper()
	out, err := pgtest.Run(e.DB, func(tx pgx.Tx) ([][]any, error) {
		rset, err := tx.Query(e.Ctx, sql, args...)
		if err != nil {
			return nil, err
		}
		var rows [][]any
		for rset.Next() {
			vals, err := rset.Values()
			if err != nil {
				return nil, err
			}
			rows = append(rows, vals)
		}
		return rows, rset.Err()
	})
	e.DB.Must(err)
	return out
}

// Scalar：第一行第一列；一行都没有 → nil。
func (e *Env) Scalar(sql string, args ...any) any {
	e.T.Helper()
	rows := e.Values(sql, args...)
	if len(rows) == 0 {
		return nil
	}
	return rows[0][0]
}

// Exec：另开一个事务执行一条语句（PG 的 now() 是事务开始时间，拨退避时间这类操作必须自己占一个事务）。
func (e *Env) Exec(sql string, args ...any) { e.DB.ExecSQL(sql, args...) }

// Int：库里的整数（pgx 给 int2 / int4 / int8 各是一种类型）→ int64。
func Int(v any) (int64, bool) {
	switch x := v.(type) {
	case int16:
		return int64(x), true
	case int32:
		return int64(x), true
	case int64:
		return x, true
	}
	return 0, false
}

// Float：库里的浮点或 numeric（SQL 里 ::text 取出来的也行）→ float64。
func Float(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case string:
		f, err := strconv.ParseFloat(x, 64)
		return f, err == nil
	}
	return 0, false
}

// ─────────────────────────────────────────────────────────────
// 取值的小工具（外部测试包也用）
func OD(t *testing.T, v any, what string) *py.OD {
	t.Helper()
	od, ok := v.(*py.OD)
	if !ok {
		t.Fatalf("%s 不是对象：%T", what, v)
	}
	return od
}

// OptOD：可以没有的对象（没有 / null → nil）。
func OptOD(od *py.OD, key string) *py.OD {
	if od == nil {
		return nil
	}
	got, _ := Val(od, key).(*py.OD)
	return got
}

func Val(od *py.OD, key string) any {
	if od == nil {
		return nil
	}
	v, _ := od.Get(key)
	return v
}

func Str(od *py.OD, key string) string {
	text, _ := Val(od, key).(string)
	return text
}

// IntAt：解码后的整数（json.Number）。
func IntAt(t *testing.T, od *py.OD, key string) int {
	t.Helper()
	n, ok := Val(od, key).(json.Number)
	if !ok {
		t.Fatalf("%s 不是整数：%#v", key, Val(od, key))
	}
	v, err := strconv.Atoi(n.String())
	if err != nil {
		t.Fatalf("%s 不是整数：%s", key, n.String())
	}
	return v
}

func List(t *testing.T, od *py.OD, key string) []any {
	t.Helper()
	v := Val(od, key)
	if v == nil {
		return nil
	}
	items, ok := v.([]any)
	if !ok {
		t.Fatalf("%s 不是数组：%T", key, v)
	}
	return items
}

// 内部的小工具
// ─────────────────────────────────────────────────────────────

// serve：发一条请求、收回来的应答（方法、路径（可带查询串）、请求头、请求体）。
func serve(h http.Handler, method, path string, headers [][2]string, content []byte) *httptest.ResponseRecorder {
	rawPath, rawQuery, _ := strings.Cut(path, "?")
	req := &http.Request{
		Method:     method,
		URL:        &url.URL{Path: rawPath, RawQuery: rawQuery},
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		RequestURI: path,
		Host:       "testserver",
		Header:     make(http.Header),
		Body:       http.NoBody,
	}
	for _, h := range headers {
		req.Header.Add(h[0], h[1])
	}
	if len(content) > 0 {
		req.Body = io.NopCloser(bytes.NewReader(content))
		req.ContentLength = int64(len(content))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// makeToken：门户 JWT 的写法——头部 {"alg", "typ"}，载荷按 json.dumps 的缺省写法，HS256。
func makeToken(payload *py.OD, secret, alg string) (string, error) {
	head, err := py.Dumps(py.NewOD("alg", alg, "typ", "JWT"))
	if err != nil {
		return "", err
	}
	body, err := py.Dumps(payload)
	if err != nil {
		return "", err
	}
	signing := b64url([]byte(head)) + "." + b64url([]byte(body))
	return signing + "." + b64url(hmacSHA256([]byte(secret), []byte(signing))), nil
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}
