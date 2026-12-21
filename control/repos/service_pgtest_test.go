package repos

// 仓库接入服务的库测试：直接调服务函数（不经 HTTP）。走 HTTP 的端到端用例在 api 包的
// repo_access_pgtest_test.go；这里钉的是不经 HTTP 也成立、而且只有直接调服务才看得出的一部分：
//
//	S1 入参校验都在第一条 SQL 之前（连接已经过期也一样报 422，不会碰库）；
//	S2 申请 → 审批 → 密钥 → 停用 / 恢复 / 续期的状态机、可见范围与审计轨迹（服务函数的返回形状）；
//	S3 给 run 用的最低隔离级别：没登记的仓库按缺省 strong。
//
// 没给 OHPCD_CONTROL_TEST_DB_URL 时整组跳过（本机 gate）；交叉测试带上 env 文件才跑。
// 每个测试开头清空全部表——绝不要指向有数据的库（pgtest.Open 自己带库名闸门）。

import (
	"context"
	"encoding/json"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/registry"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 单元测试夹具值（与 registry 包的库测试同一形状，不是凭证）。
const (
	pgJWTSecret = "repos-test-jwt-signing-secret-jjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjj"
	pgEncKey    = "repos-test-credential-encryption-key-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	pgBaseURL   = "https://ci.example.test/hook"
)

// pgTables：每个测试开头清空的表。
var pgTables = []string{
	"tenants", "audit_events", "audit_chains", "audit_anchor_leaves", "audit_anchors",
}

var pgHex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)

// pgEnv：接好线的服务与它用的租户。
type pgEnv struct {
	t      *testing.T
	db     *pgtest.DB
	svc    *Service
	tenant string
}

// pgCreated：create_request 的返回（申请 + 是否新建）。
type pgCreated struct {
	req     *py.OD
	created bool
}

// pgPage：列表函数的返回（项 + 总数）。
type pgPage struct {
	items []*py.OD
	total int64
}

func newPGEnv(t *testing.T) *pgEnv {
	t.Helper()
	db := pgtest.Open(t)
	db.Reset(pgTables...)
	tenant := pgtest.NewID(t)
	db.ExecSQL("INSERT INTO tenants (tenant_id, name) VALUES (CAST($1 AS uuid), $2)", tenant, "repos-test")
	cred := &credential.Service{JWTSecret: pgJWTSecret, MasterKey: pgEncKey, MaxLineageDays: 30}
	return &pgEnv{t: t, db: db, tenant: tenant, svc: &Service{
		Registry:        &registry.Service{Cred: cred},
		Credential:      cred,
		DefaultTenantID: tenant,
		WebhookBaseURL:  pgBaseURL,
	}}
}

// ── 调用与断言的小件 ─────────────────────────────────────────────────────────

// pgCall：开一个事务调服务函数，提交，带回结果与错误。
func pgCall[A any](e *pgEnv, fn func(ctx context.Context, tx pgx.Tx) (A, error)) (A, error) {
	e.t.Helper()
	return pgtest.Run(e.db, func(tx pgx.Tx) (A, error) { return fn(e.db.Ctx, tx) })
}

// pgOK：服务函数不应出错。
func pgOK[A any](e *pgEnv, out A, err error) A {
	e.t.Helper()
	pgtest.Check(e.t, err)
	return out
}

// pgDo：开一个事务调服务函数并提交；不应出错（出错即测试失败）。
func pgDo[A any](e *pgEnv, fn func(ctx context.Context, tx pgx.Tx) (A, error)) A {
	e.t.Helper()
	out, err := pgCall(e, fn)
	return pgOK(e, out, err)
}

// pgWantErr：服务函数应返回指定状态码与错误码的业务错误。
func pgWantErr(e *pgEnv, err error, status int, code string) {
	e.t.Helper()
	berr, ok := domain.AsError(err)
	if !ok || berr.Status != status || berr.Code != code {
		e.t.Fatalf("想要 %d %s，得到 %v", status, code, err)
	}
}

// pgVal：返回的字典里某个键的值（键必须存在）。
func pgVal(e *pgEnv, od *py.OD, key string) any {
	e.t.Helper()
	v, ok := od.Get(key)
	if !ok {
		e.t.Fatalf("返回的字典里没有 %q（键：%v）", key, od.Keys)
	}
	return v
}

// pgPlain：返回的字典里的值还原成普通值的形状——时间这类可空字段在字典里是 *string（nil = null）。
func pgPlain(v any) any {
	if s, ok := v.(*string); ok {
		if s == nil {
			return nil
		}
		return *s
	}
	return v
}

// pgText：文本值；没有（null）时是空串。
func pgText(v any) string {
	s, _ := pgPlain(v).(string)
	return s
}

// pgNum：整数的统一写法（返回的字典里是 int64，请求体过来的是 json.Number）。
func pgNum(v any) (string, bool) {
	switch x := v.(type) {
	case json.Number:
		if n, err := strconv.ParseInt(x.String(), 10, 64); err == nil {
			return strconv.FormatInt(n, 10), true
		}
	case int64:
		return strconv.FormatInt(x, 10), true
	}
	return "", false
}

// pgEq：返回的字典里的值与期望相同（整数不分写法；其余按 Go 的 == 语义）。
func pgEq(got, want any) bool {
	got, want = pgPlain(got), pgPlain(want)
	if g, ok := pgNum(got); ok {
		w, ok := pgNum(want)
		return ok && g == w
	}
	return reflect.DeepEqual(got, want)
}

// pgWantFields：返回的字典里给定的字段都存在、且与期望相同。
func pgWantFields(e *pgEnv, what string, od *py.OD, want map[string]any) {
	e.t.Helper()
	for key, w := range want {
		v, ok := od.Get(key)
		if !ok {
			e.t.Errorf("%s 里没有 %q（键：%v）", what, key, od.Keys)
			continue
		}
		if !pgEq(v, w) {
			e.t.Errorf("%s 的 %s = %s，应为 %s", what, key, py.Repr(v), py.Repr(w))
		}
	}
}

// pgHasNot：返回的字典里没有某个键。
func pgHasNot(e *pgEnv, what string, od *py.OD, key string) {
	e.t.Helper()
	if _, ok := od.Get(key); ok {
		e.t.Errorf("%s 里不应有 %q（键：%v）", what, key, od.Keys)
	}
}

// pgRows：直接查库的行（占位符用 $1）。
func (e *pgEnv) pgRows(sql string, args ...any) [][]any {
	e.t.Helper()
	return pgDo(e, func(ctx context.Context, tx pgx.Tx) ([][]any, error) {
		rset, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return nil, err
		}
		defer rset.Close()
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
}

// pgCount：一张表里有几行。
func (e *pgEnv) pgCount(table string) int64 {
	e.t.Helper()
	rows := e.pgRows("SELECT count(*)::int8 FROM " + table)
	if len(rows) != 1 || len(rows[0]) != 1 {
		e.t.Fatalf("%s 的行数读不出来：%v", table, rows)
	}
	n, ok := rows[0][0].(int64)
	if !ok {
		e.t.Fatalf("%s 的行数读不出来：%v", table, rows)
	}
	return n
}

// pgAudit：某类审计事件的行：操作者 + 载荷里指定的几个字段，按写入先后。一个字段都不给时只有操作者。
func (e *pgEnv) pgAudit(eventType string, keys ...string) [][]any {
	e.t.Helper()
	cols := "actor"
	for _, key := range keys {
		cols += ", payload->>'" + key + "'"
	}
	return e.pgRows("SELECT "+cols+" FROM audit_events WHERE event_type = $1 ORDER BY created_at, seq", eventType)
}

// pgWantRows：查库的行与期望逐行相同。
func pgWantRows(e *pgEnv, what string, got, want [][]any) {
	e.t.Helper()
	if !reflect.DeepEqual(got, want) {
		e.t.Fatalf("%s：得到 %v，应为 %v", what, got, want)
	}
}

// pgParse：返回的 ISO8601 时间（UTC、Z 结尾）。
func pgParse(e *pgEnv, stamp string) time.Time {
	e.t.Helper()
	ts, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		e.t.Fatalf("时间 %q 解析不了：%v", stamp, err)
	}
	return ts
}

// viewer：申请人视角的 viewer 参数（nil = 管理员 / 服务令牌，看全部）。
func viewer(who string) *string { return &who }

// ── 流程小件 ─────────────────────────────────────────────────────────────────

// pgSubmit：调 create_request，带回 (申请, 是否新建)。
func (e *pgEnv) pgSubmit(in CreateRequestInput) pgCreated {
	e.t.Helper()
	out, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (pgCreated, error) {
		req, created, err := e.svc.CreateRequest(ctx, tx, in)
		return pgCreated{req: req, created: created}, err
	})
	return pgOK(e, out, err)
}

// pgSubmitErr：调 create_request，只带回错误（给应当出错的情况用）。
func (e *pgEnv) pgSubmitErr(in CreateRequestInput) error {
	e.t.Helper()
	_, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (pgCreated, error) {
		req, created, err := e.svc.CreateRequest(ctx, tx, in)
		return pgCreated{req: req, created: created}, err
	})
	return err
}

// pgRequest：提交一条接入申请，断言确实新建了；返回申请。
func (e *pgEnv) pgRequest(in CreateRequestInput) *py.OD {
	e.t.Helper()
	out := e.pgSubmit(in)
	if out.created != true || pgText(pgVal(e, out.req, "status")) != "pending" {
		e.t.Fatalf("接入申请没有新建：created=%v，申请 %s", out.created, py.Repr(out.req))
	}
	return out.req
}

// pgRequestAs：以 who 的名义申请接入 name（租期 30 天）；返回申请。
func (e *pgEnv) pgRequestAs(who, name string) *py.OD {
	e.t.Helper()
	return e.pgRequest(CreateRequestInput{
		Provider: "atomgit", FullName: name, TermDays: json.Number("30"), RequestedBy: who,
	})
}

// pgDecide：管理员审批一条申请，返回申请。
func (e *pgEnv) pgDecide(requestID string, approve bool, note any) *py.OD {
	e.t.Helper()
	return pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.DecideRequest(ctx, tx, requestID, DecideRequestInput{Approve: approve, Note: note, Actor: "admin"})
	})
}

// pgConnect：申请 + 批准，返回仓库编号。
func (e *pgEnv) pgConnect(who, name string) string {
	e.t.Helper()
	req := e.pgRequestAs(who, name)
	decided := e.pgDecide(pgText(pgVal(e, req, "request_id")), true, nil)
	return pgText(pgVal(e, decided, "repo_id"))
}

// pgRegister：系统登记一个仓库（建 run / 登记接口带 repo 自动进来的那种），返回登记结果。
func (e *pgEnv) pgRegister(name string) *registry.Repository {
	e.t.Helper()
	return pgDo(e, func(ctx context.Context, tx pgx.Tx) (*registry.Repository, error) {
		return e.svc.Registry.UpsertRepository(ctx, tx, e.tenant, "atomgit", name, "service:ingress")
	})
}

// pgKey：生成一把密钥。who nil = 管理员操作（看全部）；否则是申请人本人。label 空串 = 不给名字。
func (e *pgEnv) pgKey(rid, label string, who *string) *py.OD {
	e.t.Helper()
	actor := "admin"
	if who != nil {
		actor = *who
	}
	var name any
	if label != "" {
		name = label
	}
	return pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.CreateWebhookKey(ctx, tx, rid, name, who, actor)
	})
}

// pgIngress：接入层按编号取验签密钥。
func (e *pgEnv) pgIngress(keyID string) *py.OD {
	e.t.Helper()
	return pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.WebhookKeyForIngress(ctx, tx, keyID)
	})
}

// pgSuspend：停用（true）或恢复（false），返回仓库接入。
func (e *pgEnv) pgSuspend(rid string, suspended bool) *py.OD {
	e.t.Helper()
	return pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.SetSuspended(ctx, tx, rid, SetSuspendedInput{Suspended: suspended, Actor: "admin"})
	})
}

// pgRenew：续期，返回仓库接入。who nil = 管理员；否则是申请人本人。
func (e *pgEnv) pgRenew(rid string, days string, who *string) *py.OD {
	e.t.Helper()
	actor := "admin"
	if who != nil {
		actor = *who
	}
	return pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.Renew(ctx, tx, rid, RenewInput{TermDays: json.Number(days), Viewer: who, Actor: actor})
	})
}

// pgListRequests：申请列表（每页 50 项）。
func (e *pgEnv) pgListRequests(in ListRequestsInput) pgPage {
	e.t.Helper()
	in.Limit = 50
	page, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (pgPage, error) {
		items, total, err := e.svc.ListRequests(ctx, tx, in)
		return pgPage{items: items, total: total}, err
	})
	return pgOK(e, page, err)
}

// pgListRepos：仓库接入列表（每页 50 项）。
func (e *pgEnv) pgListRepos(in ListReposInput) pgPage {
	e.t.Helper()
	in.Limit = 50
	page, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (pgPage, error) {
		items, total, err := e.svc.ListRepos(ctx, tx, in)
		return pgPage{items: items, total: total}, err
	})
	return pgOK(e, page, err)
}

// pgNames：仓库接入列表里依次出现的仓库全名。
func (e *pgEnv) pgNames(in ListReposInput) []any {
	e.t.Helper()
	page := e.pgListRepos(in)
	out := make([]any, 0, len(page.items))
	for _, item := range page.items {
		out = append(out, pgVal(e, item, "full_name"))
	}
	return out
}

// ─────────────────────────────────────────────────────────────
// S1 校验在第一条 SQL 之前
// ─────────────────────────────────────────────────────────────

// TestService_ValidationHappensBeforeSQL：入参不合规格的每个服务函数都报 422，而且不碰库——连接已经过期
// （任何一条 SQL 都会以 context deadline exceeded 失败）时结论不变：校验要是排在 SQL 之后，带回来的就不是 422 了。
func TestService_ValidationHappensBeforeSQL(t *testing.T) {
	e := newPGEnv(t)
	alice := "alice"
	unknown := pgtest.NewID(t)
	dead, cancel := e.db.WithTimeout(time.Nanosecond)
	defer cancel()
	<-dead.Ctx.Done()
	// 事务本身用没过期的连接开起来；服务函数拿到的是过期的那份上下文
	manual := e.db.Begin()
	tx := manual.Tx

	cases := []struct {
		name string
		call func(ctx context.Context) error
	}{
		{"create_request：provider", func(ctx context.Context) error {
			_, _, err := e.svc.CreateRequest(ctx, tx, CreateRequestInput{Provider: "Atom Git", FullName: "o/r",
				TermDays: json.Number("30"), RequestedBy: alice})
			return err
		}},
		{"create_request：full_name", func(ctx context.Context) error {
			_, _, err := e.svc.CreateRequest(ctx, tx, CreateRequestInput{Provider: "atomgit", FullName: "no-slash",
				TermDays: json.Number("30"), RequestedBy: alice})
			return err
		}},
		{"create_request：term_days", func(ctx context.Context) error {
			_, _, err := e.svc.CreateRequest(ctx, tx, CreateRequestInput{Provider: "atomgit", FullName: "o/r",
				TermDays: json.Number("0"), RequestedBy: alice})
			return err
		}},
		{"create_request：term_days 是布尔", func(ctx context.Context) error {
			_, _, err := e.svc.CreateRequest(ctx, tx, CreateRequestInput{Provider: "atomgit", FullName: "o/r",
				TermDays: true, RequestedBy: alice})
			return err
		}},
		{"create_request：purpose", func(ctx context.Context) error {
			_, _, err := e.svc.CreateRequest(ctx, tx, CreateRequestInput{Provider: "atomgit", FullName: "o/r",
				Purpose: strings.Repeat("x", 501), TermDays: json.Number("30"), RequestedBy: alice})
			return err
		}},
		{"create_request：requested_by", func(ctx context.Context) error {
			_, _, err := e.svc.CreateRequest(ctx, tx, CreateRequestInput{Provider: "atomgit", FullName: "o/r",
				TermDays: json.Number("30"), RequestedBy: "  "})
			return err
		}},
		{"decide_request：approve", func(ctx context.Context) error {
			_, err := e.svc.DecideRequest(ctx, tx, unknown, DecideRequestInput{Approve: "yes", Actor: "admin"})
			return err
		}},
		{"decide_request：note", func(ctx context.Context) error {
			_, err := e.svc.DecideRequest(ctx, tx, unknown, DecideRequestInput{Approve: true,
				Note: strings.Repeat("x", 501), Actor: "admin"})
			return err
		}},
		{"decide_request：request_id", func(ctx context.Context) error {
			_, err := e.svc.DecideRequest(ctx, tx, "not-a-uuid", DecideRequestInput{Approve: true, Actor: "admin"})
			return err
		}},
		{"cancel_request：request_id", func(ctx context.Context) error {
			_, err := e.svc.CancelRequest(ctx, tx, "not-a-uuid", alice)
			return err
		}},
		{"get_request：request_id", func(ctx context.Context) error {
			_, err := e.svc.GetRequest(ctx, tx, "not-a-uuid", viewer(alice))
			return err
		}},
		{"list_requests：status", func(ctx context.Context) error {
			_, _, err := e.svc.ListRequests(ctx, tx, ListRequestsInput{Status: "bogus"})
			return err
		}},
		{"list_requests：status 空串", func(ctx context.Context) error {
			_, _, err := e.svc.ListRequests(ctx, tx, ListRequestsInput{Status: ""})
			return err
		}},
		{"get_repo：repo_id", func(ctx context.Context) error {
			_, err := e.svc.GetRepo(ctx, tx, "not-a-uuid", nil)
			return err
		}},
		{"update_settings：min_isolation_level", func(ctx context.Context) error {
			_, err := e.svc.UpdateSettings(ctx, tx, unknown, UpdateSettingsInput{MinIsolationLevel: "Strong", Actor: "admin"})
			return err
		}},
		{"update_settings：repo_id", func(ctx context.Context) error {
			_, err := e.svc.UpdateSettings(ctx, tx, "not-a-uuid", UpdateSettingsInput{MinIsolationLevel: "workspace", Actor: "admin"})
			return err
		}},
		{"renew：term_days", func(ctx context.Context) error {
			_, err := e.svc.Renew(ctx, tx, unknown, RenewInput{TermDays: json.Number("0"), Actor: alice})
			return err
		}},
		{"renew：repo_id", func(ctx context.Context) error {
			_, err := e.svc.Renew(ctx, tx, "not-a-uuid", RenewInput{TermDays: json.Number("30"), Actor: alice})
			return err
		}},
		{"set_suspended：suspended", func(ctx context.Context) error {
			_, err := e.svc.SetSuspended(ctx, tx, unknown, SetSuspendedInput{Suspended: "yes", Actor: "admin"})
			return err
		}},
		{"set_suspended：repo_id", func(ctx context.Context) error {
			_, err := e.svc.SetSuspended(ctx, tx, "not-a-uuid", SetSuspendedInput{Suspended: true, Actor: "admin"})
			return err
		}},
		{"create_webhook_key：repo_id", func(ctx context.Context) error {
			_, err := e.svc.CreateWebhookKey(ctx, tx, "not-a-uuid", nil, viewer(alice), alice)
			return err
		}},
		{"create_webhook_key：label", func(ctx context.Context) error {
			_, err := e.svc.CreateWebhookKey(ctx, tx, unknown, strings.Repeat("x", 65), viewer(alice), alice)
			return err
		}},
		{"list_webhook_keys：repo_id", func(ctx context.Context) error {
			_, err := e.svc.ListWebhookKeys(ctx, tx, "not-a-uuid", viewer(alice))
			return err
		}},
		{"revoke_webhook_key：repo_id", func(ctx context.Context) error {
			_, err := e.svc.RevokeWebhookKey(ctx, tx, "not-a-uuid", unknown, viewer(alice), alice)
			return err
		}},
		{"revoke_webhook_key：key_id", func(ctx context.Context) error {
			_, err := e.svc.RevokeWebhookKey(ctx, tx, unknown, "not-a-uuid", viewer(alice), alice)
			return err
		}},
		{"list_repos：state", func(ctx context.Context) error {
			_, _, err := e.svc.ListRepos(ctx, tx, ListReposInput{State: "bogus"})
			return err
		}},
		{"list_repos：q 的字符集", func(ctx context.Context) error {
			_, _, err := e.svc.ListRepos(ctx, tx, ListReposInput{Q: "ohpcd%"})
			return err
		}},
		{"list_repos：q 的长度", func(ctx context.Context) error {
			_, _, err := e.svc.ListRepos(ctx, tx, ListReposInput{Q: strings.Repeat("a", registry.MaxFullNameChars+1)})
			return err
		}},
		{"min_isolation_level：repo_id", func(ctx context.Context) error {
			_, err := e.svc.MinIsolationLevel(ctx, tx, "not-a-uuid")
			return err
		}},
	}
	for _, c := range cases {
		if err := c.call(dead.Ctx); err == nil {
			t.Errorf("%s：应报 422 %s，没有报错", c.name, domain.CodeValidation)
		} else {
			pgWantErr(e, err, 422, domain.CodeValidation)
		}
	}
	// 没配缺省租户的服务：申请在查租户之前就报 422
	bare := &Service{Registry: e.svc.Registry, Credential: e.svc.Credential}
	_, _, err := bare.CreateRequest(dead.Ctx, tx, CreateRequestInput{Provider: "atomgit", FullName: "o/r",
		TermDays: json.Number("30"), RequestedBy: alice})
	pgWantErr(e, err, 422, domain.CodeValidation)
	if berr, ok := domain.AsError(err); !ok || berr.Message != "tenant_id 必填（或配置 OHPCD_CONTROL_DEFAULT_TENANT_ID）" {
		t.Errorf("没配缺省租户时的文案 = %q", err.Error())
	}
	// 接入层取密钥：编号不是 UUID 时不当成错误，就是没有这把密钥
	if got := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.WebhookKeyForIngress(dead.Ctx, tx, "not-a-uuid")
	}); got != nil {
		t.Errorf("编号不是 UUID 时应返回 nil，得到 %s", py.Repr(got))
	}
	// 事务没被碰坏：还能照常提交；库里什么都没留下
	manual.Commit()
	if n := e.pgCount("repo_access_requests"); n != 0 {
		t.Errorf("repo_access_requests 有 %d 行，应为 0", n)
	}
	if n := e.pgCount("audit_events"); n != 0 {
		t.Errorf("audit_events 有 %d 行，应为 0", n)
	}
}

// ─────────────────────────────────────────────────────────────
// S2 状态机、可见范围、审计轨迹
// ─────────────────────────────────────────────────────────────

// TestService_RequestIsDeduplicatedAndVisible：RA2 在服务层的部分。
func TestService_RequestIsDeduplicatedAndVisible(t *testing.T) {
	e := newPGEnv(t)
	alice, bob := "alice", "bob"
	body := func(who string) CreateRequestInput {
		return CreateRequestInput{Provider: "AtomGit", FullName: "OHPCD/Alpha", Purpose: " nightly builds ",
			TermDays: json.Number("90"), RequestedBy: who}
	}
	// 归一成小写、去掉首尾空白、落在缺省租户
	first := e.pgRequest(body(alice))
	pgWantFields(e, "接入申请", first, map[string]any{
		"provider": "atomgit", "full_name": "ohpcd/alpha", "purpose": "nightly builds",
		"term_days": json.Number("90"), "requested_by": alice, "tenant_id": e.tenant, "status": "pending",
		"repo_id": nil, "decided_by": nil, "decided_at": nil, "note": nil,
	})
	if len(first.Keys) != 13 {
		t.Fatalf("接入申请有 %d 个键：%v", len(first.Keys), first.Keys)
	}
	// 重复提交（自己或别人）→ 还是那一条待审，不新建
	for _, who := range []string{alice, bob} {
		again := e.pgSubmit(body(who))
		if again.created || pgText(pgVal(e, again.req, "request_id")) != pgText(pgVal(e, first, "request_id")) {
			t.Fatalf("%s 重复提交应回到同一条申请：created=%v", who, again.created)
		}
	}
	if n := e.pgCount("repo_access_requests"); n != 1 {
		t.Fatalf("repo_access_requests 有 %d 行，应为 1", n)
	}
	pgWantRows(e, "repository.access_requested 的审计行",
		e.pgAudit("repository.access_requested", "full_name", "term_days", "purpose"),
		[][]any{{alice, "ohpcd/alpha", "90", "nightly builds"}})
	// 列表与详情的可见范围：本人、管理员看得到；别人看不到
	requestID := pgText(pgVal(e, first, "request_id"))
	for _, c := range []struct {
		who   *string
		total int64
	}{{viewer(alice), 1}, {nil, 1}, {viewer(bob), 0}} {
		page := e.pgListRequests(ListRequestsInput{Viewer: c.who, Status: "pending"})
		if page.total != c.total || int64(len(page.items)) != c.total {
			t.Fatalf("申请列表 total=%d、%d 项，应为 %d", page.total, len(page.items), c.total)
		}
	}
	detail := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.GetRequest(ctx, tx, requestID, nil)
	})
	pgWantFields(e, "申请详情", detail, map[string]any{"status": "pending", "requested_by": alice, "repo_id": nil})
	if _, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.GetRequest(ctx, tx, requestID, viewer(bob))
	}); err == nil {
		t.Fatal("别人看申请详情应报 404")
	} else {
		pgWantErr(e, err, 404, domain.CodeNotFound)
	}
	if _, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.CancelRequest(ctx, tx, requestID, bob)
	}); err == nil {
		t.Fatal("别人撤回应报 404")
	} else {
		pgWantErr(e, err, 404, domain.CodeNotFound)
	}
	// 撤回：只能撤待审的；撤回后可以重新申请
	gone := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.CancelRequest(ctx, tx, requestID, alice)
	})
	pgWantFields(e, "撤回后的申请", gone, map[string]any{"status": "cancelled", "decided_by": nil})
	if pgText(pgVal(e, gone, "decided_at")) == "" {
		t.Fatal("撤回后 decided_at 应有值")
	}
	if _, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.CancelRequest(ctx, tx, requestID, alice)
	}); err == nil {
		t.Fatal("已撤回的申请再撤回应报 409")
	} else {
		pgWantErr(e, err, 409, "request_not_pending")
	}
	pgWantRows(e, "repository.access_cancelled 的审计行", e.pgAudit("repository.access_cancelled"), [][]any{{alice}})
	fresh := e.pgRequestAs(alice, "ohpcd/alpha")
	if pgText(pgVal(e, fresh, "request_id")) == requestID {
		t.Fatal("撤回后重新申请应是一条新的申请")
	}
	// 还没批准：申请人的仓库列表是空的
	if page := e.pgListRepos(ListReposInput{Viewer: viewer(alice)}); page.total != 0 {
		t.Fatalf("未批准时申请人的仓库列表 total = %d，应为 0", page.total)
	}
}

// TestService_DecideRejectThenApprove：RA3 / RA4 在服务层的部分。
func TestService_DecideRejectThenApprove(t *testing.T) {
	e := newPGEnv(t)
	alice, bob := "alice", "bob"
	req := e.pgRequest(CreateRequestInput{Provider: "atomgit", FullName: "ohpcd/beta",
		Purpose: "发布 nightly", TermDays: json.Number("30"), RequestedBy: alice})
	requestID := pgText(pgVal(e, req, "request_id"))
	// 驳回：记下意见，不建仓库；已处理的不能再审批
	rejected := e.pgDecide(requestID, false, "不是我们的仓库")
	pgWantFields(e, "驳回后的申请", rejected, map[string]any{
		"status": "rejected", "note": "不是我们的仓库", "decided_by": "admin", "repo_id": nil,
	})
	if pgText(pgVal(e, rejected, "decided_at")) == "" {
		t.Fatal("驳回后 decided_at 应有值")
	}
	if n := e.pgCount("repositories"); n != 0 {
		t.Fatalf("驳回不应建仓库，repositories 有 %d 行", n)
	}
	if _, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.DecideRequest(ctx, tx, requestID, DecideRequestInput{Approve: true, Actor: "admin"})
	}); err == nil {
		t.Fatal("已处理的申请再审批应报 409")
	} else {
		pgWantErr(e, err, 409, "request_not_pending")
	}
	if _, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.DecideRequest(ctx, tx, pgtest.NewID(t), DecideRequestInput{Approve: true, Actor: "admin"})
	}); err == nil {
		t.Fatal("审批不存在的申请应报 404")
	} else {
		pgWantErr(e, err, 404, domain.CodeNotFound)
	}
	// 重新申请 → 批准：仓库打开接入
	req = e.pgRequest(CreateRequestInput{Provider: "atomgit", FullName: "ohpcd/beta",
		Purpose: "发布 nightly", TermDays: json.Number("30"), RequestedBy: alice})
	approved := e.pgDecide(pgText(pgVal(e, req, "request_id")), true, nil)
	pgWantFields(e, "批准后的申请", approved, map[string]any{"status": "approved", "decided_by": "admin"})
	rid := pgText(pgVal(e, approved, "repo_id"))
	repo := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.GetRepo(ctx, tx, rid, viewer(alice))
	})
	pgWantFields(e, "仓库接入", repo, map[string]any{
		"state": "active", "requested_by": alice, "purpose": "发布 nightly", "provider": "atomgit",
		"full_name": "ohpcd/beta", "tenant_id": e.tenant, "min_isolation_level": "strong",
		"active_keys": int64(0), "updated_by": "admin",
	})
	if len(repo.Keys) != 13 {
		t.Fatalf("仓库接入有 %d 个键：%v", len(repo.Keys), repo.Keys)
	}
	pgWantRows(e, "repository.access_granted 的审计行",
		e.pgAudit("repository.access_granted", "repo_id", "requested_by", "term_days"),
		[][]any{{"admin", rid, alice, "30"}})
	pgWantRows(e, "repository.access_rejected 的审计行",
		e.pgAudit("repository.access_rejected", "note"), [][]any{{"admin", "不是我们的仓库"}})
	// 改设置：审计里带上改之前的值。降到 strong 以下要先有一台能接降级任务的工位（放权第二批）：
	// 这里由申请人自己登记一台 strong 的
	e.pgDelegatedWorker(rid, alice, "strong")
	changed := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.UpdateSettings(ctx, tx, rid, UpdateSettingsInput{MinIsolationLevel: "workspace", Actor: "admin"})
	})
	pgWantFields(e, "改过设置的仓库接入", changed, map[string]any{"min_isolation_level": "workspace", "updated_by": "admin"})
	pgWantRows(e, "repository.settings_updated 的审计行",
		e.pgAudit("repository.settings_updated", "repo_id", "min_isolation_level", "previous"),
		[][]any{{"admin", rid, "workspace", "strong"}})
	// 已接入的仓库不能再申请：本人、别人各一种 409
	for _, c := range []struct{ who, code string }{{alice, "repository_already_connected"}, {bob, "repository_owned_by_other"}} {
		if err := e.pgSubmitErr(CreateRequestInput{Provider: "atomgit", FullName: "ohpcd/beta",
			TermDays: json.Number("30"), RequestedBy: c.who}); err == nil {
			t.Fatalf("%s 对已接入的仓库申请应报 409 %s，却成功了", c.who, c.code)
		} else {
			pgWantErr(e, err, 409, c.code)
		}
	}
	// 可见范围：申请人、管理员看得到；别的普通用户按不存在回答
	for _, c := range []struct {
		who   *string
		total int64
	}{{viewer(alice), 1}, {nil, 1}, {viewer(bob), 0}} {
		page := e.pgListRepos(ListReposInput{Viewer: c.who})
		if page.total != c.total || int64(len(page.items)) != c.total {
			t.Fatalf("仓库列表 total=%d、%d 项，应为 %d", page.total, len(page.items), c.total)
		}
	}
	if _, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.GetRepo(ctx, tx, rid, viewer(bob))
	}); err == nil {
		t.Fatal("别人看仓库接入应报 404")
	} else {
		pgWantErr(e, err, 404, domain.CodeNotFound)
	}
	// 系统登记、没人申请的仓库：普通人看不到，管理员看得到（按名字升序）；搜索不分大小写、下划线不当通配
	e.pgRegister("ohpcd/set_thing")
	if got := e.pgNames(ListReposInput{Viewer: viewer(alice)}); !reflect.DeepEqual(got, []any{"ohpcd/beta"}) {
		t.Fatalf("普通用户的仓库列表 = %v", got)
	}
	if got := e.pgNames(ListReposInput{}); !reflect.DeepEqual(got, []any{"ohpcd/beta", "ohpcd/set_thing"}) {
		t.Fatalf("全量仓库列表 = %v", got)
	}
	if got := e.pgNames(ListReposInput{Q: "OHPCD/SET_"}); !reflect.DeepEqual(got, []any{"ohpcd/set_thing"}) {
		t.Fatalf("前缀搜索 = %v", got)
	}
}

// TestService_SystemRepositoryIsAdoptedOnApproval：RA4——批准时沿用系统登记过的那一行，不另建。
func TestService_SystemRepositoryIsAdoptedOnApproval(t *testing.T) {
	e := newPGEnv(t)
	alice := "alice"
	reg := e.pgRegister("ohpcd/gamma")
	// 登记过的仓库还没有申请人：批准前库里只有这一行
	if n := e.pgCount("repositories"); n != 1 {
		t.Fatalf("repositories 有 %d 行，应为 1", n)
	}
	req := e.pgRequest(CreateRequestInput{Provider: "atomgit", FullName: "ohpcd/gamma",
		TermDays: json.Number("365"), RequestedBy: alice})
	approved := e.pgDecide(pgText(pgVal(e, req, "request_id")), true, nil)
	if pgText(pgVal(e, approved, "repo_id")) != reg.RepoID {
		t.Fatalf("应沿用已登记的那一行（%s），得到 %s", reg.RepoID, pgText(pgVal(e, approved, "repo_id")))
	}
	if n := e.pgCount("repositories"); n != 1 {
		t.Fatalf("批准后 repositories 有 %d 行，应为 1", n)
	}
	repo := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.GetRepo(ctx, tx, reg.RepoID, viewer(alice))
	})
	pgWantFields(e, "批准后的仓库接入", repo, map[string]any{"requested_by": alice, "state": "active", "updated_by": "admin"})
	// 租期 365 天：到期时间在批准时刻的 365 天后
	days := pgParse(e, pgText(pgVal(e, repo, "expires_at"))).Sub(pgParse(e, pgText(pgVal(e, repo, "updated_at")))).Hours() / 24
	if !(364.99 < days && days < 365.01) {
		t.Fatalf("租期 = %.5f 天，应约为 365 天", days)
	}
}

// TestService_KeysAndLifecycle：RA5 / RA6 在服务层的部分。
func TestService_KeysAndLifecycle(t *testing.T) {
	e := newPGEnv(t)
	alice, bob := "alice", "bob"
	rid := e.pgConnect(alice, "ohpcd/keys")

	// 生成：明文只出现一次，库里只有密文
	made := e.pgKey(rid, "生产", viewer(alice))
	if len(made.Keys) != 9 {
		t.Fatalf("生成应答有 %d 个键：%v", len(made.Keys), made.Keys)
	}
	secret := pgText(pgVal(e, made, "secret"))
	keyID := pgText(pgVal(e, made, "key_id"))
	if !pgHex32.MatchString(secret) {
		t.Fatalf("密钥明文应是 32 个小写十六进制字符")
	}
	pgWantFields(e, "生成应答", made, map[string]any{
		"label": "生产", "created_by": alice, "revoked_at": nil, "revoked_by": nil,
		"url": pgBaseURL + "/webhook/atomgit/" + keyID, "fingerprint": fingerprint(secret),
	})
	pgWantRows(e, "库里的密钥行",
		e.pgRows("SELECT length(ciphertext)::int8, length(iv)::int8, master_key_id IS NOT NULL, revoked_at IS NULL "+
			"FROM repository_webhook_keys WHERE key_id = CAST($1 AS uuid)", keyID),
		[][]any{{int64(48), int64(credential.IVBytes), true, true}})
	// 列表只有元数据；审计里只有编号与指纹
	keys := pgDo(e, func(ctx context.Context, tx pgx.Tx) ([]*py.OD, error) {
		return e.svc.ListWebhookKeys(ctx, tx, rid, viewer(alice))
	})
	if len(keys) != 1 {
		t.Fatalf("密钥列表有 %d 项", len(keys))
	}
	pgHasNot(e, "密钥列表", keys[0], "secret")
	pgWantFields(e, "密钥列表", keys[0], map[string]any{"key_id": keyID, "label": "生产"})
	pgWantRows(e, "repository.webhook_key_created 的审计行",
		e.pgAudit("repository.webhook_key_created", "repo_id", "webhook_key_id", "label"),
		[][]any{{alice, rid, keyID, "生产"}})
	// 接入层按编号取到的就是生成时的那把密钥
	fetched := e.pgIngress(keyID)
	pgWantFields(e, "接入层取回的密钥", fetched, map[string]any{
		"key_id": keyID, "repo_id": rid, "tenant_id": e.tenant, "provider": "atomgit",
		"full_name": "ohpcd/keys", "state": "active", "secret": secret,
	})
	if len(fetched.Keys) != 7 {
		t.Fatalf("接入层取回的密钥有 %d 个键：%v", len(fetched.Keys), fetched.Keys)
	}
	// 第二把可以并存（缺省名），第三把到上限
	second := e.pgKey(rid, "", viewer(alice))
	if pgText(pgVal(e, second, "label")) != "默认" || pgText(pgVal(e, second, "secret")) == secret {
		t.Fatalf("第二把密钥 = %s", py.Repr(second))
	}
	if _, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.CreateWebhookKey(ctx, tx, rid, nil, viewer(alice), alice)
	}); err == nil {
		t.Fatal("第三把密钥应报 409 webhook_key_limit")
	} else {
		pgWantErr(e, err, 409, "webhook_key_limit")
	}
	// 别人看不到这个仓库，也就看不到、生成不了它的密钥
	if _, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) ([]*py.OD, error) {
		return e.svc.ListWebhookKeys(ctx, tx, rid, viewer(bob))
	}); err == nil {
		t.Fatal("别人列密钥应报 404")
	} else {
		pgWantErr(e, err, 404, domain.CodeNotFound)
	}
	if _, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.CreateWebhookKey(ctx, tx, rid, nil, viewer(bob), bob)
	}); err == nil {
		t.Fatal("别人生成密钥应报 404")
	} else {
		pgWantErr(e, err, 404, domain.CodeNotFound)
	}
	// 吊销：密文销毁、接入层立刻取不到；重复吊销幂等、不重复记审计
	revoked := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.RevokeWebhookKey(ctx, tx, rid, keyID, viewer(alice), alice)
	})
	pgWantFields(e, "吊销应答", revoked, map[string]any{"key_id": keyID, "revoked_by": alice, "label": "生产"})
	if len(revoked.Keys) != 8 || pgText(pgVal(e, revoked, "revoked_at")) == "" {
		t.Fatalf("吊销应答 = %s", py.Repr(revoked))
	}
	pgWantRows(e, "吊销后的密钥行",
		e.pgRows("SELECT ciphertext IS NULL, iv IS NULL, master_key_id IS NULL, revoked_by "+
			"FROM repository_webhook_keys WHERE key_id = CAST($1 AS uuid)", keyID),
		[][]any{{true, true, true, alice}})
	if got := e.pgIngress(keyID); got != nil {
		t.Fatalf("吊销后接入层应取不到密钥，得到 %s", py.Repr(got))
	}
	again := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.RevokeWebhookKey(ctx, tx, rid, keyID, viewer(alice), alice)
	})
	if !pgEq(pgVal(e, again, "revoked_at"), pgVal(e, revoked, "revoked_at")) {
		t.Fatal("重复吊销应返回同一把密钥的元数据")
	}
	if rows := e.pgAudit("repository.webhook_key_revoked"); len(rows) != 1 {
		t.Fatalf("repository.webhook_key_revoked 应恰有 1 行，得到 %d 行", len(rows))
	}
	if _, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.RevokeWebhookKey(ctx, tx, rid, pgtest.NewID(t), viewer(alice), alice)
	}); err == nil {
		t.Fatal("吊销不存在的密钥应报 404")
	} else {
		pgWantErr(e, err, 404, domain.CodeNotFound)
	}
	// 腾出名额后可以再生成；管理员也能给别人的仓库生成
	third := e.pgKey(rid, "管理员加的", nil)
	pgWantFields(e, "管理员生成的密钥", third, map[string]any{"created_by": "admin", "label": "管理员加的"})
	thirdID := pgText(pgVal(e, third, "key_id"))

	// 停用：接入层取不到密钥、不能生成、不能续期
	down := e.pgSuspend(rid, true)
	pgWantFields(e, "停用后的仓库接入", down, map[string]any{"state": "suspended", "updated_by": "admin"})
	paused := e.pgIngress(thirdID)
	pgWantFields(e, "停用期间接入层取到的", paused, map[string]any{"state": "suspended", "repo_id": rid})
	pgHasNot(e, "停用期间接入层取到的", paused, "secret")
	if len(paused.Keys) != 6 {
		t.Fatalf("停用期间接入层取到的 = %s", py.Repr(paused))
	}
	if _, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.CreateWebhookKey(ctx, tx, rid, nil, nil, "admin")
	}); err == nil {
		t.Fatal("停用期间生成密钥应报 409 repository_not_active")
	} else {
		pgWantErr(e, err, 409, "repository_not_active")
	}
	if _, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.Renew(ctx, tx, rid, RenewInput{TermDays: json.Number("30"), Viewer: viewer(alice), Actor: alice})
	}); err == nil {
		t.Fatal("停用期间续期应报 409 repository_suspended")
	} else {
		pgWantErr(e, err, 409, "repository_suspended")
	}
	// 恢复：密钥还在，继续可用；状态没变时不记审计
	up := e.pgSuspend(rid, false)
	pgWantFields(e, "恢复后的仓库接入", up, map[string]any{"state": "active"})
	e.pgSuspend(rid, false)
	pgWantRows(e, "repository.resumed 的审计行", e.pgAudit("repository.resumed"), [][]any{{"admin"}})
	pgWantFields(e, "恢复后接入层取回的密钥", e.pgIngress(thirdID),
		map[string]any{"state": "active", "secret": pgText(pgVal(e, third, "secret"))})
	// 续期：没到期时从原到期时间起算，申请人自己就能续
	renewed := e.pgRenew(rid, "30", viewer(alice))
	gap := pgParse(e, pgText(pgVal(e, renewed, "expires_at"))).Sub(pgParse(e, pgText(pgVal(e, up, "expires_at"))))
	if gap != 30*24*time.Hour {
		t.Fatalf("续期后的到期时间距原到期时间 %s，应为 30 天", gap)
	}
	pgWantFields(e, "续期后的仓库接入", renewed, map[string]any{"updated_by": alice, "state": "active"})
	pgWantRows(e, "repository.renewed 的审计行",
		e.pgAudit("repository.renewed", "repo_id", "term_days", "previous_expires_at"),
		[][]any{{alice, rid, "30", pgText(pgVal(e, up, "expires_at"))}})
	// 别人续期按不存在回答
	if _, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.Renew(ctx, tx, rid, RenewInput{TermDays: json.Number("30"), Viewer: viewer(bob), Actor: bob})
	}); err == nil {
		t.Fatal("别人续期应报 404")
	} else {
		pgWantErr(e, err, 404, domain.CodeNotFound)
	}
	// 到期：把到期时间改到过去 → 读出来是 expired，接入层取不到密钥；列表按状态过滤
	e.db.ExecSQL("UPDATE repositories SET expires_at = now() - interval '1 hour' WHERE repo_id = CAST($1 AS uuid)", rid)
	expired := pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.GetRepo(ctx, tx, rid, nil)
	})
	pgWantFields(e, "到期后的仓库接入", expired, map[string]any{"state": "expired"})
	expiredKey := e.pgIngress(thirdID)
	pgWantFields(e, "到期后接入层取到的", expiredKey, map[string]any{"state": "expired"})
	pgHasNot(e, "到期后接入层取到的", expiredKey, "secret")
	for state, total := range map[string]int64{"expired": 1, "active": 0, "suspended": 0} {
		if page := e.pgListRepos(ListReposInput{State: state}); page.total != total {
			t.Fatalf("state=%s 的仓库列表 total = %d，应为 %d", state, page.total, total)
		}
	}
	// 到期后生成密钥同样被拒；到期后续期：从现在起算，原密钥恢复可用
	if _, err := pgCall(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.CreateWebhookKey(ctx, tx, rid, nil, nil, "admin")
	}); err == nil {
		t.Fatal("到期后生成密钥应报 409 repository_not_active")
	} else {
		pgWantErr(e, err, 409, "repository_not_active")
	}
	before := time.Now().UTC()
	revived := e.pgRenew(rid, "90", nil)
	days := pgParse(e, pgText(pgVal(e, revived, "expires_at"))).Sub(before).Hours() / 24
	if !(89.99 < days && days < 90.01) {
		t.Fatalf("到期后续期 = %.5f 天，应约为 90 天", days)
	}
	pgWantFields(e, "到期后续期后的仓库接入", revived, map[string]any{"state": "active", "updated_by": "admin"})
	pgWantFields(e, "续期后接入层取回的密钥", e.pgIngress(thirdID),
		map[string]any{"secret": pgText(pgVal(e, third, "secret"))})
	// 审计轨迹：这条仓库上发生过的接入事件，按先后
	pgWantRows(e, "这条仓库的接入审计轨迹",
		e.pgRows("SELECT event_type, actor FROM audit_events WHERE event_type LIKE 'repository.%' "+
			"AND payload->>'repo_id' = $1 ORDER BY created_at, seq", rid),
		[][]any{
			{"repository.registered", "admin"},
			{"repository.access_granted", "admin"},
			{"repository.webhook_key_created", "alice"},
			{"repository.webhook_key_created", "alice"},
			{"repository.webhook_key_revoked", "alice"},
			{"repository.webhook_key_created", "admin"},
			{"repository.suspended", "admin"},
			{"repository.resumed", "admin"},
			{"repository.renewed", "alice"},
			{"repository.renewed", "admin"},
		})
}

// ─────────────────────────────────────────────────────────────
// S3 给 run 用的最低隔离级别
// ─────────────────────────────────────────────────────────────

// TestService_MinIsolationLevel：runs.service 建任务时读的那个值——没登记的仓库按缺省 strong，
// 改过设置后读到新值；Service 的零值（只带 tx）也能调。
func TestService_MinIsolationLevel(t *testing.T) {
	e := newPGEnv(t)
	levelOf := func(rid string) string {
		return pgDo(e, func(ctx context.Context, tx pgx.Tx) (string, error) {
			return (&Service{}).MinIsolationLevel(ctx, tx, rid)
		})
	}
	if got := levelOf(pgtest.NewID(t)); got != "strong" {
		t.Fatalf("没登记的仓库 MinIsolationLevel = %q，应为 strong", got)
	}
	rid := e.pgConnect("alice", "ohpcd/level")
	if got := levelOf(rid); got != "strong" {
		t.Fatalf("刚接入的仓库 MinIsolationLevel = %q，应为 strong", got)
	}
	// 降到 degraded 也要先有一台能接降级任务的工位（放权第二批）
	e.pgDelegatedWorker(rid, "alice", "strong")
	pgDo(e, func(ctx context.Context, tx pgx.Tx) (*py.OD, error) {
		return e.svc.UpdateSettings(ctx, tx, rid, UpdateSettingsInput{MinIsolationLevel: "degraded", Actor: "admin"})
	})
	if got := levelOf(rid); got != "degraded" {
		t.Fatalf("改过设置后 MinIsolationLevel = %q，应为 degraded", got)
	}
}
