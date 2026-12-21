package credential

import (
	"context"
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// 不连库的那部分行为：配置缺失在任何 SQL 之前报 500（事务传 nil——真碰了库会直接崩）、
// 应用时钟、随机串的形状。入参校验逐行的对照在 service_golden_test.go。

// 单元测试夹具（与原实现的库测试相同），不是真实凭证。
const (
	pgJWTSecret = "integration-test-jwt-signing-secret-" + "jjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjj"
	pgEncKey    = "integration-test-credential-encryption-key-" + "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
)

// callNoDB：调一个声明「配置缺失时不碰库」的函数。事务传 nil：它真去执行语句就会崩，
// 这里把崩变成一条点名的失败。
func callNoDB(t *testing.T, name string, fn func() error) (err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("%s：配置缺失时还是碰了数据库（nil 事务上崩了）：%v", name, r)
		}
	}()
	return fn()
}

// 配置缺失是服务端的问题：500 credential_not_configured，不报成 401 让对方去换凭证；
// 而且必须在校验入参之后、第一条 SQL 之前就报——不能先去查库、再因为没法签名而失败。
func TestNotConfiguredFailsBeforeAnySQL(t *testing.T) {
	ctx := context.Background()
	tenant := "11111111-1111-4111-8111-111111111111"
	worker := "22222222-2222-4222-8222-222222222222"
	task := "33333333-3333-4333-8333-333333333333"
	cases := []struct {
		name string
		call func() error
		env  string // 文案必须点名的环境变量
	}{
		{"PutSecret 缺加密主密钥", func() error {
			_, err := (&Service{JWTSecret: pgJWTSecret}).PutSecret(ctx, nil, tenant, "npm_token", "ghp_plaintext", nil, nil)
			return err
		}, "OHPCD_CONTROL_CREDENTIAL_ENCRYPTION_KEY"},
		{"IssueWorkerToken 缺签名密钥", func() error {
			_, err := (&Service{}).IssueWorkerToken(ctx, nil, worker, tenant, time.Hour, nil)
			return err
		}, "OHPCD_CONTROL_JWT_SECRET"},
		{"AuthenticateWorker 缺签名密钥", func() error {
			_, err := (&Service{}).AuthenticateWorker(ctx, nil, "a.b")
			return err
		}, "OHPCD_CONTROL_JWT_SECRET"},
		{"IssueForClaim 缺签名密钥", func() error {
			_, err := (&Service{}).IssueForClaim(ctx, nil, task, worker, tenant, nil, time.Hour)
			return err
		}, "OHPCD_CONTROL_JWT_SECRET"},
		{"IssueForClaim 指定 scope 时同样缺签名密钥", func() error {
			_, err := (&Service{}).IssueForClaim(ctx, nil, task, worker, tenant, []string{"npm_token"}, time.Hour)
			return err
		}, "OHPCD_CONTROL_JWT_SECRET"},
		{"AuthenticateScoped 缺签名密钥", func() error {
			_, err := (&Service{}).AuthenticateScoped(ctx, nil, "a.b")
			return err
		}, "OHPCD_CONTROL_JWT_SECRET"},
	}
	for _, c := range cases {
		got, ok := domain.AsError(callNoDB(t, c.name, c.call))
		if !ok {
			t.Fatalf("%s：给出的不是领域错误", c.name)
		}
		if got.Status != 500 || got.Code != CodeCredentialNotConfigured {
			t.Errorf("%s：Go 是 %d %s，应为 500 %s", c.name, got.Status, got.Code, CodeCredentialNotConfigured)
		}
		if !strings.Contains(got.Message, c.env) {
			t.Errorf("%s：文案 %q 没有点名 %s", c.name, got.Message, c.env)
		}
	}
}

// 对照组：配置齐全、令牌也验得过时，每个函数都会走到 SQL——nil 事务上崩。
// 有这一组，上一组「没崩」才说明得了问题。
func TestConfiguredServiceReachesSQL(t *testing.T) {
	ctx := context.Background()
	s := &Service{JWTSecret: pgJWTSecret, MasterKey: pgEncKey}
	tenant := "11111111-1111-4111-8111-111111111111"
	worker := "22222222-2222-4222-8222-222222222222"
	task := "33333333-3333-4333-8333-333333333333"
	grant := "44444444-4444-4444-8444-444444444444"
	now := time.Now().Add(-time.Minute).Unix()
	workerToken := sign(t, WorkerClaims(worker, tenant, "abc123", now, now+3600), pgJWTSecret, WorkerTyp)
	scopedToken := sign(t, ScopedClaims(worker, tenant, task, grant, "npm_token", "def456", now, now+3600),
		pgJWTSecret, ScopedTyp)
	calls := map[string]func(){
		"PutSecret":        func() { _, _ = s.PutSecret(ctx, nil, tenant, "npm_token", "ghp_plaintext", nil, nil) },
		"CreateJoinTicket": func() { _, _ = s.CreateJoinTicket(ctx, nil, tenant, 1, time.Hour, nil, nil, nil) },
		"IssueWorkerToken": func() { _, _ = s.IssueWorkerToken(ctx, nil, worker, tenant, time.Hour, nil) },
		"RenewWorkerToken": func() {
			_, _ = s.RenewWorkerToken(ctx, nil, WorkerIdentity{WorkerID: worker, TenantID: tenant, JTI: "abc123"})
		},
		"AuthenticateWorker": func() { _, _ = s.AuthenticateWorker(ctx, nil, workerToken) },
		"IssueForClaim":      func() { _, _ = s.IssueForClaim(ctx, nil, task, worker, tenant, nil, time.Hour) },
		"AuthenticateScoped": func() { _, _ = s.AuthenticateScoped(ctx, nil, scopedToken) },
		"ResolveSecret":      func() { _, _ = s.ResolveSecret(ctx, nil, ScopedIdentity{GrantID: grant}) },
		"RevokeForTask":      func() { _, _ = s.RevokeForTask(ctx, nil, task, "test") },
		"RevokeWorker":       func() { _, _ = s.RevokeWorker(ctx, nil, worker, "test") },
	}
	names := make([]string, 0, len(calls))
	for name := range calls {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		reached := false
		func() {
			defer func() {
				if recover() != nil {
					reached = true
				}
			}()
			calls[name]()
		}()
		if !reached {
			t.Errorf("%s：配置齐全时没有走到 SQL——nil 事务的哨兵失效了", name)
		}
	}
}

// 应用时钟：调用方拨的可以是任何时区的时间，now() 给出的是同一个时刻的整秒、UTC——exp 是整数秒，
// expires_at 与它对齐。
func TestServiceClock(t *testing.T) {
	fixed := time.Date(2026, 12, 4, 1, 2, 3, 987_654_321, time.FixedZone("+0800", 8*3600))
	s := &Service{Now: func() time.Time { return fixed }}
	got := s.now()
	if want := (time.Date(2026, 12, 3, 17, 2, 3, 0, time.UTC)); !got.Equal(want) || got.Location() != time.UTC {
		t.Errorf("now() = %v，应为 %v（UTC）", got, want)
	}
	if since := time.Since((&Service{}).clock()); since > time.Minute {
		t.Errorf("没拨时钟时 clock() 应当是当下，离现在 %v", since)
	}
}

func TestMaxLineage(t *testing.T) {
	if limit, capped := (&Service{}).maxLineage(); capped || limit != 0 {
		t.Errorf("缺省（0）应当不封顶，得到 %v / %v", limit, capped)
	}
	if limit, capped := (&Service{MaxLineageDays: 7}).maxLineage(); !capped || limit != 7*24*time.Hour {
		t.Errorf("7 天的上限应当是 168h，得到 %v / %v", limit, capped)
	}
}

var (
	urlSafeRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	hex32Re   = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// 票据密钥 = secrets.token_urlsafe(32)：43 个字符、无填充、解回来是 32 字节；jti = secrets.token_hex(16)。
func TestRandomTokensShape(t *testing.T) {
	first, err := tokenURLSafe(ticketSecretNBytes)
	if err != nil {
		t.Fatalf("取票据密钥：%v", err)
	}
	if len(first) != 43 || !urlSafeRe.MatchString(first) {
		t.Fatalf("票据密钥的形状不对：%q", first)
	}
	raw, err := base64.RawURLEncoding.DecodeString(first)
	if err != nil || len(raw) != ticketSecretNBytes {
		t.Fatalf("票据密钥解不回 32 字节：%d %v", len(raw), err)
	}
	second, err := tokenURLSafe(ticketSecretNBytes)
	if err != nil {
		t.Fatalf("取第二张票据密钥：%v", err)
	}
	if second == first {
		t.Error("两次 token_urlsafe(32) 给出了同一个值")
	}

	jti, err := tokenHex(jtiNBytes)
	if err != nil {
		t.Fatalf("取 jti：%v", err)
	}
	if !hex32Re.MatchString(jti) {
		t.Errorf("jti 的形状不对：%q", jti)
	}
	if other, err := tokenHex(jtiNBytes); err != nil || other == jti {
		t.Errorf("两次 token_hex(16) 应当不同：%q / %q（%v）", jti, other, err)
	}
}

func TestSortedCopyLeavesInput(t *testing.T) {
	in := []string{"b", "a", "c"}
	got := sortedCopy(in)
	if !slices.Equal(got, []string{"a", "b", "c"}) || !slices.Equal(in, []string{"b", "a", "c"}) {
		t.Errorf("sortedCopy = %v，入参被改成了 %v", got, in)
	}
	empty := sortedCopy(nil)
	if empty == nil || len(empty) != 0 {
		t.Errorf("空入参应返回空切片（非 nil），得到 %#v", empty)
	}

	items := []string{"b", "a", "c"}
	sortStrings(items)
	if !slices.Equal(items, []string{"a", "b", "c"}) {
		t.Errorf("sortStrings 没有原地排序：%v", items)
	}
}
