package repos

// 仓库接入不连库的部分：租期、短文本、级别与 UUID、用户名比较、密钥形状、地址拼接。
// 请求体模型与路由清单在 api 包
// （repo_access_test.go），走库的端到端也在 api 包（repo_access_pgtest_test.go）。

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// raKeyID：单元测试里的 KEY_ID。
const raKeyID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"

var (
	hex16 = regexp.MustCompile(`^[0-9a-f]{16}$`)
	hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// wantValidation：断言 err 是 422 的 Validation。
func wantValidation(t *testing.T, err error) {
	t.Helper()
	e, ok := domain.AsError(err)
	if !ok || e.Status != 422 || e.Code != domain.CodeValidation {
		t.Fatalf("想要 422 %s，得到 %v", domain.CodeValidation, err)
	}
}

// TestTermDays：布尔单独挡掉；
// 字符串、浮点、None 都不算整数（请求体过了 pydantic 才到这里，那些形态本来到不了，这里仍按函数自己的约定钉住）。
func TestTermDays(t *testing.T) {
	if n, err := termDays(30); err != nil || n != 30 {
		t.Fatalf("termDays(30) = %d, %v", n, err)
	}
	if n, err := termDays(int64(365)); err != nil || n != 365 {
		t.Fatalf("termDays(365) = %d, %v", n, err)
	}
	// pydvalid 校验过的整数是整数字面量的 json.Number
	if n, err := termDays(json.Number("90")); err != nil || n != 90 {
		t.Fatalf("termDays(json.Number(\"90\")) = %d, %v", n, err)
	}
	for _, bad := range []any{true, false, 0, 366, -1, "30", 30.0, 30.5, nil, json.Number("30.0")} {
		if n, err := termDays(bad); err == nil {
			t.Errorf("termDays(%#v) = %d，应当报 Validation", bad, n)
		} else {
			wantValidation(t, err)
		}
	}
}

// TestClean：去掉首尾空白，空白串按 None，限长，不许控制字符。
func TestClean(t *testing.T) {
	for _, value := range []any{nil, "  "} {
		out, err := clean(value, "purpose", 500)
		if err != nil || out != nil {
			t.Fatalf("clean(%#v) = %v, %v，应为 nil, nil", value, out, err)
		}
	}
	out, err := clean("  nightly builds  ", "purpose", 500)
	if err != nil || out == nil || *out != "nightly builds" {
		t.Fatalf("clean 去空白后 = %v, %v", out, err)
	}
	// 正好 500 个字符是允许的
	if out, err := clean(strings.Repeat("x", 500), "purpose", 500); err != nil || out == nil || *out != strings.Repeat("x", 500) {
		t.Fatalf("500 个字符应当通过：%v, %v", out, err)
	}
	for _, bad := range []any{strings.Repeat("x", 501), "a\nb", "a\tb", "a\x00b", 42} {
		_, err := clean(bad, "purpose", 500)
		if err == nil {
			t.Errorf("clean(%#v) 没报错", bad)
			continue
		}
		wantValidation(t, err)
		if !strings.HasPrefix(err.Error(), "purpose ") {
			t.Errorf("文案应以字段名开头，实际是 %q", err.Error())
		}
	}
	// 不是字符串的入参：文案说的是「必须是字符串」
	if _, err := clean(42, "note", MaxNoteChars); err == nil || err.Error() != "note 必须是字符串" {
		t.Errorf("clean(42) = %v", err)
	}
}

// TestLevelAndUUID：级别区分大小写、只认三级；UUID 认全大写，返回规范写法。
func TestLevelAndUUID(t *testing.T) {
	if len(ISOLATION_LEVELS) != 3 {
		t.Fatalf("ISOLATION_LEVELS 有 %d 级：%v", len(ISOLATION_LEVELS), ISOLATION_LEVELS)
	}
	for _, good := range ISOLATION_LEVELS {
		got, err := level(good)
		if err != nil || got != good {
			t.Fatalf("level(%q) = %q, %v", good, got, err)
		}
	}
	for _, bad := range []any{"Strong", "none", "", nil, 1} {
		_, err := level(bad)
		if err == nil {
			t.Errorf("level(%#v) 没报错", bad)
			continue
		}
		wantValidation(t, err)
		if err.Error() != "min_isolation_level 必须是 ['strong', 'workspace', 'degraded'] 之一" {
			t.Errorf("文案应列出全部级别，实际是 %q", err.Error())
		}
	}
	for _, text := range []string{raKeyID, strings.ToUpper(raKeyID)} {
		got, err := uuidArg(text, "repo_id")
		if err != nil || got.String() != raKeyID {
			t.Fatalf("uuidArg(%q) = %s, %v", text, got.String(), err)
		}
	}
	for _, bad := range []string{"not-a-uuid", ""} {
		_, err := uuidArg(bad, "repo_id")
		if err == nil {
			t.Errorf("uuidArg(%q) 没报错", bad)
			continue
		}
		wantValidation(t, err)
		if err.Error() != "repo_id 必须是 UUID" {
			t.Errorf("文案 = %q", err.Error())
		}
	}
	// 入参类型就是字符串，None 到不了这里。
}

// TestSameUser：用户名比较不分大小写（与管理员名单的比较相同）。
func TestSameUser(t *testing.T) {
	alice := "Alice"
	aliceLower := "alice"
	bob := "bob"
	if !sameUser(&alice, "alice") || !sameUser(&aliceLower, "ALICE") {
		t.Fatal("用户名比较应当不分大小写")
	}
	if sameUser(nil, "alice") || sameUser(&bob, "alice") {
		t.Fatal("没有申请人或申请人不同时应当是 false")
	}
}

// TestKeySecretAndFingerprint：明文是 32 个十六进制
// 字符（16 个随机字节，128 位熵），两次生成必不相同；指纹是明文 sha256 的前 16 个十六进制字符。
func TestKeySecretAndFingerprint(t *testing.T) {
	sum := sha256.Sum256([]byte("hook-secret"))
	if got := fingerprint("hook-secret"); got != hex.EncodeToString(sum[:])[:FingerprintChars] {
		t.Fatalf("指纹 = %q", got)
	}
	if !hex16.MatchString(fingerprint("hook-secret")) {
		t.Fatal("指纹应是 16 个十六进制字符")
	}
	a, err := newSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, err := newSecret()
	if err != nil {
		t.Fatal(err)
	}
	if !hex32.MatchString(a) || !hex32.MatchString(b) {
		t.Fatalf("密钥明文应是 32 个十六进制字符")
	}
	if a == b {
		t.Fatal("两次生成的密钥相同")
	}
	if raw, err := hex.DecodeString(a); err != nil || len(raw) != SecretBytes {
		t.Fatalf("密钥明文应解码成 %d 个字节：%d, %v", SecretBytes, len(raw), err)
	}
	if MaxActiveKeys != 2 || MaxTermDays != 365 || DefaultTermDays != 365 {
		t.Fatalf("常量：MaxActiveKeys=%d MaxTermDays=%d DefaultTermDays=%d", MaxActiveKeys, MaxTermDays, DefaultTermDays)
	}
}

// TestWebhookURL：没配置接入地址前缀时不拼猜的地址。
func TestWebhookURL(t *testing.T) {
	var s Service // 零值 = 没配置
	if got := s.WebhookURL("atomgit", raKeyID); got != nil {
		t.Fatalf("没配置前缀时应为 nil，得到 %q", *got)
	}
	// 只有空白也一样
	s.WebhookBaseURL = "  "
	if got := s.WebhookURL("atomgit", raKeyID); got != nil {
		t.Fatalf("前缀只有空白时应为 nil，得到 %q", *got)
	}
	s.WebhookBaseURL = " https://ci.example.test/hook/ "
	want := "https://ci.example.test/hook/webhook/atomgit/" + raKeyID
	if got := s.WebhookURL("atomgit", raKeyID); got == nil || *got != want {
		t.Fatalf("WebhookURL = %v，应为 %q", got, want)
	}
	// 结尾没有斜杠的写法拼出来一样
	s.WebhookBaseURL = "https://ci.example.test/hook"
	if got := s.WebhookURL("atomgit", raKeyID); got == nil || *got != want {
		t.Fatalf("WebhookURL = %v，应为 %q", got, want)
	}
}

// TestDicts：对外的字典键序与可空值的输出形状（JSON 形状；可空值是 null）。
func TestDicts(t *testing.T) {
	// 指纹与密钥明文无关的值不会出现在密钥字典里：字典的键集是固定的八个
	var s Service
	row := &keyRow{}
	d := s.keyDict(row, "atomgit")
	wantKeys := []string{"key_id", "label", "fingerprint", "url", "created_by", "created_at", "revoked_at", "revoked_by"}
	if len(d.Keys) != len(wantKeys) {
		t.Fatalf("密钥字典有 %d 个键：%v", len(d.Keys), d.Keys)
	}
	for i, k := range wantKeys {
		if d.Keys[i] != k {
			t.Fatalf("密钥字典第 %d 个键是 %q，应为 %q", i, d.Keys[i], k)
		}
	}
	repo := repoDict(&repoRow{})
	wantRepo := []string{"repo_id", "tenant_id", "provider", "full_name", "created_at", "state", "requested_by",
		"purpose", "expires_at", "min_isolation_level", "active_keys", "updated_at", "updated_by"}
	if len(repo.Keys) != len(wantRepo) {
		t.Fatalf("仓库字典有 %d 个键：%v", len(repo.Keys), repo.Keys)
	}
	for i, k := range wantRepo {
		if repo.Keys[i] != k {
			t.Fatalf("仓库字典第 %d 个键是 %q，应为 %q", i, repo.Keys[i], k)
		}
	}
	req := requestDict(&requestRow{})
	wantReq := []string{"request_id", "tenant_id", "provider", "full_name", "purpose", "term_days", "requested_by",
		"status", "note", "decided_by", "decided_at", "repo_id", "created_at"}
	if len(req.Keys) != len(wantReq) {
		t.Fatalf("申请字典有 %d 个键：%v", len(req.Keys), req.Keys)
	}
	for i, k := range wantReq {
		if req.Keys[i] != k {
			t.Fatalf("申请字典第 %d 个键是 %q，应为 %q", i, req.Keys[i], k)
		}
	}
	// 没批准的申请 repo_id 是 null
	if v, _ := req.Get("repo_id"); v != nil {
		t.Fatalf("没批准的申请 repo_id 应为 nil，得到 %#v", v)
	}
}
