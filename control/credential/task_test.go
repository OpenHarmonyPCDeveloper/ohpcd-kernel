package credential

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 按任务的短期凭据（Runner 协议 1.3）里不连库的部分：任务级令牌类型的签发与校验、三种令牌互不通用、载荷形状、
// 到期时间、什么时候换新、拒绝审计的去重。连库的部分在 task_pgtest_test.go。
//
// 这里签出来的令牌只是测试夹具：断言的都只是性质（验得过 / 验不过、键有哪些），不把令牌值写进任何输出。

// ─────────────────────────────────────────────────────────────
// 令牌
// ─────────────────────────────────────────────────────────────

// signTask：按固定的「现在」签一张任务级凭据（测试夹具）。
func signTask(t *testing.T, fence int64) string {
	t.Helper()
	token, err := Sign(TaskClaims(wid, tid, taskID, fence, "jti-task-0001", int64(fixedNow), int64(fixedNow)+3600),
		signSecret, TaskTyp)
	if err != nil {
		t.Fatalf("sign task token: %v", err)
	}
	return token
}

// TestTaskTokenSignAndVerify：新类型 task 用同一套签发与校验——签出来的能按 task 类型验过，载荷与签发时一致。
func TestTaskTokenSignAndVerify(t *testing.T) {
	token := signTask(t, 7)
	if !tokenRe.MatchString(token) {
		t.Fatalf("task token is not two base64url segments")
	}
	claims, err := VerifyAt(token, signSecret, TaskTyp, fixedNow)
	if err != nil {
		t.Fatalf("verify task token: %v", err)
	}
	for key, want := range map[string]any{
		"typ": TaskTyp, "wid": wid, "tid": tid, "task": taskID, "jti": "jti-task-0001",
	} {
		if got, _ := claims.Get(key); got != want {
			t.Errorf("claim %q = %v, want %v", key, got, want)
		}
	}
	// 数字解出来是 json.Number（保留原文）：栅栏代数、签发与到期时间按整数读
	for key, want := range map[string]string{"fence": "7", "iat": "1800000000", "exp": "1800003600"} {
		got, _ := claims.Get(key)
		if number, ok := got.(json.Number); !ok || number.String() != want {
			t.Errorf("claim %q = %#v, want the number %s", key, got, want)
		}
	}
}

// TestTaskClaimsShape：载荷的键与顺序——typ、wid、tid、task、fence、jti、iat、exp，没有别的。
func TestTaskClaimsShape(t *testing.T) {
	claims := TaskClaims(wid, tid, taskID, 9, "jti-shape", 10, 20)
	if got, want := strings.Join(claims.Keys, ","), "typ,wid,tid,task,fence,jti,iat,exp"; got != want {
		t.Fatalf("claim keys = %s, want %s", got, want)
	}
	if fence, _ := claims.Get("fence"); fence != any(int64(9)) {
		t.Errorf("fence = %#v, want int64(9)", fence)
	}
}

// TestTaskTokenExpired：到了 exp 的任务级凭据是「已过期」的 401（auth_token_expired），不是「无效」。
func TestTaskTokenExpired(t *testing.T) {
	token := signTask(t, 1)
	_, err := VerifyAt(token, signSecret, TaskTyp, fixedNow+3600) // now == exp：RFC 7519，已过期
	if err == nil || err.Status != 401 || err.Code != CodeExpired {
		t.Fatalf("expired task token: got %#v, want 401 %s", err, CodeExpired)
	}
}

// TestTaskTokenRejectsBadShape：载荷类型不符、缺 exp、缺 jti 时签不出来（编程错误），不会签出自己验不过的凭据。
func TestTaskTokenRejectsBadShape(t *testing.T) {
	cases := map[string]*py.OD{
		"other typ": WorkerClaims(wid, tid, "jti-x", 1, 2),
		"no exp":    py.NewOD("typ", TaskTyp, "wid", wid, "jti", "j", "iat", 1),
		"no jti":    py.NewOD("typ", TaskTyp, "wid", wid, "jti", "", "iat", 1, "exp", 2),
		"blank jti": py.NewOD("typ", TaskTyp, "wid", wid, "jti", "  ", "iat", 1, "exp", 2),
	}
	for name, claims := range cases {
		if _, err := Sign(claims, signSecret, TaskTyp); err == nil {
			t.Errorf("%s: Sign succeeded, want an error", name)
		}
	}
	if _, err := Sign(TaskClaims(wid, tid, taskID, 1, "j", 1, 2), "", TaskTyp); err == nil {
		t.Errorf("empty secret: Sign succeeded, want an error")
	}
}

// TestThreeTokenTypesCannotImpersonateEachOther：三种令牌（工位 / 临时 / 任务级）两两之间不能互相通用——
// 签名输入里带类型，换一种类型去验，签名这一关就过不了。任务级凭据里即使把任务、工位、租户都写成与某张临时令牌
// 一样，也还是两种令牌。
func TestThreeTokenTypesCannotImpersonateEachOther(t *testing.T) {
	worker, err := Sign(WorkerClaims(wid, tid, "jti-w", int64(fixedNow), int64(fixedNow)+600), signSecret, WorkerTyp)
	if err != nil {
		t.Fatalf("sign worker token: %v", err)
	}
	scoped, err := Sign(ScopedClaims(wid, tid, taskID, gid, "label", "jti-s", int64(fixedNow), int64(fixedNow)+600),
		signSecret, ScopedTyp)
	if err != nil {
		t.Fatalf("sign scoped token: %v", err)
	}
	task := signTask(t, 3)

	for typ, token := range map[string]string{WorkerTyp: worker, ScopedTyp: scoped, TaskTyp: task} {
		for _, as := range []string{WorkerTyp, ScopedTyp, TaskTyp} {
			_, err := VerifyAt(token, signSecret, as, fixedNow)
			if as == typ {
				if err != nil {
					t.Errorf("%s token verified as %s: %v", typ, as, err)
				}
				continue
			}
			if err == nil {
				t.Errorf("%s token verified as %s: want a rejection", typ, as)
			} else if err.Code != CodeInvalid {
				t.Errorf("%s token verified as %s: code %q, want %q", typ, as, err.Code, CodeInvalid)
			}
		}
		// 换一把密钥也不行
		if _, err := VerifyAt(token, otherSecret, typ, fixedNow); err == nil {
			t.Errorf("%s token verified with another secret: want a rejection", typ)
		}
	}
}

// TestDeclaredType：只看令牌自称的类型——三种令牌各自报出自己的类型；解不开的写法报空串。
// 自称的类型没有完整性可言（改载荷不用密钥），所以它只能用来决定交给哪一种校验，不能当作身份：
// 把一张工位令牌的载荷改成自称 task、原封不动留着旧签名，自称变了，按 task 验仍然过不了。
func TestDeclaredType(t *testing.T) {
	worker, err := Sign(WorkerClaims(wid, tid, "jti-w", int64(fixedNow), int64(fixedNow)+600), signSecret, WorkerTyp)
	if err != nil {
		t.Fatalf("sign worker token: %v", err)
	}
	scoped, err := Sign(ScopedClaims(wid, tid, taskID, gid, "label", "jti-s", int64(fixedNow), int64(fixedNow)+600),
		signSecret, ScopedTyp)
	if err != nil {
		t.Fatalf("sign scoped token: %v", err)
	}
	task := signTask(t, 3)
	for _, c := range []struct{ token, typ string }{
		{worker, WorkerTyp}, {scoped, ScopedTyp}, {task, TaskTyp},
		{"", ""}, {"not-a-token", ""}, {"a.b", ""}, {B64URLEncode([]byte("[1,2]")) + ".sig", ""},
	} {
		if got := DeclaredType(c.token); got != c.typ {
			t.Errorf("DeclaredType() = %q, want %q", got, c.typ)
		}
	}

	relabelled := B64URLEncode([]byte(`{"typ":"task","wid":"`+wid+`","tid":"`+tid+`","task":"`+taskID+
		`","fence":1,"jti":"jti-w","iat":`+fmt.Sprint(int64(fixedNow))+`,"exp":`+fmt.Sprint(int64(fixedNow)+600)+`}`)) +
		"." + strings.SplitN(worker, ".", 2)[1]
	if DeclaredType(relabelled) != TaskTyp {
		t.Fatalf("DeclaredType(relabelled) = %q, want %q", DeclaredType(relabelled), TaskTyp)
	}
	if _, err := VerifyAt(relabelled, signSecret, TaskTyp, fixedNow); err == nil {
		t.Fatalf("a worker token relabelled as task verified as task: want a rejection")
	}
}

// TestTaskCredentialStructRedactsToken：文本形式（%v / %+v / %#v）里凭据明文不出现。
func TestTaskCredentialStructRedactsToken(t *testing.T) {
	c := TaskCredential{Token: "plaintext-" + strings.Repeat("t", 48), JTI: "jti-1", ExpiresAt: time.Unix(1, 0).UTC()}
	for name, form := range map[string]string{
		"%v":  fmt.Sprintf("%v", c),
		"%+v": fmt.Sprintf("%+v", c),
		"%#v": fmt.Sprintf("%#v", c),
	} {
		if strings.Contains(form, c.Token) {
			t.Errorf("text form %s leaks the token", name)
		}
	}
}

// ─────────────────────────────────────────────────────────────
// 到期时间与换新
// ─────────────────────────────────────────────────────────────

// TestTaskCredentialExpiry：有截止时间取「截止 + 1 小时」与「签发 + 上限」里较早的；没有截止时间是「签发 + 上限」；
// 截止时间早就过了也不是一签出来就过期（至少活 1 分钟）。到期时间截到整秒，与令牌里的 exp 对齐。
func TestTaskCredentialExpiry(t *testing.T) {
	now := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	t.Run("no deadline", func(t *testing.T) {
		if got, want := TaskCredentialExpiry(now, nil, day), now.Add(day); !got.Equal(want) {
			t.Fatalf("expiry = %v, want %v", got, want)
		}
	})
	t.Run("deadline sooner than the cap", func(t *testing.T) {
		deadline := now.Add(2 * time.Hour)
		if got, want := TaskCredentialExpiry(now, &deadline, day), deadline.Add(TaskCredentialDeadlineMargin); !got.Equal(want) {
			t.Fatalf("expiry = %v, want %v", got, want)
		}
	})
	t.Run("deadline later than the cap", func(t *testing.T) {
		deadline := now.Add(30 * time.Hour)
		if got, want := TaskCredentialExpiry(now, &deadline, day), now.Add(day); !got.Equal(want) {
			t.Fatalf("expiry = %v, want %v", got, want)
		}
	})
	t.Run("deadline already passed", func(t *testing.T) {
		deadline := now.Add(-48 * time.Hour)
		if got, want := TaskCredentialExpiry(now, &deadline, day), now.Add(TaskCredentialMinLife); !got.Equal(want) {
			t.Fatalf("expiry = %v, want %v", got, want)
		}
	})
	t.Run("whole seconds", func(t *testing.T) {
		sharp := now.Add(700 * time.Millisecond)
		if got := TaskCredentialExpiry(sharp, nil, day); !got.Equal(now.Add(day)) {
			t.Fatalf("expiry = %v, want %v", got, now.Add(day))
		}
	})
}

// TestTaskCredentialNeedsRenew：剩余有效期不足这张凭据有效期的三分之一时才换新——刚签发的不换，恰好三分之一不换，
// 再少一点就换；已经过了到期时间的也换。
func TestTaskCredentialNeedsRenew(t *testing.T) {
	issued := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	lifetime := 3 * time.Hour
	expires := issued.Add(lifetime)
	for _, c := range []struct {
		name  string
		after time.Duration
		want  bool
	}{
		{"just issued", 0, false},
		{"one third left", 2 * time.Hour, false},
		{"one second under one third", 2*time.Hour + time.Second, true},
		{"about to expire", lifetime - time.Second, true},
		{"expired", lifetime, true},
	} {
		now := issued.Add(c.after)
		if got := TaskCredentialNeedsRenew(now, issued, expires); got != c.want {
			t.Errorf("%s: NeedsRenew = %v, want %v", c.name, got, c.want)
		}
	}
}

// ─────────────────────────────────────────────────────────────
// 拒绝审计的去重
// ─────────────────────────────────────────────────────────────

// TestRememberTaskRejectionDedupes：同一张凭据、同一个原因只记第一次；原因不同、凭据不同照常记；
// 拿不出签发编号的拒绝不去重。
func TestRememberTaskRejectionDedupes(t *testing.T) {
	s := &Service{}
	for i := 0; i < 3; i++ {
		want := i == 0
		if got := s.rememberTaskRejection("jti-a", "auth_token_revoked"); got != want {
			t.Fatalf("call %d for the same pair: got %v, want %v", i+1, got, want)
		}
	}
	if !s.rememberTaskRejection("jti-a", "fencing_conflict") {
		t.Errorf("same credential, another reason: not recorded")
	}
	if !s.rememberTaskRejection("jti-b", "auth_token_revoked") {
		t.Errorf("another credential, same reason: not recorded")
	}
	for i := 0; i < 2; i++ {
		if !s.rememberTaskRejection("", "fencing_conflict") {
			t.Errorf("rejection without a jti (call %d): not recorded", i+1)
		}
	}
}

// TestRememberTaskRejectionIsBounded：去重表有上限——超过之后整体清空重来，之前记过的这一对会再记一次。
func TestRememberTaskRejectionIsBounded(t *testing.T) {
	s := &Service{}
	s.taskRejections.Store(taskRejectionKey{"old", "r1"}, true)
	s.taskRejectionCount.Store(int32(maxRememberedTaskRejections))
	if !s.rememberTaskRejection("jti-new", "r1") {
		t.Fatalf("new pair at the cap: not recorded")
	}
	if s.taskRejectionCount.Load() != 1 {
		t.Fatalf("count after reset = %d, want 1", s.taskRejectionCount.Load())
	}
	if _, kept := s.taskRejections.Load(taskRejectionKey{"old", "r1"}); kept {
		t.Fatalf("the table was not cleared at the cap")
	}
	if s.rememberTaskRejection("jti-new", "r1") {
		t.Fatalf("the pair recorded right after the reset was recorded twice")
	}
}
