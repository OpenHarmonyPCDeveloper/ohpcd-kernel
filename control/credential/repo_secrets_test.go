package credential

// 仓库密钥、环境密钥在凭证服务这一头的规则（签发闸里不碰库的那几步）：租户凭证库的接口不收 repo: 开头的标签；签发前
// 内核核对标签的写法，发不发交给功能包登记的判定（scoped_secret.go）——没有功能包登记时一律不签发。CI 的判定本身在
// runs 包，连库的用例在接口层（api 的 repo_secrets_pgtest_test.go、runs_deployment_http_pgtest_test.go）。

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const (
	rsTestRepoID = "11111111-2222-4333-8444-555555555555"
	rsTestEnvID  = "66666666-7777-4888-9999-000000000000"
)

func TestPutSecretRefusesRepoPrefixedLabelsBeforeTouchingTheDB(t *testing.T) {
	// 配置全缺的服务：真走到取主密钥那一步会报 credential_not_configured（500），事务传 nil 碰了库会崩
	svc := &Service{}
	for _, label := range []string{"repo:abc:TOKEN", "repo:", "repo:" + rsTestRepoID + ":DEPLOY_TOKEN"} {
		_, err := svc.PutSecret(context.Background(), nil, rsTestRepoID, label, "x", nil, nil)
		var de *domain.Error
		if !errors.As(err, &de) {
			t.Fatalf("label %q 应当在碰数据库之前被拒，得到 %T（%v）", label, err, err)
		}
		if de.Code != CodeLabelReserved || de.Status != 422 {
			t.Errorf("label %q 得到 %s / %d，应为 label_reserved / 422（%q）", label, de.Code, de.Status, de.Message)
		}
	}
	// 不带 repo: 的标签不归这道闸管：走下去，报的是配置缺失
	_, err := svc.PutSecret(context.Background(), nil, rsTestRepoID, "deploy-token", "x", nil, nil)
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != CodeCredentialNotConfigured {
		t.Fatalf("普通标签得到 %T（%v），应为 credential_not_configured", err, err)
	}
}

// 标签的写法由内核核对，不碰库、也不问判定：普通标签不归这道闸管；以 repo: / env: 开头却不是这个写法、或里面的编号不是
// UUID 的标签，一个字都不给。
func TestScopedSecretLabelProblemsBeforeTheDatabase(t *testing.T) {
	svc := &Service{}
	task := ScopedSecretTask{ID: control.UUID{}}
	for _, lbl := range []string{"deploy-token", "repository:TOKEN", "environment:TOKEN", "repo", "env"} {
		problem, err := svc.scopedSecretProblem(context.Background(), nil, task, lbl)
		if err != nil || problem != "" {
			t.Errorf("标签 %q 得到 %q, %v，应为没有问题", lbl, problem, err)
		}
	}
	cases := []struct{ lbl, want string }{
		{"repo:abc", "标签不是仓库密钥的写法"},
		{"repo:", "标签不是仓库密钥的写法"},
		{"repo::TOKEN", "标签不是仓库密钥的写法"},
		{"repo:" + rsTestRepoID + ":TOKEN:X", "标签不是仓库密钥的写法"},
		{"repo:not-a-uuid:TOKEN", "标签不是仓库密钥的写法"},
		{"env:abc", "标签不是环境密钥的写法"},
		{"env:", "标签不是环境密钥的写法"},
		{"env::TOKEN", "标签不是环境密钥的写法"},
		{"env:" + rsTestEnvID + ":TOKEN:X", "标签不是环境密钥的写法"},
		{"env:not-a-uuid:TOKEN", "标签不是环境密钥的写法"},
	}
	for _, c := range cases {
		problem, err := svc.scopedSecretProblem(context.Background(), nil, task, c.lbl)
		if err != nil || problem != c.want {
			t.Errorf("标签 %q 得到 %q, %v，应为 %q", c.lbl, problem, err, c.want)
		}
	}
}

// 没有功能包登记判定时（只装内核），写法正确的仓库密钥、环境密钥标签也一律不签发：原因是 ScopedSecretNoJudge。
func TestScopedSecretsAreNotIssuedWithoutAJudge(t *testing.T) {
	svc := &Service{}
	for _, lbl := range []string{"repo:" + rsTestRepoID + ":TOKEN", "env:" + rsTestEnvID + ":TOKEN"} {
		problem, err := svc.scopedSecretProblem(context.Background(), nil, ScopedSecretTask{}, lbl)
		if err != nil || problem != ScopedSecretNoJudge {
			t.Errorf("标签 %q 得到 %q, %v，应为 %q", lbl, problem, err, ScopedSecretNoJudge)
		}
	}
	if owner := svc.ScopedSecretJudgeOwner(); owner != "" {
		t.Errorf("没有登记时登记的功能包是 %q，应为空", owner)
	}
}

// 登记了判定之后：内核只把核对过的内容交给它——任务的情况、密钥的类别、规范写法的编号（小写、带连字符）、密钥的名字
// （照标签里的写法）；它的回答原样带回（不该发的原因，或错误）；普通标签不问它。
func TestScopedSecretJudgeGetsTheCheckedLabel(t *testing.T) {
	type call struct {
		task ScopedSecretTask
		kind string
		id   string
		name string
	}
	var calls []call
	verdict := "替身判定的原因"
	failure := errors.New("替身判定出了错")
	answer := verdict
	svc := &Service{}
	judge := func(_ context.Context, _ pgx.Tx, task ScopedSecretTask, kind, id, name string) (string, error) {
		calls = append(calls, call{task: task, kind: kind, id: id, name: name})
		if answer != "" {
			return answer, nil
		}
		return "", failure
	}
	if err := svc.SetScopedSecretJudge("ci", judge); err != nil {
		t.Fatalf("登记判定失败：%v", err)
	}
	if owner := svc.ScopedSecretJudgeOwner(); owner != "ci" {
		t.Errorf("登记的功能包是 %q，应为 ci", owner)
	}

	repo, err := control.ParseUUID(rsTestRepoID)
	if err != nil {
		t.Fatalf("解析测试用的仓库编号失败：%v", err)
	}
	task := ScopedSecretTask{ID: repo, Repo: repo, Type: py.Strp("ci.actions")}
	loose := strings.ToUpper(strings.ReplaceAll(rsTestRepoID, "-", ""))
	for _, c := range []struct{ lbl, kind, id, name string }{
		{"repo:" + rsTestRepoID + ":TOKEN", ScopedSecretRepo, rsTestRepoID, "TOKEN"},
		{"repo:" + loose + ":token", ScopedSecretRepo, rsTestRepoID, "token"},
		{"env:" + rsTestEnvID + ":TOKEN", ScopedSecretEnv, rsTestEnvID, "TOKEN"},
	} {
		problem, err := svc.scopedSecretProblem(context.Background(), nil, task, c.lbl)
		if err != nil || problem != verdict {
			t.Errorf("标签 %q 得到 %q, %v，应为 %q", c.lbl, problem, err, verdict)
		}
	}
	got := calls
	if len(got) != 3 {
		t.Fatalf("判定被调用了 %d 次，应为 3 次", len(got))
	}
	want := []call{
		{task: task, kind: ScopedSecretRepo, id: rsTestRepoID, name: "TOKEN"},
		{task: task, kind: ScopedSecretRepo, id: rsTestRepoID, name: "token"},
		{task: task, kind: ScopedSecretEnv, id: rsTestEnvID, name: "TOKEN"},
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("第 %d 次调用交给判定的是 %+v，应为 %+v", i+1, got[i], want[i])
		}
	}
	// 写法不对的标签与普通标签不问判定
	for _, lbl := range []string{"repo:not-a-uuid:TOKEN", "env:abc", "deploy-token"} {
		if _, err := svc.scopedSecretProblem(context.Background(), nil, task, lbl); err != nil {
			t.Errorf("标签 %q 得到错误 %v", lbl, err)
		}
	}
	if len(calls) != 3 {
		t.Errorf("写法不对的标签与普通标签也让判定看了：判定共被调用 %d 次，应为 3 次", len(calls))
	}
	// 判定出的错误原样带回
	answer = ""
	if problem, err := svc.scopedSecretProblem(context.Background(), nil, task, "repo:"+rsTestRepoID+":TOKEN"); problem != "" || !errors.Is(err, failure) {
		t.Errorf("判定出错时得到 %q, %v，应为空串与那个错误", problem, err)
	}
}

// 判定只能有一份：别的功能包再登记时报错，错误里写明两边；同一个功能包再登记时换成新的判定；没给功能包的名字、没给判定
// 的函数都报错，报错之后原来的登记不变。
func TestSetScopedSecretJudgeRules(t *testing.T) {
	svc := &Service{}
	if err := svc.SetScopedSecretJudge("ci", nil); err == nil {
		t.Error("没给判定的函数时应报错")
	}
	if err := svc.SetScopedSecretJudge("", func(context.Context, pgx.Tx, ScopedSecretTask, string, string, string) (string, error) {
		return "", nil
	}); err == nil {
		t.Error("没给功能包的名字时应报错")
	}
	if owner := svc.ScopedSecretJudgeOwner(); owner != "" {
		t.Errorf("登记不成功之后登记的功能包是 %q，应为空", owner)
	}
	first := func(context.Context, pgx.Tx, ScopedSecretTask, string, string, string) (string, error) {
		return "第一份判定", nil
	}
	if err := svc.SetScopedSecretJudge("ci", first); err != nil {
		t.Fatalf("登记判定失败：%v", err)
	}
	other := func(context.Context, pgx.Tx, ScopedSecretTask, string, string, string) (string, error) {
		return "另一份判定", nil
	}
	err := svc.SetScopedSecretJudge("xtest", other)
	if err == nil || !strings.Contains(err.Error(), "ci") || !strings.Contains(err.Error(), "xtest") {
		t.Errorf("别的功能包再登记时应报错并写明两边，得到 %v", err)
	}
	if problem, err := svc.scopedSecretProblem(context.Background(), nil, ScopedSecretTask{}, "repo:"+rsTestRepoID+":TOKEN"); err != nil || problem != "第一份判定" {
		t.Errorf("登记被拒之后得到 %q, %v，判定应仍是第一份（%q）", problem, err, "第一份判定")
	}
	// 同一个功能包再登记：换成新的判定
	if err := svc.SetScopedSecretJudge("ci", other); err != nil {
		t.Fatalf("同一个功能包再登记不应报错：%v", err)
	}
	if problem, err := svc.scopedSecretProblem(context.Background(), nil, ScopedSecretTask{}, "repo:"+rsTestRepoID+":TOKEN"); err != nil || problem != "另一份判定" {
		t.Errorf("再登记之后得到 %q, %v，判定应换成另一份（%q）", problem, err, "另一份判定")
	}
}
