package api

// 仓库接入（多仓接入）不连库的两件事：七个请求体模型（仓库接入的六个与工作流停用 / 启用的一个）的缺省与边界、
// 路由清单。走库的端到端在 repo_access_pgtest_test.go。

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydvalid"
)

const raKeyID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"

// raValidate：用指定模型校验一份请求体，返回校验后的值与错误表（两者必有一个是空的）。
func raValidate(t *testing.T, name string, body *py.OD) (*py.OD, []pydvalid.Issue) {
	t.Helper()
	m := BodyModel(name)
	if m == nil {
		t.Fatalf("没有请求体模型 %s", name)
	}
	return validateBody(name, body)
}

// raJSON：校验后的值按 JSON 写出来（键序照模型声明序，缺省的补上，可空值是 null）。
func raJSON(t *testing.T, name string, body *py.OD) string {
	t.Helper()
	out, issues := raValidate(t, name, body)
	if len(issues) > 0 {
		t.Fatalf("%s 不应报错：%v", name, issues)
	}
	text, err := py.Dumps(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// raRejected：请求体应当被指定模型拒绝（至少一条错误）；每条错误的 loc 都以给出的字段名开头。
func raRejected(t *testing.T, name string, body *py.OD, fields ...string) {
	t.Helper()
	out, issues := raValidate(t, name, body)
	if out != nil || len(issues) == 0 {
		t.Fatalf("%s 应当拒绝 %#v", name, body)
	}
	if len(fields) > 0 && len(issues) != len(fields) {
		t.Fatalf("%s 报了 %d 条错误（%v），应为 %d 条", name, len(issues), issues, len(fields))
	}
	for i, is := range issues {
		if len(is.Loc) == 0 {
			t.Fatalf("%s 第 %d 条错误没有 loc：%v", name, i, is)
		}
		if len(fields) > 0 && is.Loc[0] != fields[i] {
			t.Fatalf("%s 第 %d 条错误落在 %v，应为 %q", name, i, is.Loc, fields[i])
		}
	}
}

func TestRepoAccessRequestBodyModel(t *testing.T) {
	const name = "RepoAccessRequestBody"
	// 缺省：租期 365 天，用途为空（键序照模型声明序：provider、full_name、purpose、term_days）
	if got := raJSON(t, name, py.NewOD("provider", "atomgit", "full_name", "ohpcd/runner")); got != `{"provider":"atomgit","full_name":"ohpcd/runner","purpose":null,"term_days":365}` {
		t.Fatalf("缺省请求体 = %s", got)
	}
	// 多出的键不要；键序照声明序
	if got := raJSON(t, name, py.NewOD("term_days", json.Number("1"), "full_name", "o/r", "provider", "atomgit", "purpose", " nightly builds ", "extra", 1)); got != `{"provider":"atomgit","full_name":"o/r","purpose":" nightly builds ","term_days":1}` {
		t.Fatalf("term_days=1 的请求体 = %s", got)
	}
	if got := raJSON(t, name, py.NewOD("provider", "atomgit", "full_name", "o/r", "term_days", json.Number("365"))); got != `{"provider":"atomgit","full_name":"o/r","purpose":null,"term_days":365}` {
		t.Fatalf("term_days=365 的请求体 = %s", got)
	}
	// 租期必须是 1–365 的整数：带小数的不行；False 按 0 算、落在范围外（请求体金样 matrix 里这两行同此）
	for _, bad := range []any{json.Number("0"), json.Number("366"), json.Number("-1"), json.Number("30.5"), float64(30.5), "abc", false} {
		raRejected(t, name, py.NewOD("provider", "atomgit", "full_name", "o/r", "term_days", bad), "term_days")
	}
	// lax 模式：整数字符串、没有小数部分的浮点、布尔（当 0 / 1）都认（请求体金样 matrix 里的结论；
	// 服务层 _term_days 另把布尔挡掉，见 repos 包的 TestTermDays）
	for value, want := range map[any]string{
		"30":   `{"provider":"atomgit","full_name":"o/r","purpose":null,"term_days":30}`,
		true:   `{"provider":"atomgit","full_name":"o/r","purpose":null,"term_days":1}`,
		" 90 ": `{"provider":"atomgit","full_name":"o/r","purpose":null,"term_days":90}`,
	} {
		if got := raJSON(t, name, py.NewOD("provider", "atomgit", "full_name", "o/r", "term_days", value)); got != want {
			t.Errorf("term_days=%#v 的请求体 = %s，应为 %s", value, got, want)
		}
	}
	// 字符集同仓库登记：明显不是 owner/repo 的进不来
	raRejected(t, name, py.NewOD("provider", "atomgit", "full_name", "no-slash"), "full_name")
	raRejected(t, name, py.NewOD("provider", "Atom Git", "full_name", "o/r"), "provider")
	// 用途最多 500 个字符
	raRejected(t, name, py.NewOD("provider", "atomgit", "full_name", "o/r", "purpose", strings.Repeat("x", 501)), "purpose")
	if got := raJSON(t, name, py.NewOD("provider", "atomgit", "full_name", "o/r", "purpose", strings.Repeat("x", 500))); got != `{"provider":"atomgit","full_name":"o/r","purpose":"`+strings.Repeat("x", 500)+`","term_days":365}` {
		t.Fatalf("purpose 正好 500 个字符应当通过：%s", got)
	}
	// 必填的两个字段缺了就报错（按声明序）
	raRejected(t, name, py.NewOD(), "provider", "full_name")
}

func TestRepoAccessOtherBodyModels(t *testing.T) {
	if got := raJSON(t, "RepoAccessDecideBody", py.NewOD("approve", false)); got != `{"approve":false,"note":null}` {
		t.Fatalf("RepoAccessDecideBody(approve=False) = %s", got)
	}
	if got := raJSON(t, "RepoAccessDecideBody", py.NewOD("approve", true, "note", "可以")); got != `{"approve":true,"note":"可以"}` {
		t.Fatalf("RepoAccessDecideBody(approve=True, note=…) = %s", got)
	}
	raRejected(t, "RepoAccessDecideBody", py.NewOD("note", "x"), "approve")
	// 布尔是 lax 模式：pydantic 认 "yes" / "true" / "on" / "1" 这些写法
	if got := raJSON(t, "RepoAccessDecideBody", py.NewOD("approve", "yes")); got != `{"approve":true,"note":null}` {
		t.Fatalf("RepoAccessDecideBody(approve=\"yes\") = %s", got)
	}
	raRejected(t, "RepoAccessDecideBody", py.NewOD("approve", "maybe"), "approve")
	raRejected(t, "RepoAccessDecideBody", py.NewOD("approve", false, "note", strings.Repeat("x", 501)), "note")

	if got := raJSON(t, "RepoAccessRenewBody", py.NewOD("term_days", json.Number("90"))); got != `{"term_days":90}` {
		t.Fatalf("RepoAccessRenewBody(term_days=90) = %s", got)
	}
	// False 按 0 算、落在范围外；None 不是整数
	for _, bad := range []any{json.Number("0"), json.Number("366"), nil, false} {
		raRejected(t, "RepoAccessRenewBody", py.NewOD("term_days", bad), "term_days")
	}
	raRejected(t, "RepoAccessRenewBody", py.NewOD(), "term_days")

	if got := raJSON(t, "RepoAccessSettingsBody", py.NewOD()); got != `{"min_isolation_level":null}` {
		t.Fatalf("RepoAccessSettingsBody() = %s", got)
	}
	if got := raJSON(t, "RepoAccessSettingsBody", py.NewOD("min_isolation_level", "workspace")); got != `{"min_isolation_level":"workspace"}` {
		t.Fatalf("RepoAccessSettingsBody(min_isolation_level=…) = %s", got)
	}

	if got := raJSON(t, "WebhookKeyBody", py.NewOD()); got != `{"label":null}` {
		t.Fatalf("WebhookKeyBody() = %s", got)
	}
	if got := raJSON(t, "WebhookKeyBody", py.NewOD("label", strings.Repeat("k", 64))); got != `{"label":"`+strings.Repeat("k", 64)+`"}` {
		t.Fatalf("label 正好 64 个字符应当通过：%s", got)
	}
	raRejected(t, "WebhookKeyBody", py.NewOD("label", strings.Repeat("x", 65)), "label")

	// 仓库密钥的请求体只有一个 value：必填，这里只按字符数粗拦（48 * 1024 个字符），字节数由服务层核
	if got := raJSON(t, "RepoSecretBody", py.NewOD("value", "x")); got != `{"value":"x"}` {
		t.Fatalf("RepoSecretBody(value=\"x\") = %s", got)
	}
	if got := raJSON(t, "RepoSecretBody", py.NewOD("value", strings.Repeat("字", 48*1024))); got != `{"value":"`+strings.Repeat("字", 48*1024)+`"}` {
		t.Fatalf("value 正好 %d 个字符应当通过：%s", 48*1024, got)
	}
	raRejected(t, "RepoSecretBody", py.NewOD(), "value")
	raRejected(t, "RepoSecretBody", py.NewOD("value", ""), "value")
	raRejected(t, "RepoSecretBody", py.NewOD("value", strings.Repeat("x", 48*1024+1)), "value")
	raRejected(t, "RepoSecretBody", py.NewOD("value", json.Number("5")), "value")
}

// TestRepoAccessRouteInventory：内核登记的 20 条进接口文档的仓库接入路由：申请 5、仓库 6、webhook 密钥 3、仓库密钥 3、
// 仓库变量 3；取验签密钥的第 21 条只给接入层，不进文档，不带服务令牌就是 401。同一份接口文档里另外 17 条（手动触发 2、
// 工作流停用 / 启用 1、环境 14）归 CI，在 CI 的仓库里核对。
func TestRepoAccessRouteInventory(t *testing.T) {
	const (
		repo = "/v1/repo-access/{repo_id}"
		req  = "/v1/repo-access-requests"
	)
	want := []string{
		"POST " + req,
		"GET " + req,
		"GET " + req + "/{request_id}",
		"POST " + req + "/{request_id}/cancel",
		"POST " + req + "/{request_id}/decide",
		"GET /v1/repo-access",
		"GET " + repo,
		"PATCH " + repo,
		"POST " + repo + "/renew",
		"POST " + repo + "/suspend",
		"POST " + repo + "/resume",
		"GET " + repo + "/secrets",
		"PUT " + repo + "/secrets/{name}",
		"DELETE " + repo + "/secrets/{name}",
		"POST " + repo + "/webhook-keys",
		"GET " + repo + "/webhook-keys",
		"DELETE " + repo + "/webhook-keys/{key_id}",
		// 仓库变量（Actions 的 vars 上下文的仓库一级）
		"GET " + repo + "/variables",
		"PUT " + repo + "/variables/{name}",
		"DELETE " + repo + "/variables/{name}",
	}
	sort.Strings(want)

	// 接口文档（静态文件）里带 repo-access 的「方法 + 路径」
	raw, err := docsFS.ReadFile("static/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	openapi, err := py.DecodeJSONOrdered(raw)
	if err != nil {
		t.Fatalf("static/openapi.json 不是合法 JSON: %v", err)
	}
	paths := gOptOD(gOD(t, openapi, "openapi"), "paths")
	if paths == nil {
		t.Fatal("static/openapi.json 里没有 paths")
	}
	var Documented []string
	kernelPaths := map[string]bool{}
	for _, rt := range kernelRoutes() {
		kernelPaths[rt.path] = true
	}
	for _, p := range paths.Keys {
		// 只看内核自己的路由（CI 登记的那一些路径不在内核的路由表里）
		if !strings.Contains(p, "repo-access") || !kernelPaths[p] {
			continue
		}
		for _, m := range gOD(t, paths.Vals[p], "paths."+p).Keys {
			Documented = append(Documented, strings.ToUpper(m)+" "+p)
		}
	}
	sort.Strings(Documented)
	if !sameStrings(want, Documented) {
		t.Errorf("接口文档里的仓库接入路由与预期不一致：\n预期 %v\n文档 %v", want, Documented)
	}

	// 路由表里进文档的那些是同一批；取验签密钥的那条挂在路由表上、但不进文档。ADR-008 的门户接口（成员、对外展示、
	// 登记票据、工位、接入进度）路径也在 /v1/repo-access/ 下面，但它们进的是补充文件（static/openapi-go.json），
	// 不在这份名单里——合在一起核对的在 TestGoldenRoutes_Table。
	var fromTable []string
	var ingressRoutes int
	for _, rt := range assembledRoutes() {
		if rt.path == "/v1/webhook-keys/{key_id}" {
			ingressRoutes++
			if rt.inSchema {
				t.Errorf("%s 进了接口文档", rt.path)
			}
			if len(rt.methods) != 1 || rt.methods[0] != "GET" {
				t.Errorf("%s 的方法是 %v，应为 GET", rt.path, rt.methods)
			}
			continue
		}
		if !rt.inSchema || !strings.Contains(rt.path, "repo-access") || isCIPortalRoute(rt) {
			continue
		}
		for _, m := range rt.methods {
			fromTable = append(fromTable, m+" "+rt.path)
		}
	}
	sort.Strings(fromTable)
	if !sameStrings(want, fromTable) {
		t.Errorf("路由表里的仓库接入路由与预期不一致：\n预期 %v\n路由表 %v", want, fromTable)
	}
	if ingressRoutes != 1 {
		t.Errorf("路由表里取验签密钥的路由有 %d 条，应为 1 条", ingressRoutes)
	}
	for _, p := range paths.Keys {
		if p == "/v1/webhook-keys/{key_id}" {
			t.Errorf("%s 不应进接口文档", p)
		}
	}

	// 不带服务令牌访问取验签密钥的接口：401 auth_required（鉴权在依赖里，不连库就能回）
	rec := serve(replayServer(testAuth(t, nil)), "GET", "/v1/webhook-keys/some-key-id", nil, nil)
	if rec.Code != 401 {
		t.Fatalf("不带令牌访问取验签密钥的接口，状态码 %d，应为 401", rec.Code)
	}
	body, err := py.DecodeJSONOrdered(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("应答不是合法 JSON: %v", err)
	}
	if got := gStr(gOptOD(gOD(t, body, "应答"), "error"), "code"); got != "auth_required" {
		t.Fatalf("错误码 %q，应为 auth_required", got)
	}
}
