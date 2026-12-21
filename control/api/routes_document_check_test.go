package api

// CheckRoutesDocument 的核对（不连库）：合格的清单给出摘要值；每一种不合格的情形都报出来，并且不给摘要值。

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

// sampleRoutesDocument：一份合格的清单（两个功能包、四条记录），按规范的次序。各项核对都以它为底，每次只改一处。
func sampleRoutesDocument() *RoutesDocument {
	return &RoutesDocument{
		Schema: RoutesSchema, Source: "ohpcd-scheduler test",
		Packages: []string{"ci", "kernel"},
		Routes: []RouteRecord{
			{Name: "healthz", Package: "kernel", Method: "GET", Path: "/v1/healthz", Identity: []string{}, Portal: true},
			{Name: "start_task", Package: "kernel", Method: "POST", Path: "/v1/runners/tasks/{task_id}/start",
				Identity: []string{"require_worker", "_fencing"}, WorkerTask: true},
			{Name: "get_thing", Package: "ci", Method: "GET", Path: "/v1/things/{thing_id}", Identity: []string{"require_user"}, Portal: true},
			{Name: "put_thing", Package: "ci", Method: "PUT", Path: "/v1/things/{thing_id}", Identity: []string{"require_admin"}, Portal: true},
		},
	}
}

// TestCheckRoutesDocumentAccepts：合格的清单：没有格式错误，摘要值是文件内容的 SHA-256。
func TestCheckRoutesDocumentAccepts(t *testing.T) {
	text, err := sampleRoutesDocument().Canonical()
	if err != nil {
		t.Fatalf("写不出清单：%v", err)
	}
	digest, errs := CheckRoutesDocument(text)
	if len(errs) > 0 {
		t.Fatalf("合格的清单报了格式错误：%v", errs)
	}
	sum := sha256.Sum256(text)
	if digest != hex.EncodeToString(sum[:]) {
		t.Errorf("摘要值是 %s，应为文件内容的 SHA-256 %s", digest, hex.EncodeToString(sum[:]))
	}
}

// TestCheckRoutesDocumentValues：内容不合格的情形——每次改一处，报出的错误里写明是哪一条、哪里不对，不给摘要值。
func TestCheckRoutesDocumentValues(t *testing.T) {
	for _, c := range []struct {
		what   string
		mutate func(d *RoutesDocument)
		want   string
	}{
		{"版本号不对", func(d *RoutesDocument) { d.Schema = "ohpcd-control-routes/2" }, "schema 应当是 ohpcd-control-routes/1"},
		{"没有写来源", func(d *RoutesDocument) { d.Source = "  " }, "source 应当是不为空的文字"},
		{"没有功能包", func(d *RoutesDocument) { d.Packages = nil }, "packages 应当是不为空的数组"},
		{"功能包的名字写法不对", func(d *RoutesDocument) { d.Packages = []string{"Kernel", "ci"} }, "packages[0] 应当是小写字母、数字、连字符组成的名字"},
		{"功能包没有按字典序", func(d *RoutesDocument) { d.Packages = []string{"kernel", "ci"} }, "packages 应当按字典序排列"},
		{"功能包重复", func(d *RoutesDocument) { d.Packages = []string{"ci", "ci", "kernel"} }, "packages 里有重复的名字"},
		{"路由所属的功能包不在清单里", func(d *RoutesDocument) { d.Routes[2].Package = "ai" }, `routes[2] 的 package（"ai"）不在 packages 里`},
		{"没有路由", func(d *RoutesDocument) { d.Routes = nil }, "routes 应当是不为空的数组"},
		{"名字的写法不对", func(d *RoutesDocument) { d.Routes[0].Name = "get-thing" }, "routes[0] 的 name 应当是小写字母开头的字母、数字、下划线"},
		{"方法的写法不对", func(d *RoutesDocument) { d.Routes[0].Method = "get" }, `routes[0] 的 method 应当是 GET、POST、PUT、PATCH、DELETE、HEAD、OPTIONS 之一，现在是 "get"`},
		{"路径没有以 / 开头", func(d *RoutesDocument) { d.Routes[0].Path = "v1/healthz" }, "routes[0] 的 path 应当是以 / 开头的路径模板"},
		{"路径里有空段", func(d *RoutesDocument) { d.Routes[0].Path = "/v1//healthz" }, "routes[0] 的 path 应当是以 / 开头的路径模板"},
		{"路径的参数名写法不对", func(d *RoutesDocument) { d.Routes[2].Path = "/v1/things/{ThingID}" }, "routes[2] 的 path 应当是以 / 开头的路径模板"},
		{"路径里参数名重复", func(d *RoutesDocument) { d.Routes[2].Path = "/v1/things/{thing_id}/x/{thing_id}" }, "routes[2] 的 path 里参数名有重复"},
		{"身份依赖是 null", func(d *RoutesDocument) { d.Routes[0].Identity = nil }, "routes[0] 的 identity 应当是数组（没有身份依赖时是空数组）"},
		{"身份依赖里有不认识的名字", func(d *RoutesDocument) { d.Routes[2].Identity = []string{"require_root"} }, `routes[2] 的 identity 里有不认识的名字 "require_root"`},
		{"身份依赖重复", func(d *RoutesDocument) { d.Routes[2].Identity = []string{"require_user", "require_user"} }, "routes[2] 的 identity 里有重复"},
		{"标成工位侧任务级接口、路径却不在那个前缀之下", func(d *RoutesDocument) { d.Routes[2].WorkerTask = true }, "routes[2] 标成了工位侧任务级接口，路径却不在 /v1/runners/tasks/ 之下"},
		{"登记为门户可以转发，但路径不在 /v1/ 之下", func(d *RoutesDocument) { d.Routes[0].Path = "/healthz" }, "routes[0] 登记为门户可以转发，但路径不在 /v1/ 之下"},
		{"登记为门户可以转发，但方法不是五种之一", func(d *RoutesDocument) { d.Routes[3].Method = "HEAD" }, "routes[3] 登记为门户可以转发，但方法 HEAD 不是门户转发的五种之一"},
		{"登记为门户可以转发，但带着只认机器的身份依赖", func(d *RoutesDocument) { d.Routes[2].Identity = []string{"require_service"} }, "routes[2] 登记为门户可以转发，但身份依赖里有只认机器的 require_service"},
		{"登记为门户可以转发，但是工位侧任务级接口", func(d *RoutesDocument) { d.Routes[1].Portal = true }, "routes[1] 登记为门户可以转发，但是工位侧任务级接口"},
		{"方法与路径都相同的记录有两条", func(d *RoutesDocument) {
			d.Routes = append(d.Routes[:1], append([]RouteRecord{{Name: "healthz_again", Package: "kernel", Method: "GET",
				Path: "/v1/healthz", Identity: []string{}}}, d.Routes[1:]...)...)
		}, "routes[1] 与 routes[0] 的方法和路径都相同：/v1/healthz GET"},
		{"方法与路径的形状相同、只是参数名不同", func(d *RoutesDocument) {
			d.Routes = append(d.Routes, RouteRecord{Name: "get_thing_by_id", Package: "ci", Method: "GET", Path: "/v1/things/{id}",
				Identity: []string{}})
		}, "routes[4] 与 routes[2] 的方法和路径形状相同，只是参数名不同：GET /v1/things/{}"},
		{"没有按路径排列", func(d *RoutesDocument) { d.Routes[0], d.Routes[1] = d.Routes[1], d.Routes[0] }, "routes 应当按路径、再按方法"},
		{"同一路径上没有按方法的次序", func(d *RoutesDocument) { d.Routes[2], d.Routes[3] = d.Routes[3], d.Routes[2] }, "routes 应当按路径、再按方法"},
	} {
		doc := sampleRoutesDocument()
		c.mutate(doc)
		text, err := doc.Canonical()
		if err != nil {
			t.Fatalf("%s：写不出清单：%v", c.what, err)
		}
		digest, errs := CheckRoutesDocument(text)
		if digest != "" {
			t.Errorf("%s：有格式错误时不应给摘要值，给了 %s", c.what, digest)
		}
		if !slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, c.want) }) {
			t.Errorf("%s：得到 %v，应报「%s」", c.what, errs, c.want)
		}
	}
}

// TestCheckRoutesDocumentText：写法不合格式的情形（字段的次序、缩进、换行、重复、多余的内容、类型）。
func TestCheckRoutesDocumentText(t *testing.T) {
	good, err := sampleRoutesDocument().Canonical()
	if err != nil {
		t.Fatalf("写不出清单：%v", err)
	}
	replaceOnce := func(old, new string) string {
		if !strings.Contains(string(good), old) {
			t.Fatalf("样例清单里找不到 %q", old)
		}
		return strings.Replace(string(good), old, new, 1)
	}
	for _, c := range []struct {
		what string
		text string
		want string
	}{
		{"不是 JSON", "{", "不是合法的 JSON"},
		{"最外层不是对象", "[]", "最外层应当是一个对象"},
		{"缩进是四格", strings.ReplaceAll(string(good), "\n  ", "\n    "), "清单不是规范写法"},
		{"用 CRLF 换行", strings.ReplaceAll(string(good), "\n", "\r\n"), "清单不是规范写法"},
		{"末尾没有换行", string(good[:len(good)-1]), "清单不是规范写法"},
		{"顶层字段的次序不对", replaceOnce(
			`  "schema": "ohpcd-control-routes/1",`+"\n"+`  "source": "ohpcd-scheduler test",`,
			`  "source": "ohpcd-scheduler test",`+"\n"+`  "schema": "ohpcd-control-routes/1",`), "顶层字段的次序应当是"},
		{"顶层缺少字段", replaceOnce(`  "source": "ohpcd-scheduler test",`+"\n", ""), "顶层缺少字段：source"},
		{"顶层多出字段", replaceOnce(`  "schema": "ohpcd-control-routes/1",`+"\n",
			`  "schema": "ohpcd-control-routes/1",`+"\n"+`  "note": "x",`+"\n"), "顶层多出格式里没有的字段：note"},
		{"记录的字段次序不对", replaceOnce(
			`      "name": "healthz",`+"\n"+`      "package": "kernel",`,
			`      "package": "kernel",`+"\n"+`      "name": "healthz",`), "routes[0]字段的次序应当是"},
		{"记录里多出字段", replaceOnce(`      "name": "healthz",`+"\n",
			`      "name": "healthz",`+"\n"+`      "extra": 1,`+"\n"), "routes[0]多出格式里没有的字段：extra"},
		{"记录里缺少字段", replaceOnce(`      "worker_task": false,`+"\n"+`      "portal": true`,
			`      "worker_task": false`), "routes[0]缺少字段：portal"},
		{"对象里有重复的字段", replaceOnce(`  "source": "ohpcd-scheduler test",`+"\n",
			`  "source": "ohpcd-scheduler test",`+"\n"+`  "source": "ohpcd-scheduler test",`+"\n"), `不是合法的 JSON：对象里有重复的字段 "source"`},
		{"末尾有多余的内容", string(good) + "{}", "不是合法的 JSON：末尾还有多余的内容"},
		{"字段的类型不对", replaceOnce(`"worker_task": false`, `"worker_task": "no"`), "字段的类型不对"},
	} {
		digest, errs := CheckRoutesDocument([]byte(c.text))
		if digest != "" {
			t.Errorf("%s：有格式错误时不应给摘要值，给了 %s", c.what, digest)
		}
		if !slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, c.want) }) {
			t.Errorf("%s：得到 %v，应报「%s」", c.what, errs, c.want)
		}
	}
}
