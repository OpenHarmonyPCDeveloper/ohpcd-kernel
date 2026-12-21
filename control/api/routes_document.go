package api

// 路由登记清单（格式 ohpcd-control-routes/1）：这个构建里登记的全部路由，每条写明所属的功能包、方法、路径、身份依赖，
// 是不是工位侧任务级接口，是不是登记为门户可以转发。门户（平台仓库）按它生成转发白名单。格式的说明在
// docs/control-routes-format.md；门户那一侧的核对在平台仓库 web/scripts/control-api-routes/format.mjs，两边的规矩相同：
// 这里核对清单的 CheckRoutesDocument 按同一份格式实现，格式的字段有增删或含义变了就换一个新的版本号，两个仓库一起改。

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

const (
	// RoutesSchema：清单的版本号。
	RoutesSchema = "ohpcd-control-routes/1"

	// KernelPackage：内核在清单里的名字——内核自己的路由的 package。
	KernelPackage = "kernel"
)

// RouteRecord：清单里的一条记录。一条路由的每个方法一条记录。字段的次序就是写出来的次序。
type RouteRecord struct {
	Name       string   `json:"name"`
	Package    string   `json:"package"`
	Method     string   `json:"method"`
	Path       string   `json:"path"`
	Identity   []string `json:"identity"`
	WorkerTask bool     `json:"worker_task"`
	Portal     bool     `json:"portal"`
}

// RoutesDocument：一份路由登记清单。顶层级项的次序就是写出来的次序。
type RoutesDocument struct {
	Schema   string        `json:"schema"`
	Source   string        `json:"source"`
	Packages []string      `json:"packages"`
	Routes   []RouteRecord `json:"routes"`
}

// routeMethods：清单里认的方法，按清单里的先后排——门户转发的五种在前，HEAD、OPTIONS 在后（门户不转发这两种）。
var routeMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

// portalMethods：门户转发的方法。
var portalMethods = routeMethods[:5]

// machineIdentity：只认机器的身份依赖。带着其中任何一种的路由不能登记为门户可以转发。_fencing 与 _scoped_token 本身
// 不是身份，但只出现在工位侧与机器用的路由上，一并算进去。
var machineIdentity = []string{"require_worker", "require_service", "_internal", "_scoped_token", "_fencing"}

// knownIdentity：身份依赖的全部取值。清单里出现这里没有的名字按格式错误处理：内核新加了一种身份依赖时，先在这里、
// 格式说明和门户那一侧的核对里登记。
var knownIdentity = []string{
	"require_user", "require_admin", "require_approver", "require_admin_or_service", "require_user_or_service",
	"require_worker", "require_service", "_internal", "_scoped_token", "_fencing",
}

// portalProblem：一条路由登记为门户可以转发时要同时满足的四个条件，哪一条不满足就说明是哪一条（四个条件都满足时
// 返回空串）：路径在 /v1/ 之下；方法是 GET、POST、PUT、PATCH、DELETE 之一；不是工位侧任务级接口；身份依赖里没有只认
// 机器的那几种。identity 是身份依赖，按执行的先后。
func portalProblem(path string, methods, identity []string, workerTask bool) string {
	if !strings.HasPrefix(path, "/v1/") {
		return "路径不在 /v1/ 之下"
	}
	for _, m := range methods {
		if !slices.Contains(portalMethods, m) {
			return "方法 " + m + " 不是门户转发的五种之一"
		}
	}
	if workerTask {
		return "是工位侧任务级接口"
	}
	for _, dep := range identity {
		if slices.Contains(machineIdentity, dep) {
			return "身份依赖里有只认机器的 " + dep
		}
	}
	return ""
}

// identity：这条路由的身份依赖，按执行的先后——在读请求体之前核对的那几项（preBody）先跑，再是 deps。
func (rt *route) identity() []string {
	out := make([]string, 0, len(rt.preBody)+len(rt.deps))
	out = append(out, rt.preBody...)
	return append(out, rt.deps...)
}

// RoutesDocument：这个构建登记的路由的清单。路由表与控制面用的相同（内核的路由表加上功能包登记的路由，见
// Server.routes），每条路由记下所属的功能包。接口文档三页不列：它们只在设了进程环境变量 OHPCD_DOCS_ENABLED=1 时才
// 登记，也不在 /v1/ 之下，门户不转发。source 写明这份清单是哪个程序、哪个版本给出的。写出来之前先按格式核对一遍，
// 核对不过时返回错误（登记得不合规的路由在这里就报出来）。
func (s *Services) RoutesDocument(source string) (*RoutesDocument, error) {
	s = featuresOf(s)
	table := (&Server{Routes: s.FeatureRoutes()}).routes()
	doc := &RoutesDocument{
		Schema: RoutesSchema, Source: source,
		Packages: []string{KernelPackage},
		Routes:   []RouteRecord{},
	}
	for _, f := range s.features {
		doc.Packages = append(doc.Packages, f.Name)
	}
	slices.Sort(doc.Packages)
	for _, rt := range table {
		owner := rt.owner
		if owner == "" {
			owner = KernelPackage
		}
		for _, m := range rt.methods {
			doc.Routes = append(doc.Routes, RouteRecord{
				Name: rt.name, Package: owner, Method: m, Path: rt.path,
				Identity: rt.identity(), WorkerTask: rt.taskLevel, Portal: rt.portal,
			})
		}
	}
	// 按路径、再按方法的先后（routeMethods）
	slices.SortStableFunc(doc.Routes, func(a, b RouteRecord) int {
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return slices.Index(routeMethods, a.Method) - slices.Index(routeMethods, b.Method)
	})
	text, err := doc.Canonical()
	if err != nil {
		return nil, err
	}
	if _, errs := CheckRoutesDocument(text); len(errs) > 0 {
		return nil, fmt.Errorf("路由登记清单不合格式：%s", strings.Join(errs, "；"))
	}
	return doc, nil
}

// featuresOf：没有服务对象时按没有登记功能包处理（不连库的测试可能直接拿一个空的服务对象来用）。
func featuresOf(s *Services) *Services {
	if s == nil {
		return &Services{}
	}
	return s
}

// Canonical：清单的规范写法——两格缩进、字段按登记的次序、末尾一个换行。同一条清单只有这一种写法，摘要值
// （文件内容的 SHA-256）才能比较。不转义 <、>、& 这三个字符（Go 缺省把它们写成 \u003c 这样的形式，与门户那一侧的
// 规范写法不同）。
func (d *RoutesDocument) Canonical() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
