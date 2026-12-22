package api

// 功能包登记的路由怎么并进路由表（设计文档 docs/server-split.md 第 6.1 节「名字与路由前缀」「路由」两行）。
//
// 内核的路由表（routes.go 的 routeTable）只有内核自己的路由。CI 与 AI 的路由各自登记（feature_ci.go、feature_ai.go），
// 装配时由 Services.FeatureRoutes 取出、交给 Server.Routes，第一次用到路由表时并成这个进程的那一张：每条登记的路由排在
// 它的锚点（Route.After，内核的一条路由）之后，锚点相同的按登记的先后，没写锚点的排在最后。并出来的顺序与拆分之前
// 完全一样：内核自己的那 90 条由 TestRoutesBeforeSplit_KernelRows 拿拆分前存下的清单（testdata/routes_before_split.json，
// 只留了属于内核的那一部分）逐条比对，拆分以后内核新加的接口（routes.go 的 kernelStatusRoutes）不比；并进功能包的路由之后
// 的整张表在带 AI 的构建里比（AI 仓库根包的 before_split_test.go）。

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Route：功能包登记的一条路由。各项的意思与内核路由表里的那条相同（routes.go 的 route）。
type Route struct {
	// Name：端点名。不能与别的路由重名。
	Name string
	Path string
	// Methods：这条路由应答的方法，按声明的顺序写进 405 的 Allow 头。
	Methods []string
	// Deps：身份依赖，按执行的先后。能写的名字见 featureDeps。
	Deps []string
	// InSchema：进不进接口文档。只给核对用——接口文档是静态文件，不按路由表生成。
	InSchema bool
	// GoOnly：不在路由金样里（不进「与金样一致」的比对，见 isGoOnlyRoute）。
	GoOnly bool
	// TaskLevel：工位侧的任务级接口——require_worker 这一步认任务级凭据（Runner 协议 1.3）。路径必须在
	// /v1/runners/tasks/{task_id}/ 下面，身份依赖必须是 WorkerDeps。
	TaskLevel bool
	// MinProtocolMinor：任务级接口要求的最低 Runner 协议次版本。0：协议 1.0 就有；1、2：协议 1.1、1.2 加的。
	MinProtocolMinor int
	PathParams       []Param
	QueryParams      []Param
	HeaderParams     []Param
	// Body：请求体参数；nil 表示这条路由没有请求体参数。
	Body *BodyParam
	// NewQuery：查询参数里排在最后面的这么多个不在路由金样里（见 route.newQuery）。
	NewQuery int
	// BodyLimit：读请求体的上限类别（bodylimit.go）。没写的按小 JSON 算。
	BodyLimit BodyLimit
	// ReadsBody：请求体由端点自己读（上传产物、上传作业日志），管线不替它读。
	ReadsBody bool
	// Portal：登记为「门户可以转发」——浏览器经门户的请求可以转到这一条路由。缺省不转发。登记为可以转发的路由必须
	// 同时满足四个条件（见 portalProblem）：路径在 /v1/ 之下；方法是 GET、POST、PUT、PATCH、DELETE 之一；身份依赖里
	// 没有只认机器的那几种；不是工位侧任务级接口。不满足却登记为可以转发的，登记时按登记错误报出来。
	//
	// 每条路由显式写出，不按身份依赖推断：有不带身份依赖、却不能让浏览器经门户转发的路由（工位登记接口
	// POST /v1/runners/register 凭请求体里的登记票据），新加的路由没有写这一项就不会被转发。
	Portal bool

	// Handler：这条路由的业务处理。内核给每条路由的处理器包一层统一的出口（handlers.withAuthzAudit），所以这里给
	// 不带那一层的处理器，装配时由内核来包。
	Handler Handler
	// After：这条路由排在内核的哪一条路由之后（端点名）。留空排在最后。
	After string

	// owner：登记这条路由的功能包的名字，由 Services.FeatureRoutes 填上（清单里每条路由写明所属的功能包）。
	owner string
}

// featureDeps：功能包登记路由时能写的身份依赖——Server.dependency 认的那些里，去掉只给内核那条路由用的 _scoped_token
// （/v1/credentials/resolve 在读请求体之前的核对，登记在内核路由的 preBody 里）。
var featureDeps = []string{
	"require_admin_or_service", "require_user_or_service", "require_user", "require_admin", "require_approver",
	"require_service", "require_worker", "_fencing", "_internal",
}

// isMethod：方法名的写法（只含大写字母与连字符）。
func isMethod(m string) bool {
	if m == "" {
		return false
	}
	for _, c := range m {
		if !(c >= 'A' && c <= 'Z') && c != '-' {
			return false
		}
	}
	return true
}

// underPrefix：路径是不是落在前缀之下。前缀以 / 结尾的按字面开头算；不以 / 结尾的，路径与它相同、或者以它加 / 开头
// （/v1/runs 之下是 /v1/runs 与 /v1/runs/…，不是 /v1/runs-foo）。路由前缀按路径的段写：/v1/runs，不写成 /v1/runs/。
func underPrefix(path, prefix string) bool {
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(path, prefix)
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// checkRoutes：登记之前核对一个功能包的路由前缀与路由（设计文档第 6.1 节）：
//
//   - 前缀是以 / 开头的路径；不同功能包的前缀互不包含；
//   - 路由的名字、路径与方法不与内核的路由和已登记的路由重复；
//   - 每条路径落在自己登记的某一个前缀之下，或者标成了工位侧任务级接口（见 Route.check）。
func (s *Services) checkRoutes(f Feature) error {
	for _, prefix := range f.RoutePrefixes {
		if !strings.HasPrefix(prefix, "/") {
			return fmt.Errorf("路由前缀 %q 不是以 / 开头的路径", prefix)
		}
	}
	for _, known := range s.features {
		for _, a := range known.RoutePrefixes {
			for _, b := range f.RoutePrefixes {
				if underPrefix(a, b) || underPrefix(b, a) {
					return fmt.Errorf("路由前缀 %q 与功能包 %s 的 %q 有包含关系", b, known.Name, a)
				}
			}
		}
	}
	names, paths := map[string]bool{}, map[string]bool{}
	for _, rt := range routeTable {
		names[rt.name] = true
		for _, m := range rt.methods {
			paths[rt.path+" "+m] = true
		}
	}
	for _, known := range s.features {
		for _, r := range known.Routes {
			names[r.Name] = true
			for _, m := range r.Methods {
				paths[r.Path+" "+m] = true
			}
		}
	}
	for _, r := range f.Routes {
		// 先看这一条自己写得全不全，再看与别的路由重不重复（文档页那三条没有名字，空名字在这里会被当成重名）
		if err := r.check(f); err != nil {
			return fmt.Errorf("路由 %s：%w", r.Name, err)
		}
		if names[r.Name] {
			return fmt.Errorf("路由 %s 的名字已经有了", r.Name)
		}
		for _, m := range r.Methods {
			if paths[r.Path+" "+m] {
				return fmt.Errorf("路由 %s：%s %s 已经有了", r.Name, m, r.Path)
			}
			paths[r.Path+" "+m] = true
		}
		names[r.Name] = true
	}
	return nil
}

// check：一条登记的路由合不合规（见 checkRoutes）。
func (r Route) check(f Feature) error {
	if r.Name == "" {
		return errors.New("没有给名字")
	}
	if r.Handler == nil {
		return errors.New("没有给处理器")
	}
	if !strings.HasPrefix(r.Path, "/") {
		return errors.New("路径不是以 / 开头")
	}
	if len(r.Methods) == 0 {
		return errors.New("没有给方法")
	}
	for _, m := range r.Methods {
		if !isMethod(m) {
			return fmt.Errorf("方法 %q 的写法不对", m)
		}
	}
	for _, dep := range r.Deps {
		if !slices.Contains(featureDeps, dep) {
			return fmt.Errorf("身份依赖 %q 不是内核认的名字", dep)
		}
	}
	if r.Portal {
		if problem := portalProblem(r.Path, r.Methods, r.Deps, r.TaskLevel); problem != "" {
			return errors.New("登记为门户可以转发，但" + problem)
		}
	}
	if r.TaskLevel {
		if !strings.HasPrefix(r.Path, protocol11WorkerPrefix) {
			return fmt.Errorf("标成了工位侧任务级接口，路径却不在 %s 下面", protocol11WorkerPrefix)
		}
		if !slices.Equal(r.Deps, WorkerDeps) {
			return fmt.Errorf("工位侧任务级接口的身份依赖是 %v，应为 %v", r.Deps, WorkerDeps)
		}
	} else if !slices.ContainsFunc(f.RoutePrefixes, func(prefix string) bool { return underPrefix(r.Path, prefix) }) {
		return errors.New("路径不在登记的任何一个路由前缀下面，也没有标成工位侧任务级接口")
	}
	if r.After != "" && routesByName[r.After] == nil {
		return fmt.Errorf("锚点 %s 不是内核的路由", r.After)
	}
	if r.BodyLimit < LimitDefault || r.BodyLimit > LimitJobLog {
		return fmt.Errorf("请求体上限的类别 %d 不存在", r.BodyLimit)
	}
	return nil
}

// compile：按登记做出路由表里的那一条。登记时核对过的项（见 check）这里不再核对。
func (r Route) compile() *route {
	return &route{
		path:          r.Path,
		methods:       r.Methods,
		name:          r.Name,
		inSchema:      r.InSchema,
		goOnly:        r.GoOnly,
		deps:          r.Deps,
		pathParams:    r.PathParams,
		queryParams:   r.QueryParams,
		headerParams:  r.HeaderParams,
		body:          r.Body,
		re:            compilePath(r.Path),
		newQuery:      r.NewQuery,
		taskLevel:     r.TaskLevel,
		protocolMinor: r.MinProtocolMinor,
		limit:         r.BodyLimit,
		readsBody:     r.ReadsBody,
		portal:        r.Portal,
		owner:         r.owner,
	}
}

// mergeRoutes：内核的路由表加上功能包登记的路由（见文件头）。
func mergeRoutes(kernel []*route, extra []Route) []*route {
	after := map[string][]*route{}
	var last []*route
	for _, r := range extra {
		if r.After != "" && routesByName[r.After] == nil {
			// 登记的时候核对过（Route.check）；走到这里说明 Server.Routes 不是 Services.FeatureRoutes 给的
			panic(fmt.Sprintf("api: 路由 %s 的锚点 %s 不是内核的路由", r.Name, r.After))
		}
		rt := r.compile()
		if r.After == "" {
			last = append(last, rt)
		} else {
			after[r.After] = append(after[r.After], rt)
		}
	}
	out := make([]*route, 0, len(kernel)+len(extra))
	for _, rt := range kernel {
		out = append(out, rt)
		out = append(out, after[rt.name]...)
	}
	return append(out, last...)
}

// FeatureRoutes：登记了的功能包的路由，按登记的先后。装配时交给 Server.Routes。每条路由记下登记它的功能包的名字
// （Route.owner），路由登记清单里写明所属的功能包。
func (s *Services) FeatureRoutes() []Route {
	var out []Route
	for _, f := range s.features {
		for _, r := range f.Routes {
			r.owner = f.Name
			out = append(out, r)
		}
	}
	return out
}
