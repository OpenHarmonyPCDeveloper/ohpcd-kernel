package api

// HTTP 入口：这一层替各条路由做的事——路由匹配（含 404 / 405 / 差一个斜杠的 307）、读请求体、
// 按声明顺序验身份依赖、校验路径 / 查询 / 请求头参数与请求体、把处理器交上来的结果装进信封、没预料的异常回 500。
// 业务在各条路由的处理器里（Server.Handlers），这一层不碰。
//
// 顺序（安全加固，这一处有意偏离 Python 版）：
//   - 身份依赖按声明顺序**先跑**，每一个不过就立刻回（401 / 403 / 422），后面的不再看——这时请求体一个字节都不读，
//     没带令牌的请求不能让服务端把请求体读完、解析一遍。路由表的 preBody 里还能登记属于端点函数、要在读请求体
//     之前就验的那一种核对（/v1/credentials/resolve 的临时令牌）。deps 里的 _fencing 不是身份依赖（它是端点函数的
//     请求头参数），仍在读完请求体之后跑（见 afterBodyDeps）；
//   - 身份通过之后读请求体（只有带请求体参数的路由读），读的时候套这条路由的上限（bodylimit.go）：申报的
//     Content-Length 超过上限 → 413，不读；读的过程中超过上限 → 413。其余照 FastAPI：空请求体 = 没有请求体；
//     Content-Type 是 JSON → json.loads（语法错 422「<位置>: JSON decode error」，别的异常 400
//     「There was an error parsing the body」）；不是 JSON（含没带 Content-Type）→ 原始字节，校验时报
//     「Input should be a valid dictionary or object …」；
//   - 路径参数 → 查询参数 → 请求头参数 → 请求体：全部校验完，422 的文案取第一条错误。
//
// 所以：身份不通过的请求，应答只取决于身份那一步（请求体有问题也看不出来）；身份通过的请求，应答与金样逐字相同。
//
// 这一层的另外三条规矩（见各自的说明）：
//   - 路径里有 `.` / `..` 段（含百分号解码之后）或反斜杠的请求一律 404，排在路由匹配之前（dotSegmentOrBackslash）；
//   - 身份与各类参数都校验通过之后，路径里应当是 UUID 写法的编号参数（名字以 _id 结尾）不是 UUID 的回 404，
//     不进处理器（pathIDNotUUID）；
//   - 管线读请求体有时限（bodyReadTimeout），处理器返回后排空没读完的请求体也有时限（bodyDrainGrace）。
//
// 这一层的行为由金样回放测试盯着（testdata/python_routes_golden.json，回放见 golden_routes_test.go）：
// 路由表、四张函数级的表、近八百条真实请求的应答。

import (
	"compress/gzip"
	"context"
	"crypto/hmac"
	"embed"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydvalid"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/starlette"
)

// bodyDepth：FastAPI 读请求体时 json.loads 的嵌套上限（见 py.JSONDepthLimit 处的说明）。按接入层同一条路径上
// （uvicorn 收请求，FastAPI 读请求体）实测的数取；控制面自己的边界没有金样，差一两层。
const bodyDepth = 9991

// Server：控制面的 HTTP 服务。Auth 是验身份用的配置与时钟；Ping 供就绪探针用；
// AuthenticateWorker 是 require_worker 里那一步（开一个会话、按令牌查工位身份）；Handlers 按端点函数名登记
// 各条路由的业务处理，探针（healthz / healthz_v1 / readyz）与接口文档三页不用登记；OnPanic 在处理中抛出没预料
// 的错时被调用，应答是 500。
type Server struct {
	Auth *Auth
	Ping func(ctx context.Context) bool
	// AuthenticateWorker：require_worker 里那一段——先开数据库会话（连不上就在这一步出错），再验工位令牌、查工位身份。
	AuthenticateWorker func(ctx context.Context, authorization *string) (*credential.WorkerIdentity, error)
	// AuthenticateTask：任务级接口（路由上标了 taskLevel）里 require_worker 的那一段（Runner 协议 1.3）——
	// Authorization 头里带的是任务级凭据就按它验，是工位令牌就照 AuthenticateWorker 那样验、再看这台工位还认不认
	// 工位令牌；并且核对请求路径里的任务编号、请求头里的栅栏代数与凭据里写的一致。
	// 没有接（nil）时这些路由与别的工位路由一样只认工位令牌（不连库的回放服务器就是这样）。
	AuthenticateTask func(ctx context.Context, authorization *string, scope TaskAuthScope) (*credential.TaskIdentity, error)
	// AuthenticateScoped：/v1/credentials/resolve 读请求体之前的那一步——验临时令牌（scoped token），查它还能不能用。
	// 交给路由表里登记了 preBody "_scoped_token" 的路由用（现在只有那一条）。
	AuthenticateScoped func(ctx context.Context, authorization *string) (*credential.ScopedIdentity, error)
	Handlers           map[string]Handler
	// Routes：功能包登记的路由（Services.FeatureRoutes）。第一次用到路由表时并进内核的路由表（route_register.go）；
	// 没有登记功能包时留空，路由表就是内核自己的那一张。
	Routes []Route
	// FeatureDocs：功能包登记的接口文档（Services.FeatureDocs），按登记的先后；与录下来的原文、内核的补充文件并成
	// /openapi.json 给出的文档（见 openAPIDoc）。没有登记功能包时留空，文档就是内核自己的那两部分并起来的。
	FeatureDocs [][]byte
	OnPanic     func(r *http.Request, v any)
	merged      []*route  // 并好的整张路由表（接口文档三页在前），第一次用到时并一次
	mergeOnce   sync.Once // 只并一次
	doc         []byte    // 并好的接口文档（openAPIDoc），第一次用到时并一次
	docErr      error
	docOnce     sync.Once
	// DocsEnabled：接口文档三页（/docs、/openapi.json、/docs/oauth2-redirect）登记不登记。由进程环境变量
	// OHPCD_DOCS_ENABLED=1 决定（control.DocsEnabled），缺省不登记。
	DocsEnabled bool
}

// 接口文档三页的原文：固定基线（Python 版按路由声明生成的 openapi.json 与两页 Swagger UI 录下来的），
// 路由金样回放测试（golden_routes_test.go）要求它们与 testdata/python_routes_golden.json 逐字相同。路由或模型有意
// 改动时，按新的预期更新 static/ 下的原文与金样里对应的条目。static/openapi-go.json 不是录的，
// 是内核的补充文件（基线里没有的内核接口与字段）；功能包的接口由功能包自己登记（Feature.OpenAPI）。
// 这几部分并起来才是 /openapi.json 给出的文档——合并规则见 openapi_overlay.go。
//
//go:embed static/openapi.json static/openapi-go.json static/docs.html static/oauth2-redirect.html
var docsFS embed.FS

// kernelOpenAPI：接口文档里内核自己的两部分——录下来的原文、补充文件（按这个次序）。
func kernelOpenAPI() [][]byte {
	base, err := docsFS.ReadFile("static/openapi.json")
	if err != nil {
		panic(err) // 编译进程序的文件读不到：只可能是嵌入的写法错了
	}
	supplement, err := docsFS.ReadFile("static/openapi-go.json")
	if err != nil {
		panic(err)
	}
	return [][]byte{base, supplement}
}

// openAPIDoc：这个服务给出的接口文档（/openapi.json）——录下来的原文、内核的补充文件、功能包登记的各部分
// （FeatureDocs），按这个次序并成一份（合并规则见 openapi_overlay.go）。第一次用到时并一次，之后一直用这一份。
// 并不了（补充文件或某个功能包登记的那一部分写得不对）时每次都得到同一个错；登记的时候已经核对过能并
// （Services.RegisterFeature），所以运行中不会走到这里。
func (s *Server) openAPIDoc() ([]byte, error) {
	s.docOnce.Do(func() {
		s.doc, s.docErr = MergeOpenAPI(append(kernelOpenAPI(), s.FeatureDocs...)...)
	})
	return s.doc, s.docErr
}

// ServeHTTP：http.Handler。
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tw := &trackingWriter{ResponseWriter: w}
	if r.Method == http.MethodHead {
		// HEAD 不写正文（uvicorn 与 net/http 都是这样）；应答头照常
		tw.ResponseWriter = &headWriter{ResponseWriter: w}
	}
	// raw：net/http 给的那一个 ResponseWriter。请求体超限时 http.MaxBytesReader 要通过它告诉服务端「这次请求过大」
	// （应答之后关连接，不再接着读剩下的请求体）——它只认这一个具体类型，套了别的包装就认不出来，所以单独带下去。
	raw := w
	defer func() {
		v := recover()
		if v == nil {
			return
		}
		// 读请求体时对端断了：net/http 的规矩是原样抛回去，它来关连接，不回 500 也不记日志
		if err, ok := v.(error); ok && err == http.ErrAbortHandler {
			panic(v)
		}
		if s.OnPanic != nil {
			s.OnPanic(r, v)
		}
		// 头已经写出去：写不进去就只能断连接，客户端看到的是截断
		if tw.wrote {
			panic(v)
		}
		// 500 是最外层发的：处理过程中设过的应答头都不算
		clear(w.Header())
		WriteInternal(tw)
		drainBodySoon(raw)
	}()
	s.serve(raw, tw, r)
	drainBodySoon(raw)
}

// bodyReadTimeout：请求管线读一个请求体的时限，从开始读那一刻算起（做法同接入层的
// bodyReadTimeout）。控制面的 JSON 请求体上限最大 1 MiB，60 秒内发完只要求约 17 kbit/s；过了时限还没发完的不是合法的
// 慢速上传，而是想占着连接的客户端。只管管线读请求体的那一步（resolve 的 readBody）：上传产物、上传作业日志由端点
// 自己流式地读，作业日志由端点流式地写，都不经过这一步。服务一级的 ReadTimeout 不设（它会把流式上传下载
// 整个算进去）。var 而不是 const：测试里调小它。
var bodyReadTimeout = 60 * time.Second

// bodyDrainGrace：处理器返回之后，net/http 替它读掉没读完的请求体时最多再等多久（同接入层的 bodyDrainGrace）。
// 能走到这一步的都是管线没有读完请求体的情形（没带令牌、点段路径、申报长度超限……），应答已经写出去了，
// 再等下去对谁都没有好处：取 5 秒，留出让已经在路上的那一段发完的余量。
var bodyDrainGrace = 5 * time.Second

// drainBodySoon：处理器返回之后给这条连接的读时限（见 bodyDrainGrace）。包过的 ResponseWriter 不一定支持设置读时限，
// 不支持（不连库的测试用的记录器）就不限时。
func drainBodySoon(raw http.ResponseWriter) {
	_ = http.NewResponseController(raw).SetReadDeadline(time.Now().Add(bodyDrainGrace))
}

// serve：Starlette Router.app 的规矩——第一个路径和方法都对的路由处理；只有路径对的记下第一个，都没对上的回 405；
// 再没有就试试补一个 / 去掉一个 / 的路径（任一路由在那种路径上对得上就 307 过去）；还没有就 404。
func (s *Server) serve(raw, w http.ResponseWriter, r *http.Request) {
	// 匹配在解过百分号转义的路径上做（Starlette 的 scope["path"]）；请求行里 ? 之前的那一段是原始路径
	rawPath, _, _ := strings.Cut(r.RequestURI, "?")
	path := py.UnquotePath(rawPath)
	// 带 `.` / `..` 段或反斜杠的路径一律 404，排在路由匹配之前（见 dotSegmentOrBackslash）
	if dotSegmentOrBackslash(rawPath) || dotSegmentOrBackslash(path) {
		WriteHTTPException(w, http.StatusNotFound, DetailNotFound, nil)
		return
	}
	var partial *route
	for _, rt := range s.routes() {
		args, ok := rt.match(path)
		if !ok {
			continue
		}
		if rt.allows(r.Method) {
			s.handle(raw, w, r, rt, args)
			return
		}
		if partial == nil {
			partial = rt
		}
	}
	if partial != nil {
		// Allow 头固定按声明的顺序写
		w.Header().Set("Allow", strings.Join(partial.methods, ", "))
		WriteHTTPException(w, http.StatusMethodNotAllowed, DetailMethodNotAllowed, nil)
		return
	}
	if path != "/" {
		alt := path + "/"
		if strings.HasSuffix(path, "/") {
			alt = strings.TrimRight(path, "/")
		}
		for _, rt := range s.routes() {
			if _, ok := rt.match(alt); ok { // 路径对、方法不对也算（Starlette 这里只看路径）
				w.Header().Set("Location", starlette.RedirectLocation(r, alt))
				w.Header().Set("Content-Length", "0") // RedirectResponse 自己写了这个头
				w.WriteHeader(http.StatusTemporaryRedirect)
				return
			}
		}
	}
	WriteHTTPException(w, http.StatusNotFound, DetailNotFound, nil)
}

// dotSegmentOrBackslash：路径的某一段是 `.` 或 `..`，或者路径里带反斜杠。
//
// 路由按原样匹配、不规范化，带点段的路径对不上任何路由（404）；入口处把它固定成明文规矩——门户转发层把浏览器的
// /control-api/<路径> 转成控制面的 /v1/<路径>，
// 用点段消掉前缀的写法（例如 /v1/../docs）会原样到达控制面。应答与对不上路由的 404 同形（Not Found），不跳转、不改写。
// 调用方对原始路径与百分号解码一次之后的路径各查一遍（%2e、%2e%2e、%5C 解码之后才是点段与反斜杠）；只解码一次，
// 同路由匹配。Runner 与接入层直连控制面时发的路径不带点段，不受影响。
func dotSegmentOrBackslash(path string) bool {
	if strings.Contains(path, "\\") {
		return true
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// match：路径对不对。Python 正则的 $ 也匹配串尾那一个换行之前，Go 的不认——先按原路径匹配，
// 不中再把串尾的那一个换行去掉试一次（带路径参数的路由第一次就能配上，参数里带着那个换行）。
func (rt *route) match(path string) ([]string, bool) {
	if m := rt.re.FindStringSubmatch(path); m != nil {
		return m[1:], true
	}
	if strings.HasSuffix(path, "\n") {
		if m := rt.re.FindStringSubmatch(path[:len(path)-1]); m != nil {
			return m[1:], true
		}
	}
	return nil, false
}

func (rt *route) allows(method string) bool {
	for _, m := range rt.methods {
		if m == method {
			return true
		}
	}
	return false
}

// handle：路由对上了、方法也对。
func (s *Server) handle(raw, w http.ResponseWriter, r *http.Request, rt *route, args []string) {
	if rt.plain {
		s.serveDocs(w, rt.path)
		return
	}
	switch rt.name {
	case "healthz", "healthz_v1":
		// 存活探针：进程活着，不连库
		WriteJSON(w, http.StatusOK, py.NewOD("ok", true, "service", "ohpcd-control"))
		return
	case "readyz":
		if s.Ping == nil {
			panic(&py.InternalError{Kind: "RuntimeError", Msg: "readyz 需要 Ping"})
		}
		dbOK := s.Ping(r.Context())
		status := http.StatusServiceUnavailable
		if dbOK {
			status = http.StatusOK
		}
		WriteJSON(w, status, py.NewOD("ok", dbOK, "db", dbOK))
		return
	}
	req, ok := s.resolve(raw, w, r, rt, args)
	if !ok {
		return
	}
	h := s.Handlers[rt.name]
	if h == nil {
		panic(&unwiredRoute{name: rt.name})
	}
	data, err := h(r.Context(), req)
	if err != nil {
		envelope, e := ErrorEnvelope(err)
		if e != nil {
			panic(e)
		}
		WriteResponse(w, envelope)
		return
	}
	if raw, ok := data.(*RawResponse); ok {
		// 端点返回的是 Response / StreamingResponse：不装信封，端点给什么就发什么
		raw.write(w, r.Header.Get("Accept-Encoding"))
		return
	}
	// 端点里加的应答头只随成功应答出去（FastAPI 把 Response 上的头并进最终应答；出错走的是异常处理器，不带它们）
	for name, values := range req.ResponseHeaders {
		w.Header()[name] = values
	}
	WriteOK(w, data)
}

// RawResponse：端点自己应答、不装信封（如作业日志的读取）。
// 成功时才有它：出错是业务错误，走信封。
type RawResponse struct {
	mediaType string      // media_type：Content-Type（不带 charset）
	headers   [][2]string // 端点给的其余应答头（Content-Length 等）
	body      func(w io.Writer) error
	// gzipable：这条路由的应答可以压缩——请求头 Accept-Encoding 里要了 gzip 时正文用 gzip 压缩（应答头
	// Content-Encoding: gzip、Vary: Accept-Encoding），边生成边压，只在内存里，不落文件。只有端点明确声明的路由
	// 才压（作业日志的下载）；没声明的路由不压缩。
	gzipable bool
}

// NewRawResponse：端点自己应答时的那一份（功能包的处理器用；内核自己的处理器直接写结构）。mediaType 是 Content-Type
// （不带 charset）；headers 是其余的应答头（Content-Length 等）；body 分块写正文；gzipable 见上面那一段。
func NewRawResponse(mediaType string, headers [][2]string, gzipable bool, body func(w io.Writer) error) *RawResponse {
	return &RawResponse{mediaType: mediaType, headers: headers, gzipable: gzipable, body: body}
}

// write：按 StreamingResponse 的规矩发应答：先应答头（Content-Type 排在端点给的头之后），再分块写正文。
// 正文写到一半出错（对端断开、读盘失败）：头已经出去了，只能断连接。
func (r *RawResponse) write(w http.ResponseWriter, acceptEncoding string) {
	compress := r.gzipable && acceptsGzip(acceptEncoding)
	for _, kv := range r.headers {
		// 压缩之后的长度与端点给的 Content-Length 对不上：不发它，正文由 net/http 分块发送
		if compress && strings.EqualFold(kv[0], "Content-Length") {
			continue
		}
		w.Header().Set(kv[0], kv[1])
	}
	w.Header().Set("Content-Type", r.mediaType)
	if r.gzipable {
		// 这个接口的应答随 Accept-Encoding 变化：两种情况都带上，缓存才知道不能混用
		if old := w.Header().Get("Vary"); old != "" && !strings.EqualFold(old, "Accept-Encoding") {
			w.Header().Set("Vary", old+", Accept-Encoding")
		} else {
			w.Header().Set("Vary", "Accept-Encoding")
		}
	}
	if compress {
		w.Header().Set("Content-Encoding", "gzip")
	}
	w.WriteHeader(http.StatusOK)
	if !compress {
		if err := r.body(w); err != nil {
			panic(http.ErrAbortHandler)
		}
		return
	}
	gz := gzip.NewWriter(w)
	err := r.body(gz)
	if closeErr := gz.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		panic(http.ErrAbortHandler)
	}
}

// acceptsGzip：请求头 Accept-Encoding 里有没有要 gzip（带 q=0 的不算）。
func acceptsGzip(acceptEncoding string) bool {
	for _, item := range strings.Split(acceptEncoding, ",") {
		name, params, _ := strings.Cut(item, ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		for _, p := range strings.Split(params, ";") {
			if k, v, _ := strings.Cut(strings.TrimSpace(p), "="); strings.EqualFold(k, "q") {
				q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				return err == nil && q > 0
			}
		}
		return true
	}
	return false
}

// unwiredRoute：路由表里有这条路由，但它的业务还没有登记处理器。
type unwiredRoute struct{ name string }

func (u *unwiredRoute) Error() string { return "路由 " + u.name + " 没有登记处理器" }

// resolve：验身份依赖 → 读请求体（套这条路由的上限）→ 校验各类参数。任何一步不过都已把应答写出去，返回 ok=false。
//
// 身份依赖在读请求体之前（安全加固，见文件头）：preBody 里登记的那几项先跑，再按声明顺序跑 deps 里的身份依赖；deps 里不是身份的那几项（afterBodyDeps）留到读完请求体之后。
// raw 是 net/http 给的原始 ResponseWriter（给 http.MaxBytesReader 用）。
func (s *Server) resolve(raw, w http.ResponseWriter, r *http.Request, rt *route, args []string) (*Request, bool) {
	req := &Request{
		HTTP:    r,
		Headers: py.NewHeaders(py.RawHeaders(r.Header)),
		Path:    map[string]string{},
		Query:   map[string]any{},
	}
	authorization, hasAuthorization := req.Headers.Get("authorization")
	var authHeader *string
	if hasAuthorization {
		authHeader = &authorization
	}
	// 身份先验：不过就应答、返回，下面读请求体的那一步走不到
	for _, dep := range rt.preBody {
		if !s.dependency(w, r, rt, args, dep, authHeader, req) {
			return nil, false
		}
	}
	for _, dep := range rt.deps {
		if afterBodyDeps[dep] {
			continue
		}
		if !s.dependency(w, r, rt, args, dep, authHeader, req) {
			return nil, false
		}
	}
	// 身份通过，才轮到请求体：先套上这条路由的上限（申报长度已经超过上限的在这里就回 413，不读），
	// 再由 readBody 读（带请求体参数的路由）。请求体由端点自己读的那两条（上传产物、上传作业日志）在这里不查：
	// 端点要先核对任务归属、栅栏令牌、租约，之后才做上限检查（Request.admitBody）
	limit := s.bodyLimit(rt)
	if rt.readsBody {
		req.bodyGate = &bodyGate{raw: raw, limit: limit}
	} else if err := admitBody(raw, r, limit); err != nil {
		writeEnvelope(w, err)
		return nil, false
	}
	var body any // 请求体：*py.OD（JSON 对象）、[]byte（不是 JSON 的原始字节）、nil（JSON 的 null）；hasBody 为假是没有请求体
	hasBody := false
	if rt.body != nil {
		// 读请求体限时（见 bodyReadTimeout）：从这一刻算起。包过的 ResponseWriter 不一定支持设置读时限，不支持就不限时
		_ = http.NewResponseController(raw).SetReadDeadline(time.Now().Add(bodyReadTimeout))
		var ok bool
		if body, hasBody, ok = s.readBody(w, r, rt, req.Headers); !ok {
			return nil, false
		}
	}
	// deps 里不是身份的那几项（见 afterBodyDeps）仍然在读完请求体之后跑：身份通过的请求，应答与金样逐字相同
	for _, dep := range rt.deps {
		if !afterBodyDeps[dep] {
			continue
		}
		if !s.dependency(w, r, rt, args, dep, authHeader, req) {
			return nil, false
		}
	}
	var errs []map[string]any
	for i, p := range rt.pathParams {
		v, issues := pydvalid.ValidateValue(p.Type, args[i])
		if len(issues) > 0 {
			errs = append(errs, paramIssues("path", p, issues)...)
			continue
		}
		req.Path[p.Name] = v.(string)
	}
	pairs := py.ParseQSL(r.URL.RawQuery)
	for _, p := range rt.queryParams {
		raw, present := lastPair(pairs, p.Alias)
		v, issues := paramValue(p, raw, present)
		errs = append(errs, paramIssues("query", p, issues)...)
		req.Query[p.Name] = v
	}
	for _, p := range rt.headerParams {
		raw, present := req.Headers.Get(p.Alias)
		// 请求头参数只校验（端点函数里用的是原始请求头里的那一个）
		_, issues := paramValue(p, raw, present)
		errs = append(errs, paramIssues("header", p, issues)...)
	}
	if rt.body != nil {
		switch obj := body.(type) {
		case *py.OD:
			validated, issues := validateBody(rt.body.Model, obj)
			errs = append(errs, BodyIssues(issues)...)
			req.Body = validated
			req.Raw = obj
			// 显式给了的顶层键（model_fields_set）：只认模型的字段，多出来的键不在那里
			req.Given = givenFields(rt.body.Model, obj)
		default:
			// JSON 的 null：可选请求体当成没给（业务里是 None），必填的照常过不了模型的校验
			if body == nil && rt.body.Optional {
				break
			}
			if !hasBody {
				errs = append(errs, IssueAt("missing", []any{"body"}, "Field required"))
			} else {
				errs = append(errs, IssueAt("model_attributes_type", []any{"body"},
					"Input should be a valid dictionary or object to extract fields from"))
			}
		}
	}
	if len(errs) > 0 {
		writeValidation(w, errs)
		return nil, false
	}
	// 身份与各类参数都通过了，只剩路径里的编号不是 UUID 写法：回 404，不进处理器（见 pathIDNotUUID）
	if pathIDNotUUID(rt, args) {
		writeEnvelope(w, domain.NotFound(pathIDNotFoundText))
		return nil, false
	}
	return req, true
}

// pathIDNotFoundText：路径里的编号不是 UUID 写法时固定回的文案——不回显请求里的原样。
const pathIDNotFoundText = "resource not found"

// pathIDExempt：不做「编号必须是 UUID」检查的路由（端点函数名）。新增例外要在这里显式登记，并由
// TestPathIDNotUUIDRule 钉住。
//
//   - webhook_key_for_ingress：接入层按密钥编号取验签密钥。约定是「密钥不存在 / 已吊销 → 200、data 为 null」，
//     编号不是 UUID 写法时端点不查库、同样回 200 与 null（回放金样里就有这一行）；改成 404 会改变这条机器接口的应答。
var pathIDExempt = map[string]bool{
	"webhook_key_for_ingress": true,
}

// pathIDNotUUID：路径里应当是 UUID 写法的参数（名字以 _id 结尾；name、version 这类不是）有没有不是 UUID 的。
//
// 这些参数在路由表里是普通的字符串，不经过端点里的语句去转换：写法不对的在这里统一拦下。只管用户接口——工位路由
// （身份依赖 require_worker，含任务级接口）不查，那里的应答与金样逐字相同（取源码包对任务号不是 UUID 的写法回 422 等）。
//
// 排在身份依赖与其余参数校验**之后**，所以：
//   - 身份不通过的请求应答不受它影响（仍是 401 / 403）——没带凭据访问编号写法不对的地址，看不出这个地址存不存在；
//   - 请求体、查询参数、请求头参数校验不过的请求应答不受它影响（仍是 422 / 400）；
//   - 只有身份与各类参数都通过、编号写法不对的请求回 404（端点自己对编号写法回的 422 也统一成 404）。
//
// 写法的认定与端点一致（control.ParseUUID：大写、带花括号、不带连字符的写法都算合法，端点会自己规范化）。
func pathIDNotUUID(rt *route, args []string) bool {
	if pathIDExempt[rt.name] {
		return false
	}
	for _, dep := range rt.deps {
		if dep == "require_worker" {
			return false
		}
	}
	for i, p := range rt.pathParams {
		if !strings.HasSuffix(p.Name, "_id") || i >= len(args) {
			continue
		}
		if _, err := control.ParseUUID(args[i]); err != nil {
			return true
		}
	}
	return false
}

// readBody：FastAPI 读请求体的规矩（只有带请求体参数的路由读；身份通过之后才读，r.Body 已经套着这条路由的上限）。
// 返回的 body 见 resolve 处的说明。读的过程中超过上限 → 413（与申报长度超限同一个应答）。
func (s *Server) readBody(w http.ResponseWriter, r *http.Request, rt *route, headers py.Headers) (body any, hasBody bool, ok bool) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeEnvelope(w, bodyTooLarge(s.bodyLimit(rt), 0))
			return nil, false, false
		}
		panic(http.ErrAbortHandler)
	}
	if len(raw) == 0 {
		return nil, false, true
	}
	contentType, _ := headers.Get("content-type")
	if contentType != "" && py.IsJSONContentType(contentType) {
		v, err := py.DecodeJSONOrderedLimit(raw, bodyDepth)
		if err == nil {
			return v, true, true
		}
		var je *py.JSONError
		if errors.As(err, &je) {
			writeValidation(w, []map[string]any{IssueAt("json_invalid", []any{"body", je.Pos}, "JSON decode error")})
			return nil, false, false
		}
		// 坏 UTF-8、嵌套太深：HTTPException(400)，不走信封
		WriteHTTPException(w, http.StatusBadRequest, "There was an error parsing the body", nil)
		return nil, false, false
	}
	return raw, true, true
}

// givenFields：请求体里显式给了、且是模型字段的顶层键（pydantic 的 model_fields_set：model_dump(exclude_unset=True)
// 按它决定哪些字段算给了）。校验没过时调用方不会用到它。
func givenFields(model string, obj *py.OD) map[string]bool {
	given := map[string]bool{}
	for _, key := range obj.Keys {
		if m := BodyModel(model); m == nil || fieldOf(m, key) {
			given[key] = true
		}
	}
	return given
}

// fieldOf：name 是不是这个模型的字段。
func fieldOf(m *pydvalid.Model, name string) bool {
	for i := range m.Fields {
		if m.Fields[i].Name == name {
			return true
		}
	}
	return false
}

// afterBodyDeps：路由表 deps 里不算「身份依赖」的那几项——仍在读完请求体之后跑。
// _fencing 是端点函数的请求头参数（X-Ohpcd-Fencing-Token），属于参数校验：带有效工位令牌、请求体
// 又读不懂的请求，回的是请求体的错，不是缺请求头的错。真正的身份依赖（require_*、_internal）与 preBody
// 里的那几项都在读请求体之前（见文件头）。路由表里新登记别的非身份依赖时要在这里登记，否则它会被提前到读请求体之前。
var afterBodyDeps = map[string]bool{
	"_fencing": true,
}

// TaskAuthScope：任务级接口上验身份时要用到的请求内容（Runner 协议 1.3）——凭据要与之核对的两项，以及审计要记的路径。
type TaskAuthScope struct {
	// PathTaskID：请求路径里的任务编号，还没校验的原样。凭据里的任务编号必须与它是同一个。
	PathTaskID string
	// FencingHeader：X-Ohpcd-Fencing-Token 请求头的原样；没带是 nil。凭据里的栅栏代数必须与它相等
	// （没带、或不是整数写法，留给读请求体之后的 _fencing 依赖回答 422）。
	FencingHeader *string
	// Path：这条路由在路由表里的路径（带 {task_id} 这种写法，不含编号）——审计事件 task_credential.rejected 记它。
	Path string
}

// taskAuthScope：从对上的路由、路径参数与请求头里取出上面三项。
func taskAuthScope(rt *route, args []string, req *Request) TaskAuthScope {
	scope := TaskAuthScope{Path: rt.path}
	for i, p := range rt.pathParams {
		if p.Name == "task_id" && i < len(args) {
			scope.PathTaskID = args[i]
		}
	}
	if raw, present := req.Headers.Get("x-ohpcd-fencing-token"); present {
		scope.FencingHeader = &raw
	}
	return scope
}

// dependency：路由表里登记的一个依赖（身份依赖，或 afterBodyDeps 里的请求头参数）。不过时把应答写出去、返回 false；
// 依赖里抛出的不是业务错误时 panic（回 500）。rt / args 是对上的路由与路径参数——只有任务级接口的 require_worker
// 用得到它们（见 Server.AuthenticateTask）。
func (s *Server) dependency(w http.ResponseWriter, r *http.Request, rt *route, args []string, dep string,
	authorization *string, req *Request) bool {
	var err error
	switch dep {
	case "require_admin_or_service":
		req.Auth.Principal, err = s.Auth.RequireAdminOrService(authorization)
	case "require_user_or_service":
		req.Auth.Principal, err = s.Auth.RequireUserOrService(authorization)
	case "require_user":
		var user *User
		if user, err = s.Auth.RequireUser(authorization); err == nil {
			req.Auth.Principal = user
		}
	case "require_admin":
		var user *User
		if user, err = s.Auth.RequireUser(authorization); err == nil {
			if user, err = s.Auth.RequireAdmin(user); err == nil {
				req.Auth.Principal = user
			}
		}
	case "require_approver":
		var user *User
		if user, err = s.Auth.RequireUser(authorization); err == nil {
			if user, err = s.Auth.RequireApprover(user); err == nil {
				req.Auth.Principal = user
			}
		}
	case "require_service":
		var service *Service
		if service, err = s.Auth.RequireService(authorization); err == nil {
			req.Auth.Principal = service
		}
	case "require_worker":
		if rt.taskLevel && s.AuthenticateTask != nil {
			// 任务级接口（Runner 协议 1.3）：任务级凭据与工位令牌都在这一步验，四种应答见 Server.AuthenticateTask
			var task *credential.TaskIdentity
			if task, err = s.AuthenticateTask(r.Context(), authorization, taskAuthScope(rt, args, req)); err == nil {
				req.Auth.Task = task
				req.Auth.Worker = &task.Worker
			}
		} else {
			if s.AuthenticateWorker == nil {
				panic(&py.InternalError{Kind: "RuntimeError", Msg: "require_worker 需要 AuthenticateWorker"})
			}
			req.Auth.Worker, err = s.AuthenticateWorker(r.Context(), authorization)
		}
	case "_fencing":
		raw, present := req.Headers.Get("x-ohpcd-fencing-token")
		req.Auth.Fencing, err = fencingToken(raw, present)
	case "_internal":
		err = checkInternalToken(s.Auth.Settings.InternalToken, authorization)
	case "_scoped_token":
		// /v1/credentials/resolve 的临时令牌：在读请求体之前验
		if s.AuthenticateScoped == nil {
			panic(&py.InternalError{Kind: "RuntimeError", Msg: "_scoped_token 需要 AuthenticateScoped"})
		}
		req.Auth.Scoped, err = s.AuthenticateScoped(r.Context(), authorization)
	default:
		panic(&py.InternalError{Kind: "RuntimeError", Msg: "路由表里有不认识的身份依赖 " + dep})
	}
	if err != nil {
		writeEnvelope(w, err)
		return false
	}
	return true
}

// fencingToken：_fencing 依赖的正文。头缺失、或不是整数写法 → 422 的校验错误；
// 合法时是任意大的整数（不设位数上限）。
func fencingToken(raw string, present bool) (*big.Int, error) {
	if !present {
		return nil, domain.Validation("缺少 X-Ohpcd-Fencing-Token 头")
	}
	n, err := py.IntBigFromString(raw)
	if err != nil {
		return nil, domain.Validation("X-Ohpcd-Fencing-Token 必须是整数") // 解析不了的原因不区分，都是这一条校验错误
	}
	return n, nil
}

// checkInternalToken：/internal/verifications 的内部令牌（_internal 依赖）。没配内部令牌、或对不上 → 401；
// 两侧只要有一边带非 ASCII 字符，比较就是 TypeError（没人接，回 500）。
func checkInternalToken(expected *string, authorization *string) error {
	supplied := ""
	if authorization != nil {
		if lower := py.Lower(*authorization); strings.HasPrefix(lower, "bearer ") {
			supplied = py.Strip((*authorization)[7:])
		}
	}
	if expected == nil || *expected == "" {
		return domain.UnauthorizedCode(CodeAuthInvalidToken, "内部令牌无效")
	}
	if !isASCII(supplied) || !isASCII(*expected) {
		return &py.InternalError{Kind: "TypeError", Msg: "comparing strings with non-ASCII characters is not supported"}
	}
	if !hmac.Equal([]byte(supplied), []byte(*expected)) {
		return domain.UnauthorizedCode(CodeAuthInvalidToken, "内部令牌无效")
	}
	return nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// paramValue：一个查询 / 请求头参数的值——带了就按类型校验；没带取缺省值（缺省值不再过校验，同 FastAPI）。
func paramValue(p Param, raw string, present bool) (any, []pydvalid.Issue) {
	if !present {
		return p.Default, nil
	}
	return pydvalid.ValidateValue(p.Type, raw)
}

// lastPair：查询串里同名的最后一个值（同名只留最后一个）。
func lastPair(pairs [][2]string, key string) (string, bool) {
	var value string
	found := false
	for _, kv := range pairs {
		if kv[0] == key {
			value, found = kv[1], true
		}
	}
	return value, found
}

// paramIssues：参数的校验问题 → FastAPI 的错误清单里的样子（位置是 "query" / "header" / "path" 加参数名）。
func paramIssues(where string, p Param, issues []pydvalid.Issue) []map[string]any {
	out := make([]map[string]any, 0, len(issues))
	for _, is := range issues {
		out = append(out, map[string]any{"type": is.Type, "loc": []any{where, p.Alias}, "msg": is.Msg})
	}
	return out
}

func IssueAt(typ string, loc []any, msg string) map[string]any {
	return map[string]any{"type": typ, "loc": loc, "msg": msg}
}

func writeValidation(w http.ResponseWriter, errs []map[string]any) {
	writeEnvelope(w, &ValidationError{Errors: errs})
}

// writeEnvelope：业务错误 → 应答。不是业务错误（或是 500 那一类的内部错误）就 panic 出去，由顶层回 500。
func writeEnvelope(w http.ResponseWriter, err error) {
	envelope, e := ErrorEnvelope(err)
	if e != nil {
		panic(e)
	}
	WriteResponse(w, envelope)
}

// serveDocs：接口文档三页（FastAPI 自带的两个路由 + openapi.json）。两个 HTML 页的正文是录下来的原文，只换
// Content-Type。openapi.json 给的是这个服务并好的文档（openAPIDoc）——比录下来的那一份多出补充的与功能包登记的
// 接口和字段，docs.html 那一页读的就是它。
func (s *Server) serveDocs(w http.ResponseWriter, path string) {
	name, contentType := "", ""
	var body []byte
	switch path {
	case "/openapi.json":
		name, contentType = "static/openapi.json", "application/json"
		merged, err := s.openAPIDoc()
		if err != nil {
			panic(&py.InternalError{Kind: "RuntimeError", Msg: "合并接口文档失败（" + name + " + static/openapi-go.json + 功能包登记的部分）：" + err.Error()})
		}
		body = merged
	case "/docs":
		name, contentType = "static/docs.html", "text/html; charset=utf-8"
	case "/docs/oauth2-redirect":
		name, contentType = "static/oauth2-redirect.html", "text/html; charset=utf-8"
	default:
		panic(&py.InternalError{Kind: "RuntimeError", Msg: "接口文档路由 " + path + " 没有对应的页面"})
	}
	if body == nil {
		raw, err := docsFS.ReadFile(name)
		if err != nil {
			panic(&py.InternalError{Kind: "RuntimeError", Msg: "读不到接口文档页面 " + name})
		}
		body = raw
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// trackingWriter：记下应答有没有开始写（状态行或正文）。顶层的恢复处理器据此决定 500 还写不写得进去。
type trackingWriter struct {
	http.ResponseWriter
	wrote bool
}

func (t *trackingWriter) WriteHeader(code int) {
	t.wrote = true
	t.ResponseWriter.WriteHeader(code)
}

func (t *trackingWriter) Write(p []byte) (int, error) {
	t.wrote = true
	return t.ResponseWriter.Write(p)
}

func (t *trackingWriter) Unwrap() http.ResponseWriter { return t.ResponseWriter }

// headWriter：HEAD 请求的正文不写出去。
type headWriter struct {
	http.ResponseWriter
}

func (h *headWriter) Write(p []byte) (int, error) { return len(p), nil }
