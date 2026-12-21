package api

// 接口文档（/openapi.json）的合并：录下来的原文（static/openapi.json，不改；属于功能包的条目不放在这里，由功能包
// 登记的那一部分带来）+ 内核的补充文件（static/openapi-go.json）+ 各个功能包登记的那一部分（Feature.OpenAPI，
// 按登记的先后）→ 实际给出的文档。
// 合并按这个次序一份一份并进去（MergeOpenAPI），每个服务在第一次用到时做一次（见 server.go 的 openAPIDoc）。
//
// 补充的部分与原文是同一种结构（OpenAPI 文档），只写多出来的东西：
//   - paths：原文没有的路径整条加进去；原文有的路径按方法分——原文没有的方法整个加进去；原文也有的方法
//     （补充的部分给它加了查询参数或应答）只能动两处：
//     parameters：按补充的部分里的顺序追加在这个方法的参数表末尾，按 (in, name) 去重——原文已有的参数不重复、
//     不改动；只认查询参数（路径参数与请求头参数以原文为准）；
//     responses：按状态码加入或原位替换；这个方法里别的状态码不动。
//     原文已有的方法上写了别的键（summary、requestBody……）算错——原文里的那些不许改。
//   - components.schemas：原文没有的数据结构整个加进去；原文有的只追加它缺的属性（properties），已有的属性与
//     required 不动；写别的键算错。
//   - 其余顶层内容（openapi、info、……）一律取原文，补充的部分里出现即错。
//
// 补充的部分不是合法 JSON、结构不对、违反上面哪一条，都报错，不悄悄跳过。输出是确定的：同样的几份输入，合并出来
// 的字节一样（原文的键序与写法原样保留，新内容按补充的部分里的次序排在末尾）。

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// openapiHTTPMethods：路径条目里算「操作」的键（OpenAPI 规定的八个，小写）。路径条目里别的键（summary、
// parameters……）不算操作，补充的部分里也不许写。
var openapiHTTPMethods = map[string]bool{
	"get": true, "put": true, "post": true, "delete": true, "options": true, "head": true, "patch": true, "trace": true,
}

// MergeOpenAPI：把几份文档按先后的次序并成一份——第一份是原文，其后的每一份按补充的部分的规矩并进去（规矩见本文件
// 开头，每一次合并见 mergeOpenAPI）。返回合并后的文档（紧凑 JSON）。几份输入都不改；有任何不对就返回错误，说明是
// 第几份的问题，这时不返回文档。一份都没给也是错误。
func MergeOpenAPI(parts ...[]byte) ([]byte, error) {
	if len(parts) == 0 {
		return nil, errors.New("接口文档：一份文档都没有给")
	}
	doc := parts[0]
	for n, part := range parts[1:] {
		var err error
		if doc, err = mergeOpenAPI(doc, part); err != nil {
			return nil, fmt.Errorf("第 %d 份：%w", n+2, err)
		}
	}
	return doc, nil
}

// openapiPartOperations：一份补充的部分里登记的操作（「方法 路径」，方法大写），按文档里的次序。只读结构，不核对
// 合并的规矩；结构不对（不是 JSON 对象、paths 不是对象、条目里不是操作）时返回错误。
func openapiPartOperations(part []byte) ([]string, error) {
	if key, dup := jsonDuplicateKey(part); dup {
		return nil, fmt.Errorf("有重复的键 %q", key)
	}
	doc, err := decodeOpenAPIDoc(part, "接口文档")
	if err != nil {
		return nil, err
	}
	for _, key := range doc.Keys {
		if key != "paths" && key != "components" {
			return nil, fmt.Errorf("顶层只能有 paths 与 components（其余以原文为准），多出 %q", key)
		}
	}
	var out []string
	if v, ok := doc.Get("paths"); ok {
		for _, path := range v.(*py.OD).Keys {
			item, ok := v.(*py.OD).Vals[path].(*py.OD)
			if !ok {
				return nil, fmt.Errorf("路径 %s 的条目必须是对象", path)
			}
			for _, method := range item.Keys {
				if !openapiHTTPMethods[method] {
					return nil, fmt.Errorf("路径 %s 的条目里只能写 HTTP 方法（小写），多出 %q", path, method)
				}
				out = append(out, strings.ToUpper(method)+" "+path)
			}
		}
	}
	return out, nil
}

// mergeOpenAPI：把补充文件 overlay 并进原文 base，返回合并后的文档（紧凑 JSON，与原文同一种写法）。
// 两份输入都不改；有任何不对就返回错误，这时不返回文档。
func mergeOpenAPI(base, overlay []byte) ([]byte, error) {
	if key, dup := jsonDuplicateKey(overlay); dup {
		return nil, fmt.Errorf("补充文件里有重复的键 %q", key)
	}
	doc, err := decodeOpenAPIDoc(base, "原文")
	if err != nil {
		return nil, err
	}
	if _, ok := doc.Get("paths"); !ok {
		return nil, fmt.Errorf("原文里没有 paths")
	}
	over, err := decodeOpenAPIDoc(overlay, "补充文件")
	if err != nil {
		return nil, err
	}
	for _, key := range over.Keys {
		if key != "paths" && key != "components" {
			return nil, fmt.Errorf("补充文件的顶层只能有 paths 与 components（其余以原文为准），多出 %q", key)
		}
	}
	if err := mergeOpenAPISchemas(doc, over); err != nil {
		return nil, err
	}
	if err := mergeOpenAPIPaths(doc, over); err != nil {
		return nil, err
	}
	out, err := py.Dumps(doc)
	if err != nil {
		return nil, fmt.Errorf("合并后的文档写不出来：%w", err)
	}
	return []byte(out), nil
}

// decodeOpenAPIDoc：读一份文档。顶层必须是 JSON 对象；paths、components、components.schemas 写了的话必须是对象
// （这一步只管类型，内容上的规矩在合并的两步里）。
func decodeOpenAPIDoc(data []byte, what string) (*py.OD, error) {
	v, err := py.DecodeJSONOrdered(data)
	if err != nil {
		return nil, fmt.Errorf("%s不是合法的 JSON：%w", what, err)
	}
	doc, ok := v.(*py.OD)
	if !ok {
		return nil, fmt.Errorf("%s的顶层必须是 JSON 对象", what)
	}
	if v, ok := doc.Get("paths"); ok {
		if _, ok := v.(*py.OD); !ok {
			return nil, fmt.Errorf("%s的 paths 必须是对象", what)
		}
	}
	if v, ok := doc.Get("components"); ok {
		components, ok := v.(*py.OD)
		if !ok {
			return nil, fmt.Errorf("%s的 components 必须是对象", what)
		}
		if v, ok := components.Get("schemas"); ok {
			if _, ok := v.(*py.OD); !ok {
				return nil, fmt.Errorf("%s的 components.schemas 必须是对象", what)
			}
		}
	}
	return doc, nil
}

// mergeOpenAPISchemas：数据结构。先做这一步还是先做路径不影响结果（两处互不相干）。
func mergeOpenAPISchemas(doc, overlay *py.OD) error {
	v, ok := overlay.Get("components")
	if !ok {
		return nil
	}
	for _, key := range v.(*py.OD).Keys {
		if key != "schemas" {
			return fmt.Errorf("补充文件的 components 里只能有 schemas，多出 %q", key)
		}
	}
	v, ok = v.(*py.OD).Get("schemas")
	if !ok {
		return nil
	}
	added := v.(*py.OD)
	if len(added.Keys) == 0 {
		return nil
	}
	var docSchemas *py.OD
	if v, ok := doc.Get("components"); ok {
		schemas, _ := v.(*py.OD).Get("schemas")
		docSchemas, _ = schemas.(*py.OD)
	}
	if docSchemas == nil {
		// 原文没有 components 或者没有 schemas：补上（排在顶层键的末尾）
		docSchemas = py.NewOD()
		if v, ok := doc.Get("components"); ok {
			v.(*py.OD).Set("schemas", docSchemas)
		} else {
			doc.Set("components", py.NewOD("schemas", docSchemas))
		}
	}
	for _, name := range added.Keys {
		schema, ok := added.Vals[name].(*py.OD)
		if !ok {
			return fmt.Errorf("补充文件里的数据结构 %s 必须是对象", name)
		}
		existing, ok := docSchemas.Vals[name].(*py.OD)
		if !ok {
			if _, there := docSchemas.Get(name); there {
				return fmt.Errorf("原文里的数据结构 %s 不是对象，没法给它追加属性", name)
			}
			docSchemas.Set(name, schema)
			continue
		}
		if err := mergeOpenAPISchema(name, existing, schema); err != nil {
			return err
		}
	}
	return nil
}

// mergeOpenAPISchema：给原文已有的数据结构 base 追加 overlay 里的属性。overlay 里只能有 properties；base 已有的
// 属性、required 及别的键都不动。
func mergeOpenAPISchema(name string, base, overlay *py.OD) error {
	for _, key := range overlay.Keys {
		if key != "properties" {
			return fmt.Errorf("补充文件里原文已有的数据结构 %s 只能写 properties（已有的属性与 required 不改），多出 %q", name, key)
		}
	}
	v, ok := overlay.Get("properties")
	if !ok {
		return nil
	}
	added, ok := v.(*py.OD)
	if !ok {
		return fmt.Errorf("补充文件里数据结构 %s 的 properties 必须是对象", name)
	}
	if len(added.Keys) == 0 {
		return nil
	}
	var baseProps *py.OD
	if v, ok := base.Get("properties"); ok {
		var ok2 bool
		if baseProps, ok2 = v.(*py.OD); !ok2 {
			return fmt.Errorf("原文里数据结构 %s 的 properties 不是对象", name)
		}
	} else {
		baseProps = py.NewOD()
		base.Set("properties", baseProps)
	}
	for _, prop := range added.Keys {
		if _, ok := added.Vals[prop].(*py.OD); !ok {
			return fmt.Errorf("补充文件里数据结构 %s 的属性 %s 必须是对象（一个 JSON Schema）", name, prop)
		}
		if _, there := baseProps.Get(prop); !there {
			baseProps.Set(prop, added.Vals[prop])
		}
	}
	return nil
}

// mergeOpenAPIPaths：路径与操作。原文里已有的路径 / 方法按 openapi_overlay.go 开头的规矩合并，其余整条加进
// paths 的末尾。
func mergeOpenAPIPaths(doc, overlay *py.OD) error {
	v, ok := overlay.Get("paths")
	if !ok {
		return nil
	}
	overlayPaths := v.(*py.OD)
	docPaths, _ := doc.Get("paths")
	base := docPaths.(*py.OD)
	for _, path := range overlayPaths.Keys {
		item, ok := overlayPaths.Vals[path].(*py.OD)
		if !ok {
			return fmt.Errorf("补充文件里路径 %s 的条目必须是对象", path)
		}
		if len(item.Keys) == 0 {
			return fmt.Errorf("补充文件里路径 %s 的条目里没有操作", path)
		}
		// 先核对整条，再动原文
		for _, method := range item.Keys {
			if !openapiHTTPMethods[method] {
				return fmt.Errorf("补充文件里路径 %s 的条目里只能写 HTTP 方法（小写），多出 %q", path, method)
			}
			if _, ok := item.Vals[method].(*py.OD); !ok {
				return fmt.Errorf("补充文件里的 %s %s 必须是对象", strings.ToUpper(method), path)
			}
		}
		// 原文里有没有这条路径要按键查：有而条目不是对象的话下面报错，不能当成「新路径」把它盖掉
		v, there := base.Get(path)
		if !there {
			base.Set(path, item)
			continue
		}
		existing, ok := v.(*py.OD)
		if !ok {
			return fmt.Errorf("原文里路径 %s 的条目不是对象，没法并入补充文件", path)
		}
		for _, method := range item.Keys {
			baseOp, has := existing.Get(method)
			if !has {
				existing.Set(method, item.Vals[method])
				continue
			}
			op, ok := baseOp.(*py.OD)
			if !ok {
				return fmt.Errorf("原文里的操作 %s %s 不是对象，没法并入补充文件", strings.ToUpper(method), path)
			}
			if err := mergeOpenAPIOperation(method, path, op, item.Vals[method].(*py.OD)); err != nil {
				return err
			}
		}
	}
	return nil
}

// mergeOpenAPIOperation：给原文已有的操作 base 并上 overlay（method、path 只用来写错误说明）。overlay 里只能有
// parameters 与 responses：查询参数追加（去重），应答按状态码加入或替换。先核对后改。
func mergeOpenAPIOperation(method, path string, base, overlay *py.OD) error {
	for _, key := range overlay.Keys {
		if key != "parameters" && key != "responses" {
			return fmt.Errorf("补充文件里原文已有的操作 %s %s 只能写 parameters 与 responses（其余以原文为准），多出 %q",
				strings.ToUpper(method), path, key)
		}
	}
	what := strings.ToUpper(method) + " " + path
	var params []any
	if v, ok := overlay.Get("parameters"); ok {
		var ok2 bool
		if params, ok2 = v.([]any); !ok2 {
			return fmt.Errorf("补充文件里 %s 的 parameters 必须是数组", what)
		}
		for _, item := range params {
			p, ok := item.(*py.OD)
			if !ok {
				return fmt.Errorf("补充文件里 %s 的每个参数必须是对象", what)
			}
			name, _ := p.Get("name")
			in, _ := p.Get("in")
			if s, ok := name.(string); !ok || s == "" {
				return fmt.Errorf("补充文件里 %s 的参数缺 name", what)
			}
			if s, ok := in.(string); !ok || s != "query" {
				return fmt.Errorf("补充文件里 %s 的参数 %s 的 in 只能是 query（路径参数与请求头参数以原文为准）", what, name)
			}
		}
	}
	var responses *py.OD
	if v, ok := overlay.Get("responses"); ok {
		var ok2 bool
		if responses, ok2 = v.(*py.OD); !ok2 {
			return fmt.Errorf("补充文件里 %s 的 responses 必须是对象", what)
		}
		for _, code := range responses.Keys {
			if _, ok := responses.Vals[code].(*py.OD); !ok {
				return fmt.Errorf("补充文件里 %s 的应答 %s 必须是对象", what, code)
			}
		}
	}
	if len(params) > 0 {
		var baseParams []any
		if v, ok := base.Get("parameters"); ok {
			var ok2 bool
			if baseParams, ok2 = v.([]any); !ok2 {
				return fmt.Errorf("原文里 %s 的 parameters 不是数组", what)
			}
		}
		appended := false
		for _, item := range params {
			p := item.(*py.OD)
			name := p.Vals["name"].(string)
			if openapiHasParam(baseParams, name) {
				continue
			}
			baseParams = append(baseParams, p)
			appended = true
		}
		if appended { // 原文没有 parameters 而补充的又全是重复的：不要凭空添一个空的
			base.Set("parameters", baseParams)
		}
	}
	if responses != nil && len(responses.Keys) > 0 {
		var baseResponses *py.OD
		if v, ok := base.Get("responses"); ok {
			var ok2 bool
			if baseResponses, ok2 = v.(*py.OD); !ok2 {
				return fmt.Errorf("原文里 %s 的 responses 不是对象", what)
			}
		} else {
			baseResponses = py.NewOD()
			base.Set("responses", baseResponses)
		}
		for _, code := range responses.Keys {
			baseResponses.Set(code, responses.Vals[code])
		}
	}
	return nil
}

// openapiHasParam：参数表里有没有这个查询参数（按 in 与 name 认）。
func openapiHasParam(params []any, name string) bool {
	for _, item := range params {
		if p, ok := item.(*py.OD); ok && p.Vals["in"] == "query" && p.Vals["name"] == name {
			return true
		}
	}
	return false
}

// jsonDuplicateKey：JSON 文本里有没有同一个对象里重复出现的键（解析的时候后一个会悄悄盖住前一个，所以先查出来）。
// 有就返回这个键名。语法错误不在这里报——留给解析器给出带位置的说明。
func jsonDuplicateKey(data []byte) (string, bool) {
	type frame struct {
		object  bool
		wantKey bool // 对象里：下一个字符串是不是键
		seen    map[string]bool
	}
	var stack []*frame
	// valueDone：一个值读完了——它所在的对象里，下一个字符串又是键
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].wantKey = true
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", false
		}
		switch tok := tok.(type) {
		case json.Delim:
			switch tok {
			case '{':
				stack = append(stack, &frame{object: true, wantKey: true})
			case '[':
				stack = append(stack, &frame{})
			default: // } 与 ]
				stack = stack[:len(stack)-1]
				valueDone()
			}
		case string:
			n := len(stack)
			if n == 0 {
				continue
			}
			top := stack[n-1]
			if !top.object || !top.wantKey {
				valueDone()
				continue
			}
			if top.seen[tok] {
				return tok, true
			}
			if top.seen == nil {
				top.seen = map[string]bool{}
			}
			top.seen[tok] = true
			top.wantKey = false
		default:
			valueDone()
		}
	}
}
