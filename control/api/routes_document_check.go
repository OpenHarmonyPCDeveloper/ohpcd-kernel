package api

// 核对一份路由登记清单合不合格式（ohpcd-control-routes/1）。规矩与门户那一侧相同（平台仓库
// web/scripts/control-api-routes/format.mjs 的 parseRoutes）：导出时写出来之前先核对一遍，仓库里留的那一份清单也由
// 测试拿它核对。两边一起改格式的办法见 docs/control-routes-format.md。

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// maxFormatErrors：格式错误最多列这么多条。
const maxFormatErrors = 30

// workerTaskPrefix：工位侧任务级接口的路径必须落在这个前缀之下。
const workerTaskPrefix = "/v1/runners/tasks/"

var (
	routeNameRE   = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	packageNameRE = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	// 路径的一段：字面量，或者 {参数名}（参数名是小写字母开头的字母、数字、下划线）
	pathSegment = `(?:[A-Za-z0-9_.~-]+|\{[a-z][a-z0-9_]*\})`
	routePathRE = regexp.MustCompile(`^/` + pathSegment + `(?:/` + pathSegment + `)*$`)
	pathParamRE = regexp.MustCompile(`\{[a-z][a-z0-9_]*\}`)
)

// documentKeys / routeRecordKeys：清单的顶层与每条记录的字段，次序固定。
var (
	documentKeys    = []string{"schema", "source", "packages", "routes"}
	routeRecordKeys = []string{"name", "package", "method", "path", "identity", "worker_task", "portal"}
)

// CheckRoutesDocument：核对一份清单。返回文件内容的 SHA-256（十六进制）与格式错误（最多 maxFormatErrors 条，写明是
// 哪一条、哪里不对）；有格式错误时摘要值是空串。核对不通过的情形：
//
//  1. 版本号不对；顶层或记录缺少字段、多出字段、字段次序不对；字段的类型不对；功能包、名字、路径、身份依赖的写法不对；
//  2. 方法与路径都相同的记录多于一条；方法与路径的形状相同（只是参数名不同）的记录多于一条——门户按形状找记录；
//  3. 登记为门户可以转发，却不满足四个条件（见 portalProblem）；
//  4. 不是规范写法（见 RoutesDocument.Canonical）：两格缩进、字段的次序如格式所定、末尾一个换行。
func CheckRoutesDocument(text []byte) (digest string, errs []string) {
	bad := func(format string, a ...any) {
		if len(errs) < maxFormatErrors {
			errs = append(errs, fmt.Sprintf(format, a...))
		}
	}
	root, err := parseOrdered(text)
	if err != nil {
		return "", []string{"不是合法的 JSON：" + err.Error()}
	}
	obj, ok := root.(*orderedObject)
	if !ok {
		return "", []string{"最外层应当是一个对象"}
	}
	if problem := keyProblem(obj.keys, documentKeys); problem != "" {
		bad("顶层%s", problem)
	}
	var doc RoutesDocument
	if err := json.Unmarshal(text, &doc); err != nil {
		return "", append(errs, "字段的类型不对："+err.Error())
	}
	if doc.Schema != RoutesSchema {
		bad("schema 应当是 %s，现在是 %q", RoutesSchema, doc.Schema)
	}
	if strings.TrimSpace(doc.Source) == "" {
		bad("source 应当是不为空的文字，写明这份清单是哪个程序、哪个版本给出的")
	}
	if len(doc.Packages) == 0 {
		bad("packages 应当是不为空的数组，写明这个构建里装了哪些功能包")
	} else {
		for i, p := range doc.Packages {
			if !packageNameRE.MatchString(p) {
				bad("packages[%d] 应当是小写字母、数字、连字符组成的名字", i)
			}
		}
		if hasDuplicates(doc.Packages) {
			bad("packages 里有重复的名字")
		}
		if !slices.IsSorted(doc.Packages) {
			bad("packages 应当按字典序排列")
		}
	}
	if len(doc.Routes) == 0 {
		bad("routes 应当是不为空的数组")
		return "", errs
	}
	// 每条记录的字段与次序（解析成 RoutesDocument 时不看次序，所以这里按原文核对）
	if items, ok := obj.get("routes"); ok {
		if arr, ok := items.([]any); ok {
			for i, item := range arr {
				rec, ok := item.(*orderedObject)
				if !ok {
					bad("routes[%d] 应当是一个对象", i)
					continue
				}
				if problem := keyProblem(rec.keys, routeRecordKeys); problem != "" {
					bad("routes[%d]%s", i, problem)
				}
			}
		}
	}
	byPath, byShape := map[string]int{}, map[string]int{}
	sorted := true
	for i, r := range doc.Routes {
		at := fmt.Sprintf("routes[%d]", i)
		if !routeNameRE.MatchString(r.Name) {
			bad("%s 的 name 应当是小写字母开头的字母、数字、下划线", at)
		}
		if !slices.Contains(doc.Packages, r.Package) {
			bad("%s 的 package（%q）不在 packages 里", at, r.Package)
		}
		if !slices.Contains(routeMethods, r.Method) {
			bad("%s 的 method 应当是 %s 之一，现在是 %q", at, strings.Join(routeMethods, "、"), r.Method)
		}
		if !routePathRE.MatchString(r.Path) {
			bad("%s 的 path 应当是以 / 开头的路径模板，每一段是字面量或 {参数名}，没有空段、没有末尾的斜杠，现在是 %q",
				at, r.Path)
		} else if names := pathParamRE.FindAllString(r.Path, -1); hasDuplicates(names) {
			bad("%s 的 path 里参数名有重复：%s", at, r.Path)
		}
		if r.Identity == nil {
			bad("%s 的 identity 应当是数组（没有身份依赖时是空数组）", at)
		} else {
			for _, dep := range r.Identity {
				if !slices.Contains(knownIdentity, dep) {
					bad("%s 的 identity 里有不认识的名字 %q", at, dep)
				}
			}
			if hasDuplicates(r.Identity) {
				bad("%s 的 identity 里有重复", at)
			}
		}
		if r.WorkerTask && !strings.HasPrefix(r.Path, workerTaskPrefix) {
			bad("%s 标成了工位侧任务级接口，路径却不在 %s 之下", at, workerTaskPrefix)
		}
		if r.Portal {
			if problem := portalProblem(r.Path, []string{r.Method}, r.Identity, r.WorkerTask); problem != "" {
				bad("%s 登记为门户可以转发，但%s", at, problem)
			}
		}
		// 方法与路径都相同的记录只能有一条；方法与形状相同的也只能一条（参数名不同也算重复：门户按形状找记录）
		if slices.Contains(routeMethods, r.Method) && strings.HasPrefix(r.Path, "/") {
			key := r.Path + " " + r.Method
			if j, dup := byPath[key]; dup {
				bad("%s 与 routes[%d] 的方法和路径都相同：%s", at, j, key)
			} else {
				byPath[key] = i
			}
			shape := r.Method + " " + pathParamRE.ReplaceAllString(r.Path, "{}")
			if j, dup := byShape[shape]; dup {
				bad("%s 与 routes[%d] 的方法和路径形状相同，只是参数名不同：%s", at, j, shape)
			} else {
				byShape[shape] = i
			}
			if i > 0 {
				prev := doc.Routes[i-1]
				if prev.Path > r.Path || (prev.Path == r.Path && slices.Index(routeMethods, prev.Method) > slices.Index(routeMethods, r.Method)) {
					sorted = false
				}
			}
		}
	}
	if !sorted {
		bad("routes 应当按路径、再按方法（%s）排列", strings.Join(routeMethods, "、"))
	}
	if len(errs) > 0 {
		return "", errs
	}
	canonical, err := doc.Canonical()
	if err != nil {
		return "", []string{err.Error()}
	}
	if !bytes.Equal(canonical, text) {
		return "", []string{"清单不是规范写法：应当是两格缩进、字段的次序如格式所定、末尾一个换行、没有多余的空白"}
	}
	sum := sha256.Sum256(text)
	return hex.EncodeToString(sum[:]), nil
}

// hasDuplicates：列表里有没有重复的项。
func hasDuplicates(items []string) bool {
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		if seen[item] {
			return true
		}
		seen[item] = true
	}
	return false
}

// keyProblem：对象的字段与 want 不相同时说明差在哪里（缺少的、多出的、次序不对的）；相同时返回空串。
func keyProblem(keys, want []string) string {
	var missing, unknown []string
	for _, k := range want {
		if !slices.Contains(keys, k) {
			missing = append(missing, k)
		}
	}
	for _, k := range keys {
		if !slices.Contains(want, k) {
			unknown = append(unknown, k)
		}
	}
	switch {
	case len(missing) > 0:
		return "缺少字段：" + strings.Join(missing, "、")
	case len(unknown) > 0:
		return "多出格式里没有的字段：" + strings.Join(unknown, "、") + "（要加字段就换一个版本号）"
	case !slices.Equal(keys, want):
		return "字段的次序应当是：" + strings.Join(want, "、")
	}
	return ""
}

// orderedObject：解析时保留字段的先后与重复的 JSON 对象（解析成 map 会丢掉次序）。
type orderedObject struct {
	keys []string
	vals []any
}

func (o *orderedObject) has(key string) bool { return slices.Contains(o.keys, key) }

func (o *orderedObject) get(key string) (any, bool) {
	if i := slices.Index(o.keys, key); i >= 0 {
		return o.vals[i], true
	}
	return nil, false
}

// parseOrdered：把 JSON 文本解析成保留次序的形式——对象是 *orderedObject，数组是 []any，其余是 string、bool、
// json.Number 或 nil。对象里有重复的字段、或者末尾有多余的内容时返回错误。
func parseOrdered(text []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.UseNumber()
	value, err := readOrdered(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("末尾还有多余的内容")
		}
		return nil, err
	}
	return value, nil
}

// readOrdered：读下一个值（递归）。
func readOrdered(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch tok {
	case json.Delim('{'):
		obj := &orderedObject{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key := keyTok.(string)
			if obj.has(key) {
				return nil, fmt.Errorf("对象里有重复的字段 %q", key)
			}
			value, err := readOrdered(dec)
			if err != nil {
				return nil, err
			}
			obj.keys = append(obj.keys, key)
			obj.vals = append(obj.vals, value)
		}
		_, err = dec.Token()
		return obj, err
	case json.Delim('['):
		arr := []any{}
		for dec.More() {
			value, err := readOrdered(dec)
			if err != nil {
				return nil, err
			}
			arr = append(arr, value)
		}
		_, err = dec.Token()
		return arr, err
	default:
		return tok, nil
	}
}
