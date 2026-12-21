package api

// 请求体入参模型的金样回放。金样（testdata/python_schemas_golden.json）是固定的回归基线：
//   - pool：434 个候选值（带类型的值，形状见 golden_test.go 文件头的说明）；
//   - bases：每个模型「必填字段各给一个合法值、其余走缺省」的底；base_dumps：底校验通过后的整份结果；
//   - nested：建 run 的请求体里三个子模型各自的合法输入；
//   - matrix：只让一个字段（或子模型里的一个字段）取候选值、其余字段垫着底的一万多个组合——行里记这个字段的
//     全部错误，或者通过时它的结果；
//   - rows：整份请求体的行（多个字段同时出错、请求体不是对象、套着子模型）——记全部错误、给客户端的文案、通过时
//     的整份结果；case 以 raw 开头的行是真实路由上的应答，留给路由那一段。
//
// Go 这边拿同样的输入喂 internal/pydvalid，错误逐条对（类型、位置、文案），结果先按 pydantic 的 JSON 写法
// （model_dump(mode="json")）转一遍再比——金样记的就是那个写法，时间在这一步变成字符串。
//
// 金样里的值都是单元测试夹具，不是真实数据。行为是有意改动时，按新的预期更新金样里对应的条目（不改 meta）。

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydjson"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydvalid"
)

type schemasGolden struct {
	pool   []any             // 候选值的标签
	bases  map[string]*py.OD // 模型 → 底
	nested map[string]*py.OD // CreateRunBody 里放子模型的字段名 → 子模型的合法输入
}

func loadSchemasGolden(t *testing.T, doc *py.OD) *schemasGolden {
	t.Helper()
	g := &schemasGolden{bases: map[string]*py.OD{}, nested: map[string]*py.OD{}}
	g.pool = gList(t, doc, "pool")
	bases := gOptOD(doc, "bases")
	if bases == nil {
		t.Fatal("金样里没有 bases")
	}
	// 金样的次序里去掉功能包的模型之后，就是内核的模型的次序
	kernel := 0
	for i, name := range bases.Keys {
		g.bases[name] = goldenDict(t, gOD(t, bases.Vals[name], "底"))
		if slices.Contains(featureBodyModels, name) {
			continue
		}
		if kernel >= len(bodyModels) || name != bodyModels[kernel].Name {
			t.Fatalf("第 %d 个模型：金样是 %s，Go 这边的第 %d 个模型是 %s", i, name, kernel, bodyModels[len(bodyModels)-1].Name)
		}
		kernel++
	}
	if kernel != len(bodyModels) {
		t.Fatalf("金样里有 %d 个模型的底（其中内核的 %d 个），Go 这边有 %d 个模型", len(bases.Keys), kernel, len(bodyModels))
	}
	nested := gOptOD(doc, "nested")
	if nested == nil {
		t.Fatal("金样里没有 nested")
	}
	for _, field := range nested.Keys {
		g.nested[field] = gOD(t, goldenFromTag(t, gOD(t, nested.Vals[field], "子模型的合法输入")), "子模型的合法输入")
	}
	return g
}

// matrixInput：录制时 probe 拼输入的办法——顶层的底抄一份，让路径上的那个字段取候选值；两段的路径是改子模型
// 里的一个字段：里层的底用顶层的底里那个子模型，顶层没有这个字段（可选的）时用子模型自己的合法输入。

// matrixInput：录制时 probe 拼输入的办法——顶层的底抄一份，让路径上的那个字段取候选值；两段的路径是改子模型
// 里的一个字段：里层的底用顶层的底里那个子模型，顶层没有这个字段（可选的）时用子模型自己的合法输入。
func (g *schemasGolden) matrixInput(segs []string, name string, cand any) *py.OD {
	input := odCopy(g.bases[name])
	if len(segs) == 1 {
		input.Set(segs[0], cand)
		return input
	}
	inner := g.nested[segs[0]]
	if v, ok := input.Get(segs[0]); ok {
		inner = v.(*py.OD)
	}
	inner = odCopy(inner)
	inner.Set(segs[1], cand)
	input.Set(segs[0], inner)
	return input
}

func odCopy(src *py.OD) *py.OD {
	out := py.NewOD()
	for _, k := range src.Keys {
		out.Set(k, src.Vals[k])
	}
	return out
}

// goldenJSONDump：pydantic 的 model_dump(mode="json") 对结果做的那点转换——只有 datetime 变成字符串（零时区是 Z，
// 其余是 ±HH:MM，微秒不为零才带六位小数；不带时区的不带时区段），其余值原样。

// goldenJSONDump：pydantic 的 model_dump(mode="json") 对结果做的那点转换——只有 datetime 变成字符串（零时区是 Z，
// 其余是 ±HH:MM，微秒不为零才带六位小数；不带时区的不带时区段），其余值原样。
func goldenJSONDump(t *testing.T, v any) any {
	t.Helper()
	switch x := v.(type) {
	case time.Time:
		return goldenTimeText(t, x)
	case pydjson.NaiveTime:
		return goldenTimeText(t, x)
	case *py.OD:
		if x == nil {
			return nil
		}
		out := py.NewOD()
		for _, k := range x.Keys {
			out.Set(k, goldenJSONDump(t, x.Vals[k]))
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = goldenJSONDump(t, item)
		}
		return out
	}
	return v
}

func goldenTimeText(t *testing.T, when any) string {
	t.Helper()
	text, err := pydjson.MarshalString(when)
	if err != nil {
		t.Fatalf("datetime 写不成 JSON: %v", err)
	}
	return strings.TrimSuffix(strings.TrimPrefix(text, `"`), `"`)
}

// pathValue：结果里顺着路径取到的值。

// pathValue：结果里顺着路径取到的值。
func pathValue(t *testing.T, out *py.OD, segs []string, what string) any {
	t.Helper()
	var v any = out
	for _, seg := range segs {
		od, ok := v.(*py.OD)
		if !ok {
			t.Fatalf("%s：结果里的 %s 不是对象：%T", what, seg, v)
		}
		v, _ = od.Get(seg)
	}
	return v
}

func TestGoldenSchemasMatrix(t *testing.T) {
	doc := gLoad(t, "python_schemas_golden.json")
	assertGoldenRecordedInDeployment(t, doc)
	g := loadSchemasGolden(t, doc)

	invalid, valid, foreign := 0, 0, 0
	for _, item := range gList(t, doc, "matrix") {
		row := gOD(t, item, "matrix 行")
		name, path := gStr(row, "m"), gStr(row, "f")
		segs := strings.Split(path, ".")
		p := gInt(t, row, "p")
		what := fmt.Sprintf("%s %s[%d]", name, path, p)
		m := BodyModel(name)
		if m == nil {
			if !slices.Contains(featureBodyModels, name) {
				t.Fatalf("%s：Go 这边没有这个模型，也不是功能包的模型", what)
			}
			foreign++
			continue
		}
		cand := goldenFromTag(t, gOD(t, g.pool[p], "候选值"))
		out, issues := validateBody(name, g.matrixInput(segs, name, cand))
		if errs := gVal(row, "e"); errs != nil {
			invalid++
			goldenSameJSON(t, BodyIssues(issues), goldenIssues(t, errs.([]any)), what+" 的错误")
			continue
		}
		valid++
		if len(issues) != 0 {
			t.Errorf("%s：Go 这边报了错，金样是通过的：%v", what, BodyIssues(issues))
			continue
		}
		goldenSameJSON(t, goldenTag(t, goldenJSONDump(t, pathValue(t, out, segs, what))), gOptOD(row, "o"), what+" 的结果")
	}
	if kinds := gOptOD(doc, "kinds"); kinds != nil {
		// 金样按「有没有走到字段级的错」记通过与否，功能包的模型（不在内核里比）的行两边都有：这里只核对总数
		if want := gInt(t, kinds, "matrix_invalid") + gInt(t, kinds, "matrix_valid"); want != invalid+valid+foreign {
			t.Errorf("矩阵行：内核 %d 行（其中校验失败 %d 行）、功能包 %d 行，金样共 %d 行", valid+invalid, invalid, foreign, want)
		}
		if invalid > gInt(t, kinds, "matrix_invalid") || valid > gInt(t, kinds, "matrix_valid") {
			t.Errorf("矩阵行：内核校验失败 %d 行、通过 %d 行，金样是失败 %d 行、通过 %d 行", invalid, valid,
				gInt(t, kinds, "matrix_invalid"), gInt(t, kinds, "matrix_valid"))
		}
	}
}

func TestGoldenSchemasBases(t *testing.T) {
	doc := gLoad(t, "python_schemas_golden.json")
	assertGoldenRecordedInDeployment(t, doc)
	g := loadSchemasGolden(t, doc)
	checked := 0
	dumps := gOptOD(doc, "base_dumps")
	if dumps == nil {
		t.Fatal("金样里没有 base_dumps")
	}
	for _, name := range dumps.Keys {
		if BodyModel(name) == nil {
			if !slices.Contains(featureBodyModels, name) {
				t.Errorf("金样的模型 %s 既不在内核里，也不是功能包的模型", name)
			}
			continue
		}
		what := name + " 的底"
		out, issues := validateBody(name, odCopy(g.bases[name]))
		if len(issues) != 0 {
			t.Errorf("%s：Go 这边报了错：%v", what, BodyIssues(issues))
			continue
		}
		goldenSameJSON(t, goldenTag(t, goldenJSONDump(t, out)), gOD(t, dumps.Vals[name], "base_dumps"), what+" 的结果")
		checked++
	}
	if checked != len(bodyModels) {
		t.Errorf("核对了 %d 个模型的底，内核有 %d 个模型", checked, len(bodyModels))
	}
	if len(dumps.Keys) != len(bodyModels)+len(featureBodyModels) {
		t.Errorf("金样里 base_dumps 有 %d 项，内核的模型 %d 个加功能包的 %d 个", len(dumps.Keys), len(bodyModels), len(featureBodyModels))
	}
}

func TestGoldenSchemasRows(t *testing.T) {
	doc := gLoad(t, "python_schemas_golden.json")
	assertGoldenRecordedInDeployment(t, doc)

	checked, skipped, foreign := 0, 0, 0
	for _, item := range gList(t, doc, "rows") {
		row := gOD(t, item, "整份请求体的行")
		name, caseName := gStr(row, "model"), gStr(row, "case")
		if strings.HasPrefix(caseName, "raw ") {
			skipped++ // 真实路由上的应答：路由那一段回放
			continue
		}
		if BodyModel(name) == nil {
			if !slices.Contains(featureBodyModels, name) {
				t.Fatalf("%s：Go 这边没有这个模型，也不是功能包的模型", name+" "+caseName)
			}
			foreign++
			continue
		}
		checked++
		what := name + " " + caseName
		m := BodyModel(name)
		input := goldenFromTag(t, gOD(t, gVal(row, "input"), "请求体"))
		var out *py.OD
		var issues []pydvalid.Issue
		if obj, ok := input.(*py.OD); ok {
			// 对象：与真实路由同一个入口（RepoDispatchBody 在这里多一道 inputs 的联合类型核对）
			out, issues = validateBody(name, obj)
		} else {
			// 整份请求体不是对象（列表 / null / 字符串 / 数字…）：pydantic 直接回 model_type，进不了字段级校验
			out, issues = m.Validate(input)
		}
		goldenSameJSON(t, BodyIssues(issues), goldenIssues(t, gList(t, row, "errors")), what+" 的错误")

		var want any
		if v := gVal(row, "message"); v != nil {
			want = v
		}
		var got any
		if len(issues) > 0 {
			msg, err := ValidationMessage(BodyIssues(issues))
			if err != nil {
				t.Fatalf("%s：拼不出文案: %v", what, err)
			}
			got = msg
		}
		if got != want {
			t.Errorf("%s 的文案：得到 %#v，金样是 %#v", what, got, want)
		}

		if len(issues) != 0 {
			continue
		}
		if out == nil {
			t.Errorf("%s：没有报错却没有结果", what)
			continue
		}
		goldenSameJSON(t, goldenTag(t, goldenJSONDump(t, out)), gOptOD(row, "dump"), what+" 的结果")
	}
	if kinds := gOptOD(doc, "kinds"); kinds != nil {
		if want := gInt(t, kinds, "invalid") + gInt(t, kinds, "valid"); want != checked+foreign {
			t.Errorf("回放的整份请求体：内核 %d 行、功能包 %d 行，金样里不是 raw 的有 %d 行", checked, foreign, want)
		}
		if want := gInt(t, kinds, "raw"); want != skipped {
			t.Errorf("留给路由那一段的行：%d，金样是 %d", skipped, want)
		}
	}
}

// featureBodyModels：请求体模型里归功能包的那一些（金样的 bases / base_dumps / matrix / rows 里都有它们）。CI、AI 的仓库各按
// 自己登记的模型比对；个数变了要同步改这里。
var featureBodyModels = []string{
	"EnvironmentBody", "EnvironmentUpdateBody", "EnvironmentReviewersBody", "EnvironmentBranchRuleBody", "EnvironmentVariableBody",
	"PendingDeploymentBody", "PendingDeploymentBypassBody", "RepoDispatchBody", "WorkflowStateBody", "RerunBody",
	"RunRepoBody", "RunEventBody", "RunWorkflowBody", "CreateRunBody",
}

// TestBodyModelsOrder：内核的 26 个模型的名字与顺序（金样的 bases / base_dumps 里内核的那一些按这个顺序记；CI 的 14 个
// 在 CI 的仓库里核对）。
func TestBodyModelsOrder(t *testing.T) {
	want := []string{
		"SubmitTaskBody", "RepositoryBody", "RepoAccessRequestBody", "RepoAccessDecideBody",
		"RepoAccessSettingsBody", "RepoAccessRenewBody", "WebhookKeyBody", "RepoSecretBody", "RepoVariableBody",
		"RevokeWorkerBody",
		// 工位组
		"WorkerGroupBody", "WorkerGroupUpdateBody", "WorkerGroupRepositoriesBody", "WorkerGroupRepositoryBody",
		"WorkerMoveBody", "JoinTicketBody",
		"CancelBody", "DecideBody",
		"ProgressBody", "FailBody", "ResultBody", "AskApprovalBody", "WorkerRegisterBody", "ClaimBody", "HeartbeatBody",
		"VerificationBody",
	}
	got := BodyModels()
	if len(got) != len(want) {
		t.Fatalf("模型有 %d 个，想要 %d 个", len(got), len(want))
	}
	for i, name := range want {
		if got[i].Name != name || BodyModel(name) != got[i] {
			t.Errorf("第 %d 个模型是 %s，想要 %s", i, got[i].Name, name)
		}
	}
	if BodyModel("NoSuchBody") != nil {
		t.Error("没有的模型应当查不到")
	}
}
