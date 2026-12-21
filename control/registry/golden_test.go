package registry

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// registry 的金样（testdata/python_golden.json）是固定的回归基线，记的是「不连库的那一半」：
// 每条 SQL 的原文与绑定名、模块常量与正则、str.lower() / isoformat 的边角、各校验函数的
// 接受 / 拒绝与文案、各接口在第一条 SQL 之前做了什么（第一条 SQL 是哪条、带了什么实参），以及查询结果到
// 返回形状的换算。这里拿同一批输入逐行对：哪一条岔开了都先在金样上叫。行为是有意
// 改动时，按新的预期更新金样里对应的条目（不改 meta）。
//
// 行里的输入带 Python 类型标签（str / none / int / float / bool / list / tuple / dict / bytes / timedelta / uuid）。
// Python 靠 isinstance 拒掉、Go 靠签名拒掉的那几行（tuple、uuid.UUID 对象、非 timedelta 的时长），Go 这边
// 调不出对应的调用，所以不跑；但金样必须记着 Python 是拒的（rgSignatureGuaranteed），两边的入参约定才算对上。

// neverInRepr：金样里带令牌字段中放的夹具串——repr 类用例断言它不出现在任何文本形式里。不是凭证。
const neverInRepr = "sk-NEVER-IN-REPR-0123456789abcdef"

// 金样里的固定夹具：Go 这边喂同样的输入。都是单元测试夹具。
var (
	rgWID                = "11111111-1111-4111-8111-111111111111"
	rgTID                = "22222222-2222-4222-8222-222222222222"
	rgTicketID           = "33333333-3333-4333-8333-333333333333"
	rgTicketSecret       = "unit-test-join-ticket-" + strings.Repeat("t", 40)
	rgGID                = "44444444-4444-4444-8444-444444444444"       // 工位组的编号
	rgNow                = time.Date(2026, 12, 4, 1, 0, 0, 0, time.UTC) // 应用时钟（票据过期判定用）
	rgStop         error = errors.New("registry golden: 停在第一条 SQL")
	rgTotal              = 7 // list_repositories 的假结果：总数 7、零行
)

// rgTyped：一个带 Python 类型标签的输入值。
type rgTyped struct {
	Kind  string          `json:"kind"`
	Value json.RawMessage `json:"value"`
}

// rgErr：Python 抛出的异常（金样里记成 _err）。
type rgErr struct {
	Class      string `json:"class"`
	Code       string `json:"code"`
	HTTPStatus int    `json:"http_status"`
	Message    string `json:"message"`
}

// rgValRow：校验函数的一行「输入 → 期望」。ok 时 value 是返回值，否则 error 是抛出的异常。
type rgValRow struct {
	Name     string          `json:"name"`
	MaxChars int             `json:"max_chars"`
	Input    rgTyped         `json:"input"`
	OK       bool            `json:"ok"`
	Value    json.RawMessage `json:"value"`
	Err      *rgErr          `json:"error"`
}

// rgCall：一条已发出（或金样里记下）的语句——:name 形式的原文与实参。
type rgCallGolden struct {
	SQL    string         `json:"sql"`
	Params map[string]any `json:"params"`
}

// rgFlow：流程语料的一行。走到第一条 SQL 的行有 sql / stmt / params（list_repositories 是整段的 calls、
// total、items）；在第一条 SQL 之前被拒的行只有 error。入参按接口各记各的键。
type rgFlow struct {
	rgCallGolden
	Stmt      string             `json:"stmt"`      // 第一条 SQL 对应的 Python 语句名
	Overrides map[string]rgTyped `json:"overrides"` // register / upsert
	Name      rgTyped            `json:"name"`      // ensure_tenant
	WorkerID  rgTyped            `json:"worker_id"` // get_worker
	// ensure_default_group / tenant_exists 的 tenant_id、_group_for_new_worker 的票据组编号，
	// 以及这三条流程里进没进保存点（nested）
	TenantID rgTyped           `json:"tenant_id"`
	Wanted   rgTyped           `json:"wanted"`
	Case     string            `json:"case"`
	Nested   int               `json:"nested"`
	Args     json.RawMessage   `json:"args"` // list_workers（带标签）/ list_repositories（普通值）
	Calls    []rgCallGolden    `json:"calls"`
	Total    int               `json:"total"`
	Items    []json.RawMessage `json:"items"`
	Error    *rgErr            `json:"error"`
}

type rgGolden struct {
	Meta struct {
		RecordedAt string `json:"recorded_at"`
		Python     string `json:"python"`
		Platform   string `json:"platform"`
		Preview    string `json:"preview"`
		Source     struct {
			Root  string            `json:"root"`
			Git   *string           `json:"git"`
			Dirty *bool             `json:"dirty"`
			Files map[string]string `json:"files"`
		} `json:"source"`
	} `json:"meta"`
	Constants map[string]any `json:"constants"`
	SQL       map[string]struct {
		Text  string   `json:"text"`
		Names []string `json:"names"`
	} `json:"sql"`
	Texts    map[string]string `json:"texts"`
	Patterns map[string]struct {
		Pattern string `json:"pattern"`
		Rows    []struct {
			Input     string `json:"input"`
			Value     string `json:"value"`
			Match     *bool  `json:"match"`     // _PROVIDER_RE / _FULL_NAME_RE
			Fullmatch *bool  `json:"fullmatch"` // list_q
		} `json:"rows"`
	} `json:"patterns"`
	Lower []struct {
		Input string `json:"input"`
		Value string `json:"value"`
	} `json:"lower"`
	// Σ 词尾判定用到的两个性质，全部码位的区间表（按行为量的，见 golden_lower_classes_test.go）
	LowerClasses struct {
		Unicode    string   `json:"unicode"`
		Cased      []string `json:"cased"`
		Ignorable  []string `json:"ignorable"`
		OtherCased []string `json:"other_cased"`
	} `json:"lower_classes"`
	// 每个码位单独 lower() 的结果变了样的："码位>结果"，结果多个字符时用空格隔开；没记的原样
	LowerMap []string `json:"lower_map"`
	ISO      []struct {
		Naive  bool   `json:"naive"`
		Y      int    `json:"y"`
		Mo     int    `json:"mo"`
		D      int    `json:"d"`
		H      int    `json:"h"`
		Mi     int    `json:"mi"`
		S      int    `json:"s"`
		US     int    `json:"us"`
		Offset *int   `json:"offset_minutes"`
		Value  string `json:"value"`
	} `json:"iso"`
	Validation  map[string][]rgValRow      `json:"validation"`
	Flows       map[string]json.RawMessage `json:"flows"`
	WorkerShape []struct {
		Case string   `json:"case"`
		Keys []string `json:"keys"`
		JSON string   `json:"json"`
	} `json:"worker_shape"`
	RepoShape []struct {
		Case string   `json:"case"`
		Keys []string `json:"keys"`
		JSON string   `json:"json"`
	} `json:"repo_shape"`
	RegisteredWorker struct {
		Fields         []string `json:"fields"`
		Repr           string   `json:"repr"`
		ContainsSecret bool     `json:"contains_secret"`
	} `json:"registered_worker"`
	Counts struct {
		SQL          int `json:"sql"`
		Lower        int `json:"lower"`
		LowerClasses struct {
			Cased      int `json:"cased"`
			Ignorable  int `json:"ignorable"`
			OtherCased int `json:"other_cased"`
		} `json:"lower_classes"`
		LowerMap   int            `json:"lower_map"`
		ISO        int            `json:"iso"`
		Validation map[string]int `json:"validation"`
		Flows      map[string]int `json:"flows"`
	} `json:"counts"`
}

func loadRegistryGolden(t *testing.T) *rgGolden {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "python_golden.json"))
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("金样没有随公开仓导出，跳过：testdata/python_golden.json")
		}
		t.Fatalf("读金样: %v", err)
	}
	var g rgGolden
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("金样不是合法 JSON: %v", err)
	}
	if _, ok := g.Meta.Source.Files["registry/service.py"]; !ok {
		t.Fatal("金样没记 registry/service.py 的 sha256")
	}
	return &g
}

func rgUnmarshal(t *testing.T, raw json.RawMessage, out any) {
	t.Helper()
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("金样里的值 %s 解不开：%v", rgBrief(raw), err)
	}
}

// rgValue：带类型标签的输入 → Go 值。str→string、none→nil、int→int64、float→float64、bool→bool、
// list / tuple→[]any、dict→map、bytes→[]byte、timedelta→time.Duration。
// 时长按微秒取整：Python 的 timedelta 最小单位就是微秒（timedelta(seconds=1e-6).total_seconds() 是 1e-06），
// 取整到纳秒的话 Go 这边的 Seconds() 会差出三个数量级。
func rgValue(t *testing.T, in rgTyped) any {
	t.Helper()
	switch in.Kind {
	case "str", "bytes":
		var s string
		rgUnmarshal(t, in.Value, &s)
		if in.Kind == "bytes" {
			return []byte(s)
		}
		return s
	case "none":
		return nil
	case "int":
		var n int64
		rgUnmarshal(t, in.Value, &n)
		return n
	case "float":
		var f float64
		rgUnmarshal(t, in.Value, &f)
		return f
	case "bool":
		var b bool
		rgUnmarshal(t, in.Value, &b)
		return b
	case "list", "tuple":
		var items []rgTyped
		rgUnmarshal(t, in.Value, &items)
		out := make([]any, len(items))
		for i, item := range items {
			out[i] = rgValue(t, item)
		}
		return out
	case "dict":
		var m map[string]rgTyped
		rgUnmarshal(t, in.Value, &m)
		out := make(map[string]any, len(m))
		for k, v := range m {
			out[k] = rgValue(t, v)
		}
		return out
	case "timedelta":
		var seconds float64
		rgUnmarshal(t, in.Value, &seconds)
		return time.Duration(math.Round(seconds*1e6)) * time.Microsecond
	}
	t.Fatalf("金样里有不认识的输入类型 %q", in.Kind)
	return nil
}

// rgSignatureKind：Python 靠类型拒掉、Go 靠签名拒掉的输入——tuple（Go 的 []any 分不清 list 和 tuple）、
// uuid.UUID 对象（Go 只有字符串）。
func rgSignatureKind(kind string) bool {
	return kind == "tuple" || kind == "uuid"
}

// rgBrief：失败信息里用的输入摘要——原始 JSON 文本加引号（控制字符可见），过长截断。
func rgBrief(raw json.RawMessage) string {
	runes := []rune(string(raw))
	if len(runes) > 48 {
		return strconv.Quote(string(runes[:48])) + "…"
	}
	return strconv.Quote(string(runes))
}

// rgCheckError：Go 的错误必须是领域错误，且状态码 / 错误码 / 文案与 Python 抛出的一致。
func rgCheckError(t *testing.T, where string, err error, want *rgErr) {
	t.Helper()
	if want == nil {
		t.Fatalf("%s：Go 报了错，Python 没有：%v", where, err)
	}
	got, ok := domain.AsError(err)
	if !ok {
		t.Fatalf("%s：Go 的错误不是领域错误（%T）：%v", where, err, err)
	}
	if got.Status != want.HTTPStatus || got.Code != want.Code || got.Message != want.Message {
		t.Errorf("%s：与 Python 不一致\n  Go     ：%d %s %q\n  Python ：%d %s %q（%s）",
			where, got.Status, got.Code, got.Message, want.HTTPStatus, want.Code, want.Message, want.Class)
	}
}

// rgSameJSON：返回值按 JSON 比。
func rgSameJSON(t *testing.T, where string, got any, want json.RawMessage) {
	t.Helper()
	gotJSON, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("%s：Go 的返回值写不成 JSON：%v", where, err)
	}
	var a, b any
	if err := json.Unmarshal(gotJSON, &a); err != nil {
		t.Fatalf("%s：Go 的返回值不是合法 JSON：%v", where, err)
	}
	rgUnmarshal(t, want, &b)
	if !reflect.DeepEqual(a, b) {
		t.Errorf("%s：返回值与 Python 不一致\n  Go     ：%s\n  Python ：%s", where, gotJSON, want)
	}
}

// rgCompare：一行跑完 Go 这边，和金样对——ok 比返回值，否则比错误。
func rgCompare(t *testing.T, where string, err error, row rgValRow, got any) {
	t.Helper()
	if !row.OK {
		rgCheckError(t, where, err, row.Err)
		return
	}
	if err != nil {
		t.Fatalf("%s：Python 接受，Go 报错：%v", where, err)
	}
	rgSameJSON(t, where, got, row.Value)
}

// rgSignatureGuaranteed：Python 靠类型拒掉、Go 靠签名拒掉的那一行。Go 这边调不出对应的调用，所以不跑；
// 但金样必须记着 Python 是拒的（422 validation_error），否则两边的入参约定就岔开了。
func rgSignatureGuaranteed(t *testing.T, where string, row rgValRow) {
	t.Helper()
	if row.OK || row.Err == nil || row.Err.Code != "validation_error" || row.Err.HTTPStatus != 422 {
		t.Fatalf("%s：Python 靠类型拒掉的入参，金样却不是「422 validation_error」——核对后更新这条约定", where)
	}
}

// rgSameKeys：两边的键集合必须一样——Python 加了常量 / 语句而 Go 没有（或反过来），在这里叫。
func rgSameKeys(t *testing.T, what string, goSide map[string]any, pythonSide map[string]any) {
	t.Helper()
	var want, got []string
	for k := range pythonSide {
		want = append(want, k)
	}
	for k := range goSide {
		got = append(got, k)
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(want, got) {
		t.Fatalf("%s：两边的名字对不上\n  Python ：%v\n  Go     ：%v", what, want, got)
	}
}

func firstDiff(a, b string) (offset, line int) {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i, 1 + strings.Count(a[:i], "\n")
		}
	}
	if len(a) != len(b) {
		return n, 1 + strings.Count(a[:n], "\n")
	}
	return -1, 0
}

// lineAt：从 1 数的第 n 行（超出范围时空串）。
func lineAt(s string, n int) string {
	lines := strings.Split(s, "\n")
	if n < 1 || n > len(lines) {
		return ""
	}
	return lines[n-1]
}

// rgSnake：Go 字段名 → snake_case（只在「小写或数字 → 大写」处断开：WorkerID → worker_id）。
func rgSnake(name string) string {
	var b strings.Builder
	runes := []rune(name)
	for i, r := range runes {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				prev := runes[i-1]
				if prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9' {
					b.WriteByte('_')
				}
			}
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// 金样必须是正式的那一份：部署时用的 Python 3.12.x 在 Linux 上录的。本机预演的金样（sqlalchemy 与三个服务是
// 替身）不能当回归基线。只看金样自己的 meta。
func TestGoldenRegistryIsRecordedInDeployment(t *testing.T) {
	g := loadRegistryGolden(t)
	if g.Meta.Preview != "" {
		t.Fatalf("testdata/python_golden.json 是预览版，不是正式的回归基线：%s", g.Meta.Preview)
	}
	if g.Meta.Python == "3.14.0" && strings.HasPrefix(g.Meta.Platform, "Windows") {
		t.Fatal("testdata/python_golden.json 是在 Windows / Python 3.14 上生成的，不是正式的回归基线")
	}
}

// 金样自洽：counts 记的数就是各节实际的行数（防手改金样时漏改计数）。
func TestGoldenRegistryCounts(t *testing.T) {
	g := loadRegistryGolden(t)
	if len(g.SQL) != g.Counts.SQL {
		t.Errorf("counts.sql=%d，实际 %d 条", g.Counts.SQL, len(g.SQL))
	}
	if len(g.Lower) != g.Counts.Lower {
		t.Errorf("counts.lower=%d，实际 %d 行", g.Counts.Lower, len(g.Lower))
	}
	if n := len(g.LowerClasses.Cased); n != g.Counts.LowerClasses.Cased {
		t.Errorf("counts.lower_classes.cased=%d，实际 %d 段", g.Counts.LowerClasses.Cased, n)
	}
	if n := len(g.LowerClasses.Ignorable); n != g.Counts.LowerClasses.Ignorable {
		t.Errorf("counts.lower_classes.ignorable=%d，实际 %d 段", g.Counts.LowerClasses.Ignorable, n)
	}
	if n := len(g.LowerClasses.OtherCased); n != g.Counts.LowerClasses.OtherCased {
		t.Errorf("counts.lower_classes.other_cased=%d，实际 %d 段", g.Counts.LowerClasses.OtherCased, n)
	}
	if len(g.LowerMap) != g.Counts.LowerMap {
		t.Errorf("counts.lower_map=%d，实际 %d 条", g.Counts.LowerMap, len(g.LowerMap))
	}
	if len(g.ISO) != g.Counts.ISO {
		t.Errorf("counts.iso=%d，实际 %d 行", g.Counts.ISO, len(g.ISO))
	}
	if len(g.Validation) != len(g.Counts.Validation) {
		t.Fatalf("counts.validation 与 validation 的节数对不上：%d vs %d", len(g.Counts.Validation), len(g.Validation))
	}
	for name, rows := range g.Validation {
		if count, ok := g.Counts.Validation[name]; !ok || count != len(rows) {
			t.Errorf("counts.validation[%s]=%d，实际 %d 行", name, count, len(rows))
		}
	}
	if len(g.Flows) != len(g.Counts.Flows) {
		t.Fatalf("counts.flows 与 flows 的节数对不上：%d vs %d", len(g.Counts.Flows), len(g.Flows))
	}
	for name, raw := range g.Flows {
		count, ok := g.Counts.Flows[name]
		if !ok {
			t.Errorf("flows.%s 不在 counts.flows 里", name)
			continue
		}
		if name == "lock_key" {
			if count != 1 {
				t.Errorf("counts.flows[lock_key]=%d，应为 1", count)
			}
			continue
		}
		var rows []rgFlow
		rgUnmarshal(t, raw, &rows)
		if count != len(rows) {
			t.Errorf("counts.flows[%s]=%d，实际 %d 行", name, count, len(rows))
		}
	}
}

// rgSQL：Python 模块里的语句名 ↔ Go 这边的语句。金样 sql 节里的每个名字都要在这里有对照。
var rgSQL = []struct {
	python string
	stmt   *control.Stmt
}{
	{"_INSERT_TENANT", insertTenant},
	{"_TENANT_BY_NAME", tenantByName},
	// 工位组：建租户的默认组、取租户的默认组、按编号取组
	{"_INSERT_DEFAULT_GROUP", insertDefaultGroup},
	{"_DEFAULT_GROUP_OF_TENANT", defaultGroupOfTenant},
	{"_GROUP_OF_TICKET", groupOfTicket},
	{"_LOCK_TICKET", lockTicket},
	{"_CONSUME_TICKET", consumeTicket},
	{"_LOCK_REGISTRATION", lockRegistration},
	{"_FIND_WORKER", findWorker},
	{"_UPDATE_WORKER", updateWorker},
	{"_INSERT_WORKER", insertWorker},
	{"_INSERT_REPOSITORY", insertRepository},
	{"_LIST_WORKERS", listWorkersStmt},
	{"_LIST_WORKERS_OF_TENANT", listWorkersOfTenant},
	{"_GET_WORKER", getWorkerStmt},
	{"_REPOSITORY_BY_NAME", repositoryByName},
	{"_GET_REPOSITORY", getRepositoryStmt},
	// 按「托管平台 + 仓库名」找登记过的仓库，不分租户
	{"_REPOSITORIES_NAMED", repositoriesNamedStmt},
	{"_tenant_exists", tenantExists},
}

// rgTexts：拼进语句里的纯字符串（_WORKER_SELECT 等；_VISIBLE_REPOSITORY 是仓库列表的可见范围过滤）。
var rgTexts = []struct {
	python string
	goText string
}{
	{"_WORKER_SELECT", workerSelect},
	{"_ORDER", workerOrder},
	{"_REPOSITORY_SELECT", repositorySelect},
	{"_VISIBLE_REPOSITORY", visibleRepository},
	// 自动建立的默认工位组的名字
	{"DEFAULT_GROUP_NAME", DefaultGroupName},
}

func rgStmtFor(t *testing.T, name string) *control.Stmt {
	t.Helper()
	for _, item := range rgSQL {
		if item.python == name {
			return item.stmt
		}
	}
	t.Fatalf("Go 这边没有对应 %s 的语句（补进 rgSQL）", name)
	return nil
}

func TestGoldenRegistrySQL(t *testing.T) {
	g := loadRegistryGolden(t)
	// 原文：两边都是源码里的字面量，只放过收尾的空白（三引号字符串结尾的换行与缩进）
	compare := func(where, python, goText string) {
		t.Helper()
		a, b := strings.TrimRight(python, " \t\r\n"), strings.TrimRight(goText, " \t\r\n")
		if a != b {
			_, line := firstDiff(a, b)
			t.Errorf("%s：SQL 原文第 %d 行岔开\n  Python ：%q\n  Go     ：%q", where, line, lineAt(a, line), lineAt(b, line))
		}
	}
	seen := map[string]bool{}
	for _, item := range rgSQL {
		want, ok := g.SQL[item.python]
		if !ok {
			t.Errorf("金样里没有 %s（改金样里的语句名时要同步 rgSQL）", item.python)
			continue
		}
		seen[item.python] = true
		compare("sql."+item.python, want.Text, item.stmt.Src)
		if !slices.Equal(item.stmt.Names, want.Names) {
			t.Errorf("sql.%s：绑定名不一致\n  Python ：%v\n  Go     ：%v", item.python, want.Names, item.stmt.Names)
		}
	}
	for name := range g.SQL {
		if !seen[name] {
			t.Errorf("金样里的 %s 在 rgSQL 里没有对照", name)
		}
	}
	seen = map[string]bool{}
	for _, item := range rgTexts {
		want, ok := g.Texts[item.python]
		if !ok {
			t.Errorf("金样里没有 %s", item.python)
			continue
		}
		seen[item.python] = true
		compare("texts."+item.python, want, item.goText)
	}
	for name := range g.Texts {
		if !seen[name] {
			t.Errorf("金样里的 %s 在 rgTexts 里没有对照", name)
		}
	}
}
