package scheduler

// ── 金样：scheduler 的服务与周期循环 ───────────────────────────────
//
// testdata/python_golden.json 是固定的回归基线：
// 每条 SQL 的原文与绑定名、模块常量、纯函数（金样的 iso / labels / num / parse_dt / anchor 各节）的边角、to_dict 的
// 键序与 JSON 原文；执行路径的调用序与实参在 golden_flows_test.go。执行路径的 SQL 本身在部署环境里对库测（pg 测试）；
// 别的模块的函数（lease / approval / credential / audit）只记到调用这一层——它们各有自己的金样与库测试。行为是有意
// 改动时，按新的预期更新金样里对应的条目（不改 meta）。
//
// 金样里存不进 JSON 的值带标记：$dt 是时刻（拆成墙上的分量与时区偏移）、$float 是 NaN 与正负无穷、$decimal 是
// Decimal 的原文。每行带着录制时写下的预期（录制时对着它自断言过）。

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// scDT：金样里的一个时刻（$dt 标签的形状）——Python 的 datetime 拆成墙上的分量与时区偏移。naive = 不带时区；
// offset_minutes 是偏移的整分钟数。
type scDT struct {
	Naive         bool `json:"naive"`
	Y             int  `json:"y"`
	Mo            int  `json:"mo"`
	D             int  `json:"d"`
	H             int  `json:"h"`
	Mi            int  `json:"mi"`
	S             int  `json:"s"`
	Us            int  `json:"us"`
	OffsetMinutes *int `json:"offset_minutes"`
}

// time：这个时刻的 time.Time——墙上的分量原样，带时区的落在它的偏移里（与 Python 的 datetime 等价：UTC 时刻与墙上
// 分量都对得上）。
func (d scDT) time() time.Time {
	location := time.UTC
	if d.OffsetMinutes != nil {
		location = time.FixedZone("", *d.OffsetMinutes*60)
	}
	return time.Date(d.Y, time.Month(d.Mo), d.D, d.H, d.Mi, d.S, d.Us*1000, location)
}

// scTyped：带类型标记的输入（金样里的 _in(kind, value)）——Python 的值是什么类型，Go 这边就照着造对应类型的值。
type scTyped struct {
	Kind  string          `json:"kind"`
	Value json.RawMessage `json:"value"`
}

// scErr：金样里的一个错误。业务错误（控制面的错误基类）四个字段都有；别的异常只有类名与文案。
type scErr struct {
	Class      string `json:"class"`
	Code       string `json:"code"`
	HTTPStatus int    `json:"http_status"`
	Message    string `json:"message"`
}

type scGolden struct {
	Meta struct {
		RecordedAt string `json:"recorded_at"`
		Python     string `json:"python"`
		Platform   string `json:"platform"`
		// 非空 = 本机预演文件（sqlalchemy 与别的服务模块是替身），不是部署环境里录的
		Preview string `json:"preview"`
		Source  struct {
			Files map[string]string `json:"files"`
		} `json:"source"`
	} `json:"meta"`
	Constants struct {
		WorkerDeadAfter            float64     `json:"WORKER_DEAD_AFTER"`
		FinalEvent                 [][2]string `json:"FINAL_EVENT"`
		TaskStatuses               []string    `json:"TASK_STATUSES"`
		IsolationLevels            []string    `json:"ISOLATION_LEVELS"`
		JobLogPruneIntervalSeconds float64     `json:"JOB_LOG_PRUNE_INTERVAL_SECONDS"`
	} `json:"constants"`
	SQL map[string]struct {
		Text  string   `json:"text"`
		Names []string `json:"names"`
	} `json:"sql"`
	ISO []struct {
		Input *scDT   `json:"input"`
		Value *string `json:"value"`
	} `json:"iso"`
	Labels []struct {
		Input scTyped  `json:"input"`
		OK    bool     `json:"ok"`
		Value []string `json:"value"`
		Error *scErr   `json:"error"`
	} `json:"labels"`
	Num []struct {
		Input scTyped `json:"input"`
		Value *string `json:"value"`
		Error *scErr  `json:"error"`
	} `json:"num"`
	ParseDT []struct {
		Input scTyped `json:"input"`
		Value *scDT   `json:"value"`
		Error *scErr  `json:"error"`
	} `json:"parse_dt"`
	// 以下两段的行里要保键序，留着原文，用时再按保序的方式解
	ToDict json.RawMessage `json:"to_dict"`
	Flows  json.RawMessage `json:"flows"`
	Anchor []struct {
		Interval float64 `json:"interval"`
		Now      float64 `json:"now"`
		Due      bool    `json:"due"`
	} `json:"anchor"`
	// 作业日志清理的到期判定：与打锚同一张步进表
	PruneDue []struct {
		Interval float64 `json:"interval"`
		Now      float64 `json:"now"`
		Due      bool    `json:"due"`
	} `json:"prune_due"`
	Fixed struct {
		UUID4 string `json:"uuid4"`
		Now   scDT   `json:"now"`
	} `json:"fixed"`
}

func loadSchedulerGolden(t *testing.T) *scGolden {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "python_golden.json"))
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("金样没有随公开仓导出，跳过：testdata/python_golden.json")
		}
		t.Fatalf("读金样：%v", err)
	}
	var g scGolden
	if err = json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("金样不是合法 JSON：%v", err)
	}
	if len(g.SQL) == 0 || len(g.Labels) == 0 || len(g.ISO) == 0 || len(g.Anchor) == 0 || len(g.Flows) == 0 {
		t.Fatal("金样是空的（sql / labels / iso / anchor / flows 至少各要有一条）")
	}
	return &g
}

// firstDiff：两段原文第一次岔开的位置——字节偏移，与从 1 数的行号。
func scFirstDiff(a, b string) (offset, line int) {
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

// scLineAt：从 1 数的第 n 行（超出范围时空串）。
func scLineAt(s string, n int) string {
	lines := strings.Split(s, "\n")
	if n < 1 || n > len(lines) {
		return ""
	}
	return lines[n-1]
}

// scDecode：金样里的一段 JSON → 保序的值（对象是 *py.OD，数字留着原文 json.Number，NaN / Infinity 字面量照收）。
func scDecode(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	v, err := py.DecodeJSONOrdered(raw)
	if err != nil {
		t.Fatalf("金样不是合法 JSON：%v", err)
	}
	return v
}

// scPlain：金样的值按原样给 Go——数字留着 json.Number（JSON 解出来就是这个样子，Python 的 int / float 都由它表示），
// 只把 $dt / $float 标记还原成 time.Time / float64。$decimal 留着标记（给 pgtype.Numeric 的时候才用）。
func scPlain(v any) any {
	switch x := v.(type) {
	case *py.OD:
		if at, ok := scTimeOf(x); ok {
			return at
		}
		if f, ok := scFloatOf(x); ok {
			return f
		}
		out := py.NewOD()
		for _, key := range x.Keys {
			out.Set(key, scPlain(x.Vals[key]))
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = scPlain(item)
		}
		return out
	}
	return v
}

// scTimeOf：金样值里的 {"$dt": …} 标记 → 时刻。不是这个标记就回 false。
func scTimeOf(v any) (time.Time, bool) {
	od, ok := v.(*py.OD)
	if !ok || len(od.Keys) != 1 || od.Keys[0] != "$dt" {
		return time.Time{}, false
	}
	text, err := py.Dumps(od.Vals["$dt"])
	if err != nil {
		return time.Time{}, false
	}
	var d scDT
	if err = json.Unmarshal([]byte(text), &d); err != nil {
		return time.Time{}, false
	}
	return d.time(), true
}

// scFloatOf：金样值里的 {"$float": "nan" | "inf" | "-inf"} 标记 → 浮点值。不是这个标记就回 false。
func scFloatOf(v any) (float64, bool) {
	od, ok := v.(*py.OD)
	if !ok || len(od.Keys) != 1 || od.Keys[0] != "$float" {
		return 0, false
	}
	switch od.Vals["$float"] {
	case "nan":
		return math.NaN(), true
	case "inf":
		return math.Inf(1), true
	case "-inf":
		return math.Inf(-1), true
	}
	return 0, false
}

// scDecimalOf：金样值里的 {"$decimal": "…"} 标记 → 原文。不是这个标记就回 false。
func scDecimalOf(v any) (string, bool) {
	od, ok := v.(*py.OD)
	if !ok || len(od.Keys) != 1 || od.Keys[0] != "$decimal" {
		return "", false
	}
	text, _ := od.Vals["$decimal"].(string)
	return text, true
}

// scDecimalPlain：金样里 $decimal 的原文（Python 的 str(Decimal)，会是 -1E-9 这种带指数的写法）→ PG 给驱动的写法
// （numeric 一律是普通小数）。pgtype.Numeric 不认带指数的写法。
func scDecimalPlain(text string) string {
	sign, digits := "", text
	if strings.HasPrefix(digits, "-") || strings.HasPrefix(digits, "+") {
		sign, digits = digits[:1], digits[1:]
	}
	mantissa, exponent := digits, "0"
	if i := strings.IndexAny(digits, "eE"); i >= 0 {
		mantissa, exponent = digits[:i], digits[i+1:]
	}
	exp, err := strconv.Atoi(strings.TrimPrefix(exponent, "+"))
	if err != nil {
		return text
	}
	var frac string
	if i := strings.IndexByte(mantissa, '.'); i >= 0 {
		mantissa, frac = mantissa[:i], mantissa[i+1:]
	}
	all := mantissa + frac
	point := len(mantissa) + exp
	switch {
	case point <= 0:
		return sign + "0." + strings.Repeat("0", -point) + all
	case point >= len(all):
		return sign + all + strings.Repeat("0", point-len(all))
	default:
		return sign + all[:point] + "." + all[point:]
	}
}

// scTypedValue：带类型标记的输入 → Go 的值。整数是 int64（超出 int64 的留着字面量：Python 的整数是任意精度），
// 浮点是 float64，tuple 与 list 都是 []any（Go 没有 tuple）。
func scTypedValue(t *testing.T, in scTyped) any {
	t.Helper()
	switch in.Kind {
	case "none":
		return nil
	case "str":
		var s string
		if err := json.Unmarshal(in.Value, &s); err != nil {
			t.Fatalf("金样里 str 输入不是字符串：%v", err)
		}
		return s
	case "int":
		n := scRawNumber(t, in.Value)
		if i, err := strconv.ParseInt(n.String(), 10, 64); err == nil {
			return i
		}
		return n
	case "float":
		n := scRawNumber(t, in.Value)
		f, err := n.Float64()
		if err != nil {
			t.Fatalf("金样里 float 输入不是数：%v", err)
		}
		return f
	case "bool":
		var b bool
		if err := json.Unmarshal(in.Value, &b); err != nil {
			t.Fatalf("金样里 bool 输入不是布尔：%v", err)
		}
		return b
	case "list", "tuple":
		var items []scTyped
		if err := json.Unmarshal(in.Value, &items); err != nil {
			t.Fatalf("金样里 %s 输入不是数组：%v", in.Kind, err)
		}
		out := make([]any, len(items))
		for i, item := range items {
			out[i] = scTypedValue(t, item)
		}
		return out
	case "dict":
		od, ok := scDecode(t, in.Value).(*py.OD)
		if !ok {
			t.Fatalf("金样里 dict 输入不是对象")
		}
		out := py.NewOD()
		for _, key := range od.Keys {
			inner, ok := od.Vals[key].(*py.OD)
			if !ok {
				t.Fatalf("金样里 dict 输入的 %s 不是带类型标记的值", key)
			}
			text, err := py.Dumps(dictGet(inner, "value"))
			if err != nil {
				t.Fatalf("金样里 dict 输入的 %s 存不进 JSON：%v", key, err)
			}
			out.Set(key, scTypedValue(t, scTyped{Kind: scStr(inner, "kind"), Value: json.RawMessage(text)}))
		}
		return out
	}
	t.Fatalf("金样里不认识的输入类型 %q", in.Kind)
	return nil
}

func scRawNumber(t *testing.T, raw json.RawMessage) json.Number {
	t.Helper()
	var n json.Number
	if err := json.Unmarshal(raw, &n); err != nil {
		t.Fatalf("金样里的输入不是数：%v", err)
	}
	return n
}

func scStr(od *py.OD, key string) string {
	if od == nil {
		return ""
	}
	text, _ := od.Get(key)
	s, _ := text.(string)
	return s
}

func scStrp(od *py.OD, key string) *string {
	if od == nil {
		return nil
	}
	if v, ok := od.Get(key); ok && v != nil {
		text := v.(string)
		return &text
	}
	return nil
}

func scIntPtr(od *py.OD, key string) *int {
	if od == nil {
		return nil
	}
	if v, ok := od.Get(key); ok && v != nil {
		n, err := scInt64(v)
		if err != nil {
			panic(err)
		}
		out := int(n)
		return &out
	}
	return nil
}

func scBool(od *py.OD, key string) bool {
	b, _ := dictGet(od, key).(bool)
	return b
}

// scInt64：金样里的整数（json.Number / int64 / float64 整数值）→ int64。
func scInt64(v any) (int64, error) {
	switch x := v.(type) {
	case json.Number:
		return strconv.ParseInt(x.String(), 10, 64)
	case int64:
		return x, nil
	case int:
		return int64(x), nil
	case float64:
		return int64(x), nil
	}
	return 0, fmt.Errorf("金样里的 %s 不是整数", scTypeName(v))
}

func scTypeName(v any) string {
	if v == nil {
		return "None"
	}
	return py.TypeName(v)
}

// scValues：金样里的一个行对象 → 按键序排好的列值（键序 = SELECT 的列序）。
func scValues(od *py.OD) []any {
	if od == nil {
		return nil
	}
	out := make([]any, 0, len(od.Keys))
	for _, key := range od.Keys {
		out = append(out, od.Vals[key])
	}
	return out
}

// scTaskColumns：任务行的列序（_COLS 的顺序）。任务行按键名取值——金样里的行可以缺列（None），键序也不保证。
var scTaskColumns = []string{
	"task_id", "tenant_id", "repo_id", "mode", "status", "priority", "type", "capabilities_required",
	"isolation_requirement", "credentials_scope", "attempts", "infra_failures", "max_attempts", "deadline_at",
	"created_at", "started_at", "finished_at", "next_retry_at", "error", "cancel_requested_at", "cancel_reason",
	"lease_owner", "fencing_token", "lease_expires_at", "cost", "progress", "result_summary", "idempotency_key",
}

// scTaskJSONB：任务行里 jsonb 类型的列（其余文本列——type、error、idempotency_key——字符串就是文本本身）。
var scTaskJSONB = []string{"capabilities_required", "credentials_scope", "cost", "progress", "result_summary"}

// scTaskRow：任务行（带 tenant_id 键的行对象）→ 按 SELECT 列序排好的假行；缺的列是 NULL；payload 列在最后。
func scTaskRow(od *py.OD) scRow {
	var row scRow
	for _, key := range scTaskColumns {
		v, _ := od.Get(key)
		row.vals = append(row.vals, v)
		row.jsonb = append(row.jsonb, slices.Contains(scTaskJSONB, key))
	}
	if v, has := od.Get("payload"); has {
		row.vals = append(row.vals, v)
		row.jsonb = append(row.jsonb, true)
	}
	return row
}

// ─────────────────────────────────────────────────────────────
// 金样自身的检查
// ─────────────────────────────────────────────────────────────

// 金样必须是正式的那一份：部署环境里录的（meta 记着 Python 3.12.x 与 Linux），不是本机预演（preview 非空）。
// 只看金样自己的 meta。
func TestGoldenSchedulerIsRecordedInDeployment(t *testing.T) {
	g := loadSchedulerGolden(t)
	if g.Meta.Preview != "" {
		t.Fatalf("testdata/python_golden.json 是预览版（%s），不是正式的回归基线", g.Meta.Preview)
	}
	if g.Meta.Python == "" || g.Meta.Platform == "" {
		t.Error("金样没记是在哪个 Python / 平台上录的")
	}
}

// ─────────────────────────────────────────────────────────────
// SQL 与常量
// ─────────────────────────────────────────────────────────────

// scSQL：金样里记的语句（sql 一节，按名字取）→ Go 这边同一个语句。两边都有、原文逐字相同、绑定名一致。
var scSQL = []struct {
	python string
	stmt   *control.Stmt
}{
	{"submit_ex.insert", insertTask},
	{"find_by_idempotency_key.select", findByIdempotencyKeyStmt},
	{"repository_exists.select", repositoryExistsStmt},
	{"_latest_verifications.exists", verificationsTableExists},
	{"_latest_verifications.select", latestVerificationsStmt},
	{"record_result.select_cost", taskCostOf},
	{"record_result.update", updateTaskResult},
	{"stats.status_rows", statsStatusRows},
	{"stats.worker_rows", statsWorkerRows},
	{"stats.cost_row", statsCostRow},
	{"stats.has_approvals", approvalsTableExists},
	{"stats.approvals_pending", approvalsPendingCount},
	{"_TASK_REPO", taskRepoStmt},
	// 登记通知的语句在 control 包（金样里记作 db_events.notify）：submit_ex 入库之后发，回放时要认得它
	{"db_events.notify", control.WakeNotifyStmt},
}

// 每条 SQL 的原文与金样逐字相同——大小写、空白、子句顺序都算。只放过收尾：金样里的语句在收尾引号前
// 可能带一段缩进，Go 的原始字符串以换行收尾——比较前两边都去掉末尾的空白。
func TestGoldenSchedulerSQL(t *testing.T) {
	g := loadSchedulerGolden(t)
	seen := map[string]bool{}
	check := func(name, goSide string, names []string) {
		t.Helper()
		seen[name] = true
		row, ok := g.SQL[name]
		if !ok {
			t.Errorf("金样里没有 %s", name)
			return
		}
		want := strings.TrimRight(row.Text, " \t\r\n")
		if got := strings.TrimRight(goSide, " \t\r\n"); want != got {
			_, line := scFirstDiff(want, got)
			t.Errorf("%s 的原文与 Python 不同（第 %d 行）\n  Python：%q\n  Go：    %q", name, line, scLineAt(want, line), scLineAt(got, line))
		}
		if !slices.Equal(row.Names, names) {
			t.Errorf("%s 的绑定名两边不同：Python %v，Go %v", name, row.Names, names)
		}
	}
	for _, row := range scSQL {
		check(row.python, row.stmt.Src, row.stmt.Names)
	}
	check("_COLS", taskCols, nil)
	check("_COLS_BASE", taskColsBase, nil)
	// 详情语句 = 列清单 + payload 那一段（_COLS_BASE 收尾是换行，不能先去空白再切）
	check("get.suffix", getTaskStmt.Src[len(taskColsBase):], getTaskStmt.Names)
	// 可见范围的过滤片段（金样里记作 _VISIBLE_TASK）：按仓库申请人、不分大小写
	check("_VISIBLE_TASK", visibleTask, []string{"viewer"})

	// 列表的两条语句按 WHERE 子句现编：计数 = count_prefix + 子句；取行 = _COLS + 子句 + rows_tail。
	// 四种过滤同时给时子句 = WHERE + 四个条件依次 AND；绑定名按条件的顺序，取行那条再接 limit / offset。
	fragments := map[string]string{}
	names := map[string][]string{}
	var conds []string
	var wantNames []string
	for _, filter := range []string{"status", "worker_id", "tenant_id", "q"} {
		key := "list_tasks.where." + filter
		seen[key] = true
		row, ok := g.SQL[key]
		if !ok {
			t.Fatalf("金样里没有 %s", key)
		}
		fragments[filter] = strings.TrimRight(row.Text, " \t\r\n")
		names[filter] = row.Names
		conds = append(conds, fragments[filter])
		wantNames = append(wantNames, row.Names...)
	}
	fragments["viewer"] = strings.TrimRight(g.SQL["_VISIBLE_TASK"].Text, " \t\r\n")
	prefix, tail := g.SQL["list_tasks.count_prefix"], g.SQL["list_tasks.rows_tail"]
	seen["list_tasks.count_prefix"], seen["list_tasks.rows_tail"] = true, true
	clause := " WHERE " + strings.Join(conds, " AND ")
	pair, err := listTaskStmtsFor(clause)
	if err != nil {
		t.Fatalf("按子句编列表语句：%v", err)
	}
	if want, got := strings.TrimRight(prefix.Text, " \t\r\n")+clause, strings.TrimRight(pair.count.Src, " \t\r\n"); want != got {
		t.Errorf("列表的计数语句与 Python 拼出来的不同\n  Python：%q\n  Go：    %q", want, got)
	}
	if !slices.Equal(pair.count.Names, wantNames) {
		t.Errorf("列表计数语句的绑定名两边不同：Python %v，Go %v", wantNames, pair.count.Names)
	}
	// 金样里的语句是 _COLS + 子句 + 收尾整段拼起来的（_COLS 收尾的换行夹在中间），比之前只去整段的收尾空白
	if want, got := strings.TrimRight(taskCols+clause+tail.Text, " \t\r\n"), strings.TrimRight(pair.rows.Src, " \t\r\n"); want != got {
		t.Errorf("列表的取行语句与 Python 拼出来的不同\n  Python：%q\n  Go：    %q", want, got)
	}
	if want := append(slices.Clone(wantNames), tail.Names...); !slices.Equal(pair.rows.Names, want) {
		t.Errorf("列表取行语句的绑定名两边不同：Python %v，Go %v", want, pair.rows.Names)
	}
	// 四个过滤再加可见范围（五个条件）：可见范围排在最后，绑定名也随之在 q2 之后、limit / offset 之前
	five := " WHERE " + strings.Join(append(slices.Clone(conds), fragments["viewer"]), " AND ")
	pair5, err := listTaskStmtsFor(five)
	if err != nil {
		t.Fatalf("按子句编列表语句（带可见范围）：%v", err)
	}
	if want, got := strings.TrimRight(prefix.Text, " \t\r\n")+five, strings.TrimRight(pair5.count.Src, " \t\r\n"); want != got {
		t.Errorf("带可见范围的列表计数语句与 Python 拼出来的不同\n  Python：%q\n  Go：    %q", want, got)
	}
	if want, got := strings.TrimRight(taskCols+five+tail.Text, " \t\r\n"), strings.TrimRight(pair5.rows.Src, " \t\r\n"); want != got {
		t.Errorf("带可见范围的列表取行语句与 Python 拼出来的不同\n  Python：%q\n  Go：    %q", want, got)
	}
	if want := append(slices.Clone(wantNames), append([]string{"viewer"}, tail.Names...)...); !slices.Equal(pair5.rows.Names, want) {
		t.Errorf("带可见范围的列表取行语句的绑定名两边不同：Python %v，Go %v", want, pair5.rows.Names)
	}
	for name := range g.SQL {
		if !seen[name] {
			t.Errorf("金样里的 %s 在 Go 这边没有对应——新加了语句？", name)
		}
	}
}

// 模块常量：回收时判工位失联的时限、任务状态与隔离级别的声明序（看板按它们补零）、验收后的去向与审计事件的对应、
// 作业日志清理循环的间隔。（并发组放行循环的间隔记在金样的同一处，它是 CI 的周期工作，由 runs 包核对。）
func TestGoldenSchedulerConstants(t *testing.T) {
	g := loadSchedulerGolden(t)
	c := g.Constants
	if got := lease.WorkerDeadAfter.Seconds(); got != c.WorkerDeadAfter {
		t.Errorf("WORKER_DEAD_AFTER：Python 是 %v 秒，Go 是 %v 秒", c.WorkerDeadAfter, got)
	}
	if !slices.Equal(taskStatuses, c.TaskStatuses) {
		t.Errorf("任务状态的声明序两边不同：Python %v，Go %v", c.TaskStatuses, taskStatuses)
	}
	if !slices.Equal(isolationLevels, c.IsolationLevels) {
		t.Errorf("隔离级别的声明序两边不同：Python %v，Go %v", c.IsolationLevels, isolationLevels)
	}
	if len(c.FinalEvent) != len(finalEvents) {
		t.Fatalf("_FINAL_EVENT 的条数两边不同：Python %d，Go %d", len(c.FinalEvent), len(finalEvents))
	}
	for _, pair := range c.FinalEvent {
		if got, ok := finalEvents[pair[0]]; !ok || got != pair[1] {
			t.Errorf("_FINAL_EVENT[%s]：Python 是 %s，Go 是 %s", pair[0], pair[1], got)
		}
	}
	if float64(JobLogPruneIntervalSeconds) != c.JobLogPruneIntervalSeconds {
		t.Errorf("JOB_LOG_PRUNE_INTERVAL_SECONDS：Python 是 %v，Go 是 %v", c.JobLogPruneIntervalSeconds, JobLogPruneIntervalSeconds)
	}
}

// ─────────────────────────────────────────────────────────────
// 纯函数的边角
// ─────────────────────────────────────────────────────────────

// iso：None → None；naive 当 UTC；带时区的换算到 UTC；微秒为 0 不带小数位、否则 6 位；年份 1 与 9999 也写成 4 位。
func TestGoldenSchedulerISO(t *testing.T) {
	g := loadSchedulerGolden(t)
	for i, row := range g.ISO {
		var got *string
		if row.Input != nil {
			at := row.Input.time()
			got = ISO(&at)
		}
		switch {
		case (got == nil) != (row.Value == nil):
			t.Errorf("iso 第 %d 行：Go 是 %v，Python 是 %v", i, scShowPtr(got), scShowPtr(row.Value))
		case got != nil && *got != *row.Value:
			t.Errorf("iso 第 %d 行：Python 是 %s，Go 是 %s", i, *row.Value, *got)
		}
	}
}

func scShowPtr(s *string) string {
	if s == nil {
		return "None"
	}
	return *s
}

// labels（金样的 labels 一节）：None → []；空数组合法；不去空白、不去重；非数组、空白项（含不间断空格、全角空格、控制字符）一律 422。
// tuple 那一行跳过：Go 没有 tuple，[]any 就是 list。
func TestGoldenSchedulerLabels(t *testing.T) {
	g := loadSchedulerGolden(t)
	accepted, skipped := 0, 0
	for i, row := range g.Labels {
		if row.Input.Kind == "tuple" {
			skipped++
			continue
		}
		value, err := labelsArg(scTypedValue(t, row.Input), "capabilities_required")
		if row.OK != (err == nil) {
			t.Errorf("labels 第 %d 行（%s %s）：Python %s，Go %s", i, row.Input.Kind, row.Input.Value, scVerdict(row.OK), scErrText(err))
			continue
		}
		if err != nil {
			scAssertError(t, fmt.Sprintf("labels 第 %d 行", i), err, row.Error)
			continue
		}
		accepted++
		got := make([]string, 0, len(value))
		for _, item := range value {
			got = append(got, item.(string))
		}
		if !slices.Equal(got, row.Value) {
			t.Errorf("labels 第 %d 行：Python 是 %q，Go 是 %q", i, row.Value, got)
		}
	}
	if accepted == 0 || accepted == len(g.Labels) {
		t.Fatalf("labels 的 %d 行里放行 %d 行、跳过 %d 行——有一边没测到", len(g.Labels), accepted, skipped)
	}
}

func scVerdict(ok bool) string {
	if ok {
		return "放行"
	}
	return "拒绝"
}

func scErrText(err error) string {
	if err == nil {
		return "没报错"
	}
	return err.Error()
}

// num（金样的 num 一节）：只有 int / float 参与计算（bool 按整数算），别的类型按 0.0；整数超出 float 的量程是 OverflowError；
// 超出 int64 的整数照样转得出浮点。
func TestGoldenSchedulerNum(t *testing.T) {
	g := loadSchedulerGolden(t)
	for i, row := range g.Num {
		got, err := numOf(scTypedValue(t, row.Input))
		if row.Error != nil {
			scAssertError(t, fmt.Sprintf("num 第 %d 行", i), err, row.Error)
			continue
		}
		if err != nil {
			t.Errorf("num 第 %d 行：Go 报了错，Python 没报：%v", i, err)
			continue
		}
		if text := py.FloatRepr(got); text != *row.Value {
			t.Errorf("num 第 %d 行：Python 是 %s，Go 是 %s", i, *row.Value, text)
		}
	}
}

// parse_dt（金样的 parse_dt 一节）：假值 → None；Z 换成 +00:00 再解析；带不带时区都认；解析不了是 ValueError，文案带的是换过的串。
func TestGoldenSchedulerParseDT(t *testing.T) {
	g := loadSchedulerGolden(t)
	for i, row := range g.ParseDT {
		dt, has, err := parseDT(scTypedValue(t, row.Input))
		label := fmt.Sprintf("parse_dt 第 %d 行", i)
		switch {
		case row.Error != nil:
			scAssertError(t, label, err, row.Error)
		case row.Value == nil:
			if err != nil || has {
				t.Errorf("%s：Python 是 None，Go 是 has=%v err=%v", label, has, err)
			}
		default:
			if err != nil || !has {
				t.Errorf("%s：Python 解出了时间，Go 是 has=%v err=%v", label, has, err)
				continue
			}
			want := *row.Value
			wall := dt.Wall
			if dt.Aware == want.Naive {
				t.Errorf("%s：带不带时区两边不同（Python naive=%v，Go aware=%v）", label, want.Naive, dt.Aware)
			}
			wantOffset := time.Duration(0)
			if want.OffsetMinutes != nil {
				wantOffset = time.Duration(*want.OffsetMinutes) * time.Minute
			}
			if dt.Offset != wantOffset {
				t.Errorf("%s：时区偏移两边不同：Python 是 %v，Go 是 %v", label, wantOffset, dt.Offset)
			}
			if wall.Year() != want.Y || int(wall.Month()) != want.Mo || wall.Day() != want.D ||
				wall.Hour() != want.H || wall.Minute() != want.Mi || wall.Second() != want.S || wall.Nanosecond()/1000 != want.Us {
				t.Errorf("%s：墙上的分量两边不同：Python 是 %04d-%02d-%02d %02d:%02d:%02d.%06d，Go 是 %s",
					label, want.Y, want.Mo, want.D, want.H, want.Mi, want.S, want.Us, wall.Format("2006-01-02 15:04:05.000000"))
			}
		}
	}
}

// scAssertError：Go 报的错与金样里记的对得上。业务错误比状态码 / 错误码 / 文案；别的异常比类名——文案也对，只有两处
// 例外：IntegrityError 的文案是 SQLAlchemy 拼的（带 SQL 与参数，两边不可能一样），fromisoformat 的文案随 Python
// 版本变（3.14 起会说出是哪个分量越界，Go 这边只有通用的一种）。
func scAssertError(t *testing.T, label string, err error, want *scErr) {
	t.Helper()
	if want == nil {
		if err != nil {
			t.Errorf("%s：Go 报了错，Python 没报：%v", label, err)
		}
		return
	}
	if err == nil {
		t.Errorf("%s：Go 没报错，Python 报 %s：%s", label, want.Class, want.Message)
		return
	}
	if want.Code != "" {
		e, ok := domain.AsError(err)
		if !ok {
			t.Errorf("%s：Python 是业务错误（%d %s），Go 报的是 %T：%v", label, want.HTTPStatus, want.Code, err, err)
			return
		}
		if e.Status != want.HTTPStatus || e.Code != want.Code || e.Message != want.Message {
			t.Errorf("%s：业务错误两边不同\n  Python：%d %s %s\n  Go：    %d %s %s", label,
				want.HTTPStatus, want.Code, want.Message, e.Status, e.Code, e.Message)
		}
		return
	}
	class, message := scPlainError(err)
	if class != want.Class {
		t.Errorf("%s：Python 报 %s，Go 报 %s（%v）", label, want.Class, class, err)
		return
	}
	generic := strings.HasPrefix(message, "Invalid isoformat string:")
	// 金样没记文案的（num 那一节只记类名）只比类名
	if want.Message == "" || class == "IntegrityError" {
		return
	}
	if message != want.Message && !(generic && !strings.HasPrefix(want.Message, "Invalid isoformat string:")) {
		t.Errorf("%s：%s 的文案两边不同\n  Python：%s\n  Go：    %s", label, class, want.Message, message)
	}
}

// scPlainError：非业务的错误 → Python 那边的类名与文案（py.InternalError 的 Kind 就是类名）。
func scPlainError(err error) (class, message string) {
	var internal *py.InternalError
	if errors.As(err, &internal) {
		return internal.Kind, internal.Msg
	}
	var value *py.ValueError
	if errors.As(err, &value) {
		return "ValueError", value.Msg
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && control.IsIntegrityError(err) {
		return "IntegrityError", pgErr.Message
	}
	return "", err.Error()
}

// to_dict（金样的 to_dict 一节）：26 个键的顺序、时间的写法、列表项不带 payload（include_payload 时在末尾多这一个键）、租约栏、
// 最近一次验收结论。行值给的是 pgx 读回来的类型：UUID、带时区的时间、jsonb 的文本。
func TestGoldenSchedulerToDict(t *testing.T) {
	g := loadSchedulerGolden(t)
	cases, _ := scDecode(t, g.ToDict).([]any)
	if len(cases) == 0 {
		t.Fatal("金样里没有 _to_dict 的行")
	}
	for _, item := range cases {
		row, _ := item.(*py.OD)
		name := scStr(row, "case")
		task, err := scanTask(scTaskRow(odOf(t, dictGet(row, "row"))), scBool(row, "include_payload"))
		if err != nil {
			t.Errorf("_to_dict（%s）：%v", name, err)
			continue
		}
		if v := dictGet(row, "verification"); v != nil {
			task.Verification = scVerification(odOf(t, v))
		}
		out := task.Custom()
		got, err := py.Dumps(out)
		if err != nil {
			t.Errorf("_to_dict（%s）：%v", name, err)
			continue
		}
		want := scStr(row, "json")
		if got != want {
			_, line := scFirstDiff(want, got)
			t.Errorf("_to_dict（%s）的 JSON 与 Python 不同（第 %d 个字符起）\n  Python：%s\n  Go：    %s", name, line, want, got)
		}
		var keys []string
		for _, key := range dictGet(row, "keys").([]any) {
			keys = append(keys, key.(string))
		}
		if !slices.Equal(out.Keys, keys) {
			t.Errorf("_to_dict（%s）的键序两边不同\n  Python：%v\n  Go：    %v", name, keys, out.Keys)
		}
	}
}

func odOf(t *testing.T, v any) *py.OD {
	t.Helper()
	od, ok := v.(*py.OD)
	if !ok {
		t.Fatalf("金样里应是对象，实际是 %s", scTypeName(v))
	}
	return od
}

// scVerification：金样里的验收结论（Python 的字典）→ Go 的 Verification。passed / finished_at 可以是 None。
func scVerification(od *py.OD) *Verification {
	v := &Verification{RulesetVersion: scStr(od, "ruleset_version"), Detail: dictGet(od, "detail")}
	if passed, ok := od.Get("passed"); ok && passed != nil {
		b := passed.(bool)
		v.Passed = &b
	}
	if finished, ok := od.Get("finished_at"); ok && finished != nil {
		s := finished.(string)
		v.FinishedAt = &s
	}
	return v
}

// anchor_due（金样的 anchor 一节）：上次打锚之后不满间隔就不打；到了（或手动打锚，间隔 0）就打并记下本次时刻。
// 十步在同一个 Loops 上顺序执行。
func TestGoldenSchedulerAnchorDue(t *testing.T) {
	g := loadSchedulerGolden(t)
	l := &Loops{}
	var last *float64
	for i, row := range g.Anchor {
		now := row.Now
		due := l.AnchorDue(row.Interval, &now)
		if due != row.Due {
			t.Errorf("anchor 第 %d 行（间隔 %v，时刻 %v）：Python 是 %v，Go 是 %v", i, row.Interval, now, row.Due, due)
		}
		if due {
			last = &now
		}
		if (l.lastAnchor == nil) != (last == nil) || (last != nil && *l.lastAnchor != *last) {
			t.Errorf("anchor 第 %d 行之后：上次打锚的时刻 Go 记的是 %s，应是 %s", i, scShowFloat(l.lastAnchor), scShowFloat(last))
		}
	}
	if last == nil || *last != g.Anchor[len(g.Anchor)-1].Now {
		t.Errorf("十步走完，上次打锚的时刻应是最后一行的 %v，Go 记的是 %s", g.Anchor[len(g.Anchor)-1].Now, scShowFloat(l.lastAnchor))
	}
}

// job_log_prune_due：与打锚同一种计时（到期就记下本次时刻），同一张步进表。
func TestGoldenSchedulerPruneDue(t *testing.T) {
	g := loadSchedulerGolden(t)
	if len(g.PruneDue) == 0 {
		t.Fatal("金样里没有 prune_due")
	}
	l := &Loops{}
	var last *float64
	for i, row := range g.PruneDue {
		now := row.Now
		due := l.JobLogPruneDue(row.Interval, &now)
		if due != row.Due {
			t.Errorf("prune_due 第 %d 行（间隔 %v，时刻 %v）：Python 是 %v，Go 是 %v", i, row.Interval, now, row.Due, due)
		}
		if due {
			last = &now
		}
		if (l.lastJobLogPrune == nil) != (last == nil) || (last != nil && *l.lastJobLogPrune != *last) {
			t.Errorf("prune_due 第 %d 行之后：上次清理的时刻 Go 记的是 %s，应是 %s", i, scShowFloat(l.lastJobLogPrune), scShowFloat(last))
		}
	}
	// 与打锚的计时互不相干
	if l.lastAnchor != nil {
		t.Errorf("判清理到期不该动打锚的计时，Go 记了 %s", scShowFloat(l.lastAnchor))
	}
}

func scShowFloat(f *float64) string {
	if f == nil {
		return "None"
	}
	return strconv.FormatFloat(*f, 'g', -1, 64)
}

// ─────────────────────────────────────────────────────────────
// 假行：按目标类型逐列赋值（to_dict 与执行路径的金样都走它）
// ─────────────────────────────────────────────────────────────

// scRow：查询结果的假行。值是金样里的写法：UUID 与文本是字符串，时刻是 $dt 标记，jsonb 列是解出来的 JSON 值
// （这里再编回文本——PG 交给驱动的就是文本，asyncpg 替 Python 解开、pgx 原样给 Go）。缺的列（比目标少）当 NULL。
type scRow struct {
	vals []any
	// jsonb：与 vals 对齐，这一列是不是 jsonb——是的话值要编回 JSON 文本；不是的话字符串就是文本本身
	jsonb []bool
}

func (r scRow) Scan(dest ...any) error {
	for i, d := range dest {
		var src any
		if i < len(r.vals) {
			src = scPlain(r.vals[i])
			if i < len(r.jsonb) && r.jsonb[i] && src != nil {
				src = scJSONText(src)
			}
		}
		if err := scAssign(d, src); err != nil {
			return fmt.Errorf("第 %d 列：%w", i+1, err)
		}
	}
	return nil
}

// scAssign：假行的一列赋给扫描目标。目标是指针的指针（可空列）时手工拆一层——pgx 的扫描计划不认它。
func scAssign(dst, src any) error {
	bad := func() error { return fmt.Errorf("假行的值是 %s，语句要扫进 %T", scTypeName(src), dst) }
	if scNil(src) {
		// NULL：只有「可空」的目标落得住
		switch d := dst.(type) {
		case **string:
			*d = nil
		case **bool:
			*d = nil
		case *control.UUID:
			*d = control.UUID{}
		case *pgtype.Timestamptz:
			*d = pgtype.Timestamptz{}
		case *pgtype.Numeric:
			*d = pgtype.Numeric{}
		case *any:
			*d = nil
		default:
			return bad()
		}
		return nil
	}
	at, isTime := scTimeOf(src)
	if !isTime {
		// scPlain 已经把 $dt 标记还原成时刻的也一样认
		at, isTime = src.(time.Time)
	}
	if isTime {
		d, ok := dst.(*pgtype.Timestamptz)
		if !ok {
			return bad()
		}
		*d = pgtype.Timestamptz{Time: at, Valid: true}
		return nil
	}
	if text, ok := scDecimalOf(src); ok {
		d, ok := dst.(*pgtype.Numeric)
		if !ok {
			return bad()
		}
		if err := d.Scan(scDecimalPlain(text)); err != nil {
			return err
		}
		return nil
	}
	switch d := dst.(type) {
	case *control.UUID:
		u, err := control.ParseUUID(scString(src))
		if err != nil {
			return err
		}
		*d = u
	case **string:
		text := scString(src)
		*d = &text
	case *string:
		*d = scString(src)
	case **bool:
		b, ok := src.(bool)
		if !ok {
			return bad()
		}
		*d = &b
	case *bool:
		b, ok := src.(bool)
		if !ok {
			return bad()
		}
		*d = b
	case *int64:
		n, err := scInt64(src)
		if err != nil {
			return err
		}
		*d = n
	case *int:
		n, err := scInt64(src)
		if err != nil {
			return err
		}
		*d = int(n)
	case *any:
		*d = src
	case *pgtype.Numeric:
		if err := d.Scan(scString(src)); err != nil {
			return err
		}
	default:
		return fmt.Errorf("假行不认识目标类型 %T", dst)
	}
	return nil
}

// scNil：None（nil，或包着 nil 的指针——形参类型是 *time.Time / *py.OD 时会是这种）。
func scNil(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	return rv.Kind() == reflect.Ptr && rv.IsNil()
}

// scString：文本列的值。jsonb 列给的是解出来的 JSON 值——编回 PG 的文本写法（紧凑、键序照给定的）。
func scString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		if x {
			return "true"
		}
		return "false"
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return scJSONNumber(x)
	case *py.OD, []any:
		return scJSONText(v)
	}
	return fmt.Sprintf("<金样里的列值 %s 当不了文本>", scTypeName(v))
}

// scJSONText：JSON 值 → 紧凑的文本。数字按 PG 交给驱动的写法（NaN / Infinity / -Infinity 是 jsonb 的字面量）。
func scJSONText(v any) string {
	var b strings.Builder
	scWriteJSON(&b, v)
	return b.String()
}

func scWriteJSON(b *strings.Builder, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case string:
		raw, _ := json.Marshal(x)
		b.Write(raw)
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case json.Number:
		b.WriteString(x.String())
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case float64:
		b.WriteString(scJSONNumber(x))
	case *py.OD:
		b.WriteByte('{')
		for i, key := range x.Keys {
			if i > 0 {
				b.WriteByte(',')
			}
			raw, _ := json.Marshal(key)
			b.Write(raw)
			b.WriteByte(':')
			scWriteJSON(b, x.Vals[key])
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			scWriteJSON(b, item)
		}
		b.WriteByte(']')
	default:
		b.WriteString(fmt.Sprintf("<%s 当不了 JSON>", scTypeName(v)))
	}
}

func scJSONNumber(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	return py.FloatRepr(f)
}

// scShow：比较失败时打印一个值（轨迹与返回值里的 Go 值：时刻、UUID、数字都换成能读的写法）。
func scShow(v any) string {
	raw, err := py.Dumps(scDisplay(v))
	if err != nil {
		return fmt.Sprintf("%#v", v)
	}
	return raw
}

func scDisplay(v any) any {
	switch x := scDeref(v).(type) {
	case nil:
		return nil
	case time.Time:
		return x.UTC().Format(time.RFC3339Nano)
	case scUUID:
		return string(x)
	case *py.OD:
		if x == nil {
			return nil
		}
		out := py.NewOD()
		for _, key := range x.Keys {
			out.Set(key, scDisplay(x.Vals[key]))
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = scDisplay(item)
		}
		return out
	}
	return v
}
