package registry

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// pyInt：isinstance(value, int) 且不是 bool——1.0 也不算整数（Python 那边同样拒）；过了 pydvalid 的整数
// （整数字面量的 json.Number）算，超出 int64 的也是整数（按同号的极值带回）。
func TestPyInt(t *testing.T) {
	cases := []struct {
		value any
		want  bool
	}{
		{5, true},
		{int64(5), true},
		{int32(5), false},
		{uint(5), false},
		{true, false},
		{1.0, false},
		{"5", false},
		{nil, false},
		{json.Number("5"), true},
		{json.Number("-0"), true},
		{json.Number("1.0"), false},
		{json.Number("1e2"), false},
	}
	for _, c := range cases {
		if _, got := pyInt(c.value); got != c.want {
			t.Errorf("pyInt(%#v) 认成整数 = %v，应为 %v", c.value, got, c.want)
		}
	}
	for _, c := range []struct {
		text string
		want int64
	}{{"99999999999999999999999", math.MaxInt64}, {"-99999999999999999999999", math.MinInt64}} {
		n, ok := pyInt(json.Number(c.text))
		if !ok || n != c.want {
			t.Errorf("pyInt(json.Number(%s)) = %d, %v，应为 %d, true", c.text, n, ok, c.want)
		}
	}
	// 经 _max_concurrent：超出 int64 的整数照样是「不在范围内」，不是「不是整数」
	_, err := maxConcurrentArg(json.Number("99999999999999999999999"))
	if e, ok := domain.AsError(err); !ok || e.Status != 422 || !strings.Contains(e.Message, "必须在 1..") {
		t.Errorf("超出 int64 的整数：%v", err)
	}
	_, err = maxConcurrentArg(json.Number("1.5"))
	if e, ok := domain.AsError(err); !ok || !strings.Contains(e.Message, "必须是整数") {
		t.Errorf("带小数的数：%v", err)
	}
}

// dedupeItems：去空白、去重（保留第一次出现的位置）、数量上限、逐项文案。
func TestDedupeItems(t *testing.T) {
	got, err := dedupeItems([]any{" shell ", "python", "shell", "\thdc\n"}, "capabilities", 64)
	if err != nil {
		t.Fatalf("dedupeItems 报错：%v", err)
	}
	if want := []string{"shell", "python", "hdc"}; !slices.Equal(got, want) {
		t.Errorf("dedupeItems = %#v，应为 %#v", got, want)
	}
	bad := []struct {
		items []any
		want  string
	}{
		{[]any{"a", ""}, "capabilities[1] 必须是非空字符串"},
		{[]any{"a", " \t "}, "capabilities[1] 必须是非空字符串"},
		{[]any{"a", 1}, "capabilities[1] 必须是非空字符串"},
		{[]any{"a", "b\nc"}, "capabilities[1] 非法（过长或含控制字符）"},
		{[]any{"a", strings.Repeat("x", MaxCapabilityChars+1)}, "capabilities[1] 非法（过长或含控制字符）"},
		{[]any{"a", "b", "c"}, "capabilities 最多 2 项"},
	}
	for _, c := range bad {
		_, err := dedupeItems(c.items, "capabilities", 2)
		if err == nil || err.Error() != c.want {
			t.Errorf("dedupeItems(%#v) 的文案是 %q，应为 %q", c.items, err, c.want)
		}
	}
	// 去重之后再数上限：65 项里只有 1 个不同的，不算超
	many := make([]any, MaxCapabilities+1)
	for i := range many {
		many[i] = "same"
	}
	if _, err := dedupeItems(many, "capabilities", MaxCapabilities); err != nil {
		t.Errorf("去重后不超上限却报错：%v", err)
	}
}

// listRepoStmtsFor：同一个 WHERE 子句只编译一次；两条语句的形状。
func TestListRepoStmtsFor(t *testing.T) {
	clause := " WHERE tenant_id = CAST(:tenant_id AS uuid)"
	first, err := listRepoStmtsFor(clause)
	if err != nil {
		t.Fatalf("listRepoStmtsFor 报错：%v", err)
	}
	again, err := listRepoStmtsFor(clause)
	if err != nil {
		t.Fatalf("listRepoStmtsFor 报错：%v", err)
	}
	if first != again {
		t.Error("同一个子句应复用编好的语句")
	}
	none, err := listRepoStmtsFor("")
	if err != nil {
		t.Fatalf("listRepoStmtsFor 报错：%v", err)
	}
	if none.count.Src != "SELECT count(*) FROM repositories" {
		t.Errorf("无过滤的计数语句：%q", none.count.Src)
	}
	if !strings.HasPrefix(none.rows.Src, repositorySelect) {
		t.Errorf("取行语句应以 _REPOSITORY_SELECT 开头：%q", none.rows.Src)
	}
	if !strings.HasSuffix(none.rows.Src, " ORDER BY provider, full_name LIMIT :limit OFFSET :offset") {
		t.Errorf("取行语句的结尾：%q", none.rows.Src)
	}
	if want := []string{"limit", "offset"}; !slices.Equal(none.rows.Names, want) {
		t.Errorf("无过滤的取行语句绑定名：%v，应为 %v", none.rows.Names, want)
	}
	if first.count.Src != "SELECT count(*) FROM repositories"+clause {
		t.Errorf("带过滤的计数语句：%q", first.count.Src)
	}
	if want := []string{"tenant_id", "limit", "offset"}; !slices.Equal(first.rows.Names, want) {
		t.Errorf("带过滤的取行语句绑定名：%v，应为 %v", first.rows.Names, want)
	}
}

// jsonText：json.dumps 的缺省分隔符是 ", " 与 ": "，非 ASCII 不转义。
func TestJSONTextSeparators(t *testing.T) {
	got, err := jsonText([]string{"shell", "中文", `a"b`})
	if err != nil {
		t.Fatalf("jsonText 报错：%v", err)
	}
	if want := `["shell", "中文", "a\"b"]`; got != want {
		t.Errorf("jsonText = %s，应为 %s", got, want)
	}
}

// 回归：_GET_WORKER 里带着 online 的阈值 :alive_secs，少传就是「SQL 参数缺名字」。
func TestGetWorkerPassesAliveSecs(t *testing.T) {
	tx := &rgStopTx{}
	_, err := (&Service{}).GetWorker(context.Background(), tx, rgWID)
	if !errors.Is(err, rgStop) || len(tx.calls) != 1 {
		t.Fatalf("GetWorker 应停在第一条 SQL，实际 %d 条，err=%v", len(tx.calls), err)
	}
	args := tx.calls[0].args
	if len(args) != 2 {
		t.Fatalf("GetWorker 传了 %d 个实参，应为 2（alive_secs, worker_id）", len(args))
	}
	// 位置实参按语句里首次出现的顺序摆：:alive_secs 在 SELECT 列表里，排在 WHERE 的 :worker_id 前面
	if want := []string{"alive_secs", "worker_id"}; !slices.Equal(getWorkerStmt.Names, want) {
		t.Fatalf("_GET_WORKER 的绑定名顺序：%v，应为 %v", getWorkerStmt.Names, want)
	}
	if secs, ok := args[0].(float64); !ok || secs != lease.WorkerDeadAfter.Seconds() {
		t.Errorf("alive_secs 的实参是 %#v，应为 %v", args[0], lease.WorkerDeadAfter.Seconds())
	}
	if id, ok := args[1].(control.UUID); !ok || id.String() != rgWID {
		t.Errorf("worker_id 的实参是 %#v", args[1])
	}
}

// 空列表是 []，不是 null（前端拿到的是数组）。
func TestEmptyListIsJSONArray(t *testing.T) {
	workers, err := (&Service{}).ListWorkers(context.Background(), rgEmptyTx{}, nil, lease.WorkerDeadAfter)
	if err != nil {
		t.Fatalf("ListWorkers 报错：%v", err)
	}
	if len(workers) != 0 {
		t.Fatalf("零行的结果应返回空列表，实际 %d 项", len(workers))
	}
	got, err := py.Dumps(workers)
	if err != nil || got != "[]" {
		t.Errorf("空列表写成了 %q（%v），应为 []", got, err)
	}
}

// rgEmptyTx：Query 回零行。
type rgEmptyTx struct{ pgx.Tx }

func (rgEmptyTx) Query(context.Context, string, ...any) (pgx.Rows, error) { return rgEmptyRows{}, nil }

// 仓库名的归一规则（_full_name）：接入层、仓库接入、手动触发用的都是这一份。原实现有对应的单元测试。
func TestFullNameIsNormalizedOnce(t *testing.T) {
	for _, c := range []struct{ given, want string }{
		{"ohpcd-demo/hello", "ohpcd-demo/hello"},
		{"  OpenHarmonyPCDeveloper/Hello  ", "openharmonypcdeveloper/hello"},
		// 多级分组：每一段都是普通名字
		{"group/sub-group/repo.name", "group/sub-group/repo.name"},
	} {
		got, err := fullNameArg(c.given)
		if err != nil || got != c.want {
			t.Errorf("_full_name(%q) = %q, %v，应为 %q", c.given, got, err, c.want)
		}
		alias, err := NormalizeFullName(c.given)
		if err != nil || alias != c.want {
			t.Errorf("normalize_full_name(%q) = %q, %v，应为 %q", c.given, alias, err, c.want)
		}
	}
}

// 单独的 . 与 .. 不是仓库在平台上可能的名字，还会被有的工具当成路径来解释：每一小段都不能是它们。
func TestFullNameRefusesNamesThatAreNotPlain(t *testing.T) {
	for _, bad := range []string{
		"", "hello", "/hello", "ohpcd-demo/", "a//b",
		".", "..", "./hello", "ohpcd-demo/..", "ohpcd-demo/./hello", "a/../b",
	} {
		_, err := fullNameArg(bad)
		var de *domain.Error
		if !errors.As(err, &de) || de.Code != domain.CodeValidation {
			t.Errorf("_full_name(%q) 应报 Validation，得到 %v", bad, err)
		}
	}
}
