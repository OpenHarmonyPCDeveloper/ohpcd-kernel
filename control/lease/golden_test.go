package lease

// ── 金样 ─────────────────────────────────────────────────────────────────────
//
// testdata/python_golden.json 是固定的回归基线，录自 Python 版实现：每条 SQL 的原文（Python 名 ↔
// Go 名的对照表在 glSQL）、SET 子句白名单对同一批输入的判定、模块常量、三个租约类错误经 API 信封异常处理器的
// HTTP 映射。lease 这一段几乎全是 SQL，执行路径另有连库测试（pg 测试）；
// SQL 骨架有没有被抄错或改动、白名单是不是同一条规则、错误到 API 层是不是同一个响应，在这里钉。
//
// 每行带着录制时写下的预期（录制时对着它自断言过），这里先核「录到的结果与预期一致」再用。行为是有意改动时，
// 按新的预期更新金样里对应的条目（不改 meta）。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

type glGolden struct {
	Meta struct {
		RecordedAt string `json:"recorded_at"`
		Python     string `json:"python"`
		Platform   string `json:"platform"`
		// 非空 = 预演文件（预演脚本写的，不是正式录制的结果）
		Preview string `json:"preview"`
		Source  struct {
			Files map[string]string `json:"files"`
		} `json:"source"`
		Deps map[string]string `json:"deps"`
	} `json:"meta"`
	Constants struct {
		LeaseTTLSecs           float64 `json:"lease_ttl_seconds"`
		HeartbeatIntervalSecs  float64 `json:"heartbeat_interval_seconds"`
		WorkerDeadAfterSecs    float64 `json:"worker_dead_after_seconds"`
		InfraFailureMultiplier int     `json:"infra_failure_multiplier"`
	} `json:"constants"`
	ClaimedTaskFields []string          `json:"claimed_task_fields"`
	SQL               map[string]string `json:"sql"`
	SetExprs          []string          `json:"set_exprs"`
	Whitelist         struct {
		Rows []struct {
			Expr   string `json:"expr"`
			Expect bool   `json:"expect"` // 录制时写下的预期
			Accept bool   `json:"accept"` // 录到的判定
		} `json:"rows"`
	} `json:"whitelist"`
	Errors []struct {
		Class        string   `json:"class"`
		MRO          []string `json:"mro"`
		Code         string   `json:"code"`
		Message      string   `json:"message"`
		ExpectStatus int      `json:"expect_status"` // 录制时写下的预期
		HTTP         struct {
			Status int `json:"status"`
			Body   struct {
				OK    bool `json:"ok"`
				Data  any  `json:"data"`
				Error struct {
					Code         string `json:"code"`
					Message      string `json:"message"`
					FencingToken int    `json:"fencing_token"`
				} `json:"error"`
			} `json:"body"`
		} `json:"http"`
	} `json:"errors"`
}

// glSQL：金样里的 SQL 常量名 → 本包里同一个语句。
// 两边都有、原文逐字相同。
// 另有四个纯字符串常量（_FENCED / _FAILED_SET_EXPR / CANCEL_REQUESTED / CANCEL_ALREADY_REQUESTED）在 TestGoldenLeaseSQL
// 里单独对。
var glSQL = []struct {
	python string
	stmt   *control.Stmt
}{
	{"_LOCK_WORKER", lockWorker},
	{"_PICK_TASK", pickTask},
	{"_INSERT_LEASE", insertLease},
	{"_BUMP_WORKER_LOAD", bumpWorkerLoad},
	{"_RENEW", renewLease},
	{"_HEARTBEAT_WORKER", heartbeat},
	{"_WORKER_ALIVE", workerAlive},
	{"_EXPIRED", expireLeases},
	{"_CLOSE_LEASE", closeLease},
	{"_DEC_WORKER_LOAD", decWorkerLoad},
	{"_PROGRESS", reportProgress},
	{"_TASK_STATE", taskState},
	{"_CANCEL_UNCLAIMED", cancelUnclaimed},
	{"_CANCEL_LEASED", cancelLeased},
	{"_REQUEST_CANCEL", requestCancel},
	{"_CANCEL_OVERDUE", cancelOverdue},
	{"_CANCEL_REQUEST_REASON", cancelRequestReason},
	{"_FINISH_CANCELLED", finishCancelled},
	{"_REQUEUE", requeueExpired},
	{"_SYSTEM_RENEW", systemRenew},
	{"_HELD_PAYLOAD", heldPayload},
}

func loadLeaseGolden(t *testing.T) *glGolden {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "python_golden.json"))
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("金样没有随公开仓导出，跳过：testdata/python_golden.json")
		}
		t.Fatalf("读金样：%v", err)
	}
	var g glGolden
	if err = json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("金样不是合法 JSON：%v", err)
	}
	if len(g.SQL) == 0 || len(g.Whitelist.Rows) == 0 || len(g.Errors) == 0 {
		t.Fatal("金样是空的（sql / whitelist.rows / errors 至少各要有一条）")
	}
	return &g
}

// firstDiff：两段原文第一次岔开的位置——字节偏移，与从 1 数的行号。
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

// 金样必须是正式的那一份：HTTP 映射是经部署时用的 fastapi / starlette 的异常处理器量的，金样记了它们的版本。
// 只看金样自己的 meta。
func TestGoldenLeaseIsRecordedInDeployment(t *testing.T) {
	g := loadLeaseGolden(t)
	if g.Meta.Preview != "" {
		t.Fatalf("testdata/python_golden.json 是预览版（%s），不是正式的回归基线", g.Meta.Preview)
	}
	if g.Meta.Deps["fastapi"] == "" || g.Meta.Deps["starlette"] == "" {
		t.Error("金样没记 fastapi / starlette 的版本（HTTP 映射是经它们的异常处理器量的）")
	}
}

// 金样自己得是自洽的：录到的结果与录制时写下的预期一致；模块里的每条 SET 子句都在金样白名单放行过的那一组里。
func TestGoldenLeaseIsSelfConsistent(t *testing.T) {
	g := loadLeaseGolden(t)
	accepted := map[string]bool{}
	for i, row := range g.Whitelist.Rows {
		if row.Accept != row.Expect {
			t.Errorf("白名单第 %d 行 %q：金样里录到的判定 %v 与预期 %v 不一致（改金样时 accept 与 expect 要一起改）",
				i, row.Expr, row.Accept, row.Expect)
		}
		accepted[row.Expr] = row.Accept
	}
	for _, row := range g.Errors {
		if row.HTTP.Status != row.ExpectStatus {
			t.Errorf("%s：金样里录到的 HTTP %d 与预期 %d 不一致（改金样时 status 与 expect_status 要一起改）",
				row.Class, row.HTTP.Status, row.ExpectStatus)
		}
		if body := row.HTTP.Body; body.OK || body.Data != nil || body.Error.Code != row.Code ||
			body.Error.Message != row.Message || body.Error.FencingToken != 0 {
			t.Errorf("%s：响应体与 fail(%q, %q) 不一致：%+v", row.Class, row.Code, row.Message, body)
		}
	}
	if !slices.Contains(g.SetExprs, g.SQL["_FAILED_SET_EXPR"]) {
		t.Error("失败处置的 SET 子句（_FAILED_SET_EXPR）不在模块实际传给 set_expr= 的那一组里")
	}
	for _, expr := range g.SetExprs {
		if !accepted[expr] {
			t.Errorf("模块里的 SET 子句 %q 不在金样白名单放行过的那一组里", expr)
		}
	}
}

// 每条 SQL 的原文与金样逐字相同——大小写、空白、子句顺序都算（改一个词都得是有意的，并更新金样里对应的
// 条目）。只放过收尾：Python 的三引号字符串在收尾引号前带一段缩进（"\n    "），Go 的
// 原始字符串以换行收尾——比较前两边都去掉末尾的空白。
func TestGoldenLeaseSQL(t *testing.T) {
	g := loadLeaseGolden(t)
	seen := map[string]bool{}
	check := func(name, goSide string) {
		t.Helper()
		seen[name] = true
		want, ok := g.SQL[name]
		if !ok {
			t.Errorf("金样里没有 %s", name)
			return
		}
		want, goSide = strings.TrimRight(want, " \t\r\n"), strings.TrimRight(goSide, " \t\r\n")
		if want == goSide {
			return
		}
		_, line := firstDiff(want, goSide)
		t.Errorf("%s 的原文与金样不同（第 %d 行；金样 %d 字节，Go %d 字节）\n  金样：%q\n  Go：  %q",
			name, line, len(want), len(goSide), lineAt(want, line), lineAt(goSide, line))
	}
	for _, row := range glSQL {
		if row.stmt == nil {
			t.Errorf("%s 在 Go 这边没有对照", row.python)
			continue
		}
		check(row.python, row.stmt.Src)
	}
	check("_FENCED", fenced)
	check("_FAILED_SET_EXPR", failedSetExpr)
	// 取消 = 请求取消：lease.Cancel 对已被认领的任务的两个返回值
	check("CANCEL_REQUESTED", CancelRequested)
	check("CANCEL_ALREADY_REQUESTED", CancelAlreadyRequested)
	for name := range g.SQL {
		if !seen[name] {
			t.Errorf("金样里有 SQL 常量 %s，Go 这边没有对照", name)
		}
	}
}

// 本包传给 fencedUpdate 的 SET 子句，与金样里记下的那一组逐字相同（金样这一段是录制时从源码抽出的、实际传给
// set_expr= 的全部取值）。
func TestGoldenLeaseSetExprs(t *testing.T) {
	g := loadLeaseGolden(t)
	goSide := slices.Clone(moduleSetExprs)
	slices.Sort(goSide)
	goSide = slices.Compact(goSide)
	if !slices.Equal(goSide, g.SetExprs) {
		t.Errorf("模块里的 SET 子句与金样不同\n  金样：%q\n  Go：  %q", g.SetExprs, goSide)
	}
}

// 同一条白名单：对同一批输入，Go 的判定与金样里记下的判定（Python 版 fullmatch 的结果）逐行相同。输入里有单测的
// 10 条、注入形状、
// 分隔符与大小写的边角、非 ASCII 的数字（Python 的 \\d 认 Nd，Go 的 \\d 只认 ASCII——正则里为此写的是 \\p{Nd}）。
func TestGoldenLeaseWhitelist(t *testing.T) {
	g := loadLeaseGolden(t)
	rows := g.Whitelist.Rows
	if len(rows) < 40 {
		t.Fatalf("白名单只有 %d 行，少于下限 40", len(rows))
	}
	accepted := 0
	for i, row := range rows {
		got := safeSetExpr.MatchString(row.Expr)
		if got != row.Accept {
			t.Errorf("白名单第 %d 行 %q：Python 是 %v，Go 是 %v", i, row.Expr, row.Accept, got)
		}
		if got {
			accepted++
		}
	}
	if accepted == 0 || accepted == len(rows) {
		t.Fatalf("白名单 %d 行里放行了 %d 行——两边必有一边根本没在判", len(rows), accepted)
	}
}

func TestGoldenLeaseConstants(t *testing.T) {
	g := loadLeaseGolden(t)
	c := g.Constants
	if got := LeaseTTL.Seconds(); got != c.LeaseTTLSecs {
		t.Errorf("LEASE_TTL：Go 是 %v 秒，Python 是 %v", got, c.LeaseTTLSecs)
	}
	if got := HeartbeatInterval.Seconds(); got != c.HeartbeatIntervalSecs {
		t.Errorf("HEARTBEAT_INTERVAL：Go 是 %v 秒，Python 是 %v", got, c.HeartbeatIntervalSecs)
	}
	if got := WorkerDeadAfter.Seconds(); got != c.WorkerDeadAfterSecs {
		t.Errorf("WORKER_DEAD_AFTER：Go 是 %v 秒，Python 是 %v", got, c.WorkerDeadAfterSecs)
	}
	if InfraFailureMultiplier != c.InfraFailureMultiplier {
		t.Errorf("INFRA_FAILURE_MULTIPLIER：Go 是 %d，Python 是 %d", InfraFailureMultiplier, c.InfraFailureMultiplier)
	}
}

// glSnake：Go 的字段名 → Python 的字段名。只在「小写或数字 → 大写」的地方断开，所以连续的大写（TaskID 的 ID）
// 是一个词：TaskID → task_id、LeaseExpiresAt → lease_expires_at。
func glSnake(name string) string {
	var b strings.Builder
	prev := byte(0)
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9') && c >= 'A' && c <= 'Z' {
			b.WriteByte('_')
		}
		if c >= 'A' && c <= 'Z' {
			b.WriteByte(c + 'a' - 'A')
		} else {
			b.WriteByte(c)
		}
		prev = c
	}
	return b.String()
}

func TestGoldenLeaseClaimedTaskFields(t *testing.T) {
	g := loadLeaseGolden(t)
	typ := reflect.TypeOf(ClaimedTask{})
	var names []string
	for i := range typ.NumField() {
		names = append(names, glSnake(typ.Field(i).Name))
	}
	if !slices.Equal(names, g.ClaimedTaskFields) {
		t.Errorf("ClaimedTask 的字段两边不同：Python %v，Go %v", g.ClaimedTaskFields, names)
	}
}

// 三个租约类错误到 API 层是同一个响应：直接造成带同一状态码与错误码的领域错误，API 层按业务错误那一条路转信封。
func TestGoldenLeaseErrors(t *testing.T) {
	g := loadLeaseGolden(t)
	build := map[string]func(string) *domain.Error{
		CodeLeaseError:       LeaseError,
		CodeFencingConflict:  FencingConflict,
		CodeWorkerAtCapacity: WorkerAtCapacity,
	}
	if len(g.Errors) != len(build) {
		t.Fatalf("金样里录了 %d 个租约类错误，Go 这边有 %d 个", len(g.Errors), len(build))
	}
	for _, row := range g.Errors {
		// 继承关系：两个子类的 MRO 经过 LeaseError——这里对应 IsLeaseError
		wantMRO := []string{"LeaseError", "RuntimeError"}
		if row.Class != "LeaseError" {
			wantMRO = []string{row.Class, "LeaseError", "RuntimeError"}
		}
		if !slices.Equal(row.MRO, wantMRO) {
			t.Errorf("%s 的 MRO：测试预期 %v，金样记的是 %v", row.Class, wantMRO, row.MRO)
		}
		ctor, ok := build[row.Code]
		if !ok {
			t.Fatalf("金样里的错误码 %s Go 这边没有", row.Code)
		}
		delete(build, row.Code)
		err := ctor(row.Message)
		e, ok := domain.AsError(err)
		if !ok {
			t.Fatalf("%s 构造出来的不是领域错误：%T", row.Class, err)
		}
		if e.Status != row.HTTP.Status {
			t.Errorf("%s：HTTP 状态 Go 是 %d，Python 是 %d", row.Class, e.Status, row.HTTP.Status)
		}
		if e.Code != row.HTTP.Body.Error.Code {
			t.Errorf("%s：错误码 Go 是 %q，Python 是 %q", row.Class, e.Code, row.HTTP.Body.Error.Code)
		}
		if e.Error() != row.HTTP.Body.Error.Message {
			t.Errorf("%s：文案 Go 是 %q，Python 是 %q", row.Class, e.Error(), row.HTTP.Body.Error.Message)
		}
		if !IsLeaseError(err) {
			t.Errorf("%s：IsLeaseError 为假", row.Class)
		}
	}
}
