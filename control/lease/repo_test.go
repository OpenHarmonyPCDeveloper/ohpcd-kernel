package lease

// 不连库的那一半：SET 子句白名单、错误层级、认领 SQL 的隔离
// 谓词；再加上静态保证——每条语句绑定的参数名与顺序、fencing 守卫拼出来的语句、uuid 入参的解析。
// 连库的路径在 pg 测试。对着金样的那部分在 golden_test.go。

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// leftoverBind：展开后的 SQL 里 `:name` 形式的绑定（前面不是冒号——`::int` 是类型转换）。
var leftoverBind = regexp.MustCompile(`(^|[^:]):[A-Za-z_]`)

func TestSetExprWhitelistAcceptsModuleExprs(t *testing.T) {
	// 这些是真正会走 fencedUpdate 的 SET 子句。
	// 带 interval 算术的表达式故意不在此列：它只出现在模块内的常量 SQL（renewLease / pickTask）里，
	// 不经过 set_expr 白名单。白名单不需要、也不应该为它放宽。
	for _, expr := range []string{
		"status = 'running', updated_at = now()",
		"status = 'verifying', result_ref = :result_ref, updated_at = now()",
		"status = :new_status, error = :error, attempts = :attempts, " +
			"infra_failures = infra_failures + :infra_inc, next_retry_at = :next_retry_at, " +
			"lease_owner = NULL, lease_expires_at = NULL, " +
			"fencing_token = fencing_token + 1, updated_at = now()",
	} {
		if !safeSetExpr.MatchString(expr) {
			t.Errorf("白名单应当放行：%q", expr)
		}
	}
}

func TestSetExprWhitelistRejectsIntervalArithmetic(t *testing.T) {
	// 白名单不认算术——它只服务于 fencedUpdate 的简单赋值场景。
	if safeSetExpr.MatchString("lease_expires_at = now() + :ttl_seconds * interval '1 second'") {
		t.Fatal("白名单不应放行 interval 算术")
	}
}

func TestSetExprWhitelistRejectsInjectionShapes(t *testing.T) {
	for _, expr := range []string{
		"status = 'running'; DROP TABLE tasks; --",
		"status = 'running' OR 1=1",
		"error = 'x' || current_user || 'y'",
		"status = 'running', lease_owner = (SELECT worker_id FROM workers LIMIT 1)",
		"status = E'\\x27'",
		"status = $${a}$$",
	} {
		if safeSetExpr.MatchString(expr) {
			t.Errorf("白名单不应放行：%q", expr)
		}
	}
}

// 模块里每个传给 fencedUpdate 的 SET 子句都必须过白名单——否则生产路径会被自己拒绝。
// moduleSetExprs 是显式登记的，它与金样里的那一组是否相同由 TestGoldenLeaseSetExprs 对着金样核。
func TestModuleSetExprsPassWhitelist(t *testing.T) {
	sorted := slices.Clone(moduleSetExprs)
	slices.Sort(sorted)
	if len(slices.Compact(sorted)) != len(moduleSetExprs) {
		t.Errorf("moduleSetExprs 有重复项：%q", moduleSetExprs)
	}
	if !slices.Contains(moduleSetExprs, failedSetExpr) {
		t.Error("失败处置的 SET 子句（failedSetExpr）没登记在 moduleSetExprs 里")
	}
	if len(moduleSetExprs) < 2 {
		t.Fatalf("moduleSetExprs 只有 %d 条", len(moduleSetExprs))
	}
	for _, expr := range moduleSetExprs {
		if !safeSetExpr.MatchString(expr) {
			t.Errorf("模块内的 SET 子句没过白名单：%q", expr)
		}
	}
}

// 没过白名单的 SET 子句在碰数据库之前就被拒；文案是
// f"set_expr rejected by whitelist: {set_expr[:60]!r}"（截 60 个字符、按 repr 的写法加引号）。
func TestFencedUpdateRejectsExprOutsideWhitelist(t *testing.T) {
	f := Fenced{TaskID: "12345678-1234-4234-8234-123456789abc", WorkerID: "11111111-2222-4333-8444-555555555555"}
	// tx 传 nil：白名单这一关在解析参数、碰事务之前，过了这一关才会空指针——被拒说明顺序没错
	err := fencedUpdate(context.Background(), nil, "status = 'running'; DROP TABLE tasks; --", nil, f, domain.StatusClaimed)
	if !IsLeaseError(err) {
		t.Fatalf("应当是租约类错误，得到 %v", err)
	}
	e, _ := domain.AsError(err)
	if e.Code != CodeLeaseError || e.Status != 409 {
		t.Errorf("错误码 / 状态：得到 %s / %d", e.Code, e.Status)
	}
	if want := `set_expr rejected by whitelist: "status = 'running'; DROP TABLE tasks; --"`; e.Message != want {
		t.Errorf("文案：得到 %q，应为 %q", e.Message, want)
	}

	err = fencedUpdate(context.Background(), nil, strings.Repeat("a", 100), nil, f, domain.StatusClaimed)
	e, _ = domain.AsError(err)
	if want := "set_expr rejected by whitelist: '" + strings.Repeat("a", 60) + "'"; err == nil || e.Message != want {
		t.Errorf("超过 60 个字符的应当截断：得到 %q", err)
	}
}

func TestErrorHierarchy(t *testing.T) {
	// 三个错误码互不相同
	codes := []string{CodeLeaseError, CodeFencingConflict, CodeWorkerAtCapacity}
	slices.Sort(codes)
	if len(slices.Compact(codes)) != len(codes) {
		t.Fatalf("三个错误码有重复：%q", codes)
	}
	// 调用方可以只用 IsLeaseError 统一处理租约类错误（含 FencingConflict / WorkerAtCapacity 两种）
	for _, err := range []error{LeaseError("a"), FencingConflict("b"), WorkerAtCapacity("c")} {
		if !IsLeaseError(err) {
			t.Errorf("%v 应当是租约类错误", err)
		}
	}
	// 同为 409 的别的领域错误不算
	for _, err := range []error{domain.Conflict("x"), domain.Validation("y"), domain.New("z")} {
		if IsLeaseError(err) {
			t.Errorf("%v 不应当是租约类错误", err)
		}
	}
	if IsLeaseError(nil) || IsLeaseError(errors.New("plain")) {
		t.Error("nil 与普通 error 不应当是租约类错误")
	}
}

// 状态码与错误码：FencingConflict → 409、WorkerAtCapacity → 429、
// 其余 LeaseError → 409；落在构造函数上，经 API 金样（TestGoldenLeaseErrors）对过。
func TestErrorStatusAndCode(t *testing.T) {
	for _, c := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"LeaseError", LeaseError("m1"), 409, CodeLeaseError},
		{"FencingConflict", FencingConflict("m2"), 409, CodeFencingConflict},
		{"WorkerAtCapacity", WorkerAtCapacity("m3"), 429, CodeWorkerAtCapacity},
	} {
		e, ok := domain.AsError(c.err)
		if !ok {
			t.Fatalf("%s 不是领域错误：%T", c.name, c.err)
		}
		if e.Status != c.status || e.Code != c.code {
			t.Errorf("%s：得到 %d / %q，应为 %d / %q", c.name, e.Status, e.Code, c.status, c.code)
		}
		if e.Error() != e.Message || e.Message == "" {
			t.Errorf("%s：str(exc) 应当是文案，得到 %q", c.name, e.Error())
		}
		// 没有 details → 信封里的 fencing_token 是 0
		if len(e.Details) != 0 {
			t.Errorf("%s：不应带 details，得到 %v", c.name, e.Details)
		}
	}
}

// 认领 SQL 的隔离匹配是 domain.Satisfies 的执行点——改了 SQL 却没同步领域规则（或反过来）时，在这里报警。
func TestPickTaskHasThreeLevelPredicate(t *testing.T) {
	sql := pickTask.Src
	workspaceClause := "OR (:isolation_level = 'workspace' AND t.isolation_requirement = 'workspace')"
	for _, frag := range []string{
		":isolation_level = 'strong'",
		"t.isolation_requirement = 'degraded'",
		workspaceClause,
	} {
		if !strings.Contains(sql, frag) {
			t.Errorf("认领 SQL 里没有隔离谓词片段 %q", frag)
		}
	}
	// 谓词与领域规则是同一条规则：3×3 全组合逐格核
	for _, level := range []string{"strong", "workspace", "degraded"} {
		for _, req := range []string{"strong", "workspace", "degraded"} {
			sqlOK := level == "strong" || req == "degraded" || level == "workspace" && req == "workspace"
			got, err := domain.Satisfies(level, req)
			if err != nil {
				t.Fatalf("Satisfies(%s, %s)：%v", level, req, err)
			}
			if got != sqlOK {
				t.Errorf("工位 %s / 任务 %s：领域规则 %v，SQL 谓词 %v", level, req, got, sqlOK)
			}
		}
	}
}

// 每条语句绑定的参数名与顺序（首次出现的顺序）——调用方按名字传，所以顺序本身不碍事；钉住的是「SQL 里写了
// 哪些绑定、有没有被多展开或少展开一个」。
func TestStatementBindNames(t *testing.T) {
	for _, c := range []struct {
		name string
		stmt *control.Stmt
		want []string
	}{
		{"lockWorker", lockWorker, []string{"worker_id"}},
		{"pickTask", pickTask, []string{"tenant_id", "capabilities", "task_types", "isolation_level",
			"group_visibility", "worker_group_id", "worker_id", "ttl_seconds"}},
		{"insertLease", insertLease, []string{"task_id", "worker_id", "fencing_token", "expires_at"}},
		{"bumpWorkerLoad", bumpWorkerLoad, []string{"worker_id"}},
		{"renewLease", renewLease, []string{"ttl_seconds", "task_id", "worker_id", "fencing_token"}},
		{"heartbeat", heartbeat, []string{"available", "worker_id"}},
		{"workerAlive", workerAlive, []string{"worker_id"}},
		{"expireLeases", expireLeases, nil},
		{"closeLease", closeLease, []string{"task_id"}},
		{"decWorkerLoad", decWorkerLoad, []string{"worker_id"}},
		{"reportProgress", reportProgress,
			[]string{"progress", "checkpoint_ref", "task_id", "worker_id", "fencing_token"}},
		{"taskState", taskState, []string{"task_id"}},
		{"cancelUnclaimed", cancelUnclaimed, []string{"error", "task_id"}},
		{"cancelReturned", cancelReturned, []string{"error", "task_id", "status"}},
		{"cancelLeased", cancelLeased, []string{"error", "task_id"}},
		{"requestCancel", requestCancel, []string{"reason", "task_id"}},
		{"cancelOverdue", cancelOverdue, []string{"older_than"}},
		{"cancelRequestReason", cancelRequestReason, []string{"task_id"}},
		{"finishCancelled", finishCancelled, []string{"error", "task_id", "worker_id", "fencing_token"}},
		{"requeueExpired", requeueExpired, []string{"new_status", "error", "next_retry_at", "finish", "task_id"}},
		{"systemRenew", systemRenew, []string{"ttl_seconds"}},
	} {
		if got := c.stmt.ArgsOf(); !slices.Equal(got, c.want) {
			t.Errorf("%s 的绑定名：得到 %q，应为 %q", c.name, got, c.want)
		}
		if c.stmt.Src == "" || c.stmt.SQL == "" {
			t.Errorf("%s 没有原文或展开后的 SQL", c.name)
		}
	}
	// 展开后的样子抽查：绑定按首次出现编号；字符串里的冒号、jsonb 的 <@、->> 原样保留
	for _, frag := range []string{
		"CAST($2 AS jsonb)", "CAST($3 AS jsonb)", "$4 = 'strong'", "lease_owner = $7",
		"now() + $8 * interval '1 second'", "capabilities_required <@ CAST($2 AS jsonb)", "t.payload->>'type'",
		// 工位组的两个过滤条件：组对全部仓库开放，或任务的仓库授权给了这个组
		"$5 = 'all'", "gr.group_id = CAST($6 AS uuid) AND gr.repo_id = t.repo_id",
		"t.worker_group_id = CAST($6 AS uuid)",
	} {
		if !strings.Contains(pickTask.SQL, frag) {
			t.Errorf("pickTask 展开后没有 %q", frag)
		}
	}
	// 排序里的 ::int 是 PostgreSQL 的类型转换（序号不是数字的当作没有，排在后面），不是绑定
	for _, frag := range []string{
		"ORDER BY t.priority DESC, t.created_at ASC,",
		"CASE WHEN jsonb_typeof(t.payload->'job'->'position') = 'number'", "(t.payload->'job'->>'position')::int",
		"2147483647),",
	} {
		if !strings.Contains(pickTask.SQL, frag) {
			t.Errorf("pickTask 展开后没有 %q", frag)
		}
	}
	if bind := leftoverBind.FindString(pickTask.SQL); bind != "" {
		t.Errorf("pickTask 展开后还留着冒号绑定 %q：%q", bind, pickTask.SQL)
	}
	if !strings.Contains(renewLease.SQL, "now() + $1 * interval '1 second'") {
		t.Errorf("renewLease 展开后的算术不对：%q", renewLease.SQL)
	}
}

// fencing 守卫拼出来的语句：SET 子句里的绑定在前，守卫的四个在后。
func TestFencedUpdateStatement(t *testing.T) {
	for _, c := range []struct {
		name    string
		setExpr string
		want    []string
	}{
		{"running", setRunning, []string{"task_id", "worker_id", "fencing_token", "expect_status"}},
		{"verifying", setVerifying, []string{"result_ref", "task_id", "worker_id", "fencing_token", "expect_status"}},
		{"failed", failedSetExpr, []string{"new_status", "error", "attempts", "infra_inc", "next_retry_at",
			"task_id", "worker_id", "fencing_token", "expect_status"}},
	} {
		stmt, err := control.Compile("UPDATE tasks SET " + c.setExpr + " WHERE " + fenced)
		if err != nil {
			t.Fatalf("%s：%v", c.name, err)
		}
		if got := stmt.ArgsOf(); !slices.Equal(got, c.want) {
			t.Errorf("%s 的绑定名：得到 %q，应为 %q", c.name, got, c.want)
		}
	}
	// 守卫四样缺一不可
	for _, frag := range []string{"task_id = :task_id", "lease_owner = :worker_id", "fencing_token = :fencing_token",
		"status = :expect_status"} {
		if !strings.Contains(fenced, frag) {
			t.Errorf("fencing 守卫里没有 %q", frag)
		}
	}
	if !strings.HasPrefix(fenced, "task_id = ") || !strings.HasSuffix(fenced, "status = :expect_status") {
		t.Errorf("fencing 守卫的首尾变了：%q", fenced)
	}
}

func TestFencedParse(t *testing.T) {
	const (
		task   = "12345678-1234-4234-8234-123456789abc"
		worker = "11111111-2222-4333-8444-555555555555"
	)
	f := Fenced{TaskID: task, WorkerID: worker, FencingToken: 7}
	tid, wid, err := f.parse()
	if err != nil {
		t.Fatalf("规范的 uuid 应当通过：%v", err)
	}
	if !tid.Valid || !wid.Valid || tid.String() != task || wid.String() != worker {
		t.Errorf("解析结果不对：%s / %s", tid, wid)
	}

	// uuid.UUID 认的别的写法（全大写、花括号、urn 前缀、不带连字符）这里也认
	for _, form := range []string{
		strings.ToUpper(worker),
		"{" + worker + "}",
		"urn:uuid:" + worker,
		strings.ReplaceAll(worker, "-", ""),
	} {
		if _, wid, err = (Fenced{TaskID: task, WorkerID: form}).parse(); err != nil || wid.String() != worker {
			t.Errorf("写法 %q 应当解析成 %s，得到 %v / %s", form, worker, err, wid)
		}
	}

	// 不是 UUID：普通错误，不是业务错误（到 API 层是 500）
	_, _, err = (Fenced{TaskID: "not-a-uuid", WorkerID: worker}).parse()
	if err == nil {
		t.Fatal("不是 UUID 的 task_id 应当报错")
	}
	if _, ok := domain.AsError(err); ok {
		t.Errorf("不是 UUID 不应当是业务错误：%v", err)
	}
	if !strings.Contains(err.Error(), "task_id") {
		t.Errorf("文案里应当说明是哪个参数：%v", err)
	}
	// 两个都坏：task_id 在前
	_, _, err = (Fenced{TaskID: "x", WorkerID: "y"}).parse()
	if err == nil || !strings.Contains(err.Error(), "task_id") {
		t.Errorf("两个都坏时应当先报 task_id：%v", err)
	}
	_, _, err = (Fenced{TaskID: task, WorkerID: "y"}).parse()
	if err == nil || !strings.Contains(err.Error(), "worker_id") {
		t.Errorf("只坏 worker_id 时应当报 worker_id：%v", err)
	}
}

// int(LEASE_TTL.total_seconds())：向零截断。
func TestTTLSecondsTruncates(t *testing.T) {
	saved := LeaseTTL
	t.Cleanup(func() { LeaseTTL = saved })
	for _, c := range []struct {
		ttl  time.Duration
		want float64
	}{
		{5 * time.Minute, 300},
		{90 * time.Second, 90},
		{1500 * time.Millisecond, 1},
		{999 * time.Millisecond, 0},
	} {
		LeaseTTL = c.ttl
		if got := ttlSeconds(); got != c.want {
			t.Errorf("LeaseTTL=%v：得到 %v，应为 %v", c.ttl, got, c.want)
		}
	}
}

func TestOptionalTimeAndUTC(t *testing.T) {
	if optionalTime(pgtype.Timestamptz{}) != nil {
		t.Error("NULL 的 timestamptz 应当是 nil")
	}
	in := time.Date(2026, 12, 4, 12, 0, 0, 0, time.FixedZone("+08", 8*3600))
	got := optionalTime(pgtype.Timestamptz{Time: in, Valid: true})
	if got == nil || !got.Equal(in) {
		t.Errorf("有值的 timestamptz 应当原样返回：%v", got)
	}
	if out := utc(in); out.Location() != time.UTC || !out.Equal(in) || out.Hour() != 4 {
		t.Errorf("utc：得到 %v", out)
	}
	if boolInt(true) != 1 || boolInt(false) != 0 {
		t.Error("boolInt")
	}
}
