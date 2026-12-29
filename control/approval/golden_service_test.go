package approval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/audit"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 审批服务的金样（testdata/python_service_golden.json）是固定的回归基线。记三样东西：
//
//	sql    每条语句的 :name 原文与绑定名（8 条固定语句 + 分页语句的各个片段 + WHERE 的四种组合）
//	fixed  流程里固定的两个值：申请时生成的 request_id、应用时钟
//	flows  申请 / 审批 / 待审列表 / 全部列表 / 取单条 / 取消，各条执行路径：入参、假 session 每条语句回什么、
//	       桩回什么，以及录制时实际发生的调用轨迹（语句原文 + 实参、桩的实参、审计记载荷原文）、返回值或错误
//
// 这里拿同一批入参喂 Go 版，轨迹逐条对、返回值与错误逐字对：哪一条岔开了都由金样测试报出来。
// 行为是有意改动时，按新的预期更新金样里对应的条目（不改 meta）。

// gsVal：对象里某个键的值（没有 → nil）。
func gsVal(od *py.OD, key string) any {
	v, _ := od.Get(key)
	return v
}

// gsLoad：读金样。用保持键序的解码——轨迹、返回值、details 都按录下来的顺序比。
func gsLoad(t *testing.T) *py.OD {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "python_service_golden.json"))
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("金样没有随公开仓导出，跳过：testdata/python_service_golden.json")
		}
		t.Fatalf("读金样: %v", err)
	}
	doc, err := py.DecodeJSONOrdered(goldenRestore(raw))
	if err != nil {
		t.Fatalf("金样不是合法 JSON: %v", err)
	}
	return gsOD(t, doc, "金样")
}

func gsOD(t *testing.T, v any, what string) *py.OD {
	t.Helper()
	od, ok := v.(*py.OD)
	if !ok {
		t.Fatalf("%s 不是对象：%T", what, v)
	}
	return od
}

// gsOptOD：可以没有的对象（没有 / null → nil）。
func gsOptOD(od *py.OD, key string) *py.OD {
	got, _ := gsVal(od, key).(*py.OD)
	return got
}

func gsStr(od *py.OD, key string) string {
	text, _ := gsVal(od, key).(string)
	return text
}

func gsList(t *testing.T, od *py.OD, key string) []any {
	t.Helper()
	v := gsVal(od, key)
	if v == nil {
		return nil
	}
	items, ok := v.([]any)
	if !ok {
		t.Fatalf("%s 不是数组：%T", key, v)
	}
	return items
}

// gsStrList：字符串数组（金样里解码后仍是字符串）。
func gsStrList(t *testing.T, items []any, what string) []string {
	t.Helper()
	out := make([]string, 0, len(items))
	for _, item := range items {
		text, ok := item.(string)
		if !ok {
			t.Fatalf("%s 里有一项不是字符串：%T", what, item)
		}
		out = append(out, text)
	}
	return out
}

// gsTimeOf：{"$dt": 分量} → 时间（金样里的 $dt 记的是 datetime 的各分量与时区偏移的分钟数）。
func gsTimeOf(v any) (time.Time, error) {
	od, ok := v.(*py.OD)
	if !ok {
		return time.Time{}, fmt.Errorf("不是 {\"$dt\": …}：%T", v)
	}
	parts, ok := gsVal(od, "$dt").(*py.OD)
	if !ok {
		return time.Time{}, fmt.Errorf("对象里没有 $dt：%T", v)
	}
	var out [8]int
	for i, name := range [...]string{"y", "mo", "d", "h", "mi", "s", "us", "offset_minutes"} {
		n, ok := gsVal(parts, name).(json.Number)
		if !ok {
			return time.Time{}, fmt.Errorf("$dt.%s 不是数字：%v", name, gsVal(parts, name))
		}
		parsed, err := strconv.Atoi(n.String())
		if err != nil {
			return time.Time{}, fmt.Errorf("$dt.%s 读不出来：%w", name, err)
		}
		out[i] = parsed
	}
	loc := time.UTC
	if out[7] != 0 {
		loc = time.FixedZone("", out[7]*60)
	}
	return time.Date(out[0], time.Month(out[1]), out[2], out[3], out[4], out[5], out[6]*1000, loc), nil
}

// gsDT：时间 → {"$dt": 分量}，与金样里的 $dt 同形（Go 的时间都带时区：naive 恒为 false）。
func gsDT(at time.Time) *py.OD {
	_, offset := at.Zone()
	return py.NewOD("$dt", py.NewOD(
		"naive", false,
		"y", int64(at.Year()), "mo", int64(at.Month()), "d", int64(at.Day()),
		"h", int64(at.Hour()), "mi", int64(at.Minute()), "s", int64(at.Second()),
		"us", int64(at.Nanosecond()/1000), "offset_minutes", int64(offset/60),
	))
}

func gsJSON(t *testing.T, v any) string {
	t.Helper()
	text, err := py.Dumps(v)
	if err != nil {
		t.Fatalf("编不成 JSON：%v", err)
	}
	return text
}

// gsQuiet：疑似注入那条流程的入参与落库实参带着申请原文（金样里有，是单测夹具）——比对失败时不把内容打进日志。
func gsQuiet(group, name string) bool { return group == "request" && name == "injection_auto_rejected" }

func gsShow(t *testing.T, text string, quiet bool) string {
	t.Helper()
	if quiet {
		return "（这条流程的内容不打印）"
	}
	if len(text) > 600 {
		return text[:600] + "…"
	}
	return text
}

// gsCanonical：sql 的 params 按名字对（SQL 的具名参数没有顺序：金样里按字典字面量的顺序记，Go 这边按绑定名的
// 顺序记），其余的键保持原顺序。
func gsCanonical(od *py.OD) *py.OD {
	out := py.NewOD()
	for _, key := range od.Keys {
		v := od.Vals[key]
		if key == "params" {
			if inner, ok := v.(*py.OD); ok {
				v = gsSorted(inner)
			}
		}
		out.Set(key, v)
	}
	return out
}

func gsSorted(od *py.OD) *py.OD {
	keys := slices.Clone(od.Keys)
	slices.Sort(keys)
	out := py.NewOD()
	for _, key := range keys {
		out.Set(key, od.Vals[key])
	}
	return out
}

// ─────────────────────────────────────────────────────────────
// 语句：原文与绑定名
// ─────────────────────────────────────────────────────────────

func TestGoldenApprovalServiceSQL(t *testing.T) {
	doc := gsLoad(t)
	sql := gsOD(t, gsVal(doc, "sql"), "sql")

	type piece struct {
		text  string
		names []string
	}
	pieces := map[string]piece{}
	for _, row := range []struct {
		name string
		stmt *control.Stmt
	}{
		{"request.lock_task", lockTaskStmt},
		{"request.pending_for_task", pendingForTaskStmt},
		{"cancel_stale.update", cancelStaleStmt},
		{"request.insert", insertStmt},
		{"decide.lock_task", lockTaskOfRequestStmt},
		{"decide.lock_request", lockRequestStmt},
		{"get.select", getStmt},
		{"decide.update", decideStmt},
	} {
		pieces[row.name] = piece{text: row.stmt.Src, names: row.stmt.Names}
	}
	pieces["_COLUMNS"] = piece{text: requestCols}
	pieces["_COUNT"] = piece{text: countPrefix}
	// 片段的绑定名（金样从原文里数出来）：分页取行的尾巴、WHERE 的四种组合
	whereNone, maskNone := whereClause(false, false)
	whereStatus, maskStatus := whereClause(true, false)
	whereTenant, maskTenant := whereClause(false, true)
	whereBoth, maskBoth := whereClause(true, true)
	if maskNone != 0 || maskStatus != 1 || maskTenant != 2 || maskBoth != 3 {
		t.Errorf("whereClause 的掩码 %d / %d / %d / %d，应为 0 / 1 / 2 / 3", maskNone, maskStatus, maskTenant, maskBoth)
	}
	pieces["_ORDER_PAGE"] = piece{text: orderPage, names: []string{"limit", "offset"}}
	pieces["_where.none"] = piece{text: whereNone}
	pieces["_where.status"] = piece{text: whereStatus, names: []string{"status"}}
	pieces["_where.tenant"] = piece{text: whereTenant, names: []string{"tenant_id"}}
	pieces["_where.both"] = piece{text: whereBoth, names: []string{"status", "tenant_id"}}
	if len(sql.Keys) != len(pieces) {
		t.Errorf("金样记了 %d 条语句，Go 这边认得 %d 条：%v", len(sql.Keys), len(pieces), sql.Keys)
	}
	for _, name := range sql.Keys {
		want := gsOD(t, sql.Vals[name], "sql."+name)
		have, ok := pieces[name]
		if !ok {
			t.Errorf("金样里的 %s 在 Go 这边没有对应的语句", name)
			continue
		}
		if have.text != gsStr(want, "text") {
			t.Errorf("%s 的语句原文与金样不同\n Go：%s\n金样：%s", name, have.text, gsStr(want, "text"))
		}
		if names := gsList(t, want, "names"); names != nil {
			if wantNames := gsStrList(t, names, "sql."+name+".names"); !slices.Equal(have.names, wantNames) {
				t.Errorf("%s 的绑定名 %v 与金样 %v 不同", name, have.names, wantNames)
			}
		}
	}
	// 分页的两条语句 = 片段 + WHERE；WHERE 的四种组合各编一遍，绑定名跟着过滤条件走
	for mask := range pageStmts {
		where, _ := whereClause(mask&1 != 0, mask&2 != 0)
		if got := pageStmts[mask].count.Src; got != countPrefix+where {
			t.Errorf("分页计数语句（掩码 %d）与片段拼出来的不同：%s", mask, got)
		}
		if got := pageStmts[mask].rows.Src; got != requestCols+where+orderPage {
			t.Errorf("分页取行语句（掩码 %d）与片段拼出来的不同：%s", mask, got)
		}
		wantNames := []string{}
		if mask&1 != 0 {
			wantNames = append(wantNames, "status")
		}
		if mask&2 != 0 {
			wantNames = append(wantNames, "tenant_id")
		}
		if !slices.Equal(pageStmts[mask].count.Names, wantNames) {
			t.Errorf("分页计数语句（掩码 %d）的绑定名 %v，应为 %v", mask, pageStmts[mask].count.Names, wantNames)
		}
		if !slices.Equal(pageStmts[mask].rows.Names, append(slices.Clone(wantNames), "limit", "offset")) {
			t.Errorf("分页取行语句（掩码 %d）的绑定名 %v", mask, pageStmts[mask].rows.Names)
		}
	}
}

// gsFixed：流程里固定的两个值（应用时钟、申请时生成的 request_id）。
func gsFixed(t *testing.T, doc *py.OD) (time.Time, control.UUID) {
	t.Helper()
	fixed := gsOD(t, gsVal(doc, "fixed"), "fixed")
	now, err := gsTimeOf(py.NewOD("$dt", gsOD(t, gsVal(fixed, "now"), "fixed.now")))
	if err != nil {
		t.Fatalf("fixed.now 读不出来：%v", err)
	}
	requestID, err := control.ParseUUID(gsStr(fixed, "uuid4"))
	if err != nil {
		t.Fatalf("fixed.uuid4 不是 UUID：%v", err)
	}
	return now, requestID
}

// 金样自己记的条数要对得上（少录了一段的话在这里先叫）。
func TestGoldenApprovalServiceCounts(t *testing.T) {
	doc := gsLoad(t)
	sql := gsOD(t, gsVal(doc, "sql"), "sql")
	counts := gsOD(t, gsVal(doc, "counts"), "counts")
	flows := gsOD(t, gsVal(doc, "flows"), "flows")
	flowCounts := gsOD(t, gsVal(counts, "flows"), "counts.flows")
	if got := len(sql.Keys); int64(got) != gsCount(t, counts, "sql") {
		t.Errorf("sql 有 %d 条，counts.sql 记的是 %d", got, gsCount(t, counts, "sql"))
	}
	if !slices.Equal(slices.Sorted(slices.Values(flows.Keys)), slices.Sorted(slices.Values(flowCounts.Keys))) {
		t.Errorf("flows 的分组 %v 与 counts.flows 记的 %v 不同", flows.Keys, flowCounts.Keys)
	}
	total := 0
	for _, group := range flows.Keys {
		n := len(gsList(t, flows, group))
		if int64(n) != gsCount(t, flowCounts, group) {
			t.Errorf("%s 有 %d 条流程，counts 记的是 %d", group, n, gsCount(t, flowCounts, group))
		}
		total += n
	}
	if total < 90 {
		t.Errorf("流程一共 %d 条，少于 90：金样像是没录全", total)
	}
}

func gsCount(t *testing.T, od *py.OD, key string) int64 {
	t.Helper()
	n, ok := gsVal(od, key).(json.Number)
	if !ok {
		t.Fatalf("%s 不是数字：%v", key, gsVal(od, key))
	}
	i, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil {
		t.Fatalf("%s 不是整数：%v", key, err)
	}
	return i
}

// ─────────────────────────────────────────────────────────────
// 流程：拿金样的入参喂 Go 版，轨迹 / 返回值 / 错误逐条对
// ─────────────────────────────────────────────────────────────

func TestGoldenApprovalServiceFlows(t *testing.T) {
	doc := gsLoad(t)
	now, requestID := gsFixed(t, doc)
	groups := gsOD(t, gsVal(doc, "flows"), "flows")
	for _, group := range groups.Keys {
		for _, item := range gsList(t, groups, group) {
			flow := gsOD(t, item, "流程")
			name := gsStr(flow, "case")
			t.Run(group+"/"+name, func(t *testing.T) { gsRunFlow(t, flow, group, now, requestID) })
		}
	}
}

// gsTyped：金样里带类型的入参 → Go 这边的值。数字保持 json.Number（接入层解 JSON 得到的也是它）；
// bytes 是真的字节串；none 是 nil。
func gsTyped(t *testing.T, name string, spec *py.OD) any {
	t.Helper()
	v := gsVal(spec, "value")
	switch gsStr(spec, "kind") {
	case "str", "int", "float", "bool", "list", "dict":
		return v
	case "none":
		return None // 显式给的 None：与「没给」（nil）是两回事
	case "bytes":
		text, _ := v.(string)
		return []byte(text)
	}
	t.Fatalf("input.%s 的类型 %q 没处理", name, gsStr(spec, "kind"))
	return nil
}

func gsRunFlow(t *testing.T, flow *py.OD, group string, now time.Time, requestID control.UUID) {
	t.Helper()
	name := gsStr(flow, "case")
	quiet := gsQuiet(group, name)
	tx := &gsTx{t: t, script: gsList(t, flow, "script"), stubs: gsOptOD(flow, "stubs")}
	svc := &Service{Now: func() time.Time { return now }}
	svc.deps = serviceDeps{
		enterWaitingHuman: func(_ context.Context, _ pgx.Tx, f lease.Fenced) error {
			return tx.stub("lease.enter_waiting_human", py.NewOD("task_id", f.TaskID, "worker_id", f.WorkerID, "fencing_token", f.FencingToken)).err
		},
		resumeFromWaiting: func(_ context.Context, _ pgx.Tx, f lease.Fenced) error {
			return tx.stub("lease.resume_from_waiting", py.NewOD("task_id", f.TaskID, "worker_id", f.WorkerID, "fencing_token", f.FencingToken)).err
		},
		rejectFromWaiting: func(_ context.Context, _ pgx.Tx, f lease.Fenced, errorText string) error {
			return tx.stub("lease.reject_from_waiting", py.NewOD(
				"task_id", f.TaskID, "worker_id", f.WorkerID, "fencing_token", f.FencingToken, "error", errorText)).err
		},
		recordTask: tx.recordTask,
		newUUID4:   func() (control.UUID, error) { return requestID, nil },
	}

	input := gsOD(t, gsVal(flow, "input"), "input")
	in := func(key string) any {
		v, ok := input.Get(key)
		if !ok {
			return nil
		}
		return gsTyped(t, key, gsOD(t, v, "input."+key))
	}
	ctx := context.Background()
	var (
		value any
		err   error
	)
	switch group {
	case "request":
		var req *ApprovalRequest
		req, err = svc.Request(ctx, tx, RequestInput{
			TaskID: in("task_id"), WorkerID: in("worker_id"), FencingToken: in("fencing_token"),
			Action: in("action"), Target: in("target"), Reason: in("reason"),
		})
		if req != nil {
			value = req.Dict()
		}
	case "decide":
		var req *ApprovalRequest
		req, err = svc.Decide(ctx, tx, DecideInput{RequestID: in("request_id"), Approver: in("approver"), Approve: in("approve"), Note: in("note")})
		if req != nil {
			value = req.Dict()
		}
	case "list_pending", "list_all":
		pageIn := PageInput{Status: in("status"), TenantID: in("tenant_id"), Limit: in("limit"), Offset: in("offset")}
		var (
			items []*ApprovalRequest
			total int64
		)
		if group == "list_pending" {
			items, total, err = svc.ListPending(ctx, tx, pageIn)
		} else {
			items, total, err = svc.ListAll(ctx, tx, pageIn)
		}
		dicts := make([]any, 0, len(items))
		for _, item := range items {
			dicts = append(dicts, item.Dict())
		}
		if err == nil {
			value = []any{dicts, total}
		}
	case "get":
		var req *ApprovalRequest
		req, err = svc.Get(ctx, tx, in("request_id"))
		if req != nil {
			value = req.Dict()
		}
	case "cancel_for_task":
		var ids []string
		ids, err = svc.CancelForTask(ctx, tx, in("task_id"))
		if err == nil {
			list := []any{} // 没有残留时是空列表，不是 null
			for _, id := range ids {
				list = append(list, id)
			}
			value = list
		}
	default:
		t.Fatalf("金样里的流程组 %q 没处理", group)
	}

	// 结果先看：Go 这边意外报了错的话，带着错误停下来（不看轨迹的长短）
	wantErr, hasErr := flow.Get("error")
	wantValue, hasValue := flow.Get("value")
	if err != nil && !hasErr {
		t.Fatalf("Go 这边报错（%T）%v，金样是正常返回：%s", err, err, gsShow(t, gsJSON(t, wantValue), quiet))
	}
	// 轨迹：逐条对（语句原文 + 实参、桩的实参、审计记载荷原文）
	want := gsList(t, flow, "trace")
	if len(tx.trace) != len(want) {
		t.Fatalf("轨迹 %d 步，金样 %d 步：%s", len(tx.trace), len(want), gsShow(t, gsCalls(tx.trace), quiet))
	}
	for i, item := range want {
		gotText := gsJSON(t, gsCanonical(tx.trace[i]))
		wantText := gsJSON(t, gsCanonical(gsOD(t, item, "轨迹")))
		if gotText != wantText {
			t.Errorf("轨迹第 %d 步与金样不同\n Go：%s\n金样：%s", i, gsShow(t, gotText, quiet), gsShow(t, wantText, quiet))
		}
	}
	// 结果：报了错就对错误（类名 / 错误码 / 状态码 / 文案 / details 的键序），正常返回就对返回值
	if err != nil {
		if !hasErr {
			t.Fatalf("Go 这边报错（%T）%v，金样是正常返回：%s", err, err, gsShow(t, gsJSON(t, wantValue), quiet))
		}
		gotText, wantText := gsJSON(t, gsErrorOD(err)), gsJSON(t, wantErr)
		if gotText != wantText {
			t.Errorf("错误与金样不同\n Go：%s\n金样：%s", gsShow(t, gotText, quiet), gsShow(t, wantText, quiet))
		}
		return
	}
	if hasErr {
		t.Fatalf("Go 这边正常返回，金样是报错：%s", gsShow(t, gsJSON(t, wantErr), quiet))
	}
	if !hasValue {
		t.Fatal("金样既没有 value 也没有 error")
	}
	gotText, wantText := gsJSON(t, value), gsJSON(t, wantValue)
	if gotText != wantText {
		t.Errorf("返回值与金样不同\n Go：%s\n金样：%s", gsShow(t, gotText, quiet), gsShow(t, wantText, quiet))
	}
}

func gsCalls(trace []*py.OD) string {
	calls := make([]string, 0, len(trace))
	for _, event := range trace {
		calls = append(calls, gsStr(event, "call"))
	}
	return strings.Join(calls, ", ")
}

// gsErrorOD：Go 的错误 → 金样的形状。业务错误全记（类名按状态码还原）；
// 租约类错误与别的异常只记类名与文案。
func gsErrorOD(err error) *py.OD {
	var de *domain.Error
	if errors.As(err, &de) {
		if lease.IsLeaseError(err) {
			return py.NewOD("class", gsClassOf(de), "message", de.Message)
		}
		out := py.NewOD("class", gsClassOf(de), "code", de.Code, "http_status", int64(de.Status), "message", de.Message)
		details := []any{}
		if de.DetailsOD != nil {
			for _, key := range de.DetailsOD.Keys {
				details = append(details, []any{key, de.DetailsOD.Vals[key]})
			}
		}
		out.Set("details", details)
		return out
	}
	var internal *py.InternalError
	if errors.As(err, &internal) {
		return py.NewOD("class", internal.Kind, "message", internal.Msg)
	}
	return py.NewOD("class", fmt.Sprintf("%T", err), "message", err.Error())
}

// gsClassOf：业务错误在金样里的异常类名。
func gsClassOf(e *domain.Error) string {
	switch e.Code {
	case lease.CodeFencingConflict:
		return "FencingConflict"
	case lease.CodeLeaseError:
		return "LeaseError"
	case lease.CodeWorkerAtCapacity:
		return "WorkerAtCapacity"
	}
	switch e.Status {
	case 404:
		return "NotFound"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 409:
		return "Conflict"
	case 422:
		return "Validation"
	}
	return "ControlError"
}

// ─────────────────────────────────────────────────────────────
// 假事务：按金样的脚本回结果，Go 发的每条语句记进轨迹
// ─────────────────────────────────────────────────────────────

type gsTx struct {
	pgx.Tx // 事务边界在调用方：服务层只用 Exec / Query / QueryRow
	t      *testing.T
	script []any
	stubs  *py.OD
	trace  []*py.OD
}

type gsReply struct {
	value any
	err   error
}

// stub：桩被调到——记一笔，再按金样给的回（{"value"} / {"error": 类名 + 文案}）。没有条目就回 None。
func (tx *gsTx) stub(call string, kwargs *py.OD) gsReply {
	tx.trace = append(tx.trace, py.NewOD("call", call, "kwargs", kwargs))
	reply := gsReply{}
	if tx.stubs == nil {
		return reply
	}
	spec, ok := tx.stubs.Get(call)
	if !ok {
		return reply
	}
	od, _ := spec.(*py.OD)
	if e := gsOptOD(od, "error"); e != nil {
		class, message := gsStr(e, "class"), gsStr(e, "message")
		switch class {
		case "FencingConflict":
			reply.err = lease.FencingConflict(message)
		case "LeaseError":
			reply.err = lease.LeaseError(message)
		default:
			tx.t.Fatalf("桩 %s 要抛的 %s 没处理", call, class)
		}
		return reply
	}
	reply.value = gsVal(od, "value")
	return reply
}

// recordTask：audit.record_task 的桩——载荷按 json.dumps 的缺省分隔符编成原文记下。
func (tx *gsTx) recordTask(_ context.Context, _ pgx.Tx, taskID string, e audit.Entry) (*audit.Event, error) {
	payload, err := py.DumpsSeps(e.Payload, py.SpacedJSON)
	if err != nil {
		tx.t.Fatalf("%s 的审计载荷编不成 JSON：%v", e.Type, err)
	}
	// 真 audit 入链前先规范化载荷，不认 JSON 形状以外的值（*string 之类是 422）；桩也一样严，
	// 否则带着这种值的服务能过金样回放、到真库上才报错。排在编原文之后：规范化会按它自己的键序出文本。
	if _, err := audit.CanonicalPayload(e.Payload); err != nil {
		return nil, err
	}
	tx.trace = append(tx.trace, py.NewOD(
		"call", "audit.record_task", "task_id", taskID, "event_type", e.Type, "actor", e.Actor, "payload_json", payload))
	return nil, nil
}

func (tx *gsTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tx.take(sql, args)
	return pgconn.CommandTag{}, nil
}

func (tx *gsTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	rows, _ := gsStepRows(tx.take(sql, args))
	if len(rows) == 0 {
		return gsRow{} // 没有行：Python 那边的 first() 得到 None，对应 pgx 的 ErrNoRows
	}
	return gsRow{vals: rows[0]}
}

func (tx *gsTx) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	rows, _ := gsStepRows(tx.take(sql, args))
	return &gsRows{rows: rows, i: -1}, nil
}

// take：记下 Go 发的一条语句——pgx 收到的是 $n 形式的 SQL 与位置实参，对着模块里的语句还原成
// :name 原文与具名实参——再从脚本里取这一步。
func (tx *gsTx) take(sql string, args []any) *py.OD {
	text, names := tx.resolve(sql)
	if len(args) != len(names) {
		tx.t.Fatalf("语句的实参 %d 个、绑定名 %d 个：%s", len(args), len(names), text)
	}
	params := py.NewOD()
	for i, name := range names {
		params.Set(name, gsShape(tx.t, args[i]))
	}
	tx.trace = append(tx.trace, py.NewOD("call", "sql", "text", text, "params", params))
	if len(tx.script) == 0 {
		tx.t.Fatalf("脚本走完了还有语句要发：%s", text)
	}
	step := tx.script[0]
	tx.script = tx.script[1:]
	od, _ := step.(*py.OD)
	return od
}

// resolve：pgx 收到的 $n 形式的 SQL → 模块里那条语句的 :name 原文与绑定名。
func (tx *gsTx) resolve(sql string) (string, []string) {
	fixed := []*control.Stmt{lockTaskStmt, pendingForTaskStmt, cancelStaleStmt, insertStmt, lockTaskOfRequestStmt,
		lockRequestStmt, getStmt, decideStmt}
	for _, pair := range pageStmts {
		fixed = append(fixed, pair.count, pair.rows)
	}
	for _, stmt := range fixed {
		if stmt.SQL == sql {
			return stmt.Src, stmt.Names
		}
	}
	tx.t.Fatalf("金样流程里出现了模块里没有的语句：%s", sql)
	return "", nil
}

// gsShape：语句实参 → 金样里的形状（UUID 是字符串，时间是各分量）。
func gsShape(t *testing.T, v any) any {
	t.Helper()
	switch x := v.(type) {
	case nil, string, int64:
		return v
	case control.UUID:
		return x.String()
	case time.Time:
		return gsDT(x)
	}
	t.Fatalf("语句实参里出现了没见过的类型 %T", v)
	return nil
}

// gsStepRows：脚本的一步 → 这条语句的结果行（每行是按列序排好的值）。不是「给出行」的一步就回空。
// {"rows": […]}：行是对象（键序 = 列序）或数组；{"one": 行} / {"scalar": 值} / {"scalar_one": 值}：一行。
func gsStepRows(step *py.OD) ([][]any, bool) {
	if rows, ok := gsVal(step, "rows").([]any); ok {
		out := make([][]any, 0, len(rows))
		for _, row := range rows {
			out = append(out, gsRowValues(row))
		}
		return out, true
	}
	if one, ok := gsVal(step, "one").(*py.OD); ok {
		return [][]any{gsValues(one)}, true
	}
	for _, key := range []string{"scalar", "scalar_one"} {
		if v, ok := step.Get(key); ok {
			return [][]any{{v}}, true
		}
	}
	return nil, false
}

func gsRowValues(row any) []any {
	switch x := row.(type) {
	case *py.OD:
		return gsValues(x)
	case []any:
		return x
	}
	return []any{row}
}

func gsValues(od *py.OD) []any {
	out := make([]any, 0, len(od.Keys))
	for _, key := range od.Keys {
		out = append(out, od.Vals[key])
	}
	return out
}

// gsRow：单行查询（QueryRow）的假结果。
type gsRow struct {
	vals []any
}

func (r gsRow) Scan(dest ...any) error {
	if r.vals == nil {
		return pgx.ErrNoRows
	}
	return gsScan(r.vals, dest)
}

// gsRows：多行查询（Query）的假结果集。i 是当前行的下标，-1 表示还没 Next。
type gsRows struct {
	pgx.Rows
	rows [][]any
	i    int
}

func (r *gsRows) Next() bool {
	if r.i+1 >= len(r.rows) {
		return false
	}
	r.i++
	return true
}

func (r *gsRows) Scan(dest ...any) error { return gsScan(r.rows[r.i], dest) }
func (r *gsRows) Close()                 {}
func (r *gsRows) Err() error             { return nil }

// gsScan：假行的一行装进扫描目标，按目标的类型来（可空列是指针或 pgtype 的可空类型，NULL 装成零值）。
func gsScan(vals []any, dest []any) error {
	if len(vals) != len(dest) {
		return fmt.Errorf("假行有 %d 列，要扫进 %d 个目标", len(vals), len(dest))
	}
	for i, d := range dest {
		v := vals[i]
		switch x := d.(type) {
		case *control.UUID:
			if v == nil {
				*x = control.UUID{}
				continue
			}
			text, _ := v.(string)
			id, err := control.ParseUUID(text)
			if err != nil {
				return fmt.Errorf("假行里的 UUID %q 解析不了：%w", text, err)
			}
			*x = id
		case *string: // 不可空的文本列
			text, ok := v.(string)
			if !ok {
				return fmt.Errorf("假行里的文本列不是字符串：%v", v)
			}
			*x = text
		case **string: // 可空文本列：目标是 *string 的地址
			switch cell := v.(type) {
			case nil:
				*x = nil
			case string:
				s := cell
				*x = &s
			default:
				// jsonb 列：金样里是解开的值，库里是 JSON 文本
				text, err := py.Dumps(v)
				if err != nil {
					return fmt.Errorf("假行里的 jsonb 列编不成 JSON：%w", err)
				}
				*x = &text
			}
		case *int64:
			text, _ := v.(json.Number)
			n, err := strconv.ParseInt(text.String(), 10, 64)
			if err != nil {
				return fmt.Errorf("假行里的整数 %v 读不出来：%w", v, err)
			}
			*x = n
		case *time.Time:
			at, err := gsTimeOf(v)
			if err != nil {
				return fmt.Errorf("假行里的时间读不出来：%w", err)
			}
			*x = at
		case *pgtype.Timestamptz:
			if v == nil {
				*x = pgtype.Timestamptz{}
				continue
			}
			at, err := gsTimeOf(v)
			if err != nil {
				return fmt.Errorf("假行里的时间读不出来：%w", err)
			}
			x.Time, x.Valid = at, true
		default:
			return fmt.Errorf("假行里没有这种列类型 %T", d)
		}
	}
	return nil
}

// ─────────────────────────────────────────────────────────────
// 金样的 meta
// ─────────────────────────────────────────────────────────────

// 提交的必须是正式的那一份金样：部署时用的 Python 3.12 在 Linux 上录的。本机预演的金样（Python 3.14，标准异常的
// 文案也不一样）不能当回归基线。
func TestGoldenApprovalServiceIsRecordedInDeployment(t *testing.T) {
	doc := gsLoad(t)
	meta := gsOD(t, gsVal(doc, "meta"), "meta")
	if preview, ok := meta.Get("preview"); ok {
		t.Fatalf("testdata/python_service_golden.json 是本机预演（preview=%v），不是正式的回归基线", preview)
	}
	if !strings.HasPrefix(gsStr(meta, "python"), "3.12.") {
		t.Fatalf("testdata/python_service_golden.json 是在 Python %s 上录的，正式金样是在 3.12 上录的", gsStr(meta, "python"))
	}
	if strings.HasPrefix(gsStr(meta, "platform"), "Windows") {
		t.Fatalf("testdata/python_service_golden.json 是在 %s 上录的，正式金样是在 Linux 上录的", gsStr(meta, "platform"))
	}
}
