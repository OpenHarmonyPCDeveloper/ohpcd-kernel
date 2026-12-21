package approval

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 流程金样（golden_service_test.go）盖住的是每条执行路径；这里补的是金样没有的入参形态——Go 的调用方手拼的值
// （int64 / *string / 字节串）、库里存的 jsonb 不是字符串数组、分页参数显式给了 None。

func TestServiceConstants(t *testing.T) {
	if SystemActor != "system" || InjectionError != "injection_suspected" {
		t.Errorf("系统账号 / 注入标记：%q / %q", SystemActor, InjectionError)
	}
	if SupersededNote != "superseded: task left waiting_human before this request was decided" {
		t.Errorf("作废原因：%q", SupersededNote)
	}
	if MaxActionLen != 200 || MaxTargetLen != 1024 || MaxReasonLen != 4000 || MaxNoteLen != 2000 || MaxApproverLen != 200 {
		t.Errorf("长度上限：%d / %d / %d / %d / %d", MaxActionLen, MaxTargetLen, MaxReasonLen, MaxNoteLen, MaxApproverLen)
	}
	for status, want := range map[ApprovalStatus]string{
		StatusPending: "pending", StatusApproved: "approved", StatusRejected: "rejected",
		StatusAutoRejected: "auto_rejected", StatusCancelled: "cancelled",
	} {
		if string(status) != want {
			t.Errorf("状态 %q，应为 %q", status, want)
		}
	}
}

func TestUUIDArg(t *testing.T) {
	const canonical = "2a6c4e10-9f3b-4d7a-8e15-6b2c9d0a1f34"
	// 部署的 Python（3.12.3 实测）认的写法：去掉 urn: / uuid: 前缀和所有连字符、两端的花括号之后，
	// 正好 32 个十六进制位。连字符是全部删掉，不挑位置。
	for _, spelled := range []string{
		canonical,
		strings.ToUpper(canonical),
		"{" + canonical + "}",
		"urn:uuid:" + canonical,
		"uuid:" + canonical,
		strings.ReplaceAll(canonical, "-", ""),
		canonical[:13] + "-" + strings.ReplaceAll(canonical[13:], "-", ""),
		strings.Replace(canonical, "-", "--", 1),
	} {
		id, err := uuidArg(spelled, "task_id")
		if err != nil || !id.Valid || id.String() != canonical {
			t.Errorf("uuidArg(%q) = %v, %v；应为规范写法 %s", spelled, id, err, canonical)
		}
	}
	bad := map[string]any{
		"没给": nil, "显式 None": None, "数字": json.Number("5"), "整数": int64(5), "布尔": true,
		"字节串": []byte(canonical), "列表": []any{}, "对象": py.NewOD(), "不是 UUID": "nope",
		"差一位": canonical[:35], "不是十六进制": "zzzzzzzz-9f3b-4d7a-8e15-6b2c9d0a1f34",
		// 删完连字符不是 32 位、或者中间夹了别的字符：Python 同样报 ValueError
		"首尾空白":   " " + canonical + "\n",
		"中间夹制表符": canonical[:10] + "\t" + canonical[10:],
		"花括号在中间": canonical[:4] + "{" + canonical[4:32] + "}" + canonical[32:],
	}
	for name, value := range bad {
		id, err := uuidArg(value, "task_id")
		var de *domain.Error
		if !errors.As(err, &de) || de.Status != 422 || de.Message != "task_id 必须是 UUID" || id.Valid {
			t.Errorf("%s：uuidArg = %v, %v；应为 422「task_id 必须是 UUID」", name, id, err)
		}
	}
}

func TestTextArg(t *testing.T) {
	text := func(s string) *string { return &s }
	cases := []struct {
		name     string
		value    any
		limit    int
		required bool
		want     *string
		message  string
	}{
		{name: "没给", value: nil, limit: 10, required: false, want: nil},
		{name: "显式 None", value: None, limit: 10, required: false, want: nil},
		{name: "空的 nil 指针", value: (*string)(nil), limit: 10, required: false, want: nil},
		{name: "空串（不必填）", value: "", limit: 10, required: false, want: text("")},
		{name: "空白（不必填）", value: " \t\n", limit: 10, required: false, want: text(" \t\n")},
		{name: "原样保留", value: " ohpcd-demo ", limit: 20, required: false, want: text(" ohpcd-demo ")},
		{name: "必填却没给", value: nil, limit: 10, required: true, message: "action 必填"},
		{name: "必填却是空串", value: "", limit: 10, required: true, message: "action 不能为空"},
		{name: "必填却是全角空格", value: "\u3000", limit: 10, required: true, message: "action 不能为空"},
		{name: "不是字符串（数字）", value: json.Number("5"), limit: 10, required: false, message: "action 必须是字符串"},
		{name: "不是字符串（字节串）", value: []byte("x"), limit: 10, required: false, message: "action 必须是字符串"},
		{name: "不是字符串（整数）", value: 5, limit: 10, required: false, message: "action 必须是字符串"},
		{name: "带 NUL", value: "a\x00b", limit: 10, required: false, message: "action 不能包含 NUL 字符"},
		// 校验的先后：空白 → NUL → 长度
		{name: "NUL 排在长度前面", value: strings.Repeat("a", 11) + "\x00", limit: 10, required: false, message: "action 不能包含 NUL 字符"},
		{name: "正好到上限", value: strings.Repeat("a", 10), limit: 10, required: false, want: text(strings.Repeat("a", 10))},
		{name: "超出一个", value: strings.Repeat("a", 11), limit: 10, required: false, message: "action 超过长度上限 10"},
		// 长度按码位数算，不按字节
		{name: "多字节正好到上限", value: strings.Repeat("\u6807", 10), limit: 10, required: false, want: text(strings.Repeat("\u6807", 10))},
		{name: "多字节超出一个", value: strings.Repeat("\u6807", 11), limit: 10, required: false, message: "action 超过长度上限 10"},
	}
	for _, c := range cases {
		got, err := textArg(c.value, "action", c.limit, c.required)
		if c.message != "" {
			var de *domain.Error
			if !errors.As(err, &de) || de.Status != 422 || de.Message != c.message || got != nil {
				t.Errorf("%s：textArg = %v, %v；应为 422「%s」", c.name, got, err, c.message)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s：textArg 报错 %v", c.name, err)
			continue
		}
		if (got == nil) != (c.want == nil) || (got != nil && *got != *c.want) {
			t.Errorf("%s：textArg = %v；应为 %v", c.name, got, c.want)
		}
	}
}

func TestTokenArg(t *testing.T) {
	bad := "fencing_token 必须是非负整数"
	for name, value := range map[string]any{
		"负数": json.Number("-1"), "浮点": json.Number("1.0"), "指数": json.Number("1e3"), "布尔": true,
		"文本": "7", "没给": nil, "显式 None": None, "列表": []any{},
	} {
		n, err := tokenArg(value)
		var de *domain.Error
		if !errors.As(err, &de) || de.Status != 422 || de.Message != bad || n != 0 {
			t.Errorf("%s：tokenArg = %d, %v；应为 422「%s」", name, n, err, bad)
		}
	}
	for name, value := range map[string]any{"JSON 整数": json.Number("7"), "int64": int64(7), "int": 7} {
		if n, err := tokenArg(value); err != nil || n != 7 {
			t.Errorf("%s：tokenArg = %d, %v；应为 7", name, n, err)
		}
	}
	if n, err := tokenArg(json.Number("0")); err != nil || n != 0 {
		t.Errorf("零：tokenArg = %d, %v；应为 0", n, err)
	}
	// 超出 int64：Python 的整数是任意精度，要到绑参数那一步才报 OverflowError；这里在转换时就报，结果一样是没写过任何东西
	if _, err := tokenArg(json.Number("99999999999999999999")); !errors.Is(err, py.ErrIntOverflow) {
		t.Errorf("超出 int64 的 token：err = %v；应为溢出", err)
	}
}

func TestCountArg(t *testing.T) {
	for value, want := range map[string]int64{"-3": 0, "0": 0, "100": 100, "7": 7} {
		n, err := countArg(json.Number(value), "limit")
		if err != nil || n != want {
			t.Errorf("countArg(%s) = %d, %v；应为 %d", value, n, err, want)
		}
	}
	for name, value := range map[string]any{
		"浮点": json.Number("1.0"), "布尔": true, "文本": "1", "没给": nil, "显式 None": None,
	} {
		n, err := countArg(value, "limit")
		var de *domain.Error
		if !errors.As(err, &de) || de.Status != 422 || de.Message != "limit 必须是整数" || n != 0 {
			t.Errorf("%s：countArg = %d, %v；应为 422「limit 必须是整数」", name, n, err)
		}
	}
}

// 分页参数的缺省值只在「没给」时生效；显式给了 None 照 Python 的规矩报 422。
func TestNoneIsNotAbsent(t *testing.T) {
	for _, value := range []any{nil, None, (*string)(nil)} {
		if !isNone(value) {
			t.Errorf("%#v 应当当作 None", value)
		}
	}
	for _, value := range []any{"", 0, false, json.Number("0"), []any{}, py.NewOD()} {
		if isNone(value) {
			t.Errorf("%#v 不应当当作 None", value)
		}
	}
	if got := orDefault(nil, int64(100)); got != int64(100) {
		t.Errorf("没给 limit 时应取缺省 100，得到 %v", got)
	}
	if got := orDefault(None, int64(100)); got != None {
		t.Errorf("显式给了 None 的 limit 不该换成缺省，得到 %v", got)
	}
	if _, err := countArg(orDefault(None, int64(100)), "limit"); err == nil {
		t.Error("显式给了 None 的 limit 应当报 422")
	}
}

func TestISO(t *testing.T) {
	at := time.Date(2026, 12, 4, 9, 30, 15, 123456000, time.UTC)
	if got := iso(&at); got == nil || *got != "2026-12-04T09:30:15.123456Z" {
		t.Errorf("iso = %v", got)
	}
	// 别的时区里的同一时刻：换算到 UTC，小数位固定 6 位
	zoned := at.In(time.FixedZone("", 5*3600+30*60))
	if got := iso(&zoned); got == nil || *got != "2026-12-04T09:30:15.123456Z" {
		t.Errorf("iso（带时区偏移）= %v", got)
	}
	whole := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if got := iso(&whole); got == nil || *got != "2026-01-02T03:04:05.000000Z" {
		t.Errorf("iso（整数秒）= %v", got)
	}
	if got := iso(nil); got != nil {
		t.Errorf("iso(nil) = %v；应为 nil", got)
	}
}

func TestRejectionErrorAndAutoRejectedNote(t *testing.T) {
	note := "\u7248\u672c\u6709\u95ee\u9898" // 版本有问题
	if got := rejectionError("alice", nil); got != "rejected by alice" {
		t.Errorf("rejectionError = %q", got)
	}
	if got := rejectionError("alice", &note); got != "rejected by alice: "+note {
		t.Errorf("rejectionError（带备注）= %q", got)
	}
	if got := autoRejectedNote([]string{"rule.one", "rule.two"}); got != "auto_rejected: injection_suspected (rule.one, rule.two)" {
		t.Errorf("autoRejectedNote = %q", got)
	}
	if got := autoRejectedNote(nil); got != "auto_rejected: injection_suspected ()" {
		t.Errorf("autoRejectedNote（空）= %q", got)
	}
}

func TestSignalsOf(t *testing.T) {
	text := func(s string) *string { return &s }
	cases := []struct {
		name    string
		json    string
		want    []string
		notIter string // 不是数组也不是对象 / 字符串时：Python 报的「不可迭代」的类型名
	}{
		{name: "空数组", json: "[]", want: []string{}},
		{name: "JSON null", json: "null", want: []string{}},
		{name: "false", json: "false", want: []string{}},
		{name: "0", json: "0", want: []string{}},
		{name: "空串", json: `""`, want: []string{}},
		{name: "字符串数组", json: `["rule.one", "rule.two"]`, want: []string{"rule.one", "rule.two"}},
		{name: "别的类型逐项转字符串", json: `["a", 1, null, true, 2.5]`, want: []string{"a", "1", "None", "True", "2.5"}},
		{name: "对象迭代键", json: `{"b": 1, "a": 2}`, want: []string{"b", "a"}},
		{name: "字符串迭代字符", json: `"ab"`, want: []string{"a", "b"}},
		{name: "多字节按码位拆", json: `"\u4f60\u597d"`, want: []string{"\u4f60", "\u597d"}},
		{name: "整数", json: "5", notIter: "int"},
		{name: "浮点", json: "1.5", notIter: "float"},
		{name: "布尔", json: "true", notIter: "bool"},
	}
	for _, c := range cases {
		got, err := signalsOf(text(c.json))
		if c.notIter != "" {
			var internal *py.InternalError
			if !errors.As(err, &internal) || internal.Kind != "TypeError" || internal.Msg != "'"+c.notIter+"' object is not iterable" {
				t.Errorf("%s：signalsOf 报 %v；应为 TypeError「'%s' object is not iterable」", c.name, err, c.notIter)
			}
			continue
		}
		if err != nil || got == nil || !slices.Equal(got, c.want) {
			t.Errorf("%s：signalsOf = %v, %v；应为 %v", c.name, got, err, c.want)
		}
	}
	if got, err := signalsOf(nil); err != nil || got == nil || len(got) != 0 {
		t.Errorf("SQL NULL：signalsOf = %v, %v；应为空列表（不是 nil）", got, err)
	}
	if _, err := signalsOf(text("{")); err == nil {
		t.Error("列里不是合法 JSON 时应当报错")
	}
}

func TestKnownStatus(t *testing.T) {
	for _, status := range []string{"pending", "approved", "rejected", "auto_rejected", "cancelled"} {
		if ok, err := knownStatus(status); !ok || err != nil {
			t.Errorf("%s 应当是已知状态（%v, %v）", status, ok, err)
		}
	}
	for name, value := range map[string]any{
		"没登记": "done", "区分大小写": "Pending", "空串": "", "数字": json.Number("5"), "布尔": true, "没给": nil,
	} {
		if ok, err := knownStatus(value); ok || err != nil {
			t.Errorf("%s：knownStatus = %v, %v；应为「不在里面」", name, ok, err)
		}
	}
	for name, value := range map[string]any{"列表": []any{}, "字典": py.NewOD()} {
		var internal *py.InternalError
		if ok, err := knownStatus(value); ok || !errors.As(err, &internal) || internal.Kind != "TypeError" {
			t.Errorf("%s：knownStatus = %v, %v；应为 TypeError", name, ok, err)
		}
	}
	if _, err := knownStatus([]any{}); err == nil || err.Error() != "unhashable type: 'list'" {
		t.Errorf("列表的文案：%v", err)
	}
	if _, err := knownStatus(py.NewOD()); err == nil || err.Error() != "unhashable type: 'dict'" {
		t.Errorf("字典的文案：%v", err)
	}
}

// 规格书 §7 的字典：键名与顺序固定（审批页与 API 响应都按这个形状）。
func TestDictKeyOrderIsSpecOrder(t *testing.T) {
	target := "ohpcd-demo"
	note := "ok"
	req := &ApprovalRequest{
		RequestID: "r", TaskID: "t", WorkerID: "w", FencingToken: 7, Action: "pkg.upload", Target: &target,
		Reason: nil, Risk: string(RiskSideEffect), InjectionSignals: []string{"rule.one"}, Status: "approved",
		RequestedAt: "2026-12-04T09:00:00.500000Z", DecidedAt: nil, DecidedBy: nil, DecisionNote: &note, TaskStatus: nil,
	}
	dict := req.Dict()
	want := []string{
		"request_id", "task_id", "worker_id", "fencing_token", "action", "target", "reason", "risk", "injection_signals",
		"status", "requested_at", "decided_at", "decided_by", "decision_note", "task_status",
	}
	if !slices.Equal(dict.Keys, want) {
		t.Errorf("字典的键 %v\n应为 %v", dict.Keys, want)
	}
	text, err := py.Dumps(dict)
	if err != nil {
		t.Fatalf("编不成 JSON：%v", err)
	}
	wantText := `{"request_id":"r","task_id":"t","worker_id":"w","fencing_token":7,"action":"pkg.upload","target":"ohpcd-demo",` +
		`"reason":null,"risk":"side_effect","injection_signals":["rule.one"],"status":"approved","requested_at":"2026-12-04T09:00:00.500000Z",` +
		`"decided_at":null,"decided_by":null,"decision_note":"ok","task_status":null}`
	if text != wantText {
		t.Errorf("字典的 JSON：\n%s\n应为\n%s", text, wantText)
	}
}

// 结论字段只在请求已有结论时写入（pending 的请求给了 decided_by 也不记）。
func TestNewRequestDecidedFields(t *testing.T) {
	at := time.Date(2026, 12, 4, 9, 30, 15, 123456000, time.UTC)
	who, note := "system", "why"
	id := control.NullUUID()
	pending := newRequest(id, id, id, 7, "pkg.upload", nil, nil, RiskUnknown, nil, StatusPending, at, "waiting_human", &who, &note)
	if pending.DecidedAt != nil || pending.DecidedBy != nil || pending.DecisionNote != nil || pending.RequestedAt != "2026-12-04T09:30:15.123456Z" {
		t.Errorf("pending 请求不该带结论字段：%+v", pending)
	}
	if pending.TaskStatus == nil || *pending.TaskStatus != "waiting_human" || pending.Risk != "unknown" {
		t.Errorf("pending 请求的任务状态 / 风险等级不对：%+v", pending)
	}
	decided := newRequest(id, id, id, 7, "pkg.upload", nil, nil, RiskUnknown, []string{"rule.one"}, StatusAutoRejected, at, "dead_letter", &who, &note)
	if decided.DecidedAt == nil || *decided.DecidedAt != "2026-12-04T09:30:15.123456Z" || *decided.DecidedBy != "system" || *decided.DecisionNote != "why" {
		t.Errorf("已有结论的请求应带结论字段：%+v", decided)
	}
	// injection_signals 是拷贝：改原先的切片不影响请求
	signals := []string{"rule.one"}
	copyOf := newRequest(id, id, id, 7, "a", nil, nil, RiskUnknown, signals, StatusPending, at, "waiting_human", nil, nil)
	signals[0] = "changed"
	if copyOf.InjectionSignals[0] != "rule.one" {
		t.Error("请求里的 injection_signals 应当是拷贝")
	}
}

// 业务错误的 details 保住键序（API 响应与 Python 版逐字一致的前提）。
func TestErrorDetailsKeepOrder(t *testing.T) {
	err := domain.Conflict("m").WithCode("approval_not_pending").WithDetailsOD("request_id", "r-1", "status", "approved")
	if !slices.Equal(err.DetailsOD.Keys, []string{"request_id", "status"}) || err.Details["request_id"] != "r-1" || err.Details["status"] != "approved" {
		t.Errorf("details 的键序 / 内容不对：%v %v", err.DetailsOD.Keys, err.Details)
	}
	text, _ := py.Dumps(err.DetailsOD)
	if text != `{"request_id":"r-1","status":"approved"}` {
		t.Errorf("details 的 JSON：%s", text)
	}
}
