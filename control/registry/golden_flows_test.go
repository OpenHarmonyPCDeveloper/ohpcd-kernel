package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// ─────────────────────────────────────────────────────────────
// 假事务与假行
// ─────────────────────────────────────────────────────────────

// rgCall：Go 这边发出的一条语句——$n 形式的 SQL 与位置实参。
type rgCall struct {
	sql  string
	args []any
}

// rgStopTx：记下每条 SQL 与位置实参，停在第一条 SQL（返回哨兵 rgStop）——「第一条 SQL 之前」的判定看的就是
// 有没有走到这里、走到的第一条是不是金样里记的那条。
// 没实现的方法（CopyFrom / Begin / …）调到就是 nil 接口：金样流程里不该有 SQL 之外的动作。
type rgStopTx struct {
	pgx.Tx
	calls  []rgCall
	ticket *rgFakeRow // 非 nil：第一条 QueryRow 回这张票（注册要读到票据才往下走），之后的 SQL 照样停
}

func (tx *rgStopTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tx.calls = append(tx.calls, rgCall{sql, args})
	return pgconn.CommandTag{}, rgStop
}

func (tx *rgStopTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	tx.calls = append(tx.calls, rgCall{sql, args})
	if tx.ticket != nil && len(tx.calls) == 1 {
		return *tx.ticket
	}
	return rgFakeRow{err: rgStop}
}

func (tx *rgStopTx) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	tx.calls = append(tx.calls, rgCall{sql, args})
	return nil, rgStop
}

// rgNestedTx：同 rgStopTx，另外认得保存点的三条语句（SAVEPOINT / RELEASE SAVEPOINT / ROLLBACK TO SAVEPOINT）——
// 它们不是业务 SQL，不记进 calls，只数进 nested（金样记的是进没进保存点）。
type rgNestedTx struct {
	*rgStopTx
	nested int
}

func (tx *rgNestedTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	switch {
	case strings.HasPrefix(sql, "SAVEPOINT "):
		tx.nested++
		return pgconn.CommandTag{}, nil
	case strings.HasPrefix(sql, "RELEASE SAVEPOINT "), strings.HasPrefix(sql, "ROLLBACK TO SAVEPOINT "):
		return pgconn.CommandTag{}, nil
	}
	return tx.rgStopTx.Exec(ctx, sql, args...)
}

// rgCaptureTx：list_repositories 的假结果——QueryRow 回总数 rgTotal，Query 回零行；两条语句都记下来。
type rgCaptureTx struct {
	pgx.Tx
	calls []rgCall
}

func (tx *rgCaptureTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tx.calls = append(tx.calls, rgCall{sql, args})
	return pgconn.CommandTag{}, rgStop
}

func (tx *rgCaptureTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	tx.calls = append(tx.calls, rgCall{sql, args})
	return rgFakeRow{vals: []any{rgTotal}}
}

func (tx *rgCaptureTx) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	tx.calls = append(tx.calls, rgCall{sql, args})
	return rgEmptyRows{}, nil
}

// rgEmptyRows：零行的结果集。
type rgEmptyRows struct{ pgx.Rows }

func (rgEmptyRows) Next() bool { return false }
func (rgEmptyRows) Close()     {}
func (rgEmptyRows) Err() error { return nil }

// rgFakeRow：查询结果的假行——按目标类型逐列赋值（scanWorker / scanRepository / 票据那一条都走它）。
// err 非 nil 时 Scan 直接回它。值给的是 pgx 读回来的类型：UUID、带时区的时间、jsonb 的文本。
type rgFakeRow struct {
	vals []any
	err  error
}

func (r rgFakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) != len(r.vals) {
		return fmt.Errorf("语句要扫 %d 列，假行只有 %d 列", len(dest), len(r.vals))
	}
	for i, d := range dest {
		if err := rgAssign(d, r.vals[i]); err != nil {
			return fmt.Errorf("第 %d 列：%w", i+1, err)
		}
	}
	return nil
}

func rgAssign(dst, src any) error {
	bad := func() error { return fmt.Errorf("假行的值是 %T，语句要扫进 %T", src, dst) }
	switch d := dst.(type) {
	case *control.UUID:
		v, ok := src.(control.UUID)
		if !ok {
			return bad()
		}
		*d = v
	case **control.UUID: // 可空的 uuid 列：SQL 的 NULL 读成空指针
		v, ok := src.(*control.UUID)
		if !ok {
			return bad()
		}
		*d = v
	case *string:
		v, ok := src.(string)
		if !ok {
			return bad()
		}
		*d = v
	case **string:
		v, ok := src.(*string)
		if !ok {
			return bad()
		}
		*d = v
	case *int:
		v, ok := src.(int)
		if !ok {
			return bad()
		}
		*d = v
	case *int64:
		v, ok := src.(int64)
		if !ok {
			return bad()
		}
		*d = v
	case *bool:
		v, ok := src.(bool)
		if !ok {
			return bad()
		}
		*d = v
	case *any:
		*d = src
	case *pgtype.Timestamptz:
		v, ok := src.(pgtype.Timestamptz)
		if !ok {
			return bad()
		}
		*d = v
	default:
		return fmt.Errorf("假行不认识目标类型 %T", dst)
	}
	return nil
}

func rgUUID(t *testing.T, s string) control.UUID {
	t.Helper()
	u, err := control.ParseUUID(s)
	if err != nil {
		t.Fatalf("夹具 %q 不是 UUID：%v", s, err)
	}
	return u
}

func rgStrp(s string) *string { return &s }

// ─────────────────────────────────────────────────────────────
// 常量 / 正则 / lower / isoformat
// ─────────────────────────────────────────────────────────────

func TestGoldenRegistryConstants(t *testing.T) {
	g := loadRegistryGolden(t)
	goSide := map[string]any{
		"MAX_CAPABILITIES":      MaxCapabilities,
		"MAX_CAPABILITY_CHARS":  MaxCapabilityChars,
		"MAX_HOSTNAME_CHARS":    MaxHostnameChars,
		"MAX_VERSION_CHARS":     MaxVersionChars,
		"MAX_TENANT_NAME_CHARS": MaxTenantNameChars,
		"MAX_CONCURRENT_TASKS":  MaxConcurrentTasks,
		"MAX_TASK_TYPES":        MaxTaskTypes,
		"MAX_PROVIDER_CHARS":    MaxProviderChars,
		"MAX_FULL_NAME_CHARS":   MaxFullNameChars,
		"OS_KINDS":              OSKinds(),
		"ISOLATION_LEVELS":      slices.Clone(isolationLevels),
		"HEARTBEAT_INTERVAL":    lease.HeartbeatInterval.Seconds(),
		"WORKER_DEAD_AFTER":     lease.WorkerDeadAfter.Seconds(),
	}
	// 两边都过一遍 JSON（整数统一成浮点）再比
	raw, err := json.Marshal(goSide)
	if err != nil {
		t.Fatalf("Go 这边的常量写不成 JSON：%v", err)
	}
	var got any
	rgUnmarshal(t, raw, &got)
	raw, err = json.Marshal(g.Constants)
	if err != nil {
		t.Fatalf("金样里的常量写不成 JSON：%v", err)
	}
	var want any
	rgUnmarshal(t, raw, &want)
	if reflect.DeepEqual(got, want) {
		return
	}
	goMap, _ := got.(map[string]any)
	wantMap, _ := want.(map[string]any)
	rgSameKeys(t, "constants", goSide, g.Constants)
	for name, w := range wantMap {
		if !reflect.DeepEqual(goMap[name], w) {
			t.Errorf("constants.%s：Python 是 %#v，Go 是 %#v", name, w, goMap[name])
		}
	}
}

func TestGoldenRegistryPatterns(t *testing.T) {
	g := loadRegistryGolden(t)
	// 归一化（strip + lower）之后的值比：金样里的判定（re.match / re.fullmatch）拿的就是 lower() 之后的结果。
	// full = 金样用 re.fullmatch(裸模式, value) 判的：Go 这边给模式加了 ^ $ 锚，比原文的时候补回去。
	rows := func(name string, re *regexp.Regexp, full bool) {
		t.Helper()
		p, ok := g.Patterns[name]
		if !ok {
			t.Fatalf("金样里没有 patterns.%s", name)
		}
		want := p.Pattern
		if full {
			want = "^" + want + "$"
		}
		if re.String() != want {
			t.Errorf("patterns.%s：正则原文不一致\n  Go     ：%s\n  Python ：%s", name, re.String(), want)
		}
		for i, row := range p.Rows {
			where := fmt.Sprintf("patterns.%s 第 %d 行（%s）", name, i, rgBrief([]byte(row.Input)))
			value := py.Lower(py.Strip(row.Input))
			if value != row.Value {
				t.Errorf("%s：strip + lower 之后是 %q，金样记的是 %q", where, value, row.Value)
				continue
			}
			flag := row.Match
			if full {
				flag = row.Fullmatch
			}
			if flag == nil {
				t.Fatalf("%s：金样里这一行的形状不对（没有 match / fullmatch）", where)
			}
			if got := re.MatchString(value); got != *flag {
				t.Errorf("%s：值 %q Python %s，Go %s", where, value, rgVerdict(*flag), rgVerdict(got))
			}
		}
	}
	rows("_PROVIDER_RE", providerRe, false)
	rows("_FULL_NAME_RE", fullNameRe, false)
	rows("list_q", listQRe, true)
	for name := range g.Patterns {
		if !slices.Contains([]string{"_PROVIDER_RE", "_FULL_NAME_RE", "list_q"}, name) {
			t.Errorf("金样里的 patterns.%s 在这里没有对照", name)
		}
	}
}

func rgVerdict(match bool) string {
	if match {
		return "放行"
	}
	return "拒绝"
}

func TestGoldenRegistryLower(t *testing.T) {
	g := loadRegistryGolden(t)
	for i, row := range g.Lower {
		if got := py.Lower(row.Input); got != row.Value {
			t.Errorf("lower 第 %d 行（%s）：Python 是 %q，Go 是 %q", i, rgBrief([]byte(row.Input)), row.Value, got)
		}
	}
}

func TestGoldenRegistryISO(t *testing.T) {
	g := loadRegistryGolden(t)
	if got := ISO(nil); got != nil {
		t.Errorf("ISO(nil) = %v，应为 nil", *got)
	}
	for i, row := range g.ISO {
		where := fmt.Sprintf("iso 第 %d 行（%04d-%02d-%02d %02d:%02d:%02d.%06d）",
			i, row.Y, row.Mo, row.D, row.H, row.Mi, row.S, row.US)
		// 不带时区的时间按 UTC 处理；带时区的按它自己的偏移
		loc := time.UTC
		if !row.Naive {
			if row.Offset == nil {
				t.Fatalf("%s：带时区的时间没记 offset", where)
			}
			loc = time.FixedZone("", *row.Offset*60)
		}
		ts := time.Date(row.Y, time.Month(row.Mo), row.D, row.H, row.Mi, row.S, row.US*1000, loc)
		got := ISO(&ts)
		if got == nil {
			t.Fatalf("%s：ISO 回了 nil", where)
		}
		if *got != row.Value {
			t.Errorf("%s：Python 是 %q，Go 是 %q", where, row.Value, *got)
		}
	}
}

// ─────────────────────────────────────────────────────────────
// 入参校验
// ─────────────────────────────────────────────────────────────

func TestGoldenRegistryValidation(t *testing.T) {
	g := loadRegistryGolden(t)
	// text 一节的上限按字段名给：哪个字段配哪个常量，在这里钉住
	goMax := map[string]int{"hostname": MaxHostnameChars, "version": MaxVersionChars, "name": MaxTenantNameChars}
	plain := func(row rgValRow) bool { return !rgSignatureKind(row.Input.Kind) }
	type section struct {
		name     string
		callable func(row rgValRow) bool // Go 这边的签名调得出这个输入吗
		run      func(t *testing.T, row rgValRow) (any, error)
	}
	sections := []section{
		{"text", plain, func(t *testing.T, row rgValRow) (any, error) {
			maxChars, ok := goMax[row.Name]
			if !ok {
				t.Fatalf("text 节：Go 这边没有字段 %q 的上限常量", row.Name)
			}
			if maxChars != row.MaxChars {
				t.Fatalf("text 节 %s 的上限：Python 是 %d，Go 的常量是 %d", row.Name, row.MaxChars, maxChars)
			}
			return textArg(rgValue(t, row.Input), row.Name, maxChars)
		}},
		{"capabilities", plain, func(t *testing.T, row rgValRow) (any, error) {
			return capabilitiesArg(rgValue(t, row.Input))
		}},
		{"task_types", plain, func(t *testing.T, row rgValRow) (any, error) {
			return taskTypesArg(rgValue(t, row.Input))
		}},
		{"max_concurrent", func(rgValRow) bool { return true }, func(t *testing.T, row rgValRow) (any, error) {
			n, err := maxConcurrentArg(rgValue(t, row.Input))
			if err != nil {
				return nil, err
			}
			return int64(n), nil
		}},
		{"isolation", func(rgValRow) bool { return true }, func(t *testing.T, row rgValRow) (any, error) {
			return isolationArg(rgValue(t, row.Input))
		}},
		// uuid / provider / full_name 三节走对外公开的入口（金样同样按公开的名字记）
		{"uuid", plain, func(t *testing.T, row rgValRow) (any, error) {
			return UUIDOr422(rgValue(t, row.Input), row.Name)
		}},
		// 签名是 time.Duration：None / int 这类入参 Go 这边根本传不进来
		{"alive_secs", func(row rgValRow) bool { return row.Input.Kind == "timedelta" },
			func(t *testing.T, row rgValRow) (any, error) {
				return aliveSecs(rgValue(t, row.Input).(time.Duration))
			}},
		{"provider", func(rgValRow) bool { return true }, func(t *testing.T, row rgValRow) (any, error) {
			return NormalizeProvider(rgValue(t, row.Input))
		}},
		{"full_name", func(rgValRow) bool { return true }, func(t *testing.T, row rgValRow) (any, error) {
			return NormalizeFullName(rgValue(t, row.Input))
		}},
	}
	seen := map[string]bool{}
	for _, s := range sections {
		rows, ok := g.Validation[s.name]
		if !ok {
			t.Fatalf("金样里没有 validation.%s", s.name)
		}
		seen[s.name] = true
		for i, row := range rows {
			where := fmt.Sprintf("validation.%s 第 %d 行（name=%q，%s %s）",
				s.name, i, row.Name, row.Input.Kind, rgBrief(row.Input.Value))
			if !s.callable(row) {
				rgSignatureGuaranteed(t, where, row)
				continue
			}
			got, err := s.run(t, row)
			rgCompare(t, where, err, row, got)
		}
	}
	for name := range g.Validation {
		if !seen[name] {
			t.Errorf("金样里的 validation.%s 在这里没有对照", name)
		}
	}
}

// ─────────────────────────────────────────────────────────────
// 流程：第一条 SQL 之前的判定
// ─────────────────────────────────────────────────────────────

func rgFlowRows(t *testing.T, g *rgGolden, section string) []rgFlow {
	t.Helper()
	raw, ok := g.Flows[section]
	if !ok {
		t.Fatalf("金样里没有 flows.%s", section)
	}
	var rows []rgFlow
	rgUnmarshal(t, raw, &rows)
	return rows
}

// rgOverrides：失败信息里用的 overrides 摘要（键=类型，按键排序）。
func rgOverrides(overrides map[string]rgTyped) string {
	parts := make([]string, 0, len(overrides))
	for key, typed := range overrides {
		parts = append(parts, key+"="+typed.Kind)
	}
	slices.Sort(parts)
	return "{" + strings.Join(parts, ", ") + "}"
}

// rgNamed：位置实参按语句的绑定名映回名字（Stmt.Args 就是按 Names 的顺序摆的）；UUID 记成字符串、整数记成
// 浮点（金样是 JSON，数字解开来都是 float64）。
func rgNamed(t *testing.T, where string, names []string, args []any) map[string]any {
	t.Helper()
	if len(names) != len(args) {
		t.Fatalf("%s：语句有 %d 个绑定名，Go 传了 %d 个实参", where, len(names), len(args))
	}
	out := make(map[string]any, len(args))
	for i, a := range args {
		var v any
		switch x := a.(type) {
		case control.UUID:
			v = x.String()
		case string:
			v = x
		case []byte:
			v = string(x)
		case int:
			v = float64(x)
		case int64:
			v = float64(x)
		case float64:
			v = x
		case bool:
			v = x
		case nil:
			v = nil
		default:
			t.Fatalf("%s：SQL 实参里有金样没约定的类型 %T", where, a)
		}
		out[names[i]] = v
	}
	return out
}

// rgSameParams：实参逐项相等；函数自己生成的 uuid4 在金样里记成 "<uuid>"，Go 传的也得是 uuid4。
func rgSameParams(t *testing.T, where string, got, want map[string]any) {
	t.Helper()
	rgSameKeys(t, where+" 的实参名", got, want)
	for k, w := range want {
		g := got[k]
		if s, ok := w.(string); ok && s == "<uuid>" {
			if text, ok := g.(string); !ok || !rgIsUUID4(text) {
				t.Errorf("%s：%s 应是函数生成的 uuid4，Go 传了 %#v", where, k, g)
			}
			continue
		}
		if !reflect.DeepEqual(g, w) {
			t.Errorf("%s：%s 的实参不一致\n  Go     ：%#v\n  Python ：%#v", where, k, g, w)
		}
	}
}

func rgIsUUID4(s string) bool {
	u, err := control.ParseUUID(s)
	if err != nil {
		return false
	}
	return u.Bytes[6]>>4 == 4 && u.Bytes[8]&0xc0 == 0x80
}

// rgCheckFlow：单条语句的流程——金样里被拒的行，Go 必须也在发 SQL 之前拒（状态码 / 错误码 / 文案一致）；
// 金样里走到第一条 SQL 的行，Go 发的第一条必须是同一条语句、实参一致。
func rgCheckFlow(t *testing.T, where string, tx *rgStopTx, row rgFlow, err error) {
	t.Helper()
	if row.Error != nil {
		if len(tx.calls) > 0 {
			t.Fatalf("%s：Python 在第一条 SQL 之前就拒了，Go 却先发了 SQL：%s", where, tx.calls[0].sql)
		}
		rgCheckError(t, where, err, row.Error)
		return
	}
	if !errors.Is(err, rgStop) {
		t.Fatalf("%s：Python 走到了第一条 SQL（%s），Go 没走到：%v", where, row.Stmt, err)
	}
	if len(tx.calls) != 1 {
		t.Fatalf("%s：Go 停下之前发了 %d 条 SQL，应只有第一条", where, len(tx.calls))
	}
	stmt := rgStmtFor(t, row.Stmt)
	if tx.calls[0].sql != stmt.SQL {
		_, line := firstDiff(tx.calls[0].sql, stmt.SQL)
		t.Errorf("%s：第一条 SQL 不是 %s（第 %d 行起不同）\n  Go 发的：%q\n  %s 展开后：%q",
			where, row.Stmt, line, lineAt(tx.calls[0].sql, line), row.Stmt, lineAt(stmt.SQL, line))
		return
	}
	rgSameParams(t, where, rgNamed(t, where, stmt.Names, tx.calls[0].args), row.Params)
}

// rgFlowSignatureGuaranteed：入参里有 Go 的签名表达不了的类型（tuple / uuid.UUID / 非 timedelta 的时长）——
// Go 这边调不出对应的调用，不跑；但金样必须记着这一行是在第一条 SQL 之前被拒的。
func rgFlowSignatureGuaranteed(t *testing.T, where string, row rgFlow) {
	t.Helper()
	if row.Error == nil || row.Error.HTTPStatus != 422 || row.Error.Code != "validation_error" {
		t.Fatalf("%s：Go 的签名表达不了的入参，金样却不是「第一条 SQL 之前 422」——核对后更新这条约定", where)
	}
}

// rgService：应用时钟钉在 rgNow 的入口（票据过期判定用）。
func rgService() *Service { return &Service{Now: func() time.Time { return rgNow }} }

func TestGoldenRegistryRegisterFlow(t *testing.T) {
	g := loadRegistryGolden(t)
	svc := rgService()
	for i, row := range rgFlowRows(t, g, "register") {
		where := fmt.Sprintf("flows.register 第 %d 行（%s）", i, rgOverrides(row.Overrides))
		in := RegisterInput{
			TicketSecret: rgTicketSecret, Hostname: "h1", OS: "linux",
			Capabilities: []any{"shell", "python"}, MaxConcurrentTasks: int64(2),
			Version: "runner-protocol/1.0", IsolationLevel: "strong",
		}
		expressible := true
		for key, typed := range row.Overrides {
			if rgSignatureKind(typed.Kind) {
				expressible = false
				continue
			}
			v := rgValue(t, typed)
			switch key {
			case "ticket_secret":
				in.TicketSecret = v
			case "hostname":
				in.Hostname = v
			case "os":
				in.OS = v
			case "capabilities":
				in.Capabilities = v
			case "max_concurrent_tasks":
				in.MaxConcurrentTasks = v
			case "version":
				in.Version = v
			case "isolation_level":
				in.IsolationLevel = v
			case "task_types":
				in.TaskTypes = v
			default:
				t.Fatalf("%s：Go 这边没对应的入参 %q", where, key)
			}
		}
		if !expressible {
			rgFlowSignatureGuaranteed(t, where, row)
			continue
		}
		tx := &rgStopTx{}
		_, err := svc.RegisterWorker(context.Background(), tx, in)
		rgCheckFlow(t, where, tx, row, err)
	}
}

// 注册锁的键：票据行读回来之后、取 advisory 锁时传进去的实参——同一 (租户, 主机名) 的注册靠它串行化。
func TestGoldenRegistryLockKey(t *testing.T) {
	g := loadRegistryGolden(t)
	var want struct {
		Lock rgCallGolden `json:"lock"`
		Next rgCallGolden `json:"next"`
	}
	raw, ok := g.Flows["lock_key"]
	if !ok {
		t.Fatal("金样里没有 flows.lock_key")
	}
	rgUnmarshal(t, raw, &want)
	tx := &rgStopTx{ticket: &rgFakeRow{vals: []any{
		rgUUID(t, rgTicketID), rgUUID(t, rgTID),
		pgtype.Timestamptz{Time: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC), Valid: true}, // 未过期
		pgtype.Timestamptz{}, // 未吊销
		0, 3,                 // used_count, max_uses
		(*control.UUID)(nil), // worker_group_id：空指针 = 票据没指定组（SQL 的 NULL）
	}}}
	svc := rgService()
	_, err := svc.RegisterWorker(context.Background(), tx, RegisterInput{
		TicketSecret: rgTicketSecret, Hostname: "build-01", OS: "linux", Capabilities: []any{"shell"},
		MaxConcurrentTasks: int64(1), Version: "v", IsolationLevel: "strong",
	})
	if !errors.Is(err, rgStop) || len(tx.calls) != 2 {
		t.Fatalf("注册应在第二条 SQL 处停下（锁票据、取 advisory 锁），实际 %d 条 SQL，err=%v", len(tx.calls), err)
	}
	for n, pair := range []struct {
		stmt *control.Stmt
		want rgCallGolden
	}{{lockTicket, want.Lock}, {lockRegistration, want.Next}} {
		where := fmt.Sprintf("flows.lock_key 第 %d 条语句", n+1)
		if tx.calls[n].sql != pair.stmt.SQL {
			t.Errorf("%s：Go 发的是 %q，应为 %q", where, tx.calls[n].sql, pair.stmt.Src)
			continue
		}
		rgSameParams(t, where, rgNamed(t, where, pair.stmt.Names, tx.calls[n].args), pair.want.Params)
	}
}

func TestGoldenRegistryUpsertFlow(t *testing.T) {
	g := loadRegistryGolden(t)
	svc := rgService()
	for i, row := range rgFlowRows(t, g, "upsert") {
		where := fmt.Sprintf("flows.upsert 第 %d 行（%s）", i, rgOverrides(row.Overrides))
		// 金样的基准入参（actor 只进审计，在第一条 SQL 之后）；每行从基准重新起
		args := map[string]any{
			"tenant_id": rgTID, "provider": "atomgit",
			"full_name": "openharmonypcdeveloper/ohpcd-webhook-runner-test",
		}
		expressible := true
		for key, typed := range row.Overrides {
			if rgSignatureKind(typed.Kind) {
				expressible = false
				continue
			}
			if _, ok := args[key]; !ok {
				t.Fatalf("%s：Go 这边没对应的入参 %q", where, key)
			}
			args[key] = rgValue(t, typed)
		}
		if !expressible {
			rgFlowSignatureGuaranteed(t, where, row)
			continue
		}
		tx := &rgStopTx{}
		_, err := svc.UpsertRepository(context.Background(), tx, args["tenant_id"], args["provider"], args["full_name"], "ingress")
		rgCheckFlow(t, where, tx, row, err)
	}
}

func TestGoldenRegistryEnsureTenantFlow(t *testing.T) {
	g := loadRegistryGolden(t)
	svc := rgService()
	for i, row := range rgFlowRows(t, g, "ensure_tenant") {
		where := fmt.Sprintf("flows.ensure_tenant 第 %d 行（%s %s）", i, row.Name.Kind, rgBrief(row.Name.Value))
		if row.Name.Kind != "str" { // 签名是 string
			rgFlowSignatureGuaranteed(t, where, row)
			continue
		}
		tx := &rgStopTx{}
		_, err := svc.EnsureTenant(context.Background(), tx, rgValue(t, row.Name).(string))
		rgCheckFlow(t, where, tx, row, err)
	}
}

func TestGoldenRegistryGetWorkerFlow(t *testing.T) {
	g := loadRegistryGolden(t)
	svc := rgService()
	for i, row := range rgFlowRows(t, g, "get_worker") {
		where := fmt.Sprintf("flows.get_worker 第 %d 行（%s %s）", i, row.WorkerID.Kind, rgBrief(row.WorkerID.Value))
		if rgSignatureKind(row.WorkerID.Kind) {
			rgFlowSignatureGuaranteed(t, where, row)
			continue
		}
		tx := &rgStopTx{}
		_, err := svc.GetWorker(context.Background(), tx, rgValue(t, row.WorkerID))
		rgCheckFlow(t, where, tx, row, err)
	}
}

func TestGoldenRegistryListWorkersFlow(t *testing.T) {
	g := loadRegistryGolden(t)
	svc := rgService()
	for i, row := range rgFlowRows(t, g, "list_workers") {
		where := fmt.Sprintf("flows.list_workers 第 %d 行（%s）", i, rgBrief(row.Args))
		var args map[string]rgTyped
		rgUnmarshal(t, row.Args, &args)
		var tenantID any
		aliveWithin := lease.WorkerDeadAfter
		expressible := true
		for key, typed := range args {
			switch key {
			case "tenant_id":
				if rgSignatureKind(typed.Kind) {
					expressible = false
					continue
				}
				tenantID = rgValue(t, typed)
			case "alive_within":
				if typed.Kind != "timedelta" { // 签名是 time.Duration
					expressible = false
					continue
				}
				aliveWithin = rgValue(t, typed).(time.Duration)
			default:
				t.Fatalf("%s：Go 这边没对应的入参 %q", where, key)
			}
		}
		if !expressible {
			rgFlowSignatureGuaranteed(t, where, row)
			continue
		}
		tx := &rgStopTx{}
		_, err := svc.ListWorkers(context.Background(), tx, tenantID, aliveWithin)
		rgCheckFlow(t, where, tx, row, err)
	}
}

func TestGoldenRegistryListRepositoriesFlow(t *testing.T) {
	g := loadRegistryGolden(t)
	svc := rgService()
	for i, row := range rgFlowRows(t, g, "list_repositories") {
		where := fmt.Sprintf("flows.list_repositories 第 %d 行（%s）", i, rgBrief(row.Args))
		var args map[string]any
		rgUnmarshal(t, row.Args, &args)
		// 不设 Limit / Offset（nil = 没给）——金样第一行就是全缺省的调用（limit 夹到 50）
		in := ListRepositoriesInput{}
		for key, v := range args {
			switch key {
			case "tenant_id":
				in.TenantID = v
			case "provider":
				in.Provider = v
			case "q":
				in.Q = v.(string)
			case "viewer":
				viewer := v.(string)
				in.Viewer = &viewer
			case "limit":
				in.Limit = intPtr(int(v.(float64)))
			case "offset":
				in.Offset = intPtr(int(v.(float64)))
			default:
				t.Fatalf("%s：Go 这边没对应的入参 %q", where, key)
			}
		}
		tx := &rgCaptureTx{}
		items, total, err := svc.ListRepositories(context.Background(), tx, in)
		if row.Error != nil {
			if len(tx.calls) > 0 {
				t.Fatalf("%s：Python 在第一条 SQL 之前就拒了，Go 却先发了 SQL：%s", where, tx.calls[0].sql)
			}
			rgCheckError(t, where, err, row.Error)
			continue
		}
		if err != nil {
			t.Fatalf("%s：Python 走到了 SQL，Go 报错：%v", where, err)
		}
		if total != row.Total || len(items) != len(row.Items) {
			t.Errorf("%s：返回 (%d 项, 总数 %d)，Python 是 (%d 项, 总数 %d)",
				where, len(items), total, len(row.Items), row.Total)
		}
		if len(tx.calls) != 2 || len(row.Calls) != 2 {
			t.Fatalf("%s：应发两条语句（计数、取行），Go 发了 %d 条，金样记了 %d 条", where, len(tx.calls), len(row.Calls))
		}
		for n, call := range row.Calls {
			at := fmt.Sprintf("%s 第 %d 条语句", where, n+1)
			// 金样记的是 :name 原文：展开成 $n 形式与 Go 发出的比。可见范围那一片（ADR-008）例外：金样里记的是 visibleRepository，模块实际发的是 MemberVisible("")（申请人本人，或者成员表里有这个人），比之前把金样的
			// 那一片换成模块里的那一条，其余逐字比；两条子句各自的原文由 golden_test 钉着
			source := strings.ReplaceAll(call.SQL, visibleRepository, MemberVisible(""))
			stmt, err := control.Compile(source)
			if err != nil {
				t.Fatalf("%s：金样里的 SQL 编不出来：%v", at, err)
			}
			if tx.calls[n].sql != stmt.SQL {
				t.Errorf("%s：Go 发的与 Python 不一致\n  Go     ：%q\n  Python ：%q", at, tx.calls[n].sql, call.SQL)
				continue
			}
			want := maps.Clone(call.Params)
			// Python 两条语句收到的是同一个字典：计数语句多出来的 limit / offset 被忽略，Go 这边不传
			for _, extra := range []string{"limit", "offset"} {
				if !slices.Contains(stmt.Names, extra) {
					delete(want, extra)
				}
			}
			rgSameParams(t, at, rgNamed(t, at, stmt.Names, tx.calls[n].args), want)
		}
	}
}

// ─────────────────────────────────────────────────────────────
// 工位组：租户的默认组、新登记的工位进哪个组、租户在不在、按名字找登记过的仓库
// ─────────────────────────────────────────────────────────────

// ensure_default_group(tenant_id)：第一条 SQL 是保存点里的 INSERT（组名 Default）；金样里不校验入参。
func TestGoldenRegistryEnsureDefaultGroupFlow(t *testing.T) {
	g := loadRegistryGolden(t)
	for i, row := range rgFlowRows(t, g, "ensure_default_group") {
		where := fmt.Sprintf("flows.ensure_default_group 第 %d 行（tenant_id %s %s）",
			i, row.TenantID.Kind, rgBrief(row.TenantID.Value))
		if row.TenantID.Kind != "str" { // 签名是 string
			rgFlowSignatureGuaranteed(t, where, row)
			continue
		}
		tx := &rgNestedTx{rgStopTx: &rgStopTx{}}
		_, err := EnsureDefaultGroup(context.Background(), tx, rgValue(t, row.TenantID).(string))
		rgCheckFlow(t, where, tx.rgStopTx, row, err)
		if tx.nested != row.Nested {
			t.Errorf("%s：Go 进了 %d 层保存点，Python 是 %d", where, tx.nested, row.Nested)
		}
	}
}

// groupForNewWorker：票据指定了组 → 第一条 SQL 按编号取组；没指定 → 建 / 取默认组
// （第一条 SQL 是保存点里的 INSERT）。Go 这边的入参是库读出来的组编号（uuid.UUID），所以金样里 wanted 是 str
// 时才调得出来。
func TestGoldenRegistryGroupForNewWorkerFlow(t *testing.T) {
	g := loadRegistryGolden(t)
	for i, row := range rgFlowRows(t, g, "group_for_new_worker") {
		where := fmt.Sprintf("flows.group_for_new_worker 第 %d 行（%s，票据的组 %s %s）",
			i, row.Case, row.Wanted.Kind, rgBrief(row.Wanted.Value))
		var wanted *control.UUID
		switch row.Wanted.Kind {
		case "none":
		case "str":
			id := rgUUID(t, rgValue(t, row.Wanted).(string))
			wanted = &id
		default:
			rgFlowSignatureGuaranteed(t, where, row)
			continue
		}
		tx := &rgNestedTx{rgStopTx: &rgStopTx{}}
		_, err := groupForNewWorker(context.Background(), tx, rgValue(t, row.TenantID).(string), wanted)
		rgCheckFlow(t, where, tx.rgStopTx, row, err)
		if tx.nested != row.Nested {
			t.Errorf("%s：Go 进了 %d 层保存点，Python 是 %d", where, tx.nested, row.Nested)
		}
	}
}

// tenant_exists(tenant_id)：金样里不校验入参、原样绑进 SQL。Go 的签名是 string，但进 SQL 之前先把不是 UUID 的
// 拒掉（已知差别，见 README）：两边都是 500，只是 Go 不发 SQL。
func TestGoldenRegistryTenantExistsFlow(t *testing.T) {
	g := loadRegistryGolden(t)
	for i, row := range rgFlowRows(t, g, "tenant_exists") {
		where := fmt.Sprintf("flows.tenant_exists 第 %d 行（tenant_id %s %s）",
			i, row.TenantID.Kind, rgBrief(row.TenantID.Value))
		if row.TenantID.Kind != "str" { // 签名是 string
			rgFlowSignatureGuaranteed(t, where, row)
			continue
		}
		tenantID := rgValue(t, row.TenantID).(string)
		tx := &rgStopTx{}
		_, err := TenantExists(context.Background(), tx, tenantID)
		if _, parseErr := control.ParseUUID(tenantID); parseErr != nil {
			if len(tx.calls) != 0 || err == nil {
				t.Fatalf("%s：不是 UUID 的 tenant_id，Go 应当不发 SQL 并报错（实际 %d 条 SQL，err=%v）",
					where, len(tx.calls), err)
			}
			continue
		}
		rgCheckFlow(t, where, tx, row, err)
	}
}

// repositories_named(provider=, full_name=)：校验同 upsert_repository，第一条 SQL 按（托管平台, 仓库名）取行。
func TestGoldenRegistryRepositoriesNamedFlow(t *testing.T) {
	g := loadRegistryGolden(t)
	for i, row := range rgFlowRows(t, g, "repositories_named") {
		where := fmt.Sprintf("flows.repositories_named 第 %d 行（%s）", i, rgOverrides(row.Overrides))
		args := map[string]any{"provider": "atomgit", "full_name": "openharmonypcdeveloper/ohpcd-webhook-runner-test"}
		expressible := true
		for key, typed := range row.Overrides {
			if rgSignatureKind(typed.Kind) {
				expressible = false
				continue
			}
			if _, ok := args[key]; !ok {
				t.Fatalf("%s：Go 这边没对应的入参 %q", where, key)
			}
			args[key] = rgValue(t, typed)
		}
		if !expressible {
			rgFlowSignatureGuaranteed(t, where, row)
			continue
		}
		tx := &rgStopTx{}
		_, err := RepositoriesNamed(context.Background(), tx, args["provider"], args["full_name"])
		rgCheckFlow(t, where, tx, row, err)
	}
}

// ─────────────────────────────────────────────────────────────
// 返回形状
// ─────────────────────────────────────────────────────────────

// rgJSONKeys：结构体字段的 JSON 键，按声明序。
func rgJSONKeys(t *testing.T, typ reflect.Type) []string {
	t.Helper()
	var keys []string
	for i := 0; i < typ.NumField(); i++ {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if name == "" {
			t.Fatalf("%s.%s 没有 json 标签", typ, typ.Field(i).Name)
		}
		keys = append(keys, name)
	}
	return keys
}

// rgCheckShape：读一行 → 结构体 → 紧凑 JSON，与金样里的 JSON 原文
// 逐字节比；键序也必须一致。
func rgCheckShape(t *testing.T, where, wantJSON string, wantKeys []string, typ reflect.Type, value any) {
	t.Helper()
	keys := rgJSONKeys(t, typ)
	if !slices.Equal(keys, wantKeys) {
		t.Errorf("%s：键序不一致\n  Go     ：%v\n  Python ：%v", where, keys, wantKeys)
	}
	got, err := py.Dumps(value)
	if err != nil {
		t.Fatalf("%s：Go 的返回值写不成 JSON：%v", where, err)
	}
	if got != wantJSON {
		offset, _ := firstDiff(got, wantJSON)
		t.Errorf("%s：JSON 与 Python 不一致（第 %d 个字节起）\n  Go     ：%s\n  Python ：%s", where, offset, got, wantJSON)
	}
}

// rgWorkerRow：workers 表一行的假值。caps / types 是 jsonb 列的文本（PG 的 jsonb 输出：逗号后面带空格）。
type rgWorkerRow struct {
	hostname, osName, version, isolation string
	caps, types                          string
	maxTasks, running                    int
	available, online                    bool
	heartbeat, registered                time.Time
	groupName                            string // 所在的工位组：组编号都是 rgGID，组名按行给
}

func (r rgWorkerRow) values(t *testing.T) []any {
	t.Helper()
	return []any{
		rgUUID(t, rgWID), rgUUID(t, rgTID), r.hostname, r.osName, rgStrp(r.caps), rgStrp(r.types),
		r.maxTasks, r.running, r.available, r.version, r.isolation,
		pgtype.Timestamptz{Time: r.heartbeat, Valid: true},
		pgtype.Timestamptz{Time: r.registered, Valid: true},
		rgUUID(t, rgGID), rgStrp(r.groupName),
		r.online,
	}
}

func TestGoldenRegistryWorkerShape(t *testing.T) {
	g := loadRegistryGolden(t)
	utc := func(mo time.Month, d, h, mi, s, us int) time.Time {
		return time.Date(2026, mo, d, h, mi, s, us*1000, time.UTC)
	}
	// 金样的五个假行（录制时的 REGISTRY_WORKER_ROWS），值照抄
	rows := map[string]rgWorkerRow{
		"usual": {
			hostname: "build-01", osName: "harmonyos", caps: `["shell", "hdc"]`, types: `["ci.job"]`,
			maxTasks: 3, running: 1, available: true, version: "runner-protocol/1.0", isolation: "degraded",
			heartbeat: utc(12, 4, 1, 2, 3, 500000), registered: utc(12, 4, 1, 2, 3, 0), online: true,
			groupName: "Default",
		},
		"renamed_group": {
			hostname: "build-02", osName: "harmonyos", caps: `["shell", "hdc"]`, types: `["ci.job"]`,
			maxTasks: 3, running: 1, available: true, version: "runner-protocol/1.0", isolation: "degraded",
			heartbeat: utc(12, 4, 1, 2, 3, 500000), registered: utc(12, 4, 1, 2, 3, 0), online: true,
			groupName: "工位组-一",
		},
		"offline_unavailable": {
			hostname: "h", osName: "linux", caps: `["shell", "hdc"]`, types: `[]`,
			maxTasks: 3, running: 0, available: false, version: "v", isolation: "workspace",
			heartbeat: utc(12, 3, 23, 59, 59, 999999), registered: utc(12, 4, 1, 2, 3, 0), online: false,
			groupName: "Default",
		},
		"unicode": {
			hostname: "工位-一", osName: "harmonyos", caps: `["中文能力", "😀"]`, types: `["ci.作业"]`,
			maxTasks: 3, running: 1, available: true, version: "runner-protocol/1.0", isolation: "degraded",
			heartbeat: utc(12, 4, 1, 2, 3, 500000), registered: utc(12, 4, 1, 2, 3, 0), online: true,
			groupName: "Default",
		},
		"json_values": {
			hostname: "build-01", osName: "harmonyos",
			caps: `["a", 1, true, null, {"k": "v"}, [2.5]]`, types: `{"a": [1, 2]}`,
			maxTasks: 3, running: 1, available: true, version: "runner-protocol/1.0", isolation: "degraded",
			heartbeat: utc(12, 4, 1, 2, 3, 500000), registered: utc(12, 4, 1, 2, 3, 0), online: true,
			groupName: "Default",
		},
	}
	seen := map[string]bool{}
	for _, want := range g.WorkerShape {
		row, ok := rows[want.Case]
		if !ok {
			t.Fatalf("金样里的 %s 在测试里没有对应的假行", want.Case)
		}
		seen[want.Case] = true
		where := "worker_shape." + want.Case
		worker, err := scanWorker(rgFakeRow{vals: row.values(t)})
		if err != nil {
			t.Fatalf("%s：scanWorker 报错：%v", where, err)
		}
		rgCheckShape(t, where, want.JSON, want.Keys, reflect.TypeOf(Worker{}), worker)
	}
	if len(seen) != len(rows) {
		t.Errorf("测试里的假行 %d 条，金样只有 %d 条", len(rows), len(seen))
	}
}

func TestGoldenRegistryRepoShape(t *testing.T) {
	g := loadRegistryGolden(t)
	utc := func(y int, mo time.Month, d, h, mi, s, us int) time.Time {
		return time.Date(y, mo, d, h, mi, s, us*1000, time.UTC)
	}
	rows := map[string][5]any{
		"usual":        {rgTicketID, rgTID, "atomgit", "openharmonypcdeveloper/ohpcd-webhook-runner-test", utc(2026, 12, 4, 1, 2, 3, 250000)},
		"whole_second": {rgTicketID, rgTID, "github", "openharmonypcdeveloper/ohpcd-webhook-runner-test", utc(2026, 1, 1, 0, 0, 0, 0)},
	}
	seen := map[string]bool{}
	for _, want := range g.RepoShape {
		row, ok := rows[want.Case]
		if !ok {
			t.Fatalf("金样里的 %s 在测试里没有对应的假行", want.Case)
		}
		seen[want.Case] = true
		where := "repo_shape." + want.Case
		repo, err := scanRepository(rgFakeRow{vals: []any{
			rgUUID(t, row[0].(string)), rgUUID(t, row[1].(string)), row[2], row[3],
			pgtype.Timestamptz{Time: row[4].(time.Time), Valid: true},
		}})
		if err != nil {
			t.Fatalf("%s：scanRepository 报错：%v", where, err)
		}
		rgCheckShape(t, where, want.JSON, want.Keys, reflect.TypeOf(Repository{}), repo)
	}
	if len(seen) != len(rows) {
		t.Errorf("测试里的假行 %d 条，金样只有 %d 条", len(rows), len(seen))
	}
}

// 注册的返回值：字段顺序与金样记的一致；令牌不出现在任何文本形式里（%v / %+v / %#v，
// 值、指针、切片都算）。
func TestGoldenRegistryRegisteredWorker(t *testing.T) {
	g := loadRegistryGolden(t)
	want := g.RegisteredWorker
	if want.ContainsSecret {
		t.Fatal("金样记着 Python 的 repr 带令牌——两边的脱敏约定变了，核对后再改这里")
	}
	var fields []string
	typ := reflect.TypeOf(RegisteredWorker{})
	for i := 0; i < typ.NumField(); i++ {
		fields = append(fields, rgSnake(typ.Field(i).Name))
	}
	if !slices.Equal(fields, want.Fields) {
		t.Errorf("RegisteredWorker 的字段顺序不一致\n  Go     ：%v\n  Python ：%v", fields, want.Fields)
	}
	r := RegisteredWorker{
		WorkerID: rgWID, TenantID: rgTID, WorkerToken: neverInRepr,
		ExpiresAt: time.Date(2026, 12, 5, 1, 2, 3, 0, time.UTC), HeartbeatIntervalSec: 45,
	}
	// 值 / 指针的 %v、%+v、%#v、%s 都走 String()；%q 是 String() 加引号；切片只断言不带令牌
	plain := fmt.Sprintf("%v", r)
	forms := []struct {
		name string
		text string
		want string
	}{
		{"%v 值", fmt.Sprintf("%v", r), plain},
		{"%+v 值", fmt.Sprintf("%+v", r), plain},
		{"%#v 值", fmt.Sprintf("%#v", r), plain},
		{"%v 指针", fmt.Sprintf("%v", &r), plain},
		{"%+v 指针", fmt.Sprintf("%+v", &r), plain},
		{"%#v 指针", fmt.Sprintf("%#v", &r), plain},
		{"%s 值", fmt.Sprintf("%s", r), plain},
		{"%q 值", fmt.Sprintf("%q", r), strconv.Quote(plain)},
		{"%v 值切片", fmt.Sprintf("%v", []RegisteredWorker{r}), "[" + plain + "]"},
		{"%#v 指针切片", fmt.Sprintf("%#v", []*RegisteredWorker{&r}), "[]*registry.RegisteredWorker{" + plain + "}"},
	}
	for _, form := range forms {
		if strings.Contains(form.text, neverInRepr) {
			t.Errorf("%s 带着令牌：%s", form.name, form.text)
		}
		if form.text != form.want {
			t.Errorf("%s 与预期不同：\n  实际：%s\n  预期：%s", form.name, form.text, form.want)
		}
	}
	if !strings.Contains(r.String(), rgWID) || !strings.Contains(r.String(), rgTID) {
		t.Errorf("String() 应带 worker_id / tenant_id：%s", r.String())
	}
	// 接口响应照常带令牌——脱敏的只是文本形式
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("RegisteredWorker 写不成 JSON：%v", err)
	}
	if !strings.Contains(string(raw), neverInRepr) {
		t.Errorf("JSON 里应带 worker_token：%s", raw)
	}
}
