package credential

import (
	"encoding/json"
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

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// 凭证服务（不连库的那一段）的金样（testdata/python_service_golden.json）是固定的回归基线，记的是「输入 → 返回值或
// 抛出的异常」。这里拿同一批输入逐行对——校验的顺序、文案、错误码、
// 状态码，哪一条岔开了都先在金样上叫。
//
// 行里的输入带 Python 类型标签（str / none / int / float / bool / list / tuple / dict / bytes / timedelta）。
// Python 靠 isinstance 拒掉的非字符串入参，Go 这边多半靠签名就传不进来——那几行 Go 调不出对应的调用，
// 但金样必须记着 Python 是拒的（svcTypeGuaranteed），两边的入参约定才算对上。

// neverInRepr：金样里带令牌 / 明文字段中放的夹具串——repr 类用例断言它不出现在任何文本形式里。不是凭证。
const neverInRepr = "sk-NEVER-IN-REPR-0123456789abcdef"

// svcTyped：一个带 Python 类型标签的输入值。
type svcTyped struct {
	Kind  string          `json:"kind"`
	Value json.RawMessage `json:"value"`
}

// svcErr：Python 抛出的异常（金样里记成 _err）。
type svcErr struct {
	Class      string `json:"class"`
	Code       string `json:"code"`
	HTTPStatus int    `json:"http_status"`
	Message    string `json:"message"`
}

// svcRow：一行「输入 → 期望」。ok 时 value 是返回值，否则 error 是抛出的异常。
type svcRow struct {
	Name  string          `json:"name"`
	Input svcTyped        `json:"input"`
	OK    bool            `json:"ok"`
	Value json.RawMessage `json:"value"`
	Err   *svcErr         `json:"error"`
}

type svcGolden struct {
	Meta struct {
		RecordedAt string `json:"recorded_at"`
		Python     string `json:"python"`
		Platform   string `json:"platform"`
		Source     struct {
			Root  string            `json:"root"`
			Git   *string           `json:"git"`
			Dirty *bool             `json:"dirty"`
			Files map[string]string `json:"files"`
		} `json:"source"`
	} `json:"meta"`
	Constants map[string]any `json:"constants"`
	Label     []svcRow       `json:"label"`
	Note      []svcRow       `json:"note"`
	Reason    []svcRow       `json:"reason"`
	Dedupe    []svcRow       `json:"dedupe"`
	UUID      []svcRow       `json:"uuid"`
	TokenUUID []svcRow       `json:"token_uuid"`
	TTL       []svcRow       `json:"ttl"`

	HasControlChars []struct {
		Input svcTyped `json:"input"`
		Value bool     `json:"value"`
	} `json:"has_control_chars"`
	Sha256Hex []struct {
		Input string `json:"input"`
		Value string `json:"value"`
	} `json:"sha256_hex"`
	Isoformat []struct {
		Y     int    `json:"y"`
		Mo    int    `json:"mo"`
		D     int    `json:"d"`
		H     int    `json:"h"`
		Mi    int    `json:"mi"`
		S     int    `json:"s"`
		US    int    `json:"us"`
		Value string `json:"value"`
	} `json:"isoformat"`
	Reprs []struct {
		Name           string `json:"name"`
		Repr           string `json:"repr"`
		ContainsSecret bool   `json:"contains_secret"`
	} `json:"reprs"`
	Errors []struct {
		Name       string `json:"name"`
		Class      string `json:"class"`
		Code       string `json:"code"`
		HTTPStatus int    `json:"http_status"`
		Message    string `json:"message"`
	} `json:"errors"`
}

func loadServiceGolden(t *testing.T) *svcGolden {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "python_service_golden.json"))
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("金样没有随公开仓导出，跳过：testdata/python_service_golden.json")
		}
		t.Fatalf("读金样: %v", err)
	}
	var g svcGolden
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("金样不是合法 JSON: %v", err)
	}
	if _, ok := g.Meta.Source.Files["credential/service.py"]; !ok {
		t.Fatal("金样没记 credential/service.py 的 sha256")
	}
	return &g
}

func svcUnmarshal(t *testing.T, raw json.RawMessage, out any) {
	t.Helper()
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("金样里的值 %s 解不开：%v", svcBrief(raw), err)
	}
}

// svcValue：带类型标签的输入 → Go 值。str→string、none→nil、int→int64、float→float64、bool→bool、
// list / tuple→[]any、dict→map、bytes→[]byte、timedelta→time.Duration（按秒数换算，四舍五入到纳秒）。
func svcValue(t *testing.T, in svcTyped) any {
	t.Helper()
	switch in.Kind {
	case "str", "bytes":
		var s string
		svcUnmarshal(t, in.Value, &s)
		if in.Kind == "bytes" {
			return []byte(s)
		}
		return s
	case "none":
		return nil
	case "int":
		var n int64
		svcUnmarshal(t, in.Value, &n)
		return n
	case "float":
		var f float64
		svcUnmarshal(t, in.Value, &f)
		return f
	case "bool":
		var b bool
		svcUnmarshal(t, in.Value, &b)
		return b
	case "list", "tuple":
		var items []svcTyped
		svcUnmarshal(t, in.Value, &items)
		out := make([]any, len(items))
		for i, item := range items {
			out[i] = svcValue(t, item)
		}
		return out
	case "dict":
		var m map[string]svcTyped
		svcUnmarshal(t, in.Value, &m)
		out := make(map[string]any, len(m))
		for k, v := range m {
			out[k] = svcValue(t, v)
		}
		return out
	case "timedelta":
		var seconds float64
		svcUnmarshal(t, in.Value, &seconds)
		return time.Duration(math.Round(seconds * 1e9))
	}
	t.Fatalf("金样里有不认识的输入类型 %q", in.Kind)
	return nil
}

// svcBrief：失败信息里用的输入摘要——原始 JSON 文本加引号（控制字符可见），过长截断。
func svcBrief(raw json.RawMessage) string {
	runes := []rune(string(raw))
	if len(runes) > 48 {
		return strconv.Quote(string(runes[:48])) + "…"
	}
	return strconv.Quote(string(runes))
}

func svcWhere(section string, i int, row svcRow) string {
	return fmt.Sprintf("%s 第 %d 行（name=%q，%s %s）", section, i, row.Name, row.Input.Kind, svcBrief(row.Input.Value))
}

// svcCheckError：Go 的错误必须是领域错误，且状态码 / 错误码 / 文案与 Python 抛出的一致。
func svcCheckError(t *testing.T, where string, err error, want *svcErr) {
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

// svcSameJSON：返回值按 JSON 比（金样里的字符串是 json.dumps 的写法，解开后和 Go 的 marshal 结果逐项相等）。
func svcSameJSON(t *testing.T, where string, got any, want json.RawMessage) {
	t.Helper()
	gotJSON, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("%s：Go 的返回值写不成 JSON：%v", where, err)
	}
	var a, b any
	if err := json.Unmarshal(gotJSON, &a); err != nil {
		t.Fatalf("%s：Go 的返回值不是合法 JSON：%v", where, err)
	}
	svcUnmarshal(t, want, &b)
	if !reflect.DeepEqual(a, b) {
		t.Errorf("%s：返回值与 Python 不一致\n  Go     ：%s\n  Python ：%s", where, gotJSON, want)
	}
}

// svcCompare：一行跑完 Go 这边，和金样对——ok 比返回值，否则比错误。
func svcCompare(t *testing.T, where string, err error, row svcRow, got any) {
	t.Helper()
	if !row.OK {
		svcCheckError(t, where, err, row.Err)
		return
	}
	if err != nil {
		t.Fatalf("%s：Python 接受，Go 报错：%v", where, err)
	}
	svcSameJSON(t, where, got, row.Value)
}

// svcTypeGuaranteed：Python 靠 isinstance 拒掉、Go 靠签名拒掉的那一行。Go 这边调不出对应的调用，
// 所以不跑；但金样必须记着 Python 是拒的（422 validation_error），否则两边的入参约定就岔开了。
func svcTypeGuaranteed(t *testing.T, where string, row svcRow) {
	t.Helper()
	if row.OK || row.Err == nil || row.Err.Code != "validation_error" || row.Err.HTTPStatus != 422 {
		t.Fatalf("%s：Python 靠类型拒掉的入参，金样却不是「422 validation_error」——核对后更新这条约定", where)
	}
}

// svcSameKeys：两边的键集合必须一样——Python 加了常量 / 异常而 Go 没有（或反过来），在这里叫。
func svcSameKeys(t *testing.T, what string, goSide map[string]any, pythonSide map[string]any) {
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

func TestGoldenServiceConstants(t *testing.T) {
	g := loadServiceGolden(t)
	goSide := map[string]any{
		"WORKER_TOKEN_TTL":          float64(WorkerTokenTTL) / 1e9,
		"WORKER_TOKEN_RENEW_BEFORE": float64(WorkerTokenRenewBefore) / 1e9,
		"WORKER_TOKEN_RENEW_GRACE":  float64(WorkerTokenRenewGrace) / 1e9,
		"DEFAULT_TICKET_TTL":        float64(DefaultTicketTTL) / 1e9,
		"MAX_LABEL_CHARS":           float64(MaxLabelChars),
		"MAX_SECRET_CHARS":          float64(MaxSecretChars),
		"MAX_NOTE_CHARS":            float64(MaxNoteChars),
		"SUPERSEDED":                Superseded,
		"CODE_INVALID":              CodeInvalid,
		"CODE_EXPIRED":              CodeExpired,
		"WORKER_TYP":                WorkerTyp,
		"SCOPED_TYP":                ScopedTyp,
	}
	svcSameKeys(t, "constants", goSide, g.Constants)
	for name, want := range g.Constants {
		if got := goSide[name]; got != want {
			t.Errorf("常量 %s：Go 是 %v，Python 是 %v", name, got, want)
		}
	}
}

func TestGoldenServiceHasControlChars(t *testing.T) {
	g := loadServiceGolden(t)
	compared := 0
	for i, row := range g.HasControlChars {
		if row.Input.Kind != "str" {
			t.Fatalf("has_control_chars 第 %d 行不是字符串输入（%s）", i, row.Input.Kind)
		}
		s, _ := svcValue(t, row.Input).(string)
		if got := hasControlChars(s); got != row.Value {
			t.Errorf("has_control_chars 第 %d 行（%s）：Go 是 %v，Python 是 %v", i, svcBrief(row.Input.Value), got, row.Value)
		}
		compared++
	}
	if compared < 30 {
		t.Fatalf("has_control_chars 只对了 %d 行，少于下限 30", compared)
	}
}

func TestGoldenServiceSha256Hex(t *testing.T) {
	g := loadServiceGolden(t)
	compared := 0
	for i, row := range g.Sha256Hex {
		if got := sha256Hex(row.Input); got != row.Value {
			t.Errorf("sha256_hex 第 %d 行（%s）：Go 是 %s，Python 是 %s", i, strconv.Quote(row.Input), got, row.Value)
		}
		compared++
	}
	if compared < 4 {
		t.Fatalf("sha256_hex 只对了 %d 行，少于下限 4", compared)
	}
}

func TestGoldenServiceIsoformat(t *testing.T) {
	g := loadServiceGolden(t)
	compared := 0
	for i, row := range g.Isoformat {
		at := time.Date(row.Y, time.Month(row.Mo), row.D, row.H, row.Mi, row.S, row.US*1000, time.UTC)
		if got := isoformat(at); got != row.Value {
			t.Errorf("isoformat 第 %d 行：Go 是 %s，Python 是 %s", i, got, row.Value)
		}
		// Go 这边的时间可能带着别的时区：写出来必须还是 UTC 的那一种
		if got := isoformat(at.In(time.FixedZone("东八区", 8*3600))); got != row.Value {
			t.Errorf("isoformat 第 %d 行：换一个时区后 Go 写成 %s，应为 %s", i, got, row.Value)
		}
		compared++
	}
	if compared < 5 {
		t.Fatalf("isoformat 只对了 %d 行，少于下限 5", compared)
	}
}

// repr：带令牌 / 明文的字段不出现在文本形式里（Go 这边是 String / GoString）。
// 文本不逐字对（写法本来就不同），对的是那一条约定：任何文本形式里都不出现令牌。
func TestGoldenServiceReprs(t *testing.T) {
	g := loadServiceGolden(t)
	expires := time.Date(2026, 12, 5, 1, 2, 3, 0, time.UTC)
	a := "11111111-1111-4111-8111-111111111111"
	b := "22222222-2222-4222-8222-222222222222"
	c := "33333333-3333-4333-8333-333333333333"
	ticket := JoinTicket{TicketID: a, TenantID: b, Secret: neverInRepr, MaxUses: 1, ExpiresAt: expires}
	issued := IssuedToken{Token: neverInRepr, JTI: "abc123", ExpiresAt: expires}
	grant := ScopedGrant{Label: "npm_token", GrantID: c, Token: neverInRepr, ExpiresAt: expires}
	identity := WorkerIdentity{WorkerID: a, TenantID: b, JTI: "abc123", ExpiresAt: expires}
	scoped := ScopedIdentity{TaskID: a, WorkerID: b, GrantID: c, Label: "npm_token", JTI: "abc123"}
	cases := []struct {
		name string
		// 值本身、指针、同类型的切片——三种形态都要走脱敏后的文本
		forms []any
	}{
		{"JoinTicket", []any{ticket, &ticket, []JoinTicket{ticket}}},
		{"IssuedToken", []any{issued, &issued, []IssuedToken{issued}}},
		{"WorkerIdentity", []any{identity, &identity}},
		{"ScopedIdentity", []any{scoped, &scoped}},
		{"ScopedGrant", []any{grant, &grant, []ScopedGrant{grant}}},
	}

	recorded := map[string]bool{}
	for _, row := range g.Reprs {
		recorded[row.Name] = row.ContainsSecret
	}
	names := make([]string, 0, len(cases))
	for _, c := range cases {
		names = append(names, c.name)
		secretFree, ok := recorded[c.name]
		if !ok {
			t.Fatalf("金样里没有 %s 的 repr", c.name)
		}
		if secretFree {
			t.Errorf("%s：Python 的 repr 里竟然带着夹具串——金样里的自断言失效了", c.name)
		}
		for _, form := range c.forms {
			for _, verb := range []string{"%v", "%+v", "%#v"} {
				if text := fmt.Sprintf(verb, form); strings.Contains(text, neverInRepr) {
					t.Errorf("%s：fmt %q（%T）的文本里带着令牌 / 明文：%s", c.name, verb, form, text)
				}
			}
		}
	}
	slices.Sort(names)
	var want []string
	for _, row := range g.Reprs {
		want = append(want, row.Name)
	}
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Fatalf("repr 的类型清单两边对不上\n  Python：%v\n  Go    ：%v", want, names)
	}
}

// 金样里记的每一种异常：Go 的构造给出同样的状态码与错误码。
func TestGoldenServiceErrors(t *testing.T) {
	g := loadServiceGolden(t)
	goSide := map[string]func() error{
		"invalid":          func() error { return invalid("m") },
		"expired":          func() error { return expired("m") },
		"revoked":          func() error { return revoked("m") },
		"not_configured":   func() error { _, err := (&Service{}).jwtSecret(); return err },
		"task_not_claimed": func() error { return taskNotClaimed("m") },
		"lineage_expired":  func() error { return lineageExpired("m") },
		"validation":       func() error { return domain.Validation("m") },
		"not_found":        func() error { return domain.NotFound("m") },
	}
	for _, row := range g.Errors {
		if row.Name == "credential_error" {
			// 基类不直接抛，Go 这边只留错误码；子类 task_not_claimed 的码不能落回基类的码
			if CodeCredentialError != row.Code {
				t.Errorf("基类错误码：Go 是 %q，Python 是 %q", CodeCredentialError, row.Code)
			}
			if taskNotClaimed("m").Code == CodeCredentialError {
				t.Error("task_not_claimed 的错误码落回了基类的码")
			}
			continue
		}
		build, ok := goSide[row.Name]
		if !ok {
			t.Fatalf("金样里的异常 %s（%s）在 Go 这边没有对应的构造", row.Name, row.Class)
		}
		delete(goSide, row.Name)
		got, ok := domain.AsError(build())
		if !ok {
			t.Fatalf("%s：Go 的构造给出的不是领域错误", row.Name)
		}
		if got.Status != row.HTTPStatus || got.Code != row.Code {
			t.Errorf("%s：Go 是 %d %s，Python 是 %d %s", row.Name, got.Status, got.Code, row.HTTPStatus, row.Code)
		}
		// not_configured 的文案是固定的两句（见 TestNotConfiguredFailsBeforeAnySQL），金样这里是泛化的 "m"
		if row.Name != "not_configured" && got.Message != row.Message {
			t.Errorf("%s：Go 的文案是 %q，Python 是 %q", row.Name, got.Message, row.Message)
		}
	}
	for name := range goSide {
		t.Errorf("Go 这边有的异常构造 %s，金样里没录", name)
	}
}

// 下面几组逐行对入参校验。比较过的行数都有下限：金样的形状变了（整组被跳过）时测试不能空转着通过。

func TestGoldenServiceLabel(t *testing.T) {
	g := loadServiceGolden(t)
	compared := 0
	for i, row := range g.Label {
		where := svcWhere("label", i, row)
		v := svcValue(t, row.Input)
		var got string
		var err error
		if s, ok := v.(string); ok {
			got, err = LabelArg(s, row.Name)
		} else {
			// Python 的 _label 一个函数管两种入参；Go 拆成定长字符串的 LabelArg 和还没定型的 labelValue
			got, err = labelValue(v, row.Name)
		}
		svcCompare(t, where, err, row, got)
		compared++
	}
	if compared < 74 {
		t.Fatalf("label 只对了 %d 行，少于下限 74", compared)
	}
}

func TestGoldenServiceNote(t *testing.T) {
	g := loadServiceGolden(t)
	compared := 0
	for i, row := range g.Note {
		where := svcWhere("note", i, row)
		var got any
		var err error
		switch v := svcValue(t, row.Input).(type) {
		case string:
			note, e := noteOf(&v, "description")
			err = e
			if e == nil && !note.Valid {
				t.Fatalf("%s：给了字符串，Go 却给出 null", where)
			}
			got = note.String
		case nil:
			note, e := noteOf(nil, "description")
			err = e
			if e == nil && note.Valid {
				t.Fatalf("%s：给了 null，Go 却给出 %q", where, note.String)
			}
			got = nil
		default:
			svcTypeGuaranteed(t, where, row)
			continue
		}
		svcCompare(t, where, err, row, got)
		compared++
	}
	if compared < 32 {
		t.Fatalf("note 只对了 %d 行，少于下限 32", compared)
	}
}

func TestGoldenServiceReason(t *testing.T) {
	g := loadServiceGolden(t)
	compared := 0
	for i, row := range g.Reason {
		where := svcWhere("reason", i, row)
		s, ok := svcValue(t, row.Input).(string)
		if !ok {
			svcTypeGuaranteed(t, where, row)
			continue
		}
		got, err := reasonArg(s)
		svcCompare(t, where, err, row, got)
		compared++
	}
	if compared < 31 {
		t.Fatalf("reason 只对了 %d 行，少于下限 31", compared)
	}
}

func TestGoldenServiceDedupe(t *testing.T) {
	g := loadServiceGolden(t)
	compared := 0
	for i, row := range g.Dedupe {
		where := svcWhere("dedupe", i, row)
		if row.Input.Kind != "list" && row.Input.Kind != "tuple" {
			svcTypeGuaranteed(t, where, row)
			continue
		}
		items, _ := svcValue(t, row.Input).([]any)
		got, err := dedupeLabels(items, "credentials_scope")
		svcCompare(t, where, err, row, got)
		compared++
	}
	if compared < 10 {
		t.Fatalf("dedupe 只对了 %d 行，少于下限 10", compared)
	}
}

func TestGoldenServiceUUID(t *testing.T) {
	g := loadServiceGolden(t)
	compared := 0
	for i, row := range g.UUID {
		where := svcWhere("uuid", i, row)
		s, ok := svcValue(t, row.Input).(string)
		if !ok {
			svcTypeGuaranteed(t, where, row)
			continue
		}
		u, err := uuidArg(s, "tenant_id")
		if err == nil && !u.Valid {
			t.Fatalf("%s：Go 接受了，却给出无效的 UUID", where)
		}
		svcCompare(t, where, err, row, u.String())
		compared++
	}
	if compared < 9 {
		t.Fatalf("uuid 只对了 %d 行，少于下限 9", compared)
	}
}

// 令牌载荷里的 UUID：什么类型都可能（JSON 解出来的），十三行全跑。
func TestGoldenServiceTokenUUID(t *testing.T) {
	g := loadServiceGolden(t)
	compared := 0
	for i, row := range g.TokenUUID {
		where := svcWhere("token_uuid", i, row)
		u, fault := tokenUUID(svcValue(t, row.Input), "wid")
		var err error
		if fault != nil {
			err = fault
		} else if !u.Valid {
			t.Fatalf("%s：Go 接受了，却给出无效的 UUID", where)
		}
		svcCompare(t, where, err, row, u.String())
		compared++
	}
	if compared < 13 {
		t.Fatalf("token_uuid 只对了 %d 行，少于下限 13", compared)
	}
}

func TestGoldenServiceTTL(t *testing.T) {
	g := loadServiceGolden(t)
	compared := 0
	for i, row := range g.TTL {
		where := svcWhere("ttl", i, row)
		if row.Input.Kind != "timedelta" {
			svcTypeGuaranteed(t, where, row)
			continue
		}
		in, _ := svcValue(t, row.Input).(time.Duration)
		got, err := TTLArg(in, "ttl")
		if !row.OK || err != nil {
			svcCompare(t, where, err, row, got)
		} else {
			var seconds float64
			svcUnmarshal(t, row.Value, &seconds)
			want := time.Duration(math.Round(seconds * 1e9))
			if got != want {
				t.Errorf("%s：Go 是 %v，Python 是 %v", where, got, want)
			}
		}
		compared++
	}
	if compared < 8 {
		t.Fatalf("ttl 只对了 %d 行，少于下限 8", compared)
	}
}
