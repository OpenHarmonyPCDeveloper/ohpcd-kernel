package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 审计的金样（testdata/python_golden.json）是固定的回归基线，录的是 Python 版实现的输出：事件名全集、
// 链种类、敏感键全集、键名规范化、一批 payload 的规范 JSON 或错误。
//
// 审计链的摘要必须跨实现对得上：库里已有 Python 版写入的链，Go 版要能照原样校验。所以这里不是「Go 自己跟自己比」
// ——每一项都拿金样（Python 版的输出）当答案。

type auditGolden struct {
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
	Events        []string `json:"events"`
	SystemChainID string   `json:"system_chain_id"`
	ChainKinds    []string `json:"chain_kinds"`
	SensitiveKeys []string `json:"sensitive_keys"`
	Normalize     []struct {
		Key        string `json:"key"`
		Normalized string `json:"normalized"`
	} `json:"normalize"`
	Payloads     []goldenPayload     `json:"payloads"`
	SystemActors []goldenSystemActor `json:"system_actors"`
}

type goldenPayload struct {
	Name        string       `json:"name"`
	PayloadJSON *string      `json:"payload_json"` // null = Python 那边传的是 None
	Canonical   string       `json:"canonical"`
	Error       *goldenError `json:"error"`
}

type goldenError struct {
	Class      string         `json:"class"`
	Code       string         `json:"code"`
	HTTPStatus int            `json:"http_status"`
	Message    string         `json:"message"`
	Details    map[string]any `json:"details"`
}

func loadGolden(t *testing.T) *auditGolden {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "python_golden.json"))
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("金样没有随公开仓导出，跳过：testdata/python_golden.json")
		}
		t.Fatalf("读金样: %v", err)
	}
	var g auditGolden
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("金样不是合法 JSON: %v", err)
	}
	return &g
}

// droppedEventTypes：Python 金样里有、Go 侧按设计去掉的两个事件名——登记过，但代码里没有任何地方发出它们
// （设计文档 docs/server-split.md 第 6.5 节）。金样录的是 Python 版的输出，不改；这两个名字在这里逐个声明。
var droppedEventTypes = map[string]bool{
	"task.verifying":        true,
	"worker.heartbeat_lost": true,
}

// 事件名（内核这一边）：内核自己的每一个事件名，要么在 Python 的事件名金样里，要么在 GoOnlyEventTypes 里声明过；
// GoOnlyEventTypes 里只能有内核自己的事件名；去掉的两个名字不再登记。
//
// 反过来（Python 的每一个事件名 Go 侧都认）分两部分：功能包登记的事件名（AI、CI 的）在装配层登记，由装配层的测试核对
// （`control/app` 的 TestAuditEvents_FeaturesCoverPythonGolden）；剩下的都在内核里，这里核对。
func TestGoldenEventTypes(t *testing.T) {
	g := loadGolden(t)
	if len(g.Events) == 0 {
		t.Fatal("金样里没有事件名")
	}
	if len(kernelEventTypes) == 0 {
		t.Fatal("events.go 一个内核的事件名都没有")
	}
	rest := make(map[string]bool, len(kernelEventTypes))
	for name := range kernelEventTypes {
		rest[name] = true
	}
	for _, name := range g.Events {
		delete(rest, name)
		if droppedEventTypes[name] && KnownEventType(name) {
			t.Errorf("%s 按设计去掉了，不该再登记", name)
		}
	}
	for name := range rest {
		if !GoOnlyEventTypes[name] {
			t.Errorf("内核多出 Python 没有的事件名 %s", name)
		}
	}
	for name := range GoOnlyEventTypes {
		if !kernelEventTypes[name] {
			t.Errorf("GoOnlyEventTypes 里的 %s 不是内核自己的事件名", name)
		}
	}
	for name := range droppedEventTypes {
		if !slices.Contains(g.Events, name) {
			t.Errorf("金样里没有 %s，droppedEventTypes 里的声明该去掉了", name)
		}
	}
}

func TestGoldenChainKinds(t *testing.T) {
	g := loadGolden(t)
	if len(chainKinds) != len(g.ChainKinds) {
		t.Errorf("链种类个数：Go %d，Python %d", len(chainKinds), len(g.ChainKinds))
	}
	for _, kind := range g.ChainKinds {
		if !KnownChainKind(kind) {
			t.Errorf("Python 认链种类 %s，Go 侧缺", kind)
		}
	}
	if SystemChainID != g.SystemChainID {
		t.Errorf("系统链 chain_id：Go %q，Python %q", SystemChainID, g.SystemChainID)
	}
}

// 敏感键全集：少一个就是一条能入链的泄漏路径。
func TestGoldenSensitiveKeys(t *testing.T) {
	g := loadGolden(t)
	if len(g.SensitiveKeys) == 0 {
		t.Fatal("金样里没有敏感键")
	}
	got := map[string]bool{}
	for key := range SensitiveKeys {
		got[key] = true
	}
	for _, key := range g.SensitiveKeys {
		if !got[key] {
			t.Errorf("Python 拒绝键名 %s，Go 侧漏了", key)
		}
		delete(got, key)
	}
	for key := range got {
		t.Errorf("Go 侧多拒了 Python 放行的键名 %s", key)
	}
}

func TestGoldenNormalizeKey(t *testing.T) {
	g := loadGolden(t)
	for _, row := range g.Normalize {
		if got := NormalizeKey(row.Key); got != row.Normalized {
			t.Errorf("NormalizeKey(%q)：Go %q，Python %q", row.Key, got, row.Normalized)
		}
	}
}

// payload 行：同一份输入，规范 JSON 的每个字节、或者错误的 code / 状态 / 文案 / details，都与 Python 一致。
//
// 同一份载荷再换成无序的 map 走一遍：除了「多个敏感键时报哪一个」这一处（见 TestScanOrderFollowsContainer），
// 两种容器形态必须给出相同结果——服务层两种写法都会用到。
func TestGoldenPayloads(t *testing.T) {
	g := loadGolden(t)
	for i := range g.Payloads {
		row := &g.Payloads[i]
		t.Run(row.Name, func(t *testing.T) {
			var payload any
			if row.PayloadJSON != nil {
				v, err := py.DecodeJSONOrdered([]byte(*row.PayloadJSON))
				if err != nil {
					t.Fatalf("金样的 payload_json 不是合法 JSON: %v", err)
				}
				payload = v
			}
			canonical, err := CanonicalPayload(payload)
			checkPayloadResult(t, row, canonical, err)
			if row.PayloadJSON != nil {
				canonical, err = CanonicalPayload(toMap(payload))
				checkPayloadResult(t, row, canonical, err)
			}
		})
	}
}

func checkPayloadResult(t *testing.T, row *goldenPayload, canonical string, err error) {
	t.Helper()
	if row.Error == nil {
		if err != nil {
			t.Fatalf("Python 给出规范 JSON，Go 报错: %v", err)
		}
		if canonical != row.Canonical {
			t.Errorf("规范 JSON：\n Go     %q\n Python %q", canonical, row.Canonical)
		}
		return
	}
	assertBizError(t, err, row.Error.Code, row.Error.HTTPStatus, row.Error.Message, row.Error.Details)
	if canonical != "" {
		t.Errorf("报错的同时不该给出规范 JSON: %q", canonical)
	}
}

// assertBizError：err 必须是业务错误，且 code / 状态 / 文案 / details 与 Python 的一致。
func assertBizError(t *testing.T, err error, code string, status int, message string, details map[string]any) {
	t.Helper()
	if err == nil {
		t.Fatalf("应当返回业务错误（%s），实际通过了", code)
	}
	e, ok := domain.AsError(err)
	if !ok {
		t.Fatalf("不是业务错误：%T %v", err, err)
	}
	if e.Code != code {
		t.Errorf("code：Go %q，Python %q", e.Code, code)
	}
	if e.Status != status {
		t.Errorf("http_status：Go %d，Python %d", e.Status, status)
	}
	if e.Message != message {
		t.Errorf("文案：\n Go     %q\n Python %q", e.Message, message)
	}
	if !reflect.DeepEqual(e.Details, details) {
		t.Errorf("details：Go %v，Python %v", e.Details, details)
	}
}

// toMap：有序字典换成无序的 map（同一个值的另一种容器形态）。
func toMap(v any) any {
	switch x := v.(type) {
	case *py.OD:
		m := make(map[string]any, len(x.Keys))
		for _, key := range x.Keys {
			m[key] = toMap(x.Vals[key])
		}
		return m
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = toMap(item)
		}
		return out
	}
	return v
}
