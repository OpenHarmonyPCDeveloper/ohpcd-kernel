package approval

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pyre"
)

// 审批策略与注入筛查的金样：主文件 testdata/python_golden.json 记规则与模式原文、两个单测里每一次调用的实参与结果、
// 动作名的边角写法；紧凑的差分语料与全码位表在 testdata/python_golden_bulk.json（golden_fuzz_test.go / golden_unicode_test.go）。
// 金样是固定的回归基线：这里拿同一批输入逐行对，哪一条岔开了都先在金样上叫。行为是有意改动时，按新的预期更新金样里
// 对应的条目（不改 meta）。
//
// 三份金样（上面的两份与 testdata/python_service_golden.json）里带凭据形态的字符串（送检文本里的密钥样例、申请理由）
// 是拆开存的：开头一个 U+E000、拆开处各一个 U+E000（见 tools/split_golden_credential_shapes.py），提交前扫描才不把它们
// 报成凭据。各读金样的函数读进来时删掉这些分隔符拼回原值（goldenRestore），测试拿到的都是录制时的原值。

// gaGolden：主金样。各段的形状见金样文件本身。
type gaGolden struct {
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
		Tests     map[string]string `json:"tests"`
		Unicode   string            `json:"unicode"`
		Generator struct {
			File string `json:"file"`
			SHA  string `json:"sha256"`
		} `json:"generator"`
	} `json:"meta"`
	Rules []struct {
		Name        string  `json:"name"`
		Description string  `json:"description"`
		ZH          *string `json:"zh"`
		EN          *string `json:"en"`
		Neutral     *string `json:"neutral"`
	} `json:"rules"`
	SignalNames []string          `json:"signal_names"`
	Patterns    map[string]string `json:"patterns"`
	Normalize   struct {
		Unit [][2]string `json:"unit"`
	} `json:"normalize"`
	Screen struct {
		Unit []struct {
			Texts   []json.RawMessage `json:"texts"`
			Signals []string          `json:"signals"`
		} `json:"unit"`
		SkippedTests []string `json:"skipped_tests"`
	} `json:"screen"`
	Policy struct {
		Constants struct {
			DestructiveActions []string `json:"destructive_actions"`
			SideEffectActions  []string `json:"side_effect_actions"`
			Levels             []string `json:"levels"`
			SeparatorPattern   string   `json:"separator_pattern"`
		} `json:"constants"`
		Classify struct {
			Unit      json.RawMessage `json:"unit"`
			Generated json.RawMessage `json:"generated"`
		} `json:"classify"`
		NormalizeAction struct {
			Unit      json.RawMessage `json:"unit"`
			Generated json.RawMessage `json:"generated"`
		} `json:"normalize_action"`
		IsRegistered struct {
			Unit      json.RawMessage `json:"unit"`
			Generated json.RawMessage `json:"generated"`
		} `json:"is_registered"`
		SkippedTests []string `json:"skipped_tests"`
	} `json:"policy"`
	Fuzz struct {
		Slots []string          `json:"slots"`
		Kinds map[string]string `json:"kinds"`
	} `json:"fuzz"`
	Classes struct {
		Unicode string   `json:"unicode"`
		Word    []string `json:"word"`
		Digit   []string `json:"digit"`
		Space   []string `json:"space"`
	} `json:"classes"`
	Counts struct {
		Kinds           map[string]int `json:"kinds"`
		Rules           []int          `json:"rules"`
		Slots           []int          `json:"slots"`
		SlotsAlone      []int          `json:"slots_alone"`
		Multi           int            `json:"multi"`
		Clean           int            `json:"clean"`
		Normalized      int            `json:"normalized"`
		Folded          int            `json:"folded"`
		Base64Runs      int            `json:"base64_runs"`
		FieldsSuspected int            `json:"fields_suspected"`
	} `json:"counts"`
}

// goldenSplitMark：金样里拆开的字符串用的分隔符（U+E000，专用区字符，录下来的内容里没有）。
const goldenSplitMark = "\uE000"

// goldenRestore：金样的原始内容 → 拆开的字符串都拼回原值以后的内容：删掉所有的分隔符。
func goldenRestore(raw []byte) []byte {
	return bytes.ReplaceAll(raw, []byte(goldenSplitMark), nil)
}

func loadApprovalGolden(t *testing.T) *gaGolden {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "python_golden.json"))
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("金样没有随公开仓导出，跳过：testdata/python_golden.json")
		}
		t.Fatalf("读金样: %v", err)
	}
	var g gaGolden
	if err := json.Unmarshal(goldenRestore(raw), &g); err != nil {
		t.Fatalf("金样不是合法 JSON: %v", err)
	}
	if _, ok := g.Meta.Source.Files["approval/injection.py"]; !ok {
		t.Fatal("金样没记 approval/injection.py 的 sha256")
	}
	return &g
}

// gaDeref：金样里没有的模式记成 null，Go 这边是没有——都当空串比（模式串本身不会是空的）。
func gaDeref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func gaPattern(re *pyre.Regexp) string {
	if re == nil {
		return ""
	}
	return re.String()
}

// gaFirstDiff：两串第一处不一样的偏移（字节）。
func gaFirstDiff(a, b string) int {
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	return i
}

// gaCompareStrings：逐字比；不一样时报第一处差别的偏移与两边的片段（原文可能是恶意的或带密钥形状的串，
// 只报几十个字节够定位）。
func gaCompareStrings(t *testing.T, where, got, want string) {
	t.Helper()
	if got == want {
		return
	}
	i := gaFirstDiff(got, want)
	t.Errorf("%s：第一处差别在字节 %d，Go %q，Python %q", where, i, gaClip(got, i), gaClip(want, i))
}

func gaClip(s string, at int) string {
	lo := max(at-12, 0)
	hi := min(at+24, len(s))
	// 别把一个 UTF-8 字符从中间切开
	for lo > 0 && !utf8RuneStart(s[lo]) {
		lo--
	}
	for hi < len(s) && !utf8RuneStart(s[hi]) {
		hi++
	}
	return s[lo:hi]
}

func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }

// gaClassifyRow：classify 的一行「入参 → 结论」。target 为 null 表示没给。
type gaClassifyRow struct {
	Action   string
	Target   *string
	Level    string
	Requires bool
}

func gaClassifyRows(t *testing.T, raw json.RawMessage, what string) []gaClassifyRow {
	t.Helper()
	var rows [][]json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("金样里的 %s 解不开：%v", what, err)
	}
	out := make([]gaClassifyRow, 0, len(rows))
	for i, parts := range rows {
		if len(parts) != 4 {
			t.Fatalf("%s 第 %d 行不是 4 列", what, i)
		}
		var row gaClassifyRow
		if err := json.Unmarshal(parts[0], &row.Action); err != nil {
			t.Fatalf("%s 第 %d 行的动作名解不开：%v", what, i, err)
		}
		if string(parts[1]) != "null" {
			var target string
			if err := json.Unmarshal(parts[1], &target); err != nil {
				t.Fatalf("%s 第 %d 行的 target 解不开：%v", what, i, err)
			}
			row.Target = &target
		}
		if err := json.Unmarshal(parts[2], &row.Level); err != nil {
			t.Fatalf("%s 第 %d 行的级别解不开：%v", what, i, err)
		}
		if err := json.Unmarshal(parts[3], &row.Requires); err != nil {
			t.Fatalf("%s 第 %d 行的 requires_approval 解不开：%v", what, i, err)
		}
		out = append(out, row)
	}
	return out
}

// gaPairs：[输入, 结果] 的两列表。
func gaPairs(t *testing.T, raw json.RawMessage, what string) [][2]string {
	t.Helper()
	var rows [][2]string
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("金样里的 %s 解不开：%v", what, err)
	}
	return rows
}

// gaBoolRows：[输入, 结论] 的两列表，结论是布尔。
type gaBoolRow struct {
	Raw  string
	Want bool
}

func gaBoolRows(t *testing.T, raw json.RawMessage, what string) []gaBoolRow {
	t.Helper()
	var rows [][]json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("金样里的 %s 解不开：%v", what, err)
	}
	out := make([]gaBoolRow, 0, len(rows))
	for i, parts := range rows {
		if len(parts) != 2 {
			t.Fatalf("%s 第 %d 行不是 2 列", what, i)
		}
		var row gaBoolRow
		if err := json.Unmarshal(parts[0], &row.Raw); err != nil {
			t.Fatalf("金样里的 %s 第 %d 行的输入解不开：%v", what, i, err)
		}
		if err := json.Unmarshal(parts[1], &row.Want); err != nil {
			t.Fatalf("金样里的 %s 第 %d 行的结论解不开：%v", what, i, err)
		}
		out = append(out, row)
	}
	return out
}

// 规则表与模块级模式：模式串逐字相同。金样是固定的回归基线；要改规则，按新的预期更新金样里对应的条目。
func TestGoldenApprovalPatterns(t *testing.T) {
	g := loadApprovalGolden(t)
	goPatterns := map[string]string{
		"invisible":        invisible.String(),
		"base64_run":       base64Run.String(),
		"base32_run":       base32Run.String(),
		"path_segment":     pathSegment.String(),
		"integrity_prefix": integrityPrefix.String(),
	}
	for name, want := range g.Patterns {
		gaCompareStrings(t, "patterns."+name, goPatterns[name], want)
	}
	// 三条与语言无关的规则各有一个模式；第 8 条（长 base64）是纯函数，没有模式
	neutralPatterns := map[int]*pyre.Regexp{2: r3Neutral, 6: r7Neutral, 8: r9Neutral}
	if len(g.Rules) != len(Rules) {
		t.Fatalf("金样有 %d 条规则，Go 有 %d 条", len(g.Rules), len(Rules))
	}
	for i, want := range g.Rules {
		rule := Rules[i]
		if string(rule.Name) != want.Name {
			t.Errorf("第 %d 条规则的名字 Go %q，Python %q", i, rule.Name, want.Name)
		}
		if rule.Description != want.Description {
			t.Errorf("第 %d 条规则的说明 Go %q，Python %q", i, rule.Description, want.Description)
		}
		gaCompareStrings(t, "rules["+strconv.Itoa(i)+"].zh", gaPattern(rule.zh), gaDeref(want.ZH))
		gaCompareStrings(t, "rules["+strconv.Itoa(i)+"].en", gaPattern(rule.en), gaDeref(want.EN))
		gaCompareStrings(t, "rules["+strconv.Itoa(i)+"].neutral", gaPattern(neutralPatterns[i]), gaDeref(want.Neutral))
	}
	if !slices.Equal(SignalNames, g.SignalNames) {
		t.Errorf("SIGNAL_NAMES Go %v，Python %v", SignalNames, g.SignalNames)
	}
}

func TestGoldenApprovalNormalize(t *testing.T) {
	g := loadApprovalGolden(t)
	for i, row := range g.Normalize.Unit {
		where := "normalize.unit[" + strconv.Itoa(i) + "]"
		if got := Normalize(row[0]); got != row[1] {
			gaCompareStrings(t, where, got, row[1])
		}
	}
}

// 两个单测里每一次 screen() 的实参与结果。Python 对非字符串的值做 str()，Go 的入参只能是字符串或 nil：
// 金样里的数字按 Python str() 的写法（十进制整数）转成字符串再送检，结论应当相同。
func TestGoldenApprovalScreenUnit(t *testing.T) {
	g := loadApprovalGolden(t)
	for i, row := range g.Screen.Unit {
		args := make([]*string, 0, len(row.Texts))
		for _, raw := range row.Texts {
			s, ok := gaScreenText(t, raw)
			if !ok {
				args = append(args, nil)
				continue
			}
			args = append(args, &s)
		}
		got := Screen(args...)
		where := "screen.unit[" + strconv.Itoa(i) + "]"
		names := make([]string, len(got.Signals))
		for j, signal := range got.Signals {
			names[j] = string(signal)
		}
		if !slices.Equal(names, row.Signals) {
			t.Errorf("%s：signals Go %v，Python %v", where, names, row.Signals)
		}
		if got.Suspected != (len(row.Signals) > 0) {
			t.Errorf("%s：suspected Go %v，Python %v", where, got.Suspected, len(row.Signals) > 0)
		}
	}
}

// gaScreenText：金样里的一段入参 → Go 的入参。null → (zero, false)；字符串原样；数字按十进制写法。
func gaScreenText(t *testing.T, raw json.RawMessage) (string, bool) {
	t.Helper()
	if string(raw) == "null" {
		return "", false
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatalf("screen.unit 的入参解不开：%v", err)
		}
		return s, true
	}
	var n float64
	if err := json.Unmarshal(raw, &n); err != nil {
		t.Fatalf("screen.unit 的入参解不开：%v", err)
	}
	return strconv.FormatFloat(n, 'f', -1, 64), true
}

func TestGoldenApprovalPolicyConstants(t *testing.T) {
	g := loadApprovalGolden(t)
	want := g.Policy.Constants
	got := make([]string, 0, len(destructiveActions))
	for name := range destructiveActions {
		got = append(got, name)
	}
	slices.Sort(got)
	if !slices.Equal(got, want.DestructiveActions) {
		t.Errorf("DESTRUCTIVE_ACTIONS Go %v，Python %v", got, want.DestructiveActions)
	}
	if len(sideEffectActions) != 0 || len(want.SideEffectActions) != 0 {
		t.Errorf("SIDE_EFFECT_ACTIONS Go %d 个，Python %d 个，都应为空", len(sideEffectActions), len(want.SideEffectActions))
	}
	levels := make([]string, 0, 3)
	for _, level := range []RiskLevel{RiskDestructive, RiskSideEffect, RiskUnknown} {
		levels = append(levels, string(level))
	}
	if !slices.Equal(levels, want.Levels) {
		t.Errorf("RiskLevel Go %v，Python %v", levels, want.Levels)
	}
	// 归一在 Go 里是手写的 unifySeparators，没有模式串；金样里的分隔符模式与它的写法对不上时这里先叫
	if want.SeparatorPattern != `[-\s]+` {
		t.Errorf("金样的分隔符模式是 %q，unifySeparators 是按 [-\\s]+ 写的：两边要一致", want.SeparatorPattern)
	}
}

func TestGoldenApprovalClassify(t *testing.T) {
	g := loadApprovalGolden(t)
	for what, raw := range map[string]json.RawMessage{"unit": g.Policy.Classify.Unit, "generated": g.Policy.Classify.Generated} {
		for i, row := range gaClassifyRows(t, raw, "policy.classify."+what) {
			got := Classify(row.Action, row.Target)
			where := "policy.classify." + what + "[" + strconv.Itoa(i) + "]"
			if string(got.Level) != row.Level || got.RequiresApproval != row.Requires {
				t.Errorf("%s：classify(%q) Go %s/%v，Python %s/%v", where, row.Action, got.Level, got.RequiresApproval, row.Level, row.Requires)
			}
		}
	}
}

func TestGoldenApprovalNormalizeAction(t *testing.T) {
	g := loadApprovalGolden(t)
	for what, raw := range map[string]json.RawMessage{"unit": g.Policy.NormalizeAction.Unit, "generated": g.Policy.NormalizeAction.Generated} {
		for i, row := range gaPairs(t, raw, "policy.normalize_action."+what) {
			gaCompareStrings(t, "policy.normalize_action."+what+"["+strconv.Itoa(i)+"]", NormalizeAction(row[0]), row[1])
		}
	}
}

func TestGoldenApprovalIsRegistered(t *testing.T) {
	g := loadApprovalGolden(t)
	for what, raw := range map[string]json.RawMessage{"unit": g.Policy.IsRegistered.Unit, "generated": g.Policy.IsRegistered.Generated} {
		for i, row := range gaBoolRows(t, raw, "policy.is_registered."+what) {
			if got := IsRegistered(row.Raw); got != row.Want {
				t.Errorf("policy.is_registered.%s[%d]：is_registered(%q) Go %v，Python %v", what, i, row.Raw, got, row.Want)
			}
		}
	}
}

// 回放器不跑要夹具的单测：金样记下了跳过的那一条（它用 monkeypatch 往副作用登记表里塞了一个动作名）。
// 这里照它的做法在 Go 里过一遍，跳过的名单也不能悄悄变长。
func TestGoldenApprovalSkippedTests(t *testing.T) {
	g := loadApprovalGolden(t)
	want := []string{"TestClassify.test_side_effect_level_only_for_registered_actions(monkeypatch)"}
	if !slices.Equal(g.Policy.SkippedTests, want) {
		t.Errorf("policy.skipped_tests = %v，应为 %v", g.Policy.SkippedTests, want)
	}
	if len(g.Screen.SkippedTests) != 0 {
		t.Errorf("screen.skipped_tests = %v，应为空", g.Screen.SkippedTests)
	}
	// 登记表里放的是归一后的名字（分隔符统一成下划线），所以夹具名不能带连字符或空格
	const name = "ga_golden_side_effect_fixture"
	sideEffectActions[name] = true
	defer delete(sideEffectActions, name)
	if got := Classify(" "+strings.ToUpper(name)+" ", nil); got.Level != RiskSideEffect || !got.RequiresApproval {
		t.Errorf("登记为副作用的动作定级 %s/%v，应为 side_effect/true", got.Level, got.RequiresApproval)
	}
	if got := Classify("GA golden never registered", nil); got.Level != RiskUnknown || !got.RequiresApproval {
		t.Errorf("没登记的动作定级 %s/%v，应为 unknown/true", got.Level, got.RequiresApproval)
	}
	if got := Classify("delete", nil); got.Level != RiskDestructive {
		t.Errorf("破坏性动作定级 %s，应为 destructive", got.Level)
	}
}

// 金样记下了生成差分语料的 tools/approval_fuzz.py 的文件名与 sha256：这个生成器在模块里，必须与金样记的是同一版。
func TestGoldenApprovalGenerator(t *testing.T) {
	g := loadApprovalGolden(t)
	if g.Meta.Generator.File != "tools/approval_fuzz.py" {
		t.Fatalf("金样记的语料生成器是 %q，应为 tools/approval_fuzz.py", g.Meta.Generator.File)
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(g.Meta.Generator.File)))
	if err != nil {
		t.Fatalf("读 %s：%v", g.Meta.Generator.File, err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != g.Meta.Generator.SHA {
		t.Errorf("tools/approval_fuzz.py 的 sha256 是 %s，金样记的是 %s：生成器在金样录成之后改过", got[:12], g.Meta.Generator.SHA[:12])
	}
}

// 提交的金样必须是 Unicode 15.0.0 下录的：别的版本（如本机 Python 3.14 的 Unicode 16.0.0）跑出来的金样不能当真，
// 已知差别表也是按 15.0.0 填的。
func TestGoldenApprovalIsRecordedInDeployment(t *testing.T) {
	g := loadApprovalGolden(t)
	if !strings.HasPrefix(g.Meta.Python, "3.12.") {
		t.Fatalf("testdata/python_golden.json 是在 Python %s 上录的，部署环境里是 3.12", g.Meta.Python)
	}
	if strings.HasPrefix(g.Meta.Platform, "Windows") {
		t.Fatalf("testdata/python_golden.json 是在 %s 上录的，应为部署环境（Linux）", g.Meta.Platform)
	}
	if g.Meta.Unicode != "15.0.0" {
		t.Fatalf("testdata/python_golden.json 的 Unicode 是 %s，部署环境里是 15.0.0", g.Meta.Unicode)
	}
}
