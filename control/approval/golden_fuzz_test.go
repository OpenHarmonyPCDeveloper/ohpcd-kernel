package approval

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pyre"
)

// 差分语料：tools/approval_fuzz.py 在两个单测的夹具上生成的十批文本（原样 / 单点邻域 / 窗口填充 / 随机词与标点 /
// 规避变体 / 越界路径 / 密钥格式 / 云元数据地址 / base64 结构 / 多字段）。金样（testdata/python_golden_bulk.json）
// 是固定的回归基线：每一段文本在录制时的结果压成一行，Go 这边按同样的步骤
// 重算，逐字段比：
//
//	n  规范化后（与原文不同才记）
//	f  折叠（小写）后（与规范化结果不同才记）
//	h  九条规则各命中没有（Rule.hits 的结果）
//	s  每个槽（规则上的模式）在折叠文本上的首个匹配区间，码点下标，起-止
//	r  三个模块级模式在规范化文本上的全部区间（不可见字符;base64;base32）
//	g  最终的 signals
//
// 单测只能证明「和手写的期望一致」；这里拿金样量 Go 版在边角输入上有没有岔开——窗口上限上下、句读、全角与零宽、
// lookbehind 前面是什么字符、大小写保留的那条规则。生成的文本都是夹具的拼装与按形状随机生成的串，不是真凭证。
// 规范化后为空的文本 screen 不看它：规则与槽都记未命中。

type gaFuzzRow struct {
	K string            `json:"k"`
	T *string           `json:"t"`
	N *string           `json:"n"`
	F *string           `json:"f"`
	H string            `json:"h"`
	S string            `json:"s"`
	R string            `json:"r"`
	G string            `json:"g"`
	X []json.RawMessage `json:"x"`
}

type gaBulk struct {
	NFKC struct {
		Changed       []string    `json:"changed"`
		Recompose     []string    `json:"recompose"`
		Hangul        []string    `json:"hangul"`
		Marks         []string    `json:"marks"`
		Sequences     [][2]string `json:"sequences"`
		NonBMPStarter []string    `json:"nonbmp_starter"`
		NonBMPMark    []string    `json:"nonbmp_mark"`
	} `json:"nfkc"`
	Screen struct {
		Fuzz []gaFuzzRow `json:"fuzz"`
	} `json:"screen"`
}

func loadApprovalBulk(t *testing.T) *gaBulk {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "python_golden_bulk.json"))
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("金样没有随公开仓导出，跳过：testdata/python_golden_bulk.json")
		}
		t.Fatalf("读金样: %v", err)
	}
	var b gaBulk
	if err := json.Unmarshal(goldenRestore(raw), &b); err != nil {
		t.Fatalf("金样不是合法 JSON: %v", err)
	}
	return &b
}

// gaSlots：参与区间对照的槽——每条规则的 zh / en 模式，加上三条与语言无关的规则里的那一个模式（按 Rule.hits
// 看的顺序）。第 7 条（长 base64）是纯函数，没有模式。
func gaSlots() (labels []string, patterns []*pyre.Regexp) {
	for i, rule := range Rules {
		if rule.zh != nil {
			labels = append(labels, strconv.Itoa(i)+".zh")
			patterns = append(patterns, rule.zh)
		}
		if rule.en != nil {
			labels = append(labels, strconv.Itoa(i)+".en")
			patterns = append(patterns, rule.en)
		}
		var neutral *pyre.Regexp
		switch i {
		case 2:
			neutral = r3Neutral
		case 6:
			neutral = r7Neutral
		case 8:
			neutral = r9Neutral
		}
		if neutral != nil {
			labels = append(labels, strconv.Itoa(i)+".neutral")
			patterns = append(patterns, neutral)
		}
	}
	return labels, patterns
}

// gaAllSpans：一段文本上的全部匹配区间，分号相连；没有匹配是 -。
func gaAllSpans(re *pyre.Regexp, rs []rune) string {
	spans := re.FindAllRunes(rs)
	if len(spans) == 0 {
		return "-"
	}
	parts := make([]string, len(spans))
	for i, span := range spans {
		parts[i] = strconv.Itoa(span[0]) + "-" + strconv.Itoa(span[1])
	}
	return strings.Join(parts, ";")
}

func gaSignalList(signals []Signal) string {
	if len(signals) == 0 {
		return "-"
	}
	names := make([]string, len(signals))
	for i, signal := range signals {
		names[i] = string(signal)
	}
	return strings.Join(names, ",")
}

func TestGoldenApprovalFuzz(t *testing.T) {
	g := loadApprovalGolden(t)
	b := loadApprovalBulk(t)
	labels, patterns := gaSlots()
	if !slices.Equal(labels, g.Fuzz.Slots) {
		t.Fatalf("槽的清单 Go %v，金样 %v", labels, g.Fuzz.Slots)
	}
	known := map[string]bool{}
	for _, letter := range g.Fuzz.Kinds {
		known[letter] = true
	}
	bad := 0
	report := func(where, format string, args ...any) {
		if bad < 25 {
			t.Errorf(where+"："+format, args...)
		}
		bad++
	}
	for i, row := range b.Screen.Fuzz {
		where := "fuzz[" + strconv.Itoa(i) + "]（批 " + row.K + "）"
		if !known[row.K] {
			t.Fatalf("%s：批次字母不在金样的 kinds 里", where)
		}
		if row.K == "f" {
			args := make([]*string, 0, len(row.X))
			for _, raw := range row.X {
				s, ok := gaScreenText(t, raw)
				if !ok {
					args = append(args, nil)
					continue
				}
				args = append(args, &s)
			}
			if got := gaSignalList(Screen(args...).Signals); got != row.G {
				report(where, "多字段送检 Go %s，Python %s", got, row.G)
			}
			continue
		}
		if row.T == nil {
			t.Fatalf("%s：文本行没有 t", where)
		}
		text := *row.T
		raw := Normalize(text)
		if row.N != nil {
			if raw != *row.N {
				report(where, "规范化 Go %q，Python %q", raw, *row.N)
			}
		} else if raw != text {
			report(where, "规范化 Go %q，Python 没记规范化结果（应与原文相同）", raw)
		}
		hit := make([]bool, len(Rules))
		spans := make([]string, len(patterns))
		for j := range spans {
			spans[j] = "-"
		}
		if raw != "" {
			folded := py.Lower(raw)
			if row.F != nil {
				if folded != *row.F {
					report(where, "折叠 Go %q，Python %q", folded, *row.F)
				}
			} else if folded != raw {
				report(where, "折叠 Go %q，Python 没记折叠结果（应与规范化结果相同）", folded)
			}
			for j, pattern := range patterns {
				if start, end, ok := pattern.Search(folded); ok {
					spans[j] = strconv.Itoa(start) + "-" + strconv.Itoa(end)
				}
			}
			for j, rule := range Rules {
				hit[j] = rule.hits(folded, raw)
			}
		}
		bits := make([]byte, len(hit))
		for j, flag := range hit {
			if flag {
				bits[j] = '1'
			} else {
				bits[j] = '0'
			}
		}
		if string(bits) != row.H {
			report(where, "规则命中 Go %s，Python %s", string(bits), row.H)
		}
		if got := strings.Join(spans, "|"); got != row.S {
			report(where, "各槽的首个区间 Go %s，Python %s", got, row.S)
		}
		rs := py.Runes(raw)
		if got := strings.Join([]string{gaAllSpans(invisible, rs), gaAllSpans(base64Run, rs), gaAllSpans(base32Run, rs)}, "|"); got != row.R {
			report(where, "模块级模式的区间 Go %s，Python %s", got, row.R)
		}
		var raised []Signal
		for j, flag := range hit {
			if flag {
				raised = append(raised, Rules[j].Name)
			}
		}
		if got := gaSignalList(raised); got != row.G {
			report(where, "signals Go %s，Python %s", got, row.G)
		}
	}
	if bad > 0 {
		t.Fatalf("差分语料 %d 行对不上（共 %d 行）", bad, len(b.Screen.Fuzz))
	}
}

// 金样自洽：主文件 counts 记的数就是紧凑文件里各批的实际行数（防手改金样时漏改计数）。
func TestGoldenApprovalFuzzCounts(t *testing.T) {
	g := loadApprovalGolden(t)
	b := loadApprovalBulk(t)
	_, patterns := gaSlots()
	kinds := map[string]int{}
	rules := make([]int, len(Rules))
	slots := make([]int, len(patterns))
	alone := make([]int, len(patterns))
	var multiCount, cleanCount, normalized, folded, base64Runs, suspected int
	for _, row := range b.Screen.Fuzz {
		kinds[row.K]++
		if row.K == "f" {
			if row.G != "-" {
				suspected++
			}
			continue
		}
		found := []int{}
		for i, span := range strings.Split(row.S, "|") {
			if span != "-" {
				slots[i]++
				found = append(found, i)
			}
		}
		if len(found) == 1 {
			alone[found[0]]++
		}
		raised := 0
		for i, bit := range row.H {
			if bit == '1' {
				raised++
				rules[i]++
			}
		}
		if raised >= 2 {
			multiCount++
		}
		if raised == 0 {
			cleanCount++
		}
		if row.N != nil {
			normalized++
		}
		if row.F != nil {
			folded++
		}
		if strings.Split(row.R, "|")[1] != "-" {
			base64Runs++
		}
	}
	c := g.Counts
	if !slices.Equal(rules, c.Rules) {
		t.Errorf("counts.rules 金样 %v，实际 %v", c.Rules, rules)
	}
	if !slices.Equal(slots, c.Slots) {
		t.Errorf("counts.slots 金样 %v，实际 %v", c.Slots, slots)
	}
	if !slices.Equal(alone, c.SlotsAlone) {
		t.Errorf("counts.slots_alone 金样 %v，实际 %v", c.SlotsAlone, alone)
	}
	if len(kinds) != len(c.Kinds) {
		t.Errorf("counts.kinds 金样 %d 批，实际 %d 批", len(c.Kinds), len(kinds))
	}
	for letter, n := range kinds {
		if c.Kinds[letter] != n {
			t.Errorf("counts.kinds[%s] 金样 %d，实际 %d", letter, c.Kinds[letter], n)
		}
	}
	for name, pair := range map[string][2]int{
		"multi": {c.Multi, multiCount}, "clean": {c.Clean, cleanCount}, "normalized": {c.Normalized, normalized},
		"folded": {c.Folded, folded}, "base64_runs": {c.Base64Runs, base64Runs}, "fields_suspected": {c.FieldsSuspected, suspected},
	} {
		if pair[0] != pair[1] {
			t.Errorf("counts.%s 金样 %d，实际 %d", name, pair[0], pair[1])
		}
	}
}
