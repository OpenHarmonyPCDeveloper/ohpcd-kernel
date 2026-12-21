package pyre

// ── 金样：Python re 在一批模式上的结果 ────────────────────────────────────────
//
// testdata/python_golden.json 是 Python 3.12 标准库 re 在一批模式上的结果，作为固定的回归基线——量的是标准库 re 本身。
// 三批用例都由 tools/pyre_fuzz.py 出：
//
//	valid   随机的合法模式（只写这个包支持的语法）：两边都必须编译得过，search / match / fullmatch / finditer 逐项相同
//	edge    手写的边角用例（锚点与断言、字符类、量词、空匹配怎么往前走、环视、转义）：要求同上
//	mutant  把合法模式改坏的变体：Python 拒的这里也必须拒；两边都收的比结果；Python 收、这里以 unsupported 拒的
//	        是有意的限制，只允许出现在这一批
//
// 标准库 re 跨版本会变（3.14 里 \B 在空串上成立，3.12 不成立），所以这份基线只认录制时的 3.12。行为是有意改动时，
// 按新的预期更新金样里对应的条目（不改 meta）。

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pyreGoldenCounts：一批用例的分布（录制时的 _pyre_counts）。
type pyreGoldenCounts struct {
	Cases         int `json:"cases"`
	Rejected      int `json:"rejected"`
	Texts         int `json:"texts"`
	SearchHits    int `json:"search_hits"`
	MatchHits     int `json:"match_hits"`
	FullmatchTrue int `json:"fullmatch_true"`
	FindallMulti  int `json:"findall_multi"`
	EmptyMatches  int `json:"empty_matches"`
}

type pyreGoldenCase struct {
	Kind    string   `json:"kind"` // valid / edge / mutant
	Pattern string   `json:"pattern"`
	Reject  string   `json:"reject"` // 非空 = Python 拒了（文案）
	Texts   []string `json:"texts"`
	Results []string `json:"results"` // 每段文本一行：search|match|fullmatch|findall
}

type pyreGolden struct {
	Meta struct {
		RecordedAt string `json:"recorded_at"`
		Python     string `json:"python"`
		Platform   string `json:"platform"`
		// 结果取自标准库 re：解析与编译这三个文件的 sha256（匹配本身在解释器里，由上面的 python 版本定位）
		Stdlib map[string]string `json:"stdlib"`
		// 出用例的生成器
		Generator struct {
			File   string `json:"file"`
			SHA256 string `json:"sha256"`
		} `json:"generator"`
	} `json:"meta"`
	Seed   int                         `json:"seed"`
	Counts map[string]pyreGoldenCounts `json:"counts"`
	Cases  []pyreGoldenCase            `json:"cases"`
}

func loadPyreGolden(t *testing.T) *pyreGolden {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "python_golden.json"))
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("金样没有随公开仓导出，跳过：testdata/python_golden.json")
		}
		t.Fatal(err)
	}
	if len(raw) == 0 {
		t.Fatal("金样是空的")
	}
	var g pyreGolden
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("金样不是合法的 JSON：%v", err)
	}
	if len(g.Cases) == 0 {
		t.Fatal("金样里没有用例")
	}
	return &g
}

// goldenSpan：区间写成 起-止，没匹配是 -（金样里的记法）。
func goldenSpan(start, end int, ok bool) string {
	if !ok {
		return "-"
	}
	return fmt.Sprintf("%d-%d", start, end)
}

// goldenRow：一段文本的四个结果压成一行：search|match|fullmatch|findall（金样里的记法）。
func goldenRow(re *Regexp, text string) string {
	found := make([]string, 0, 4)
	for _, span := range re.FindAll(text) {
		found = append(found, fmt.Sprintf("%d-%d", span[0], span[1]))
	}
	s, e, ok := re.Search(text)
	h, he, hok := re.Match(text)
	full := "F"
	if re.FullMatch(text) {
		full = "T"
	}
	return goldenSpan(s, e, ok) + "|" + goldenSpan(h, he, hok) + "|" + full + "|" + strings.Join(found, ",")
}

// errorCategory：把两边的报错文案归成类别。文案不逐字相同（位置数字、转义的原文各写各的），只比类别；这里有意的限制
// （unsupported 开头）单独一类。Python 另有几种文案只会出现在这里本来就拒的写法上（unknown extension、
// invalid group reference、bad character in group name 这些），不列。
func errorCategory(msg string) string {
	if strings.HasPrefix(msg, "unsupported") {
		return "unsupported"
	}
	for _, prefix := range []string{
		"unbalanced parenthesis",
		"missing ), unterminated subpattern",
		"missing ), unterminated comment",
		"unterminated subpattern",
		"unterminated character set",
		"multiple repeat",
		"nothing to repeat",
		"min repeat greater than max repeat",
		"the repetition number is too large",
		"bad character range",
		"octal escape value",
		"incomplete escape",
		"unexpected end of pattern",
		"bad escape",
		"look-behind requires fixed-width pattern",
	} {
		if strings.HasPrefix(msg, prefix) {
			return prefix
		}
	}
	return msg
}

// 回放：逐条编译、逐段文本比结果。对不上的全部列出来（最多 20 条），最后一起判。
func TestGoldenPyre(t *testing.T) {
	g := loadPyreGolden(t)
	var problems []string
	var bothRejected, unsupported, lookbehindSuperset int
	for n, c := range g.Cases {
		re, err := Compile(c.Pattern)
		switch {
		case c.Reject != "":
			// Python 拒的这里也必须拒
			var se *SyntaxError
			if err == nil {
				if c.Kind == "mutant" && c.Reject == "look-behind requires fixed-width pattern" {
					lookbehindSuperset++
					continue
				}
				problems = append(problems, fmt.Sprintf("#%d [%s] Python 拒了（%s），这里收了：%s", n, c.Kind, c.Reject, c.Pattern))
				continue
			}
			if !errors.As(err, &se) {
				problems = append(problems, fmt.Sprintf("#%d [%s] 报的不是 SyntaxError：%v", n, c.Kind, err))
				continue
			}
			if strings.HasPrefix(se.Msg, "unsupported") {
				unsupported++
			} else if errorCategory(se.Msg) != errorCategory(c.Reject) {
				problems = append(problems, fmt.Sprintf("#%d [%s] 都拒了但类别不同：Python「%s」，这里「%s」：%s",
					n, c.Kind, c.Reject, se.Msg, c.Pattern))
			} else {
				bothRejected++
			}
		case err != nil:
			var se *SyntaxError
			if c.Kind == "mutant" && errors.As(err, &se) && strings.HasPrefix(se.Msg, "unsupported") {
				unsupported++
				continue
			}
			problems = append(problems, fmt.Sprintf("#%d [%s] Python 收了，这里拒了：%v（%s）", n, c.Kind, err, c.Pattern))
		default:
			if len(c.Texts) != len(c.Results) {
				problems = append(problems, fmt.Sprintf("#%d [%s] 金样自己不一致：%d 段文本、%d 行结果",
					n, c.Kind, len(c.Texts), len(c.Results)))
				continue
			}
			for i, text := range c.Texts {
				if got := goldenRow(re, text); got != c.Results[i] {
					problems = append(problems, fmt.Sprintf("#%d [%s] %s 对 %q：Python %s，这里 %s",
						n, c.Kind, c.Pattern, text, c.Results[i], got))
				}
			}
		}
	}
	for i, p := range problems {
		if i == 20 {
			t.Errorf("还有 %d 条……", len(problems)-20)
			break
		}
		t.Error(p)
	}
	t.Logf("用例 %d 条：两边都拒 %d、这里以 unsupported 拒 %d、向后看不限宽度的超集 %d、对不上 %d",
		len(g.Cases), bothRejected, unsupported, lookbehindSuperset, len(problems))
}

// 金样自己的账对不对：每批的条数、拒的条数、各结果字段的命中数，与拿用例逐条重数的结果一致。
func TestGoldenPyreCounts(t *testing.T) {
	g := loadPyreGolden(t)
	seen := map[string]bool{}
	for _, c := range g.Cases {
		seen[c.Kind] = true
	}
	if len(seen) != len(g.Counts) {
		t.Errorf("金样的批次与分布对不上：用例里是 %d 批，counts 里记了 %d 批", len(seen), len(g.Counts))
	}
	for _, kind := range []string{"valid", "edge", "mutant"} {
		want, ok := g.Counts[kind]
		if !ok {
			t.Errorf("金样没记 %s 批的分布", kind)
			continue
		}
		var cases []pyreGoldenCase
		for _, c := range g.Cases {
			if c.Kind == kind {
				cases = append(cases, c)
			}
		}
		got := pyreGoldenCounts{Cases: len(cases)}
		for _, c := range cases {
			if c.Reject != "" {
				if len(c.Results) != 0 {
					t.Errorf("[%s] %s 拒了却带着结果", kind, c.Pattern)
				}
				got.Rejected++
				continue
			}
			if len(c.Texts) != len(c.Results) {
				t.Errorf("[%s] %s：%d 段文本、%d 行结果", kind, c.Pattern, len(c.Texts), len(c.Results))
			}
			for _, row := range c.Results {
				parts := strings.Split(row, "|")
				if len(parts) != 4 {
					t.Errorf("[%s] %s：结果行不是四段：%q", kind, c.Pattern, row)
					continue
				}
				got.Texts++
				if parts[0] != "-" {
					got.SearchHits++
				}
				if parts[1] != "-" {
					got.MatchHits++
				}
				if parts[2] == "T" {
					got.FullmatchTrue++
				}
				spans := strings.Split(parts[3], ",")
				if parts[3] == "" {
					spans = nil
				}
				if len(spans) >= 2 {
					got.FindallMulti++
				}
				for _, span := range spans {
					if begin, end, _ := strings.Cut(span, "-"); begin == end {
						got.EmptyMatches++
						break
					}
				}
			}
		}
		if got != want {
			t.Errorf("%s 批的分布与用例对不上：逐条数出来 %+v，金样记的是 %+v", kind, got, want)
		}
	}
	// 空转检查：合法批与边角批不许有拒的；变体批拒的要占相当比例；三批的命中与空匹配都要够多
	for _, kind := range []string{"valid", "edge"} {
		if c := g.Counts[kind]; c.Rejected != 0 {
			t.Errorf("%s 批里有 %d 条 Python 拒了", kind, c.Rejected)
		}
	}
	if m := g.Counts["mutant"]; m.Rejected*4 < m.Cases || m.Rejected*2 > m.Cases {
		t.Errorf("变体批拒的占比不对：%d/%d", m.Rejected, m.Cases)
	}
	for kind, minimum := range map[string]int{"valid": 30, "edge": 30, "mutant": 10} {
		c := g.Counts[kind]
		if c.SearchHits*5 < c.Texts || c.EmptyMatches < minimum || c.FindallMulti < minimum || c.FullmatchTrue < minimum {
			t.Errorf("%s 批命中太少（回放在空转）：%+v", kind, c)
		}
	}
}

// 金样必须是正式的那一份：部署时用的 Python 3.12.x 在 Linux 上录的，不是本机预览（本机是 3.14，\B 在空串上就与 3.12
// 相反）。只看金样自己的 meta。
func TestGoldenPyreIsRecordedInDeployment(t *testing.T) {
	g := loadPyreGolden(t)
	if g.Meta.Python == "" || g.Meta.Platform == "" {
		t.Fatal("金样没记是在哪个 Python / 平台上录的")
	}
	if strings.Contains(g.Meta.Platform, "Windows") {
		t.Fatalf("testdata/python_golden.json 是预览版（在 %s / Python %s 上录的），不是正式的回归基线",
			g.Meta.Platform, g.Meta.Python)
	}
	if !strings.HasPrefix(g.Meta.Python, "3.12.") {
		t.Fatalf("这份金样是在 Python %s 上录的，正式金样是在 3.12.x 上录的——标准库 re 跨版本会变（\\B 在空串上 3.12 不成立、3.14 成立）",
			g.Meta.Python)
	}
	for _, name := range []string{"re._parser", "re._compiler", "re._constants"} {
		if g.Meta.Stdlib[name] == "" {
			t.Errorf("金样没记 %s 的 sha256", name)
		}
	}
	if g.Meta.Generator.File != "tools/pyre_fuzz.py" || len(g.Meta.Generator.SHA256) != 64 {
		t.Errorf("金样没记生成器：file=%q sha256=%q", g.Meta.Generator.File, g.Meta.Generator.SHA256)
	}
}

// 用例是 tools/pyre_fuzz.py 出的：这个生成器还在模块里，sha256 必须与金样记的是同一版——生成器改了，金样里的
// 用例就不是现在的生成器出的。
func TestGoldenPyreMatchesGenerator(t *testing.T) {
	g := loadPyreGolden(t)
	path := filepath.Join("..", "tools", "pyre_fuzz.py")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读 %s：%v", path, err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != g.Meta.Generator.SHA256 {
		t.Errorf("tools/pyre_fuzz.py 的 sha256 是 %s，金样记的是 %s：生成器在金样录成之后改过",
			got[:12], g.Meta.Generator.SHA256[:12])
	}
}
