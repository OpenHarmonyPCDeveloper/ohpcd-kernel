package domain

// git ref 名形状校验的金样回放（RefProblem）。
//
// testdata/python_refs_golden.json 是固定的回归基线。每一行是一个 ref 与
// 期望的原因（没问题记 null）；Go 的 RefProblem 逐行对照，行数与通过 / 不通过的小计也要对得上。行为是
// 有意改动时，按新的预期更新金样里对应的条目（不改 meta）。

import (
	"bytes"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

const refsGoldenPath = "testdata/python_refs_golden.json"

func TestGoldenRefProblem(t *testing.T) {
	data, err := os.ReadFile(refsGoldenPath)
	if err != nil {
		if os.IsNotExist(err) {
			t.Skipf("金样没有随公开仓导出，跳过：%s", refsGoldenPath)
		}
		t.Fatalf("读金样：%v", err)
	}
	value, err := py.DecodeJSONOrdered(data)
	if err != nil {
		t.Fatalf("金样不是合法 JSON：%v", err)
	}
	doc, ok := value.(*py.OD)
	if !ok {
		t.Fatal("金样顶层不是对象")
	}
	// 必须是正式的那一份金样：本机预览版不算数
	meta, _ := doc.Get("meta")
	metaOD, _ := meta.(*py.OD)
	if metaOD == nil {
		t.Fatal("金样里没有 meta")
	}
	if _, has := metaOD.Get("preview"); has {
		t.Fatal("这份金样是预览版（本机 Python 录的），不是正式的回归基线")
	}
	python, _ := metaOD.Get("python")
	if got, _ := python.(string); !strings.HasPrefix(got, "3.12.") {
		t.Fatalf("这份金样是在 Python %s 上录的，正式金样是在 3.12.x 上录的", got)
	}
	platformValue, _ := metaOD.Get("platform")
	if platform, _ := platformValue.(string); strings.HasPrefix(platform, "Windows") {
		t.Fatalf("这份金样是在 %s 上录的，正式金样是在 Linux 上录的", platform)
	}
	replayRefProblem(t, doc)
}

func replayRefProblem(t *testing.T, doc *py.OD) {
	t.Helper()
	rawRows, _ := doc.Get("rows")
	rows, ok := rawRows.([]any)
	if !ok {
		t.Fatal("金样里没有 rows 这一段")
	}
	counts, _ := doc.Get("counts")
	countsOD, _ := counts.(*py.OD)
	tally := py.NewOD("ok", json.Number("0"), "bad", json.Number("0"))
	for i, item := range rows {
		row, ok := item.(*py.OD)
		if !ok {
			t.Fatalf("金样里 rows[%d] 不是对象", i)
		}
		var problem any
		if text := RefProblem(refsGoldenRef(t, row)); text != "" {
			problem = text
		}
		want, _ := row.Get("problem")
		gotText, err := py.Dumps(problem)
		if err != nil {
			t.Fatalf("rows[%d] 的结果写不成 JSON: %v", i, err)
		}
		wantText, err := py.Dumps(want)
		if err != nil {
			t.Fatalf("金样 rows[%d] 的 problem 写不成 JSON: %v", i, err)
		}
		if gotText != wantText {
			t.Errorf("ref_problem rows[%d]：得到 %s，金样是 %s", i, gotText, wantText)
		}
		key := "ok"
		if problem != nil {
			key = "bad"
		}
		n, _ := tally.Get(key)
		count, _ := n.(json.Number)
		more, _ := strconv.Atoi(count.String())
		tally.Set(key, json.Number(strconv.Itoa(more+1)))
	}
	tallyText, _ := py.Dumps(tally)
	countsText, _ := py.Dumps(countsOD)
	if tallyText != countsText {
		t.Errorf("ref_problem 的分布：Go 这边是 %s，金样记的是 %s", tallyText, countsText)
	}
}

// refsGoldenRef：一行里的 ref（字符串；带孤立代理字符的按码位记）。
func refsGoldenRef(t *testing.T, row *py.OD) string {
	t.Helper()
	value, _ := row.Get("ref")
	switch x := value.(type) {
	case string:
		return x
	case *py.OD:
		kindValue, _ := x.Get("kind")
		if kind, _ := kindValue.(string); kind != "str_wtf" {
			t.Fatalf("金样里的 ref 标签不认识：%s", kind)
		}
		cps, _ := x.Get("value")
		var b bytes.Buffer
		for _, item := range cps.([]any) {
			cp, err := strconv.Atoi(item.(json.Number).String())
			if err != nil {
				t.Fatalf("str_wtf 的码位不是整数：%v", item)
			}
			py.WriteRune(&b, rune(cp))
		}
		return b.String()
	}
	t.Fatalf("金样里的 ref 不是字符串：%v", value)
	return ""
}
