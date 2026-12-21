package py

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Python 标准库 float() 算出来的金样（testdata/python_golden.json）是固定的回归基线（Python 3.12.3 录的）。
//
// 预算判定把数字字符串交给 float()：哪些写法收、哪些拒、收下来是哪一个数（逐位比，溢出 / 下溢 / 舍入的边角都在里面），
// 以金样的结果为准。规则照 CPython 的 PyFloat_FromString 抄的，这里验的是抄得对不对。行为是有意改动时，按新的预期
// 更新金样里对应的条目（不改 meta）。

type floatGolden struct {
	Meta struct {
		RecordedAt string `json:"recorded_at"`
		Python     string `json:"python"`
		Platform   string `json:"platform"`
	} `json:"meta"`
	Parse []struct {
		Input string `json:"input"`
		Bits  string `json:"bits"`  // 值的小端 8 字节（十六进制）；报错的行为空
		Repr  string `json:"repr"`  // Python 的 repr，报错时看
		Error string `json:"error"` // "ValueError: …"；成功的行为空
	} `json:"parse"`
}

func loadFloatGolden(t *testing.T) *floatGolden {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "python_golden.json"))
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("金样没有随公开仓导出，跳过：testdata/python_golden.json")
		}
		t.Fatalf("读金样: %v", err)
	}
	var g floatGolden
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("金样不是合法 JSON: %v", err)
	}
	if len(g.Parse) == 0 {
		t.Fatal("金样里没有 parse 行")
	}
	return &g
}

func TestGoldenFloatFromString(t *testing.T) {
	g := loadFloatGolden(t)
	for i, row := range g.Parse {
		f, err := FloatFromString(row.Input)
		switch {
		case row.Error != "":
			if err == nil {
				t.Errorf("第 %d 行 %q：Python 报 %q，Go 读成了 %s", i, row.Input, row.Error, FloatRepr(f))
				continue
			}
			if want := strings.TrimPrefix(row.Error, "ValueError: "); err.Error() != want {
				t.Errorf("第 %d 行 %q 的错误文案：\n Go     %q\n Python %q", i, row.Input, err.Error(), want)
			}
			if _, ok := err.(*ValueError); !ok {
				t.Errorf("第 %d 行 %q：错误 %T 应当是 *py.ValueError", i, row.Input, err)
			}
		case err != nil:
			t.Errorf("第 %d 行 %q：Go 报错 %v，Python 读成了 %s", i, row.Input, err, row.Repr)
		default:
			raw, decodeErr := hex.DecodeString(row.Bits)
			if decodeErr != nil || len(raw) != 8 {
				t.Fatalf("第 %d 行 %q：金样里的 bits %q 不是 8 个字节", i, row.Input, row.Bits)
			}
			if want := binary.LittleEndian.Uint64(raw); math.Float64bits(f) != want {
				t.Errorf("第 %d 行 %q：Go 读成 %s（0x%016x），Python 读成 %s（0x%016x）", i, row.Input,
					FloatRepr(f), math.Float64bits(f), row.Repr, want)
			}
		}
	}
}

// 金样必须是正式的那一份：规则取自 Python 3.12 的源码，金样也是对着 3.12.x 录的，不是本机预览（本机是 3.14）。
// 只看金样自己的 meta。
func TestGoldenFloatIsRecordedInDeployment(t *testing.T) {
	g := loadFloatGolden(t)
	if g.Meta.Python == "" || g.Meta.Platform == "" {
		t.Fatal("金样没记是在哪个 Python / 平台上录的")
	}
	if strings.Contains(g.Meta.Platform, "Windows") {
		t.Fatalf("testdata/python_golden.json 是预览版（在 %s / Python %s 上录的），不是正式的回归基线",
			g.Meta.Platform, g.Meta.Python)
	}
	if !strings.HasPrefix(g.Meta.Python, "3.12.") {
		t.Fatalf("这份金样是在 Python %s 上录的，正式金样是在 3.12.x 上录的", g.Meta.Python)
	}
}
