package verifier

import (
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/storage"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 验收器生产路径不把产物整个读进内存：流式算出大小与 sha256 之后走 EvaluateFacts。
// 这里的样本全部是自己构造的，钉住一件事：同一段产物，Evaluate（按字节）与 EvaluateFacts（按大小与摘要）
// 得到的判定完全相同。

// factsTaskID：测试用的任务编号（随便一个 UUID，不对应任何真实任务）。
const factsTaskID = "7d1f0c2e-4b3a-4f5e-9a8b-6c7d8e9f0a1b"

// factsSample：一组验收规格 / 结果摘要 / 开销。
type factsSample struct {
	name    string
	accept  *py.OD
	summary *py.OD
	cost    *py.OD
}

func factsSamples() []factsSample {
	zero := big.NewInt(0)
	return []factsSample{
		{"只要求有产物", py.NewOD(),
			py.NewOD("tests", py.NewOD("passed", true, "failed", zero)), py.NewOD()},
		{"产物可选", py.NewOD("artifact", py.NewOD("required", false)),
			py.NewOD("result", py.NewOD("ok", big.NewInt(1))), py.NewOD()},
		{"声明了摘要", py.NewOD("artifact", py.NewOD("sha256", hexOf([]byte("hello artifact")))),
			py.NewOD(), py.NewOD()},
		{"断言不成立", py.NewOD("assertions", []any{
			py.NewOD("path", "result.count", "op", "eq", "value", big.NewInt(2)),
		}), py.NewOD("result", py.NewOD("count", big.NewInt(1))), py.NewOD()},
		{"预算超了", py.NewOD("budget", py.NewOD("max_tokens", big.NewInt(10))),
			py.NewOD(), py.NewOD("token_in", big.NewInt(6), "token_out", big.NewInt(6))},
		{"测试没报失败数", py.NewOD(), py.NewOD("tests", py.NewOD("passed", true)), py.NewOD()},
	}
}

var factsBodies = [][]byte{
	nil,
	{},
	[]byte("hello artifact"),
	[]byte("another body, longer than the previous one\n"),
}

func hexOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestEvaluateFactsMatchesEvaluate(t *testing.T) {
	for _, s := range factsSamples() {
		for _, body := range factsBodies {
			byBytes, err := Evaluate(s.accept, body, s.summary, s.cost)
			if err != nil {
				t.Fatalf("%s: Evaluate 出错：%v", s.name, err)
			}
			byFacts, err := EvaluateFacts(s.accept, factsOf(body), s.summary, s.cost)
			if err != nil {
				t.Fatalf("%s: EvaluateFacts 出错：%v", s.name, err)
			}
			want, _ := DumpsJSON(byBytes.Dict())
			got, _ := DumpsJSON(byFacts.Dict())
			if want != got {
				t.Errorf("%s（产物 %d 字节）：两个入口的判定不同\n  按字节：%s\n  按事实：%s",
					s.name, len(body), want, got)
			}
		}
	}
}

// loadArtifactFacts：引用为空、文件不存在、引用不合约定都算「缺失」且不算出错；会算摘要的存储走 Digest，
// 不会的替身退回整份读取。
func TestLoadArtifactFactsClassifiesLikeLoadArtifact(t *testing.T) {
	store, err := storage.NewArtifactStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("facts body")
	stored, err := store.Put(factsTaskID, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	ref := stored.Ref
	blank := "   "
	for _, c := range []struct {
		name string
		ref  *string
	}{
		{"引用为空", nil},
		{"引用是空白", &blank},
		{"文件不存在", factsPtr("ab/ab000000-0000-0000-0000-000000000000/artifact.bin")},
		{"引用不合约定", factsPtr("../etc/passwd")},
	} {
		data, missingByGet, errGet := loadArtifact(store, c.ref)
		facts, missingByFacts, errFacts := loadArtifactFacts(store, c.ref)
		if errGet != nil || errFacts != nil {
			t.Errorf("%s：loadArtifact 出错 %v，loadArtifactFacts 出错 %v", c.name, errGet, errFacts)
			continue
		}
		if data != nil || facts.Present {
			t.Errorf("%s：应当算缺失，loadArtifact 给了 %d 字节、loadArtifactFacts 说在=%v", c.name, len(data), facts.Present)
		}
		if missingByGet != missingByFacts {
			t.Errorf("%s：缺失原因不同（%q 与 %q）", c.name, missingByGet, missingByFacts)
		}
	}
	facts, missing, err := loadArtifactFacts(store, &ref)
	if err != nil || missing != "" || !facts.Present {
		t.Fatalf("读已有的产物：facts=%+v missing=%q err=%v", facts, missing, err)
	}
	if facts.Size != int64(len(body)) || facts.SHA256 != hexOf(body) {
		t.Errorf("大小或摘要不对：size=%d sha256=%s", facts.Size, facts.SHA256)
	}

	// 只实现 ArtifactGetter 的替身：退回整份读取，结果相同
	getterOnly := getterOnlyStore{data: body}
	byGetter, missing, err := loadArtifactFacts(getterOnly, &ref)
	if err != nil || missing != "" || byGetter != facts {
		t.Errorf("只实现 Get 的替身：facts=%+v missing=%q err=%v", byGetter, missing, err)
	}
}

// getterOnlyStore：只有 Get 的产物存储替身。
type getterOnlyStore struct {
	data []byte
}

func (g getterOnlyStore) Get(string) ([]byte, error) { return g.data, nil }

func factsPtr(s string) *string { return &s }
