package credential

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// 凭证的金样（testdata/python_golden.json）是固定的回归基线，录自 Python 版实现。它钉住的是字节级的
// 格式兼容：Python 版签发出去、现在还在用的令牌，Go 版必须认得；Python 版加密入库的数据，Go 版必须解得开。
// 所以这里不是「Go 自己跟自己比」：密钥派生 / 密文 / 令牌字符串 / 错误文案，每一项都拿金样当答案。

type goldenFile struct {
	Meta struct {
		RecordedAt string `json:"recorded_at"`
		Python     string `json:"python"`
		Source     struct {
			Root  string            `json:"root"`
			Git   *string           `json:"git"`
			Dirty *bool             `json:"dirty"`
			Files map[string]string `json:"files"`
		} `json:"source"`
		Now float64 `json:"now"`
	} `json:"meta"`
	B64Strict []struct {
		Input      string `json:"input"`
		DecodedHex string `json:"decoded_hex"`
		Error      string `json:"error"`
	} `json:"b64_strict"`
	Crypto struct {
		HKDF []struct {
			Master string `json:"master"`
			KeyHex string `json:"key_hex"`
			KeyID  string `json:"key_id"`
		} `json:"hkdf"`
		Decrypt []struct {
			Master        string `json:"master"`
			NonceHex      string `json:"nonce_hex"`
			PlaintextHex  string `json:"plaintext_hex"`
			CiphertextHex string `json:"ciphertext_hex"`
			KeyID         string `json:"key_id"`
			Roundtrip     bool   `json:"roundtrip"`
			Error         string `json:"error"`
		} `json:"decrypt"`
		Errors []struct {
			Name          string         `json:"name"`
			CiphertextHex string         `json:"ciphertext_hex"`
			NonceHex      string         `json:"nonce_hex"`
			KeyID         string         `json:"key_id"`
			Master        string         `json:"master"`
			Code          string         `json:"code"`
			HTTPStatus    int            `json:"http_status"`
			Message       string         `json:"message"`
			Details       map[string]any `json:"details"`
			Unexpected    string         `json:"unexpected"`
		} `json:"errors"`
	} `json:"crypto"`
	Tokens struct {
		Sign []struct {
			Name   string          `json:"name"`
			Claims json.RawMessage `json:"claims"`
			Secret string          `json:"secret"`
			Typ    string          `json:"typ"`
			Token  string          `json:"token"`
		} `json:"sign"`
		Verify []struct {
			Name       string         `json:"name"`
			Token      string         `json:"token"`
			Secret     string         `json:"secret"`
			Typ        string         `json:"typ"`
			Now        float64        `json:"now"`
			OK         bool           `json:"ok"`
			ClaimsJSON string         `json:"claims_json"`
			Code       string         `json:"code"`
			HTTPStatus int            `json:"http_status"`
			Message    string         `json:"message"`
			Details    map[string]any `json:"details"`
		} `json:"verify"`
	} `json:"tokens"`
}

func loadGolden(t *testing.T) *goldenFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "python_golden.json"))
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("金样没有随公开仓导出，跳过：testdata/python_golden.json")
		}
		t.Fatalf("读金样: %v", err)
	}
	var g goldenFile
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("金样不是合法 JSON: %v", err)
	}
	return &g
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("金样里的十六进制 %q 解不开: %v", s, err)
	}
	return b
}
