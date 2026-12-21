package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
)

// 金样（testdata/python_golden.json）是固定的回归基线。
//
// 库里链路 / 锚 / 密钥的 id 是按 uuid.UUID(hex) 的规矩认过、写进去的：这里要把同一批输入认成同一个值、
// 把同一批输入拒掉——所以拿金样当答案，而不是拿 Go 的 UUID 语法想当然。
// （纯 RFC 4122 写法以外的输入也要认：花括号、urn:uuid: 前缀、大写、不带连字符、首尾空白、0x 前缀……）

type uuidGolden struct {
	Meta struct {
		RecordedAt string `json:"recorded_at"`
		Python     string `json:"python"`
		Platform   string `json:"platform"`
	} `json:"meta"`
	Module struct {
		Name   string `json:"name"`
		SHA256 string `json:"sha256"`
	} `json:"module"`
	Parse []struct {
		Input string `json:"input"`
		Value string `json:"value"` // str(uuid.UUID(input))
		Error string `json:"error"` // "ValueError: …"；成功的行为空
	} `json:"parse"`
}

func loadUUIDGolden(t *testing.T) *uuidGolden {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "python_golden.json"))
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("金样没有随公开仓导出，跳过：testdata/python_golden.json")
		}
		t.Fatalf("读金样: %v", err)
	}
	var g uuidGolden
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("金样不是合法 JSON: %v", err)
	}
	if len(g.Parse) == 0 {
		t.Fatal("金样里没有 parse 行")
	}
	return &g
}

func TestGoldenParseUUID(t *testing.T) {
	g := loadUUIDGolden(t)
	for i, row := range g.Parse {
		u, err := ParseUUID(row.Input)
		switch {
		case row.Error != "":
			if err == nil {
				t.Errorf("第 %d 行 %q：Python 报 %q，Go 解析成了 %s", i, row.Input, row.Error, u.String())
				continue
			}
			// 两种 ValueError 的文案不同（长度不对 / int() 读不了），逐字对照
			if want := strings.TrimPrefix(row.Error, "ValueError: "); err.Error() != want {
				t.Errorf("第 %d 行 %q 的错误文案：\n Go     %q\n Python %q", i, row.Input, err.Error(), want)
			}
			if !errors.Is(err, ErrBadUUID) {
				t.Errorf("第 %d 行 %q：错误 %v 应当 errors.Is 到 ErrBadUUID", i, row.Input, err)
			}
			if u.Valid {
				t.Errorf("第 %d 行 %q：报错时不该给出有效的 UUID", i, row.Input)
			}
		case err != nil:
			t.Errorf("第 %d 行 %q：Go 报错 %v，Python 解析成了 %s", i, row.Input, err, row.Value)
		case !u.Valid || u.String() != row.Value:
			t.Errorf("第 %d 行 %q：Go 得到 %s，Python 得到 %s", i, row.Input, u.String(), row.Value)
		}
	}
}

// NewUUID4：uuid.uuid4()——版本位 4、变体位 RFC 4122、文本形式与 Python 的 str() 一致、不重复。
func TestNewUUID4(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		u, err := NewUUID4()
		if err != nil {
			t.Fatalf("NewUUID4: %v", err)
		}
		s := u.String()
		if !u.Valid || len(s) != 36 || s != strings.ToLower(s) || s[14] != '4' {
			t.Fatalf("生成的 UUID 形状不对：%q valid=%v", s, u.Valid)
		}
		if u.Bytes[6]&0xf0 != 0x40 || u.Bytes[8]&0xc0 != 0x80 {
			t.Fatalf("%s 的版本位 / 变体位不对", s)
		}
		if seen[s] {
			t.Fatalf("%s 重复出现", s)
		}
		seen[s] = true
		back, err := ParseUUID(s)
		if err != nil || back.Bytes != u.Bytes {
			t.Fatalf("%s 解析回去变成了 %s（%v）", s, back.String(), err)
		}
	}
}

// 与 pgx 的配合：二进制、文本两种格式都能编（pgx 绑 uuid 参数缺省走二进制），能当扫描目标，Valid=false 是 SQL NULL。
// 纯字符串在二进制格式下 pgx 找不到编码方案——这正是要有 UUID 这个类型的原因。
func TestUUIDWithPGX(t *testing.T) {
	m := pgtype.NewMap()
	var want [16]byte
	for i := range want {
		want[i] = byte(i*17 + 3)
	}
	u := UUID{pgtype.UUID{Bytes: want, Valid: true}}

	bin, err := m.Encode(pgtype.UUIDOID, pgtype.BinaryFormatCode, u, nil)
	if err != nil || !bytes.Equal(bin, want[:]) {
		t.Fatalf("二进制编码：%x %v", bin, err)
	}
	text, err := m.Encode(pgtype.UUIDOID, pgtype.TextFormatCode, u, nil)
	if err != nil || string(text) != u.String() {
		t.Fatalf("文本编码：%q %v", text, err)
	}
	if _, err := m.Encode(pgtype.UUIDOID, pgtype.BinaryFormatCode, u.String(), nil); err == nil {
		t.Error("纯字符串绑 uuid 参数（二进制格式）本该被 pgx 拒绝——拒绝了才说明 UUID 类型不是多余的")
	}

	var fromBin, fromText UUID
	if err := m.Scan(pgtype.UUIDOID, pgtype.BinaryFormatCode, bin, &fromBin); err != nil || fromBin.Bytes != want {
		t.Fatalf("二进制解码：%v %x", err, fromBin.Bytes)
	}
	if err := m.Scan(pgtype.UUIDOID, pgtype.TextFormatCode, text, &fromText); err != nil || fromText.Bytes != want {
		t.Fatalf("文本解码：%v %x", err, fromText.Bytes)
	}
	if fromText.String() != u.String() {
		t.Fatalf("解码后的文本 %q 与 %q 不一致", fromText.String(), u.String())
	}

	var null UUID
	if err := m.Scan(pgtype.UUIDOID, pgtype.BinaryFormatCode, nil, &null); err != nil || null.Valid {
		t.Fatalf("NULL 解码：valid=%v %v", null.Valid, err)
	}
	if out, err := m.Encode(pgtype.UUIDOID, pgtype.BinaryFormatCode, UUID{}, nil); err != nil || out != nil {
		t.Fatalf("Valid=false 应当编成 SQL NULL：%x %v", out, err)
	}
}

// JSON 里按文本形式走（pgtype.UUID 的 MarshalText / UnmarshalText）。
func TestUUIDJSONRoundTrip(t *testing.T) {
	u, err := ParseUUID("urn:uuid:123E4567-E89B-12D3-A456-426614174000")
	if err != nil {
		t.Fatal(err)
	}
	text, err := json.Marshal(u)
	if err != nil || string(text) != `"123e4567-e89b-12d3-a456-426614174000"` {
		t.Fatalf("Marshal：%s %v", text, err)
	}
	var back UUID
	if err := json.Unmarshal(text, &back); err != nil || back.Bytes != u.Bytes {
		t.Fatalf("Unmarshal：%v", err)
	}
	if fmt.Sprint(u) != u.String() {
		t.Fatalf("Sprint：%s", fmt.Sprint(u))
	}
}
