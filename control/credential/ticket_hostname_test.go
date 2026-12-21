package credential

// 票据限定的主机名的入参校验：与登记时的主机名同一条规矩，只是上限是 253 个字符。

import (
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

const (
	thNonEmpty   = "hostname 必须是非空字符串（不含首尾空白）"
	thTooLongMsg = "hostname 长度须 ≤ 253 且不能含控制字符"
)

// TicketHostnameArg：请求体里给了什么 → 交给 CreateJoinTicket 的指针。不是字符串的值不能当成没给。
func TestTicketHostnameArg(t *testing.T) {
	for _, c := range []struct {
		what    string
		in      any
		want    *string
		message string
	}{
		{"没给", nil, nil, ""},
		{"给了主机名", "build-01", textPtr("build-01"), ""},
		{"整数", int64(5), nil, thNonEmpty},
		{"布尔", true, nil, thNonEmpty},
		{"数组", []any{"build-01"}, nil, thNonEmpty},
		{"对象", map[string]any{"hostname": "build-01"}, nil, thNonEmpty},
	} {
		got, err := TicketHostnameArg(c.in)
		if c.message != "" {
			fault, ok := domain.AsError(err)
			if !ok || fault.Status != 422 || fault.Code != domain.CodeValidation || fault.Message != c.message {
				t.Errorf("%s：得到 %v，应为 422 validation_error / %q", c.what, err, c.message)
			}
			if got != nil {
				t.Errorf("%s：报错时还给出了 %q", c.what, *got)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s：不该报错，得到 %v", c.what, err)
			continue
		}
		if (got == nil) != (c.want == nil) || (got != nil && *got != *c.want) {
			t.Errorf("%s：得到 %v，应为 %v", c.what, got, c.want)
		}
	}
}

// hostnameArg：内容的校验——空串、首尾空白、控制字符、超过 253 个字符都是 422；253 个字符（按字符数，不按字节）合法。
func TestTicketHostnameValidation(t *testing.T) {
	full := strings.Repeat("h", 253)
	for _, c := range []struct {
		what     string
		in       *string
		want     string // 留空 = 期望报错
		message  string
		notGiven bool // 期望「不限定」（SQL 的 NULL）
	}{
		{"没给", nil, "", "", true},
		{"普通主机名", textPtr("build-01"), "build-01", "", false},
		{"带大小写与点", textPtr("Build-01.example.internal"), "Build-01.example.internal", "", false},
		{"253 个字符", textPtr(full), full, "", false},
		{"253 个汉字", textPtr(strings.Repeat("主", 253)), strings.Repeat("主", 253), "", false},
		{"空串", textPtr(""), "", thNonEmpty, false},
		{"前面有空格", textPtr(" build-01"), "", thNonEmpty, false},
		{"后面有空格", textPtr("build-01 "), "", thNonEmpty, false},
		{"中间有空格", textPtr("build 01"), "build 01", "", false},
		{"制表符", textPtr("build\t01"), "", thTooLongMsg, false},
		{"换行", textPtr("build\n01"), "", thTooLongMsg, false},
		{"删除符", textPtr("build\x7f01"), "", thTooLongMsg, false},
		{"254 个字符", textPtr(full + "h"), "", thTooLongMsg, false},
		{"254 个汉字", textPtr(strings.Repeat("主", 254)), "", thTooLongMsg, false},
	} {
		got, err := hostnameArg(c.in)
		if c.message != "" {
			fault, ok := domain.AsError(err)
			if !ok || fault.Status != 422 || fault.Code != domain.CodeValidation || fault.Message != c.message {
				t.Errorf("%s：得到 %v，应为 422 validation_error / %q", c.what, err, c.message)
			}
			if got.Valid {
				t.Errorf("%s：报错时还给出了 %q", c.what, got.String)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s：不该报错，得到 %v", c.what, err)
			continue
		}
		if c.notGiven {
			if got.Valid {
				t.Errorf("%s：没给主机名应为 NULL，得到 %q", c.what, got.String)
			}
			continue
		}
		if !got.Valid || got.String != c.want {
			t.Errorf("%s：得到 %#v，应为 %q", c.what, got, c.want)
		}
	}
	// 校验不改写值：原样保存
	if got, _ := hostnameArg(textPtr("Build-01")); !got.Valid || got.String != "Build-01" {
		t.Errorf("校验改写了主机名：%#v", got)
	}
	if MaxTicketHostnameChars != 253 {
		t.Errorf("票据主机名的上限是 %d，应为 253", MaxTicketHostnameChars)
	}
}
