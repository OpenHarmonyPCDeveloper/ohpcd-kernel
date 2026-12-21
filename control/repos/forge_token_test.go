package repos

// 访问令牌的入参校验与应答形状（forge_token.go）。存取的库测试在 forge_token_pgtest_test.go。

import (
	"strings"
	"testing"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

func TestForgeTokenValueNormalizesAndValidates(t *testing.T) {
	long := strings.Repeat("a", MaxForgeTokenChars)
	cases := []struct {
		name  string
		in    any
		want  string
		wrong bool // 要报 422
	}{
		{"去掉首尾的空白", "  abcd_1234\t\n", "abcd_1234", false},
		{"原样的一枚", "ghp_" + strings.Repeat("x", 36), "ghp_" + strings.Repeat("x", 36), false},
		{"正好到上限", long, long, false},
		{"不是字符串（数字）", 12345, "", false},
		{"不是字符串（字典）", map[string]any{"v": "x"}, "", false},
		{"没给", nil, "", false},
		{"全是空白", " \t\n ", "", false},
		{"空串", "", "", false},
		{"超出一个字符", long + "a", "", true},
		{"中间有空格", "ab cd", "", true},
		{"中间有制表符", "ab\tcd", "", true},
		{"中间有换行", "ab\ncd", "", true},
		{"中间有控制字符", "ab\x00cd", "", true},
		{"中间有不换行的空白", "ab\u00a0cd", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := forgeTokenValue(c.in)
			if c.wrong {
				if err == nil {
					t.Fatalf("应当报 422，却得到了 %q", got)
				}
				if berr, ok := domain.AsError(err); !ok || berr.Status != 422 {
					t.Fatalf("应当报 422，得到 %v", err)
				}
				if got != "" {
					t.Fatalf("出错时不应带回令牌，得到了 %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("不应当出错：%v", err)
			}
			if got != c.want {
				t.Fatalf("得到 %q，应为 %q", got, c.want)
			}
		})
	}
	// 错误的文案里不回显输入值
	_, err := forgeTokenValue("ab " + strings.Repeat("z", 40) + " cd")
	if err == nil || strings.Contains(err.Error(), "zzzz") {
		t.Fatalf("报错里不应当回显令牌：%v", err)
	}
}

func TestForgeTokenDictShape(t *testing.T) {
	at := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	by := "alice"
	od := forgeTokenDict("11111111-2222-4333-8444-555555555555", true, &at, &by, true)
	if len(od.Keys) != 5 {
		t.Fatalf("应有 5 个键：%v", od.Keys)
	}
	for i, key := range []string{"repo_id", "forge_token_set", "updated_at", "updated_by", "can_manage"} {
		if string(od.Keys[i]) != key {
			t.Fatalf("第 %d 个键是 %v，应为 %s", i, od.Keys[i], key)
		}
	}
	want := map[string]any{"repo_id": "11111111-2222-4333-8444-555555555555", "forge_token_set": true,
		"updated_at": "2026-12-15T08:00:00Z", "updated_by": "alice", "can_manage": true}
	for key, w := range want {
		v, _ := od.Get(key)
		if pgPlain(v) != w {
			t.Fatalf("%s = %v，应为 %v", key, v, w)
		}
	}

	// 没有令牌：两个可空字段是 null（字典里是 nil 指针）
	none := forgeTokenDict("11111111-2222-4333-8444-555555555555", false, nil, nil, false)
	for _, key := range []string{"updated_at", "updated_by"} {
		v, _ := none.Get(key)
		if pgPlain(v) != nil {
			t.Fatalf("没有令牌时 %s 应为 null，得到 %v", key, v)
		}
	}
	if v, _ := none.Get("forge_token_set"); v != false {
		t.Fatalf("forge_token_set 应为 false，得到 %v", v)
	}
	if v, _ := none.Get("can_manage"); v != false {
		t.Fatalf("can_manage 应为 false，得到 %v", v)
	}
}

// 设置类接口里「没给」是 422：服务函数在碰库之前就拒掉（forge_token_pg.go 开头两处）。
func TestForgeTokenRequiredBeforeSQL(t *testing.T) {
	for name, call := range map[string]func() error{
		"申请上写入": func() error {
			_, err := (&Service{}).SetRequestForgeToken(nil, nil, "11111111-2222-4333-8444-555555555555", "   ", "alice")
			return err
		},
		"仓库上替换": func() error {
			alice := "alice"
			_, err := (&Service{}).SetForgeToken(nil, nil, "11111111-2222-4333-8444-555555555555", nil, &alice, "alice")
			return err
		},
		"申请上写入且格式不对": func() error {
			_, err := (&Service{}).SetRequestForgeToken(nil, nil, "11111111-2222-4333-8444-555555555555", "ab cd", "alice")
			return err
		},
	} {
		err := call()
		if berr, ok := domain.AsError(err); !ok || berr.Status != 422 {
			t.Fatalf("%s：应当报 422，得到 %v", name, err)
		}
	}
	// 路径上的编号不是 UUID：422，同样不碰库
	if _, err := (&Service{}).ForgeTokenInfo(nil, nil, "not-a-uuid", nil); err == nil {
		t.Fatal("编号不是 UUID 应当报错")
	} else if berr, ok := domain.AsError(err); !ok || berr.Status != 422 {
		t.Fatalf("编号不是 UUID 应当报 422，得到 %v", err)
	}
}

// py.Strip 去的是 Unicode 空白；令牌里常见的字符原样保留。
func TestForgeTokenValueKeepsOrdinaryCharacters(t *testing.T) {
	const tok = "AbC0123_-.~+/=" + "x"
	got, err := forgeTokenValue(tok)
	if err != nil || got != tok {
		t.Fatalf("得到 %q、%v", got, err)
	}
}
