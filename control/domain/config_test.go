package domain

import (
	"slices"
	"strings"
	"testing"
)

// 登记配置项：按登记的先后列出，带各自的声明；同一个功能包原样再登记一次不算错，也不重复列出；归属查得到。
func TestRegisterConfig(t *testing.T) {
	plain := ConfigDecl{Env: "OHPCD_TEST_CFG_PLAIN"}
	secret := ConfigDecl{Env: "OHPCD_TEST_CFG_SECRET", Sensitive: true}
	if err := RegisterConfig("cfgtest", []ConfigDecl{plain, secret}); err != nil {
		t.Fatalf("登记配置项失败：%v", err)
	}
	if err := RegisterConfig("cfgtest", []ConfigDecl{plain, secret}); err != nil {
		t.Fatalf("同样的内容再登记一次不应报错：%v", err)
	}
	got := FeatureConfigs()
	i := slices.Index(got, plain)
	if i < 0 || i+1 >= len(got) || got[i+1] != secret || slices.Index(got[i+1:], plain) >= 0 {
		t.Errorf("登记的配置项里应有 %v 与 %v 各一次，实际 %v", plain, secret, got)
	}
	for env := range map[string]ConfigDecl{plain.Env: plain, secret.Env: secret} {
		if owner := ConfigOwner(env); owner != "cfgtest" {
			t.Errorf("%s 登记给了 %q，应为 cfgtest", env, owner)
		}
	}
	// 没登记过的名字、内核自己的配置项：没有归属
	for _, env := range []string{"OHPCD_TEST_CFG_NEVER", "OHPCD_CONTROL_PORT"} {
		if owner := ConfigOwner(env); owner != "" {
			t.Errorf("%s 没有登记，归属应是空，实际 %q", env, owner)
		}
	}
}

// 登记不合规时报错，错误里写明是哪个功能包的哪一项；一份登记里有一项不合规，整份都不登记。
func TestRegisterConfigRejects(t *testing.T) {
	taken := ConfigDecl{Env: "OHPCD_TEST_CFG_TAKEN"}
	if err := RegisterConfig("cfgtest-owner", []ConfigDecl{taken}); err != nil {
		t.Fatalf("先登记一个配置项失败：%v", err)
	}
	cases := []struct {
		what  string
		owner string
		decls []ConfigDecl
		want  []string
	}{
		{"没有给功能包的名字", "", []ConfigDecl{{Env: "OHPCD_TEST_CFG_A"}}, []string{"没有名字"}},
		{"名字没有 OHPCD_ 前缀", "cfgtest", []ConfigDecl{{Env: "CONTROL_LITELLM_BASE_URL"}},
			[]string{"cfgtest", "CONTROL_LITELLM_BASE_URL", "OHPCD_"}},
		{"名字里有小写字母", "cfgtest", []ConfigDecl{{Env: "OHPCD_TEST_cfg_lower"}}, []string{"cfgtest", "OHPCD_"}},
		{"前缀后面不是字母", "cfgtest", []ConfigDecl{{Env: "OHPCD_1ST"}}, []string{"cfgtest", "OHPCD_"}},
		{"登记给别的功能包", "cfgtest-other", []ConfigDecl{taken}, []string{"cfgtest-other", taken.Env, "已经登记给 cfgtest-owner"}},
		{"改了已经登记的声明", "cfgtest-owner", []ConfigDecl{{Env: taken.Env, Required: true}},
			[]string{"cfgtest-owner", taken.Env, "要改它的声明"}},
		{"同一个名字在一份登记里写了两遍、声明不同", "cfgtest", []ConfigDecl{{Env: "OHPCD_TEST_CFG_TWICE"}, {Env: "OHPCD_TEST_CFG_TWICE", Sensitive: true}},
			[]string{"cfgtest", "OHPCD_TEST_CFG_TWICE", "写了两遍"}},
	}
	for _, c := range cases {
		t.Run(c.what, func(t *testing.T) {
			err := RegisterConfig(c.owner, c.decls)
			if err == nil {
				t.Fatalf("登记 %v 应报错", c.decls)
			}
			for _, want := range c.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("错误 %q 里没有 %q", err, want)
				}
			}
		})
	}
	// 整份都不登记：这份里合规的那一项也不该留下
	pair := []ConfigDecl{{Env: "OHPCD_TEST_CFG_WITH_BAD"}, {Env: "no-prefix"}}
	if err := RegisterConfig("cfgtest", pair); err == nil {
		t.Fatal("带着不合规名字的登记应报错")
	}
	if owner := ConfigOwner(pair[0].Env); owner != "" {
		t.Errorf("登记失败后 %s 不该登记给任何人，实际 %q", pair[0].Env, owner)
	}
}

// 按名字取登记的声明：登记过的给出它的声明（是不是密钥随声明）；没登记过的名字、内核自己的配置项没有。
func TestConfigDeclOf(t *testing.T) {
	secret := ConfigDecl{Env: "OHPCD_TEST_CFG_SECRET", Sensitive: true}
	if err := RegisterConfig("cfgtest", []ConfigDecl{secret}); err != nil {
		t.Fatalf("登记配置项失败：%v", err)
	}
	if got, ok := ConfigDeclOf(secret.Env); !ok || got != secret || !got.Sensitive {
		t.Errorf("ConfigDeclOf(%s) 得到 (%+v, %t)，应为 (%+v, true)", secret.Env, got, ok, secret)
	}
	for _, env := range []string{"OHPCD_TEST_CFG_NEVER", "OHPCD_CONTROL_JWT_SECRET", ""} {
		if d, ok := ConfigDeclOf(env); ok {
			t.Errorf("ConfigDeclOf(%q) 不该有声明，得到 (%+v, true)", env, d)
		}
	}
}
