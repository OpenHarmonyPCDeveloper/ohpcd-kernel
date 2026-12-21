package control

// 接口文档开关的取值规矩（control.DocsEnabled）。

import "testing"

func TestDocsEnabled(t *testing.T) {
	if DocsEnabledEnv != "OHPCD_DOCS_ENABLED" {
		t.Fatalf("环境变量名是 %q，应为 OHPCD_DOCS_ENABLED（与接入层第一批修复同一个名字）", DocsEnabledEnv)
	}
	// 只有值是 1（两侧空白不计）才算开；没设、空串、别的写法都算没开
	for _, c := range []struct {
		name  string
		value string
		set   bool
		want  bool
	}{
		{"没设", "", false, false},
		{"1", "1", true, true},
		{"1 两侧有空白", " 1 ", true, true},
		{"空串", "", true, false},
		{"0", "0", true, false},
		{"true", "true", true, false},
		{"yes", "yes", true, false},
		{"01", "01", true, false},
	} {
		env := map[string]string{}
		if c.set {
			env[DocsEnabledEnv] = c.value
		}
		lookup := func(key string) (string, bool) {
			v, ok := env[key]
			return v, ok
		}
		if got := DocsEnabled(lookup); got != c.want {
			t.Errorf("%s：DocsEnabled = %v，应为 %v", c.name, got, c.want)
		}
	}
}
