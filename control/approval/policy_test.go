package approval

import (
	"slices"
	"strings"
	"testing"
)

// approval/policy：动作风险分级（纯逻辑，不连库）。
//
// 钉住两件事：DESTRUCTIVE_ACTIONS 与下面的清单逐字一致；任何动作——破坏性、已登记副作用、
// 没登记的、空串、乱写——RequiresApproval 都是 true，没有自动放行。

// 破坏性动作的清单（逐字）
var specDestructive = []string{
	"delete",
	"overwrite",
	"publish",
	"pay",
	"write_credentials",
	"write_production",
	"send_external",
	"install_package",
}

var unknownActions = []string{
	"read",
	"run_tests",
	"list_files",
	"reboot",
	"rm -rf",
	"DELETE_ALL",
	"pay-",
	"delete_files",
	"删除",
	"",
	"  ",
	"\n",
	strings.Repeat("x", 500),
}

func TestDestructiveActionsMatchSpecVerbatim(t *testing.T) {
	got := make([]string, 0, len(destructiveActions))
	for name := range destructiveActions {
		got = append(got, name)
	}
	slices.Sort(got)
	want := slices.Clone(specDestructive)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("DESTRUCTIVE_ACTIONS = %v，规格书 = %v", got, want)
	}
}

func TestSideEffectRegistryShipsEmpty(t *testing.T) {
	// 规格书只给了破坏性清单，没给「已知有副作用」的词表：出厂为空，不臆造动作名。
	if len(sideEffectActions) != 0 {
		t.Fatalf("SIDE_EFFECT_ACTIONS 出厂应为空，现有 %v", sideEffectActions)
	}
}

func TestRegistriesDoNotOverlap(t *testing.T) {
	for name := range destructiveActions {
		if sideEffectActions[name] {
			t.Fatalf("%q 同时出现在两张登记表里", name)
		}
	}
}

func TestExactlyThreeLevelsInSpecOrder(t *testing.T) {
	want := []string{"destructive", "side_effect", "unknown"}
	for i, level := range []RiskLevel{RiskDestructive, RiskSideEffect, RiskUnknown} {
		if string(level) != want[i] {
			t.Errorf("第 %d 个级别 = %q，规格书 = %q", i, level, want[i])
		}
	}
}

func TestRiskIsAPlainStringValue(t *testing.T) {
	// 入库与入 JSON 都是字符串，不依赖枚举的序列化行为。
	risk := Classify("delete", nil)
	if risk.Level != RiskDestructive || string(RiskDestructive) != "destructive" {
		t.Fatalf("classify(\"delete\").Level = %q，want destructive", risk.Level)
	}
	if risk.RequiresApproval != true {
		t.Fatalf("classify(\"delete\").RequiresApproval = %v，want true", risk.RequiresApproval)
	}
}

func TestEveryDestructiveActionIsFlaggedAndNeedsApproval(t *testing.T) {
	want := Risk{Level: RiskDestructive, RequiresApproval: true}
	for _, action := range slices.Sorted(slices.Values(specDestructive)) {
		if got := Classify(action, nil); got != want {
			t.Errorf("classify(%q) = %+v，want %+v", action, got, want)
		}
	}
}

func TestUnregisteredActionIsUnknownAndStillNeedsApproval(t *testing.T) {
	want := Risk{Level: RiskUnknown, RequiresApproval: true}
	for i, action := range unknownActions {
		if got := Classify(action, nil); got != want {
			t.Errorf("unknownActions[%d] %q：classify = %+v，want %+v", i, action, got, want)
		}
	}
}

func TestSideEffectLevelOnlyForRegisteredActions(t *testing.T) {
	// 直接往登记表里放，用完删掉。
	t.Cleanup(func() {
		delete(sideEffectActions, "reboot")
		delete(sideEffectActions, "delete")
	})
	sideEffectActions["reboot"] = true
	if got := Classify("reboot", nil); got != (Risk{Level: RiskSideEffect, RequiresApproval: true}) {
		t.Errorf("classify(\"reboot\") = %+v，want side_effect", got)
	}
	if got := Classify("restart", nil); got != (Risk{Level: RiskUnknown, RequiresApproval: true}) {
		t.Errorf("classify(\"restart\") = %+v，want unknown", got)
	}
	// 破坏性清单优先级更高：同时出现在两张表里也记为 destructive
	sideEffectActions["delete"] = true
	if got := Classify("delete", nil); got != (Risk{Level: RiskDestructive, RequiresApproval: true}) {
		t.Errorf("classify(\"delete\") = %+v，want destructive", got)
	}
}

func TestNameMatchingIgnoresCaseAndSeparator(t *testing.T) {
	// 换个写法不能让破坏性动作在审批页上「降级」成 unknown。
	for _, action := range []string{"Install-Package", "install package", "  INSTALL_PACKAGE  ", "Publish", "WRITE-PRODUCTION"} {
		if got := Classify(action, nil).Level; got != "destructive" {
			t.Errorf("classify(%q).Level = %q，want destructive", action, got)
		}
	}
}

func TestTargetDoesNotChangeTheDecision(t *testing.T) {
	targets := []*string{nil, strp(""), strp("build/out/"), strp("/etc/hosts"), strp("registry/ohpcd"), strp("prod")}
	wantDestructive := Risk{Level: RiskDestructive, RequiresApproval: true}
	wantUnknown := Risk{Level: RiskUnknown, RequiresApproval: true}
	for _, target := range targets {
		if got := Classify("publish", target); got != wantDestructive {
			t.Errorf("classify(\"publish\", %v) = %+v，want destructive", target, got)
		}
		if got := Classify("read", target); got != wantUnknown {
			t.Errorf("classify(\"read\", %v) = %+v，want unknown", target, got)
		}
	}
}

func TestRequiresApprovalIsLiteralTrueForEveryKindOfInput(t *testing.T) {
	// 没有任何输入能让 RequiresApproval 变成 false——这是模块存在的理由。
	actions := append(slices.Clone(specDestructive), unknownActions...)
	actions = append(actions, "\U0001F980", "Pay")
	target := "whatever"
	for _, action := range actions {
		if risk := Classify(action, &target); risk.RequiresApproval != true {
			t.Errorf("classify(%q).RequiresApproval = %v，want true", action, risk.RequiresApproval)
		}
	}
}

// 入参类型由编译器保证（string / *string），非字符串的 action / target 没有用例。

func TestNormalizeAction(t *testing.T) {
	cases := []struct{ raw, want string }{
		{"delete", "delete"},
		{"  Delete ", "delete"},
		{"install-package", "install_package"},
		{"install package", "install_package"},
		{"Install\tPackage", "install_package"},
		{"", ""},
		{"   ", ""},
	}
	for _, c := range cases {
		if got := NormalizeAction(c.raw); got != c.want {
			t.Errorf("normalize_action(%q) = %q，want %q", c.raw, got, c.want)
		}
	}
}

func TestIsRegistered(t *testing.T) {
	for action, want := range map[string]bool{
		"PUBLISH":         true,
		"Install Package": true,
		"read":            false,
		"":                false,
	} {
		if got := IsRegistered(action); got != want {
			t.Errorf("is_registered(%q) = %v，want %v", action, got, want)
		}
	}
}
