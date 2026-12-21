package domain

import "testing"

// 三级隔离的匹配规则（ADR-004）。

func TestSatisfiesMatrix(t *testing.T) {
	// (工位级别, 任务要求, 能否承接)
	matrix := []struct {
		worker, requirement string
		ok                  bool
	}{
		{"strong", "strong", true},
		{"strong", "workspace", true},
		{"strong", "degraded", true},
		{"workspace", "strong", false}, // 不可信代码不落到只有一次性目录的工位
		{"workspace", "workspace", true},
		{"workspace", "degraded", true},
		{"degraded", "strong", false},
		{"degraded", "workspace", false},
		{"degraded", "degraded", true},
	}
	for _, c := range matrix {
		got, err := Satisfies(c.worker, c.requirement)
		if err != nil {
			t.Fatalf("satisfies(%q, %q): %v", c.worker, c.requirement, err)
		}
		if got != c.ok {
			t.Errorf("satisfies(%q, %q) = %v, want %v", c.worker, c.requirement, got, c.ok)
		}
	}
}

func TestSatisfiesUnknownWorkerLevelRejected(t *testing.T) {
	for _, bad := range []string{"", "Strong", "basic", "none"} {
		_, err := Satisfies(bad, "degraded")
		if err == nil {
			t.Fatalf("unknown worker level %q must be rejected", bad)
		}
	}
}

func TestSatisfiesUnknownRequirementRejected(t *testing.T) {
	for _, bad := range []string{"", "root", "weak"} {
		_, err := Satisfies("strong", bad)
		if err == nil {
			t.Fatalf("unknown requirement %q must be rejected", bad)
		}
	}
}

func TestUnknownIsolationMessageMatchesPython(t *testing.T) {
	// 文案是 "unknown isolation level: {exc}"，exc 是「'Strong' is not a valid IsolationLevel」
	_, err := Satisfies("Strong", "degraded")
	want := "unknown isolation level: 'Strong' is not a valid IsolationLevel"
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
}

func TestExactlyThreeLevels(t *testing.T) {
	// 与 migrations/001 + 002 建出的枚举字面值一致
	levels := []string{IsolationStrong, IsolationWorkspace, IsolationDegraded}
	if len(isolationLevels) != len(levels) {
		t.Fatalf("levels = %v", isolationLevels)
	}
	for _, l := range levels {
		if !isolationLevels[l] {
			t.Errorf("level %q missing", l)
		}
	}
}
