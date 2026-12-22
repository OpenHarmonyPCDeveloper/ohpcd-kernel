package control

import (
	"strings"
	"testing"
)

// 三项配置的缺省值、取值范围、0 的含义（关闭）。

func TestVerifyAndRetentionDefaults(t *testing.T) {
	s := wantOK(t, nil)
	if s.VerifyTimeoutSeconds != 3600 {
		t.Errorf("VerifyTimeoutSeconds 缺省 = %d, want 3600", s.VerifyTimeoutSeconds)
	}
	if s.VerifyMaxErrors != 5 {
		t.Errorf("VerifyMaxErrors 缺省 = %d, want 5", s.VerifyMaxErrors)
	}
	if s.ArtifactRetentionDays != 30 {
		t.Errorf("ArtifactRetentionDays 缺省 = %d, want 30", s.ArtifactRetentionDays)
	}
}

func TestVerifyAndRetentionOverride(t *testing.T) {
	s := wantOK(t, map[string]string{
		"OHPCD_CONTROL_VERIFY_TIMEOUT_SECONDS":  "120",
		"OHPCD_CONTROL_VERIFY_MAX_ERRORS":       "3",
		"OHPCD_CONTROL_ARTIFACT_RETENTION_DAYS": "7",
	})
	if s.VerifyTimeoutSeconds != 120 || s.VerifyMaxErrors != 3 || s.ArtifactRetentionDays != 7 {
		t.Errorf("没有读到环境变量：timeout=%d errors=%d retention=%d",
			s.VerifyTimeoutSeconds, s.VerifyMaxErrors, s.ArtifactRetentionDays)
	}
	// 0 = 关闭该项（不设时限 / 不设上限 / 不清理），不是错误
	s = wantOK(t, map[string]string{
		"OHPCD_CONTROL_VERIFY_TIMEOUT_SECONDS":  "0",
		"OHPCD_CONTROL_VERIFY_MAX_ERRORS":       "0",
		"OHPCD_CONTROL_ARTIFACT_RETENTION_DAYS": "0",
	})
	if s.VerifyTimeoutSeconds != 0 || s.VerifyMaxErrors != 0 || s.ArtifactRetentionDays != 0 {
		t.Errorf("0 应当原样保留：timeout=%d errors=%d retention=%d",
			s.VerifyTimeoutSeconds, s.VerifyMaxErrors, s.ArtifactRetentionDays)
	}
}

// 任务级凭据记录的保留期（配置项 task_credential_retention_days）：缺省 30（与工位令牌续期链上限的缺省值一致），
// 可以改成别的天数，0 = 不清理。
func TestTaskCredentialRetentionDefaultMatchesTheWorkerTokenLineage(t *testing.T) {
	s := wantOK(t, nil)
	if s.TaskCredentialRetentionDays != 30 {
		t.Errorf("TaskCredentialRetentionDays 缺省 = %d, want 30", s.TaskCredentialRetentionDays)
	}
	if s.TaskCredentialRetentionDays != s.WorkerTokenMaxLineageDays {
		t.Errorf("缺省的保留期应与工位令牌续期链上限的缺省值一致：%d 与 %d",
			s.TaskCredentialRetentionDays, s.WorkerTokenMaxLineageDays)
	}
}

func TestTaskCredentialRetentionOverride(t *testing.T) {
	s := wantOK(t, map[string]string{"OHPCD_CONTROL_TASK_CREDENTIAL_RETENTION_DAYS": "45"})
	if s.TaskCredentialRetentionDays != 45 {
		t.Errorf("没有读到环境变量：TaskCredentialRetentionDays = %d, want 45", s.TaskCredentialRetentionDays)
	}
	// 0 = 不清理，不是错误
	s = wantOK(t, map[string]string{"OHPCD_CONTROL_TASK_CREDENTIAL_RETENTION_DAYS": "0"})
	if s.TaskCredentialRetentionDays != 0 {
		t.Errorf("0 应当原样保留：TaskCredentialRetentionDays = %d", s.TaskCredentialRetentionDays)
	}
	// 周期循环的总开关与保留期互不影响：开关关着时保留期照样读进来（只是没有循环去执行清理）
	s = wantOK(t, map[string]string{
		"OHPCD_CONTROL_LOOPS_ENABLED":                  "false",
		"OHPCD_CONTROL_TASK_CREDENTIAL_RETENTION_DAYS": "45",
	})
	if s.LoopsEnabled || s.TaskCredentialRetentionDays != 45 {
		t.Errorf("总开关关闭时保留期应照样是 45：loops_enabled=%t retention=%d",
			s.LoopsEnabled, s.TaskCredentialRetentionDays)
	}
}

func TestTaskCredentialRetentionRejectsBadValues(t *testing.T) {
	for _, bad := range []string{"-1", "abc", "1.5", "", "3651"} {
		ce := configErr(t, map[string]string{"OHPCD_CONTROL_TASK_CREDENTIAL_RETENTION_DAYS": bad})
		if len(ce.Errors) != 1 {
			t.Errorf("task_credential_retention_days=%q: errors = %q, want 1 条", bad, ce.Errors)
			continue
		}
		if want := "task_credential_retention_days: "; len(ce.Errors[0]) < len(want) || ce.Errors[0][:len(want)] != want {
			t.Errorf("task_credential_retention_days=%q: 报错 = %q, 应当以 %q 开头", bad, ce.Errors[0], want)
		}
	}
}

func TestVerifyAndRetentionRejectBadValues(t *testing.T) {
	for key, bad := range map[string][]string{
		"OHPCD_CONTROL_VERIFY_TIMEOUT_SECONDS":  {"-1", "abc", "1.5", "", "31536001"},
		"OHPCD_CONTROL_VERIFY_MAX_ERRORS":       {"-1", "abc", "2.5", "", "1001"},
		"OHPCD_CONTROL_ARTIFACT_RETENTION_DAYS": {"-1", "abc", "0.5", "", "3651"},
	} {
		for _, v := range bad {
			ce := configErr(t, map[string]string{key: v})
			if len(ce.Errors) != 1 {
				t.Errorf("%s=%q: errors = %q, want 1 条", key, v, ce.Errors)
				continue
			}
			// 报错带字段名（小写，同其它配置项），且不回显别的字段的值
			want := strings.ToLower(key[len("OHPCD_CONTROL_"):]) + ": "
			if len(ce.Errors[0]) < len(want) || ce.Errors[0][:len(want)] != want {
				t.Errorf("%s=%q: 报错 = %q, 应当以 %q 开头", key, v, ce.Errors[0], want)
			}
		}
	}
}

// 周期工作的健康状态的门槛（配置项 tick_health_rounds）：缺省 3（按缺省的 45 秒一轮约 2 分 15 秒），可以改成别的轮数；
// 至少 1 轮、至多 1000 轮，超出范围或不是整数都报错。缺省值在 config.go 里写的是字面值（control 包不能引用
// scheduler 包），与 scheduler.DefaultTickHealthRounds 是否一致在 scheduler 包的测试里核对。
func TestTickHealthRoundsDefaultOverrideAndBounds(t *testing.T) {
	s := wantOK(t, nil)
	if s.TickHealthRounds != 3 {
		t.Errorf("TickHealthRounds 缺省 = %d, want 3", s.TickHealthRounds)
	}
	s = wantOK(t, map[string]string{"OHPCD_CONTROL_TICK_HEALTH_ROUNDS": "5"})
	if s.TickHealthRounds != 5 {
		t.Errorf("没有读到环境变量：TickHealthRounds = %d, want 5", s.TickHealthRounds)
	}
	for _, bad := range []string{"0", "-1", "abc", "1.5", "", "1001"} {
		ce := configErr(t, map[string]string{"OHPCD_CONTROL_TICK_HEALTH_ROUNDS": bad})
		if len(ce.Errors) != 1 {
			t.Errorf("tick_health_rounds=%q: errors = %q, want 1 条", bad, ce.Errors)
			continue
		}
		if want := "tick_health_rounds: "; len(ce.Errors[0]) < len(want) || ce.Errors[0][:len(want)] != want {
			t.Errorf("tick_health_rounds=%q: 报错 = %q, 应当以 %q 开头", bad, ce.Errors[0], want)
		}
	}
}
