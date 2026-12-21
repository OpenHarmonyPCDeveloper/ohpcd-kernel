package registry

// R2：字段不合法 → 422 且不留痕。
// 移植自原实现的 TestRegisterFieldValidation 用例。

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/credential"
)

// Python：TestRegisterFieldValidation::test_invalid_fields_are_422_and_leave_no_trace（544；参数化在 516–543）
// 23 条参数化用例各是一个子测试。Python 靠类型拒的那几条（None / True / "2" / 1.5 / 列表里的 1）在这里照样
// 表达得出来、照样跑——RegisterInput 的字段与 Python 的关键字参数一样是 any，逐项校验类型。
func TestRegisterFieldValidationInvalidFieldsAre422AndLeaveNoTrace(t *testing.T) {
	db := newDB(t)
	cases := []struct {
		name      string
		overrides []any
	}{
		{"isolation_level-bogus", []any{"isolation_level", "bogus"}},
		{"isolation_level-Strong", []any{"isolation_level", "Strong"}},
		{"isolation_level-None", []any{"isolation_level", nil}},
		{"os-freebsd", []any{"os", "freebsd"}},
		{"os-LINUX", []any{"os", "LINUX"}},
		{"os-None", []any{"os", nil}},
		{"capabilities-empty", []any{"capabilities", []any{}}},
		{"capabilities-string", []any{"capabilities", "shell"}},
		{"capabilities-blank_item", []any{"capabilities", []any{"shell", ""}}},
		{"capabilities-int_item", []any{"capabilities", []any{"shell", 1}}},
		{"capabilities-None_item", []any{"capabilities", []any{nil}}},
		{"capabilities-None", []any{"capabilities", nil}},
		{"max_concurrent_tasks-0", []any{"max_concurrent_tasks", 0}},
		{"max_concurrent_tasks-minus1", []any{"max_concurrent_tasks", -1}},
		{"max_concurrent_tasks-True", []any{"max_concurrent_tasks", true}},
		{"max_concurrent_tasks-string", []any{"max_concurrent_tasks", "2"}},
		{"max_concurrent_tasks-float", []any{"max_concurrent_tasks", 1.5}},
		{"hostname-empty", []any{"hostname", ""}},
		{"hostname-blank", []any{"hostname", "  "}},
		{"hostname-padded", []any{"hostname", " h1 "}},
		{"hostname-None", []any{"hostname", nil}},
		{"version-empty", []any{"version", ""}},
		{"version-None", []any{"version", nil}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := db.forCase(t)
			var ticket *credential.JoinTicket
			d.tx(func(tx pgx.Tx) {
				tid := seedTenant(d, tx)
				ticket = newTicket(d, tx, tid, 1, 0)
			})
			var err error
			d.tx(func(tx pgx.Tx) {
				_, err = register(d, tx, ticket.Secret, "h1", c.overrides...)
			})
			// pytest.raises(ControlError) + assert isinstance(info.value, Validation) and info.value.http_status == 422
			expectValidation(t, err)
			assertNoRegistrationTrace(d, ticket.TicketID)
		})
	}
}

// Python：TestRegisterFieldValidation::test_field_validation_happens_before_the_ticket_lookup（554）
// 字段不对时即使票据也是错的，报的仍是 422——校验全部在第一条 SQL 之前。
func TestRegisterFieldValidationFieldValidationHappensBeforeTheTicketLookup(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		_, err := register(d, tx, "bogus-secret", "h1", "isolation_level", "bogus")
		expectValidation(t, err)
	})
}

// Python：TestRegisterFieldValidation::test_unknown_os_reports_the_allowed_set（560）
func TestRegisterFieldValidationUnknownOsReportsTheAllowedSet(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		_, err := register(d, tx, "bogus-secret", "h1", "os", "plan9")
		e := expectValidation(t, err) // pytest.raises(Validation, match="harmonyos")
		if !strings.Contains(e.Message, "harmonyos") {
			t.Fatalf("os 不在枚举内的报错文案 %q 应列出允许的取值（含 harmonyos）", e.Message)
		}
	})
}

// Python：TestRegisterFieldValidation::test_all_three_isolation_levels_are_accepted（566；参数化 strong / workspace / degraded）
func TestRegisterFieldValidationAllThreeIsolationLevelsAreAccepted(t *testing.T) {
	db := newDB(t)
	for _, level := range []string{"strong", "workspace", "degraded"} {
		t.Run(level, func(t *testing.T) {
			d := db.forCase(t)
			d.tx(func(tx pgx.Tx) {
				tid := seedTenant(d, tx)
				ticket := newTicket(d, tx, tid, 1, 0)
				rw := mustRegister(d, tx, ticket.Secret, "h-"+level, "isolation_level", level)
				w, err := d.svc.GetWorker(d.ctx, tx, rw.WorkerID)
				expectNoFault(t, err)
				if w.IsolationLevel != level {
					t.Fatalf("工位行的 isolation_level = %q，应为 %s", w.IsolationLevel, level)
				}
			})
		})
	}
}

// Python：TestRegisterFieldValidation::test_every_os_kind_is_accepted（575；参数化 sorted(OS_KINDS)，7 条）
func TestRegisterFieldValidationEveryOsKindIsAccepted(t *testing.T) {
	db := newDB(t)
	for _, osName := range OSKinds() {
		t.Run(osName, func(t *testing.T) {
			d := db.forCase(t)
			d.tx(func(tx pgx.Tx) {
				tid := seedTenant(d, tx)
				ticket := newTicket(d, tx, tid, 1, 0)
				rw := mustRegister(d, tx, ticket.Secret, "h-"+osName, "os", osName)
				w, err := d.svc.GetWorker(d.ctx, tx, rw.WorkerID)
				expectNoFault(t, err)
				if w.OS != osName {
					t.Fatalf("工位行的 os = %q，应为 %s", w.OS, osName)
				}
			})
		})
	}
}
