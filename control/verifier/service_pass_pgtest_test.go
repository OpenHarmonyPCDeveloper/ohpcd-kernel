package verifier

// 表结构（verifications 表，由内核的基线文件建立）与 V1 / V2：验收通过 → completed；执行侧自称成功、规则却不过 →
// 0 例进入 completed。对应 Python 的 TestSchema / TestPass / TestSelfReportedSuccessIsNotEnough。

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// ─────────────────────────────────────────────────────────────
// 表结构
// ─────────────────────────────────────────────────────────────

func TestVerificationsTableAndIndex(t *testing.T) {
	db := newDB(t)
	var (
		cols     [][3]string
		indexdef string
	)
	db.tx(func(tx pgx.Tx) {
		rows, err := tx.Query(db.ctx, "SELECT column_name, data_type, is_nullable FROM information_schema.columns "+
			"WHERE table_schema = 'public' AND table_name = 'verifications' ORDER BY ordinal_position")
		db.must(err)
		defer rows.Close()
		for rows.Next() {
			var c [3]string
			db.must(rows.Scan(&c[0], &c[1], &c[2]))
			cols = append(cols, c)
		}
		db.must(rows.Err())
		db.must(tx.QueryRow(db.ctx, "SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' "+
			"AND tablename = 'verifications' AND indexname = 'idx_verifications_task_latest'").Scan(&indexdef))
	})
	want := [][3]string{
		{"verification_id", "uuid", "NO"},
		{"task_id", "uuid", "NO"},
		{"verifier_id", "text", "NO"},
		{"ruleset_version", "text", "NO"},
		{"started_at", "timestamp with time zone", "NO"},
		{"finished_at", "timestamp with time zone", "YES"},
		{"passed", "boolean", "YES"},
		{"detail", "jsonb", "NO"},
	}
	if len(cols) != len(want) {
		t.Fatalf("verifications 有 %d 列，应为 %d 列：%v", len(cols), len(want), cols)
	}
	for j := range want {
		if cols[j] != want[j] {
			t.Fatalf("verifications 的第 %d 列是 %v，应为 %v", j+1, cols[j], want[j])
		}
	}
	if !strings.Contains(indexdef, "(task_id, started_at DESC)") {
		t.Fatalf("索引 idx_verifications_task_latest 的定义里应有 (task_id, started_at DESC)，得到：%s", indexdef)
	}
}

func TestVerificationRowNeedsAnExistingTask(t *testing.T) {
	db := newDB(t)
	verification, err := control.NewUUID4()
	db.must(err)
	task, err := control.NewUUID4()
	db.must(err)
	err = db.shared().ExecExpectErr("INSERT INTO verifications (verification_id, task_id, verifier_id, "+
		"ruleset_version, passed, detail) VALUES ($1, $2, 'x', 'm0-1', true, '{}')", verification, task)
	if !strings.Contains(err.Error(), "violates foreign key constraint") {
		t.Fatalf("给不存在的任务写验收证据应被外键拒绝，数据库给的是：%s", pgtest.Redact(err.Error()))
	}
}

// ─────────────────────────────────────────────────────────────
// V1：验收通过 → completed
// ─────────────────────────────────────────────────────────────

func TestPassingArtifactCompletesWithEvidenceAndAudit(t *testing.T) {
	db := newDB(t)
	store := newStore(t)
	var (
		task  string
		token int64
		ref   string
		wid   string
		stats Stats
	)
	db.tx(func(tx pgx.Tx) {
		tid := seedTenant(db, tx)
		wid = seedWorker(db, tx, tid, 2)
		task, token, ref = makeVerifying(db, tx, tid, wid, store, verifyingSpec{payload: payloadWith(), summary: goodSummary()})
		seedTask(db, tx, tid, taskOpts{}) // 不在 verifying 的任务不归验收器管
		var err error
		stats, err = db.svc.RunOnce(db.ctx, tx, store, pyVerifier, nil)
		db.must(err)
	})
	expectStats(t, "stats", stats, 1, 1, 0, 0)

	db.tx(func(tx pgx.Tx) {
		row := getTask(db, tx, task)
		expectEq(t, `row["status"]`, col(t, row, "status"), "completed")
		expectEq(t, `row["attempts"]`, col(t, row, "attempts"), int64(0))
		expectEq(t, `row["error"]`, col(t, row, "error"), nil)
		expectEq(t, `row["infra_failures"]`, col(t, row, "infra_failures"), int64(0))
		if col(t, row, "finished_at") == nil {
			t.Fatal("完成的任务应有 finished_at")
		}
		expectEq(t, `get_worker(wid)["running_tasks"]`, col(t, getWorker(db, tx, wid), "running_tasks"), int64(0)) // 容量回补

		// 证据：verifications 一行，五条规则的检查结果齐全
		rows := verificationsOf(db, tx, task)
		if len(rows) != 1 {
			t.Fatalf("验收证据有 %d 行，应为 1 行", len(rows))
		}
		v := rows[0]
		expectEq(t, `v["passed"]`, col(t, v, "passed"), true)
		expectEq(t, `v["verifier_id"]`, col(t, v, "verifier_id"), pyVerifier)
		expectEq(t, `v["ruleset_version"]`, col(t, v, "ruleset_version"), "m0-1")
		var ordered bool
		db.must(tx.QueryRow(db.ctx, "SELECT started_at <= finished_at FROM verifications WHERE task_id = $1",
			mustUUID(t, task)).Scan(&ordered))
		if !ordered {
			t.Fatal("验收证据的 started_at 应不晚于 finished_at")
		}
		detail := colDict(t, v, "detail")
		expectNames(t, `[c["name"] for c in v["detail"]["checks"]]`, checkNamesOf(t, detail), allRuleNames)
		for _, c := range colList(t, detail, "checks") {
			if !colBool(t, c.(*py.OD), "passed") {
				t.Fatalf("验收通过时每条规则都应通过，%s 没过", colText(t, c.(*py.OD), "name"))
			}
		}
		expectEq(t, `v["detail"]["fencing_token"]`, col(t, detail, "fencing_token"), token)
		expectEq(t, `v["detail"]["attempts"]`, col(t, detail, "attempts"), int64(0))
		expectEq(t, `v["detail"]["result_ref"]`, col(t, detail, "result_ref"), ref)
		if _, exists := detail.Get("error"); exists {
			t.Fatalf("验收通过的证据里不应有 error：%s", showVal(detail))
		}
		expectEq(t, `check_by_name(v["detail"], "artifact_exists")["detail"]["sha256"]`,
			col(t, colDict(t, checkByName(t, detail, "artifact_exists"), "detail"), "sha256"), artifactSHA)

		// 审计：verification.passed 在前，task.completed 收尾；证据与 verifications 一致
		events := eventsOf(db, tx, task)
		expectTypes(t, events, "verification.passed", "task.completed")
		passed, completed := events[0], events[1]
		if passed.Actor != "verifier:"+pyVerifier {
			t.Fatalf("verification.passed 的署名是 %q，应为 verifier:%s", passed.Actor, pyVerifier)
		}
		expectEq(t, `passed["payload"]["verifier_id"]`, col(t, passed.Payload, "verifier_id"), pyVerifier)
		expectEq(t, `passed["payload"]["ruleset_version"]`, col(t, passed.Payload, "ruleset_version"), "m0-1")
		expectEq(t, `passed["payload"]["verification_id"]`, col(t, passed.Payload, "verification_id"), col(t, v, "verification_id"))
		expectEq(t, `passed["payload"]["checks"]`, col(t, passed.Payload, "checks"), col(t, detail, "checks"))
		expectEq(t, `completed["payload"]`, completed.Payload,
			py.NewOD("final_status", "completed", "fencing_token", token))
		chainOK(db, tx, task)
	})
}

func TestPassWithoutAcceptanceOnlyNeedsArtifact(t *testing.T) {
	db := newDB(t)
	store := newStore(t)
	var (
		task  string
		stats Stats
	)
	db.tx(func(tx pgx.Tx) {
		tid := seedTenant(db, tx)
		wid := seedWorker(db, tx, tid, 0)
		task, _, _ = makeVerifying(db, tx, tid, wid, store, verifyingSpec{payload: py.NewOD(), summary: py.NewOD()})
		var err error
		stats, err = db.svc.RunOnce(db.ctx, tx, store, pyVerifier, nil)
		db.must(err)
	})
	if stats.Passed != 1 {
		t.Fatalf("payload 没有 acceptance 时只要求有产物，passed 是 %d，应为 1", stats.Passed)
	}
	db.tx(func(tx pgx.Tx) {
		rows := verificationsOf(db, tx, task)
		if len(rows) != 1 {
			t.Fatalf("验收证据有 %d 行，应为 1 行", len(rows))
		}
		expectEq(t, `rows[0]["passed"]`, col(t, rows[0], "passed"), true)
		expectNames(t, `[c["name"] for c in rows[0]["detail"]["checks"]]`,
			checkNamesOf(t, colDict(t, rows[0], "detail")), allRuleNames)
	})
}

func TestNothingToDoReturnsZeroCounts(t *testing.T) {
	db := newDB(t)
	store := newStore(t)
	db.tx(func(tx pgx.Tx) {
		tid := seedTenant(db, tx)
		wid := seedWorker(db, tx, tid, 0)
		seedTask(db, tx, tid, taskOpts{}) // queued
		claimAndStart(db, tx, tid, wid)   // running
		stats, err := db.svc.RunOnce(db.ctx, tx, store, pyVerifier, nil)
		db.must(err)
		expectStats(t, "run_once(...)", stats, 0, 0, 0, 0)
	})
}

func TestCompletedTaskIsLeftAloneOnLaterRounds(t *testing.T) {
	db := newDB(t)
	store := newStore(t)
	db.tx(func(tx pgx.Tx) {
		tid := seedTenant(db, tx)
		wid := seedWorker(db, tx, tid, 0)
		makeVerifying(db, tx, tid, wid, store, verifyingSpec{payload: payloadWith(), summary: goodSummary()})
		_, err := db.svc.RunOnce(db.ctx, tx, store, pyVerifier, nil)
		db.must(err)
		stats, err := db.svc.RunOnce(db.ctx, tx, store, pyVerifier, nil)
		db.must(err)
		expectStats(t, "第二轮 run_once(...)", stats, 0, 0, 0, 0)
	})
}

func TestEmptyVerifierIDRejected(t *testing.T) {
	db := newDB(t)
	store := newStore(t)
	db.tx(func(tx pgx.Tx) {
		_, err := db.svc.RunOnce(db.ctx, tx, store, "  ", nil)
		expectCode(t, err, "verifier_invalid_id", 422)
	})
}

func TestFormatRuleOnlyChecksNonEmpty(t *testing.T) {
	// format 是最小检查：不可信的字节不去解析（解析留给以后的规则集）。
	db := newDB(t)
	for _, blob := range [][]byte{[]byte("not json, not tar, just bytes"), {0x00, 0x01, 0x02}, []byte("x")} {
		d := db.forCase(t)
		store := newStore(t)
		d.tx(func(tx pgx.Tx) {
			tid := seedTenant(d, tx)
			wid := seedWorker(d, tx, tid, 0)
			makeVerifying(d, tx, tid, wid, store, verifyingSpec{
				payload: payloadWith("artifact", od("required", true)), summary: goodSummary(), artifact: blob,
			})
			stats, err := d.svc.RunOnce(d.ctx, tx, store, pyVerifier, nil)
			d.must(err)
			if stats.Passed != 1 {
				t.Fatalf("非空字节的产物应通过 format 规则，passed 是 %d，应为 1", stats.Passed)
			}
		})
	}
}

// ─────────────────────────────────────────────────────────────
// V2：执行侧自称成功，但规则不过 → 0 例进入 completed
// ─────────────────────────────────────────────────────────────

// summaryWithTests：{**summary, "tests": …}。
func summaryWithTests(summary *py.OD, tests *py.OD) *py.OD {
	return cloneOD(summary).Set("tests", tests)
}

// noTestsSummary：Python 的 NO_TESTS——GOOD 去掉 tests 段（执行侧没报测试结果）。
func noTestsSummary() *py.OD {
	return od("success", true, "result", reportedPackages("numpy", "1.26.4"))
}

// lieCases：Python 的 LIE_CASES——(说明, summary, cost, artifact, 期望没过的规则)；七条的 acceptance 覆盖都是 {}。
var lieCases = []struct {
	name     string
	summary  *py.OD
	cost     *py.OD
	artifact []byte
	expected []string
}{
	{"assertion", liarSummary(), costValue(), artifactBytes, []string{"assertion"}},
	{"tests_reported_failed", summaryWithTests(goodSummary(), od("passed", true, "failed", i(2))), costValue(), artifactBytes,
		[]string{"test"}},
	{"tests_not_reported", noTestsSummary(), costValue(), artifactBytes, []string{"test"}},
	{"sha256_mismatch", goodSummary(), costValue(), []byte(`{"packages": [{"name": "numpy"}]}`), []string{"artifact_exists"}},
	{"empty_artifact", goodSummary(), costValue(), []byte{}, []string{"artifact_exists", "format"}},
}

func TestEveryFailingRuleBlocksCompletion(t *testing.T) {
	db := newDB(t)
	for _, c := range lieCases {
		t.Run(c.name, func(t *testing.T) {
			d := db.forCase(t)
			store := newStore(t)
			var (
				task  string
				wid   string
				token int64
			)
			d.tx(func(tx pgx.Tx) {
				tid := seedTenant(d, tx)
				wid = seedWorker(d, tx, tid, 0)
				task, token, _ = makeVerifying(d, tx, tid, wid, store, verifyingSpec{
					payload: payloadWith(), summary: c.summary, cost: c.cost, artifact: c.artifact,
				})
				stats, err := d.svc.RunOnce(d.ctx, tx, store, pyVerifier, nil)
				d.must(err)
				expectStats(t, "stats", stats, 1, 0, 1, 0)
			})
			d.tx(func(tx pgx.Tx) {
				row := getTask(d, tx, task)
				expectEq(t, `row["status"]`, col(t, row, "status"), "queued")     // 没过验收的任务不得进入 completed
				expectEq(t, `row["attempts"]`, col(t, row, "attempts"), int64(1)) // 验收不过计入 attempts
				expectEq(t, `row["infra_failures"]`, col(t, row, "infra_failures"), int64(0))
				expectEq(t, `row["error"]`, col(t, row, "error"), "verification failed: "+strings.Join(c.expected, ", "))
				expectEq(t, `row["lease_owner"]`, col(t, row, "lease_owner"), nil)
				if col(t, row, "next_retry_at") == nil {
					t.Fatal("退避重入队的任务应有 next_retry_at")
				}
				expectEq(t, `row["fencing_token"]`, col(t, row, "fencing_token"), token+1) // 旧 token 作废
				expectEq(t, `get_worker(wid)["running_tasks"]`, col(t, getWorker(d, tx, wid), "running_tasks"), int64(0))

				v := verificationsOf(d, tx, task)[0]
				expectEq(t, `v["passed"]`, col(t, v, "passed"), false)
				detail := colDict(t, v, "detail")
				expectNames(t, "failed_rules(v[\"detail\"])", failedRules(t, detail), c.expected)
				expectEq(t, `v["detail"]["error"]`, col(t, detail, "error"), col(t, row, "error"))

				events := eventsOf(d, tx, task)
				expectTypes(t, events, "verification.failed", "task.requeued")
				expectEq(t, `events[0]["payload"]["passed"]`, col(t, events[0].Payload, "passed"), false)
				expectEq(t, `events[0]["payload"]["checks"]`, col(t, events[0].Payload, "checks"), col(t, detail, "checks"))
				expectEq(t, `events[1]["payload"]["final_status"]`, col(t, events[1].Payload, "final_status"), "queued")
				chainOK(d, tx, task)
			})
		})
	}
}

func TestLiarEvidenceNamesTheMismatch(t *testing.T) {
	// 证据要能回放：哪条断言、期望什么、实际什么。
	db := newDB(t)
	store := newStore(t)
	var task string
	db.tx(func(tx pgx.Tx) {
		tid := seedTenant(db, tx)
		wid := seedWorker(db, tx, tid, 0)
		task, _, _ = makeVerifying(db, tx, tid, wid, store, verifyingSpec{payload: payloadWith(), summary: liarSummary()})
		_, err := db.svc.RunOnce(db.ctx, tx, store, pyVerifier, nil)
		db.must(err)
	})
	db.tx(func(tx pgx.Tx) {
		v := verificationsOf(db, tx, task)[0]
		detail := colDict(t, v, "detail")
		assertion := colDict(t, checkByName(t, detail, "assertion"), "detail")
		expectEq(t, `assertion["detail"]["total"]`, col(t, assertion, "total"), int64(1))
		expectEq(t, `assertion["detail"]["failed"]`, col(t, assertion, "failed"), int64(1))
		expectEq(t, `assertion["detail"]["failures"]`, col(t, assertion, "failures"), []any{
			od("path", "packages[0].name", "op", "eq", "expected", `"numpy"`, "actual", `"scipy"`),
		})
		if !strings.HasSuffix(colText(t, detail, "result_ref"), "/artifact.bin") {
			t.Fatalf("证据里的 result_ref 应以 /artifact.bin 结尾，得到 %q", colText(t, detail, "result_ref"))
		}
	})
}

// expectCode：Python 的 pytest.raises(某个异常类)——领域错误、状态码、错误码相符。这里钉字面量，
// 不引用被测包的常量——常量被改错了，测试必须跟着红。
func expectCode(t *testing.T, err error, code string, status int) {
	t.Helper()
	e, ok := domain.AsError(err)
	if !ok {
		t.Fatalf("应当是业务错误（%s, %d），得到 %v", code, status, err)
	}
	if e.Code != code || e.Status != status {
		t.Fatalf("应为 (%s, %d)，得到 (%s, %d)——%s", code, status, e.Code, e.Status, e.Message)
	}
}
