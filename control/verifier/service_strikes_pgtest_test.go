package verifier

// 三次不过 → dead_letter；退避到期可再次认领；产物缺失 → fail_verification。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
)

// ─────────────────────────────────────────────────────────────
// 三次不过 → dead_letter；退避到期可再次认领
// ─────────────────────────────────────────────────────────────

func TestThreeFailedVerificationsDeadLetter(t *testing.T) {
	db := newDB(t)
	store := newStore(t)
	var (
		task  string
		token int64
		ref   string
		tid   string
		wid   string
	)
	db.tx(func(tx pgx.Tx) {
		tid = seedTenant(db, tx)
		wid = seedWorker(db, tx, tid, 0)
		task, token, ref = makeVerifying(db, tx, tid, wid, store,
			verifyingSpec{payload: payloadWith(), summary: liarSummary()})
		first, err := db.svc.RunOnce(db.ctx, tx, store, pyVerifier, nil)
		db.must(err)
		expectStats(t, "first", first, 1, 0, 1, 0)
	})

	tokens := []int64{token}
	rounds := []struct {
		attempt int64
		status  string
	}{{2, "queued"}, {3, "dead_letter"}}
	for _, round := range rounds {
		db.tx(func(tx pgx.Tx) { // V5：退避未到，领不到
			expectEq(t, `task_state(s, task)["status"]`, col(t, getTask(db, tx, task), "status"), "queued")
			if got := mustClaim(db, tx, tid, wid); got != nil {
				t.Fatalf("退避未到，不应领到任务，领到了 %s", got.TaskID)
			}
		})
		expireBackoff(db, task)

		db.tx(func(tx pgx.Tx) { // 到期后：同一任务、新 token、重报同一份谎言
			again, newToken := claimAndStart(db, tx, tid, wid)
			if again != task || newToken <= tokens[len(tokens)-1] {
				t.Fatalf("到期后应领到同一个任务且令牌更新：领到 %s（应为 %s），令牌 %d（应大于 %d）",
					again, task, newToken, tokens[len(tokens)-1])
			}
			tokens = append(tokens, newToken)
			db.must(lease.MarkVerifying(db.ctx, tx, fencedAt(task, wid, newToken), ref))
			stats, err := db.svc.RunOnce(db.ctx, tx, store, pyVerifier, nil)
			db.must(err)
			st := getTask(db, tx, task)
			expectStats(t, "stats", stats, 1, 0, 1, 0)
			expectEq(t, `st["attempts"]`, col(t, st, "attempts"), round.attempt)
			expectEq(t, `st["status"]`, col(t, st, "status"), round.status)
		})
	}

	db.tx(func(tx pgx.Tx) {
		row := getTask(db, tx, task)
		expectEq(t, `row["status"]`, col(t, row, "status"), "dead_letter")
		expectEq(t, `row["attempts"]`, col(t, row, "attempts"), int64(3))
		expectEq(t, `row["next_retry_at"]`, col(t, row, "next_retry_at"), nil)
		expectEq(t, `row["lease_owner"]`, col(t, row, "lease_owner"), nil)
		expectEq(t, `row["error"]`, col(t, row, "error"), "verification failed: assertion")
		expectEq(t, `get_worker(wid)["running_tasks"]`, col(t, getWorker(db, tx, wid), "running_tasks"), int64(0))
		if got := mustClaim(db, tx, tid, wid); got != nil {
			t.Fatalf("死信不再派发，却领到了 %s", got.TaskID)
		}

		rows := verificationsOf(db, tx, task)
		if len(rows) != 3 {
			t.Fatalf("三轮验收应有 3 份证据，得到 %d 份", len(rows))
		}
		for j, v := range rows {
			expectEq(t, `rows[j]["passed"]`, col(t, v, "passed"), false)
			detail := colDict(t, v, "detail")
			expectEq(t, `rows[j]["detail"]["fencing_token"]`, col(t, detail, "fencing_token"), tokens[j]) // 每份证据对应当时的租约
			expectEq(t, `rows[j]["detail"]["attempts"]`, col(t, detail, "attempts"), int64(j))
			expectEq(t, `rows[j]["verifier_id"]`, col(t, v, "verifier_id"), pyVerifier)
		}

		types := eventTypes(eventsOf(db, tx, task))
		counts := map[string]int{}
		for _, name := range types {
			counts[name]++
		}
		if counts["verification.failed"] != 3 || counts["task.requeued"] != 2 || counts["task.dead_letter"] != 1 {
			t.Fatalf("事件里 verification.failed / task.requeued / task.dead_letter 应各是 3 / 2 / 1，得到 %v", types)
		}
		if counts["task.completed"] != 0 || counts["verification.passed"] != 0 {
			t.Fatalf("三次都没过，不应出现 task.completed / verification.passed，得到 %v", types)
		}
		if n := len(types); n < 2 || types[n-2] != "verification.failed" || types[n-1] != "task.dead_letter" {
			t.Fatalf("最后两条事件应是 verification.failed、task.dead_letter，得到 %v", types)
		}
		chainOK(db, tx, task)
	})
}

func TestMaxAttemptsOneDeadLettersImmediately(t *testing.T) {
	db := newDB(t)
	store := newStore(t)
	var task string
	db.tx(func(tx pgx.Tx) {
		tid := seedTenant(db, tx)
		wid := seedWorker(db, tx, tid, 0)
		task, _, _ = makeVerifying(db, tx, tid, wid, store,
			verifyingSpec{payload: payloadWith(), summary: liarSummary()})
		db.must(execSQL(db, tx, "UPDATE tasks SET max_attempts = 1 WHERE task_id = $1", mustUUID(t, task)))
		_, err := db.svc.RunOnce(db.ctx, tx, store, pyVerifier, nil)
		db.must(err)
		st := getTask(db, tx, task)
		expectEq(t, `st["status"]`, col(t, st, "status"), "dead_letter")
		expectEq(t, `st["attempts"]`, col(t, st, "attempts"), int64(1))
	})
}

func TestPastDeadlineDeadLettersEvenOnFirstFailure(t *testing.T) {
	db := newDB(t)
	store := newStore(t)
	db.tx(func(tx pgx.Tx) {
		tid := seedTenant(db, tx)
		wid := seedWorker(db, tx, tid, 0)
		task, _, _ := makeVerifying(db, tx, tid, wid, store,
			verifyingSpec{payload: payloadWith(), summary: liarSummary()})
		db.must(execSQL(db, tx,
			"UPDATE tasks SET deadline_at = now() - interval '1 hour' WHERE task_id = $1", mustUUID(t, task)))
		_, err := db.svc.RunOnce(db.ctx, tx, store, pyVerifier, nil)
		db.must(err)
		st := getTask(db, tx, task)
		expectEq(t, `st["status"]`, col(t, st, "status"), "dead_letter")
		if text := colText(t, st, "error"); !strings.Contains(text, "deadline_exceeded") {
			t.Fatalf("过了截止时间的失败处置应带 deadline_exceeded，error 是 %q", text)
		}
	})
}

// ─────────────────────────────────────────────────────────────
// V4：产物缺失 → fail_verification
// ─────────────────────────────────────────────────────────────

func TestMissingArtifactFailsTheTask(t *testing.T) {
	db := newDB(t)
	cases := []struct {
		name       string
		noArtifact bool   // Python 的 artifact=None（没有产物）
		resultRef  string // 显式写进引用的值（空串 = 用落盘后的引用）
		post       string // 造完之后再做的一步：null / unlink
		reason     string
	}{
		{"empty_ref", true, "", "", "result_ref is empty"},
		{"null_ref", true, "", "null", "result_ref is empty"},                // 下面再把引用改成 NULL
		{"file_deleted", false, "", "unlink", "artifact not found in store"}, // 下面再删文件
		{"traversal_ref", true, "../../etc/passwd", "", "invalid artifact ref"},
		{"foreign_shape_ref", true, "not/a/ref.bin", "", "invalid artifact ref"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := db.forCase(t)
			store := newStore(t)
			d.tx(func(tx pgx.Tx) {
				tid := seedTenant(d, tx)
				wid := seedWorker(d, tx, tid, 0)
				spec := verifyingSpec{payload: payloadWith(), summary: goodSummary(), noArtifact: c.noArtifact}
				if c.resultRef != "" {
					ref := c.resultRef
					spec.resultRef = &ref
				}
				task, token, ref := makeVerifying(d, tx, tid, wid, store, spec)
				if c.post == "null" {
					d.must(execSQL(d, tx, "UPDATE tasks SET result_ref = NULL WHERE task_id = $1", mustUUID(t, task)))
				}
				if c.post == "unlink" {
					// 引用在、文件没了
					if err := os.Remove(filepath.Join(store.Root, filepath.FromSlash(ref))); err != nil {
						t.Fatalf("删不掉产物文件 %s：%v", ref, err)
					}
				}
				stats, err := d.svc.RunOnce(d.ctx, tx, store, pyVerifier, nil)
				d.must(err)
				st := getTask(d, tx, task)
				v := verificationsOf(d, tx, task)[0]
				events := eventsOf(d, tx, task)

				expectStats(t, "stats", stats, 1, 0, 1, 0)
				expectEq(t, `st["status"]`, col(t, st, "status"), "queued")
				expectEq(t, `st["attempts"]`, col(t, st, "attempts"), int64(1))
				expectEq(t, `st["error"]`, col(t, st, "error"), "artifact missing")
				expectEq(t, `st["fencing_token"]`, col(t, st, "fencing_token"), token+1)
				expectEq(t, `v["passed"]`, col(t, v, "passed"), false)
				detail := colDict(t, v, "detail")
				expectEq(t, `v["detail"]["error"]`, col(t, detail, "error"), "artifact missing")
				exists := checkByName(t, detail, "artifact_exists")
				expectEq(t, `exists["passed"]`, col(t, exists, "passed"), false)
				expectEq(t, `exists["detail"]["reason"]`, col(t, colDict(t, exists, "detail"), "reason"), c.reason)
				expectNames(t, `[c["name"] for c in v["detail"]["checks"]]`, checkNamesOf(t, detail), allRuleNames) // 其余检查照常留档
				expectTypes(t, events, "verification.failed", "task.requeued")
			})
		})
	}
}

func TestOptionalArtifactClauseDoesNotOpenABackdoor(t *testing.T) {
	// required:false + 自报成功 + 没有产物：规则函数放行，验收器仍然不过。
	db := newDB(t)
	store := newStore(t)
	db.tx(func(tx pgx.Tx) {
		tid := seedTenant(db, tx)
		wid := seedWorker(db, tx, tid, 0)
		task, _, _ := makeVerifying(db, tx, tid, wid, store, verifyingSpec{
			payload:    payloadWith("artifact", od("required", false), "assertions", []any{}),
			summary:    goodSummary(),
			noArtifact: true,
		})
		_, err := db.svc.RunOnce(db.ctx, tx, store, pyVerifier, nil)
		db.must(err)
		st := getTask(db, tx, task)
		expectEq(t, `st["status"]`, col(t, st, "status"), "queued")
		expectEq(t, `st["error"]`, col(t, st, "error"), "artifact missing")
	})
}
