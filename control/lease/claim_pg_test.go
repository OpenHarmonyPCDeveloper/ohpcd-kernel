package lease

// 基础：认领 / 推进 / 释放（TestClaimBasics）；能力与隔离级别的匹配（TestCapabilityMatching）。

import (
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// ─────────────────────────────────────────────────────────────
// 基础：认领 / 推进 / 释放
// ─────────────────────────────────────────────────────────────

func TestClaimBasicsClaimHappyPath(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		task := seedTask(d, tx, tid, taskOpts{})

		got := mustClaim(d, tx, tid, wid)
		expectClaimed(t, got, task)
		if got.FencingToken != 1 { // 首次认领 token 从 0→1
			t.Fatalf("首次认领的 fencing_token = %d，应为 1", got.FencingToken)
		}

		row := getTask(d, tx, task)
		if have := rowText(t, row, "status"); have != "claimed" {
			t.Fatalf("任务状态 %q，应为 \"claimed\"", have)
		}
		if have := rowText(t, row, "lease_owner"); have != wid {
			t.Fatalf("lease_owner 是 %s，应为 %s", have, wid)
		}
		if have := rowInt(t, row, "fencing_token"); have != 1 {
			t.Fatalf("库里的 fencing_token = %d，应为 1", have)
		}
		expires := taskTime(d, tx, "lease_expires_at", task)
		if !expires.Valid || !expires.Time.UTC().After(time.Now().UTC()) {
			t.Fatalf("lease_expires_at 应晚于现在：非空 = %v，值 %v", expires.Valid, expires.Time.UTC())
		}
		if have := rowInt(t, getWorker(d, tx, wid), "running_tasks"); have != 1 {
			t.Fatalf("工位 running_tasks = %d，应为 1", have)
		}
	})
}

func TestClaimBasicsClaimReturnsNoneWhenQueueEmpty(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{})
		expectNoTask(t, mustClaim(d, tx, tid, wid))
	})
}

// I1：已被认领的任务不能再被别人认领。
func TestClaimBasicsSecondWorkerCannotClaimAlreadyClaimedTask(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		w1 := seedWorker(d, tx, tid, workerOpts{})
		w2 := seedWorker(d, tx, tid, workerOpts{})
		seedTask(d, tx, tid, taskOpts{})
		if got := mustClaim(d, tx, tid, w1); got == nil {
			t.Fatal("第一个工位应当领到任务")
		}
		expectNoTask(t, mustClaim(d, tx, tid, w2))
	})
}

// 工位不能认领别的租户的任务。
func TestClaimBasicsTenantIsolation(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		t1 := seedTenant(d, tx)
		t2 := seedTenant(d, tx)
		w2 := seedWorker(d, tx, t2, workerOpts{})
		seedTask(d, tx, t1, taskOpts{}) // 任务属于 t1
		expectNoTask(t, mustClaim(d, tx, t2, w2))
	})
}

func TestClaimBasicsUnregisteredWorkerRaises(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		_, err := Claim(d.ctx, tx, tid, d.newID())
		expectLeaseError(t, err, "not registered")
	})
}

// ─────────────────────────────────────────────────────────────
// 认领的顺序
// ─────────────────────────────────────────────────────────────

// 同一次建出来的几条任务 created_at 相同：按作业在 run 里的序号（Actions 任务的 job.position）被认领，
// 没有序号的排在后面——谁先被认领不再取决于任务行在库里的物理位置。序号不是数字的当作没有，不让认领报错。
func TestClaimOrderSameCreatedAtIsBrokenByJobPosition(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		wid := seedWorker(d, tx, tid, workerOpts{maxConcurrent: 10})
		late := seedTask(d, tx, tid, taskOpts{payload: `{"type": "ci.actions", "job": {"position": 5}}`})
		plain := seedTask(d, tx, tid, taskOpts{})
		early := seedTask(d, tx, tid, taskOpts{payload: `{"type": "ci.actions", "job": {"position": 0}}`})
		junk := seedTask(d, tx, tid, taskOpts{payload: `{"type": "ci.actions", "job": {"position": "abc"}}`})
		order := make([]string, 0, 4)
		for range 4 {
			got := mustClaim(d, tx, tid, wid)
			if got == nil {
				t.Fatalf("第 %d 次认领应领到任务，得到空", len(order)+1)
			}
			order = append(order, got.TaskID)
		}
		if !slices.Equal(order[:2], []string{early, late}) {
			t.Errorf("前两次应按作业序号认领（0 在 5 之前），得到 %v", order)
		}
		if !slices.Equal(slices.Sorted(slices.Values(order[2:])), slices.Sorted(slices.Values([]string{plain, junk}))) {
			t.Errorf("后两次应是没有序号与序号不是数字的那两条（先后不限），得到 %v", order)
		}
	})
}

// ─────────────────────────────────────────────────────────────
// 能力与隔离级别的匹配
// ─────────────────────────────────────────────────────────────

// 任务要求 [shell, python]，工位只有 [shell] → 领不到。
func TestCapabilityMatchingWorkerLackingARequiredCapabilityCannotClaim(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		poor := seedWorker(d, tx, tid, workerOpts{caps: []string{"shell"}})
		seedTask(d, tx, tid, taskOpts{caps: []string{"shell", "python"}})
		expectNoTask(t, mustClaim(d, tx, tid, poor))
	})
}

// 能力恰好相等 → 匹配。
func TestCapabilityMatchingWorkerWithExactlyRequiredCapabilitiesClaims(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		w := seedWorker(d, tx, tid, workerOpts{caps: []string{"shell", "python"}})
		task := seedTask(d, tx, tid, taskOpts{caps: []string{"shell", "python"}})
		expectClaimed(t, mustClaim(d, tx, tid, w), task)
	})
}

// 工位能力是任务需求的超集——匹配成立（子集方向：required ⊆ owned）。
func TestCapabilityMatchingWorkerWithExtraCapabilitiesIsNotPenalized(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		overqualified := seedWorker(d, tx, tid, workerOpts{caps: []string{"shell", "python", "rust", "go", "browser"}})
		task := seedTask(d, tx, tid, taskOpts{caps: []string{"shell"}})
		expectClaimed(t, mustClaim(d, tx, tid, overqualified), task)
	})
}

// 队列里有能跑的和不能跑的：工位跳过不能跑的，领到能跑的那个。
func TestCapabilityMatchingAmongMixedQueueWorkerOnlyGetsWhatItCanRun(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		poor := seedWorker(d, tx, tid, workerOpts{caps: []string{"shell"}})
		seedTask(d, tx, tid, taskOpts{caps: []string{"rust"}, priority: 9}) // 优先级更高但跑不了
		runnable := seedTask(d, tx, tid, taskOpts{caps: []string{"shell"}, priority: 1})
		got := mustClaim(d, tx, tid, poor)
		if got == nil {
			t.Fatal("工位应当领到能跑的任务，得到 None")
		}
		if got.TaskID != runnable {
			t.Fatalf("领到 %s，应为 %s——高优先级但能力不匹配的任务应被跳过", got.TaskID, runnable)
		}
	})
}

// 要求 strong 的任务不落到 degraded 工位（决策 D2）。
func TestCapabilityMatchingIsolationRequirementBlocksDegradedWorker(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		degraded := seedWorker(d, tx, tid, workerOpts{isolation: "degraded"})
		seedTask(d, tx, tid, taskOpts{isolation: "strong"})
		expectNoTask(t, mustClaim(d, tx, tid, degraded))
	})
}

func TestCapabilityMatchingStrongWorkerCanTakeDegradedTask(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		strong := seedWorker(d, tx, tid, workerOpts{isolation: "strong"})
		task := seedTask(d, tx, tid, taskOpts{isolation: "degraded"})
		expectClaimed(t, mustClaim(d, tx, tid, strong), task)
	})
}

// 参数化 worker_level × requirement，共 9 条。
// 认领 SQL 的隔离匹配在 3×3 全组合上与 ADR-004 一致（与 domain/isolation.satisfies 同规则）。
func TestCapabilityMatchingIsolationMatrix(t *testing.T) {
	db := newDB(t)
	// 期望值与 domain.Satisfies 是同一条规则，先让两边互相核一遍
	cases := []struct {
		workerLevel string
		requirement string
		expected    bool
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
	for _, c := range cases {
		t.Run(c.workerLevel+"-"+c.requirement, func(t *testing.T) {
			satisfies, err := domain.Satisfies(c.workerLevel, c.requirement)
			if err != nil {
				t.Fatalf("domain.Satisfies(%s, %s) 报错：%v", c.workerLevel, c.requirement, err)
			}
			if satisfies != c.expected {
				t.Fatalf("domain.Satisfies(%s, %s) = %v，与用例表的期望 %v 不一致",
					c.workerLevel, c.requirement, satisfies, c.expected)
			}
			d := db.forCase(t)
			d.tx(func(tx pgx.Tx) {
				tid := seedTenant(d, tx)
				worker := seedWorker(d, tx, tid, workerOpts{isolation: c.workerLevel})
				task := seedTask(d, tx, tid, taskOpts{isolation: c.requirement})
				got := mustClaim(d, tx, tid, worker)
				if (got != nil) != c.expected {
					t.Fatalf("工位 %s 领要求 %s 的任务：得到 %s，期望领到 = %v",
						c.workerLevel, c.requirement, claimedRepr(got), c.expected)
				}
				if c.expected {
					expectClaimed(t, got, task)
				}
			})
		})
	}
}

// 不显式写隔离要求的任务（列默认 strong）不会落到 workspace 工位——不可信代码的兜底。
func TestCapabilityMatchingDefaultRequirementKeepsUntrustedTasksOffWorkspace(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		ws := seedWorker(d, tx, tid, workerOpts{isolation: "workspace"})
		// 不经 seedTask 的 isolation 参数：直接 INSERT，让列默认值生效
		taskID := d.newID()
		_, err := tx.Exec(d.ctx,
			"INSERT INTO tasks (task_id, tenant_id, capabilities_required, payload) "+
				"VALUES ($1, $2, '[\"shell\"]'::jsonb, '{}'::jsonb)",
			mustUUID(t, taskID), mustUUID(t, tid))
		d.must(err)
		expectNoTask(t, mustClaim(d, tx, tid, ws))
	})
}

// 枚举恰好三级（ADR-004）。
func TestCapabilityMatchingSchemaHasThreeIsolationLevels(t *testing.T) {
	d := newDB(t)
	// 裸连接，不开事务
	conn, err := d.pool.Acquire(d.ctx)
	d.must(err)
	defer conn.Release()
	var levels []string
	d.must(conn.QueryRow(d.ctx, "SELECT enum_range(NULL::isolation_level)").Scan(&levels))
	if want := []string{"strong", "workspace", "degraded"}; !slices.Equal(levels, want) {
		t.Fatalf("isolation_level 枚举是 %v，应为 %v", levels, want)
	}
}
