package lease

// 功能包经 payload.go 改写 tasks 的九个函数在真库上的表现：把停下等待的任务置为可续做或死信、改写载荷里自己的一块
// （整块、一个键、并入几个键、认领一个标记）、去掉续做内容、补记取消原因、记下花费。
// 要用样例状态（xtest_waiting / xtest_claimable）的两条用 newSampleDB，其余用 newDB；owner 一律是样例功能包的名字
// pgtest.SampleOwner。读表取证不经过被测包；并发用例的 goroutine 只把结果带回，断言全在主 goroutine。

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pgtest"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// ─────────────────────────────────────────────────────────────
// 取证与断言（只在这个文件里用）
// ─────────────────────────────────────────────────────────────

// payloadOf / costOf：payload / cost 列解成的 JSON 值（对象是 *py.OD，数组是 []any）。
func payloadOf(d *testDB, tx pgx.Tx, taskID string) any {
	d.t.Helper()
	return rowValue(d.t, getTask(d, tx, taskID), "payload")
}

func costOf(d *testDB, tx pgx.Tx, taskID string) any {
	d.t.Helper()
	return rowValue(d.t, getTask(d, tx, taskID), "cost")
}

// expectJSON：读出来的一个 JSON 值（what 是它的名字）应与 want（JSON 的文本）相同——按键集与值比，不比键序
// （jsonb 里的键序是它自己的），数字按数值比。
func expectJSON(t *testing.T, what string, got any, want string) {
	t.Helper()
	w, err := py.DecodeJSONOrdered([]byte(want))
	if err != nil {
		t.Fatalf("%s的期望值不是合法 JSON：%v", what, err)
	}
	if !jsonSame(got, w) {
		t.Fatalf("%s是 %s，应为 %s", what, jsonShow(got), jsonShow(w))
	}
}

// jsonSame：两个解出来的 JSON 值是否相同——对象按键集逐值比（不比键序），数组逐项比，数字按数值比，其余按值比。
func jsonSame(a, b any) bool {
	switch a := a.(type) {
	case *py.OD:
		b, ok := b.(*py.OD)
		if !ok || len(a.Keys) != len(b.Keys) {
			return false
		}
		for _, key := range a.Keys {
			have, exists := b.Get(key)
			if !exists || !jsonSame(a.Vals[key], have) {
				return false
			}
		}
		return true
	case []any:
		b, ok := b.([]any)
		if !ok || len(a) != len(b) {
			return false
		}
		for i := range a {
			if !jsonSame(a[i], b[i]) {
				return false
			}
		}
		return true
	case json.Number:
		b, ok := b.(json.Number)
		if !ok {
			return false
		}
		x, xOK := new(big.Rat).SetString(string(a))
		y, yOK := new(big.Rat).SetString(string(b))
		return xOK && yOK && x.Cmp(y) == 0
	}
	return a == b
}

// jsonShow：JSON 值的写法（失败信息里用）。
func jsonShow(v any) string {
	text, err := py.Dumps(v)
	if err != nil {
		return fmt.Sprintf("%T", v)
	}
	return text
}

// sameText：两个可空的文本是否相同（都是空，或都不是空且文字相同）。
func sameText(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// textShow：可空文本的写法（失败信息里用）——空按 Python 的样子写 None。
func textShow(s *string) string {
	if s == nil {
		return "None"
	}
	return *s
}

// numericOf：十进制数的文本 → pgtype.Numeric（RecordCost 的实参）；空串是空值，也就是没有上报这一项。
func numericOf(t *testing.T, text string) pgtype.Numeric {
	t.Helper()
	var n pgtype.Numeric
	if text == "" {
		return n
	}
	if err := n.Scan(text); err != nil {
		t.Fatalf("%q 不是合法的十进制数：%v", text, err)
	}
	return n
}

// claimFlagAlone：另开一个事务（另一个连接）认领标记，正常结束提交，结果与错误原样带回——在 goroutine 里调，
// 断言留给主 goroutine（同 claimAlone 的写法）。
func claimFlagAlone(ctx context.Context, d *testDB, taskID string) (bool, error) {
	var got bool
	err := control.InTx(ctx, d.pool, func(tx pgx.Tx) error {
		var inner error
		got, inner = ClaimPayloadFlag(ctx, tx, taskID, pgtest.SampleOwner, "claimed")
		return inner
	})
	return got, err
}

// waitLockWaiter：等到有别的会话在等锁（第二个事务正卡在任务行的锁上），至多 5 秒；等不到返回 false。
func waitLockWaiter(d *testDB) bool {
	d.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var waiting int
		d.must(d.pool.QueryRow(d.ctx,
			"SELECT count(*) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND wait_event_type = 'Lock'").Scan(&waiting))
		if waiting > 0 {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// ─────────────────────────────────────────────────────────────
// 停下等待 → 可续做 / 死信
// ─────────────────────────────────────────────────────────────

// Resume：停下等待的任务置为 owner 登记为可认领的状态，续做内容记进载荷里 owner 那一块的 resume 键；没给内容就把这个键
// 去掉（同一块里别的键、别的归属的块都不动）；任务不在给定的状态里时什么都不改，返回 false。
func TestResume_SetsTheClaimableStatusAndStoresTheResume(t *testing.T) {
	base := newSampleDB(t)
	resume := `{"kind": "children", "children": []}`
	cases := []struct {
		name        string
		status      string // 任务现在的状态
		payload     string
		resume      *string
		wantOK      bool
		wantStatus  string // 调用之后的状态
		wantPayload string // 调用之后的载荷
	}{
		{"给了续做内容", pgtest.SampleParked, `{"xtest": {"keep": 1}}`, &resume, true,
			pgtest.SampleClaimable, `{"xtest": {"keep": 1, "resume": {"kind": "children", "children": []}}}`},
		{"续做内容是 nil：去掉 resume 键，别的键与别的块不动", pgtest.SampleParked,
			`{"xtest": {"resume": {"old": true}, "keep": 1}, "other": {"k": "v"}}`, nil, true,
			pgtest.SampleClaimable, `{"xtest": {"keep": 1}, "other": {"k": "v"}}`},
		{"任务不在给定的状态里：什么都不改", "queued", `{"xtest": {"keep": 1}}`, &resume, false,
			"queued", `{"xtest": {"keep": 1}}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := base.forCase(t)
			d.tx(func(tx pgx.Tx) {
				tenant := seedTenant(d, tx)
				task := seedTask(d, tx, tenant, taskOpts{payload: c.payload})
				d.must(execOnly(d.ctx, tx, "UPDATE tasks SET status = $1 WHERE task_id = $2", c.status, mustUUID(t, task)))
				got, err := Resume(d.ctx, tx, task, pgtest.SampleOwner, []string{pgtest.SampleParked}, c.resume)
				d.must(err)
				if got != c.wantOK {
					t.Fatalf("Resume 返回 %v，应为 %v", got, c.wantOK)
				}
				if have := rowText(t, getTask(d, tx, task), "status"); have != c.wantStatus {
					t.Fatalf("状态是 %s，应为 %s", have, c.wantStatus)
				}
				expectJSON(t, "载荷", payloadOf(d, tx, task), c.wantPayload)
			})
		})
	}
}

// KillParked：停下等待的任务置为 dead_letter，error 是给的原因，退避时间清空、finished_at 记下；任务不在给定的状态里时
// 什么都不改，返回 false。
func TestKillParked_SetsDeadLetterWithTheReason(t *testing.T) {
	base := newSampleDB(t)
	cases := []struct {
		name   string
		status string
		wantOK bool
	}{
		{"任务在给定的状态里", pgtest.SampleParked, true},
		{"任务不在给定的状态里", "queued", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := base.forCase(t)
			d.tx(func(tx pgx.Tx) {
				tenant := seedTenant(d, tx)
				task := seedTask(d, tx, tenant, taskOpts{})
				// 先给一个将来的退避时间：置为死信之后它应当变成空（原来就是空的话看不出这一步）
				d.must(execOnly(d.ctx, tx,
					"UPDATE tasks SET status = $1, next_retry_at = now() + interval '1 hour' WHERE task_id = $2",
					c.status, mustUUID(t, task)))
				got, err := KillParked(d.ctx, tx, task, pgtest.SampleOwner, []string{pgtest.SampleParked}, "等了太久")
				d.must(err)
				if got != c.wantOK {
					t.Fatalf("KillParked 返回 %v，应为 %v", got, c.wantOK)
				}
				st := readTaskState(d, tx, task)
				if c.wantOK {
					if st.status != "dead_letter" {
						t.Fatalf("状态是 %q，应为 \"dead_letter\"", st.status)
					}
					if !st.errText.Valid {
						t.Fatal("error 应是 \"等了太久\"，却是空")
					}
					if st.errText.String != "等了太久" {
						t.Fatalf("error 是 %q，应为 \"等了太久\"", st.errText.String)
					}
					if st.nextRetryAt.Valid {
						t.Fatalf("next_retry_at 是 %s，应为空", st.nextRetryAt.Time)
					}
					if !st.finishedAt.Valid {
						t.Fatal("finished_at 应有值，却是空")
					}
					return
				}
				if st.status != c.status {
					t.Fatalf("状态是 %q，应仍是 %q", st.status, c.status)
				}
				if st.errText.Valid || !st.nextRetryAt.Valid || st.finishedAt.Valid {
					t.Fatalf("error / next_retry_at / finished_at 应仍是 (空, 有值, 空)，实际是 (%s, %v, %v)",
						textShow(&st.errText.String), st.nextRetryAt.Valid, st.finishedAt.Valid)
				}
			})
		})
	}
}

// ─────────────────────────────────────────────────────────────
// 载荷里 owner 的那一块
// ─────────────────────────────────────────────────────────────

// SetPayloadBlock：换掉载荷里 owner 那一整块——只动这一块，别的归属的块与顶层键都保留；原来没有这一块就加上；nil 是删掉
// 这一块。任务不存在时返回 false。载荷不是 JSON 对象时（直接用 SQL 造出来的行）载荷不改、返回 true：语句的 WHERE 只认
// task_id，这一行照样被更新。
func TestSetPayloadBlock_ReplacesAddsAndRemovesOnlyTheOwnersBlock(t *testing.T) {
	base := newDB(t)
	block := `{"a": 1, "b": "new"}`
	cases := []struct {
		name        string
		payload     string
		block       *string
		missing     bool // 任务不存在
		wantOK      bool
		wantPayload string
	}{
		{"替换：只换 xtest 这一块", `{"top": 1, "xtest": {"a": 0, "old": true}, "other": {"k": "v"}}`, &block, false, true,
			`{"top": 1, "xtest": {"a": 1, "b": "new"}, "other": {"k": "v"}}`},
		{"原来没有这一块：加上", `{"top": 1, "other": {"k": "v"}}`, &block, false, true,
			`{"top": 1, "xtest": {"a": 1, "b": "new"}, "other": {"k": "v"}}`},
		{"block 是 nil：删掉这一块", `{"top": 1, "xtest": {"a": 1}, "other": {"k": "v"}}`, nil, false, true,
			`{"top": 1, "other": {"k": "v"}}`},
		{"任务不存在", `{"xtest": {"a": 1}}`, &block, true, false, ``},
		{"载荷不是 JSON 对象：载荷不改", `[1, 2]`, &block, false, true, `[1, 2]`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := base.forCase(t)
			d.tx(func(tx pgx.Tx) {
				tenant := seedTenant(d, tx)
				task := seedTask(d, tx, tenant, taskOpts{payload: c.payload})
				if c.missing {
					task = d.newID()
				}
				got, err := SetPayloadBlock(d.ctx, tx, task, pgtest.SampleOwner, c.block)
				d.must(err)
				if got != c.wantOK {
					t.Fatalf("SetPayloadBlock 返回 %v，应为 %v", got, c.wantOK)
				}
				if !c.missing {
					expectJSON(t, "载荷", payloadOf(d, tx, task), c.wantPayload)
				}
			})
		})
	}
}

// SetPayloadKey：改写载荷里 owner 那一块的一个键——换掉已有的值、加上没有的键（块也没有就连同块一起加上）、nil 是删掉
// 这个键（同块的其他键保留）；要删的键本来就没有、或任务不存在时返回 false、不写。别的归属的块里同名的键不受影响。
func TestSetPayloadKey_SetsAddsAndDeletesOneKey(t *testing.T) {
	base := newDB(t)
	text, object := `"two"`, `{"n": 2}`
	cases := []struct {
		name        string
		payload     string
		key         string
		value       *string
		missing     bool // 任务不存在
		wantOK      bool
		wantPayload string
	}{
		{"替换已有的键的值", `{"xtest": {"k": "old", "keep": 1}, "other": {"k": "theirs"}}`, "k", &text, false, true,
			`{"xtest": {"k": "two", "keep": 1}, "other": {"k": "theirs"}}`},
		{"加一个新的键（块已有、键没有）", `{"xtest": {"k": "old"}, "other": {"new": 1}}`, "new", &object, false, true,
			`{"xtest": {"k": "old", "new": {"n": 2}}, "other": {"new": 1}}`},
		{"加一个新的键（块也没有：连同块一起加上）", `{"top": 1, "other": {"k": "theirs"}}`, "k", &text, false, true,
			`{"top": 1, "xtest": {"k": "two"}, "other": {"k": "theirs"}}`},
		{"删掉已有的键：同块的其他键保留", `{"xtest": {"k": "old", "keep": 1}, "other": {"k": "theirs"}}`, "k", nil, false, true,
			`{"xtest": {"keep": 1}, "other": {"k": "theirs"}}`},
		{"删一个不存在的键：返回 false，不写", `{"xtest": {"keep": 1}}`, "k", nil, false, false,
			`{"xtest": {"keep": 1}}`},
		{"任务不存在", `{"xtest": {"k": "old"}}`, "k", &text, true, false, ``},
		{"别的归属的块里同名的键不受影响", `{"xtest": {"k": "mine"}, "other": {"k": "theirs"}}`, "k", &text, false, true,
			`{"xtest": {"k": "two"}, "other": {"k": "theirs"}}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := base.forCase(t)
			d.tx(func(tx pgx.Tx) {
				tenant := seedTenant(d, tx)
				task := seedTask(d, tx, tenant, taskOpts{payload: c.payload})
				if c.missing {
					task = d.newID()
				}
				got, err := SetPayloadKey(d.ctx, tx, task, pgtest.SampleOwner, c.key, c.value)
				d.must(err)
				if got != c.wantOK {
					t.Fatalf("SetPayloadKey 返回 %v，应为 %v", got, c.wantOK)
				}
				if !c.missing {
					expectJSON(t, "载荷", payloadOf(d, tx, task), c.wantPayload)
				}
			})
		})
	}
}

// MergePayloadBlock：把 patch 里的几个键并进载荷里 owner 那一块——patch 里的键写进去（换掉同名键的值），这一块里其它的键
// 与别的归属的块都不动；这一块原来没有就加上。任务不存在时返回 false。
func TestMergePayloadBlock_MergesKeysAndKeepsTheRest(t *testing.T) {
	base := newDB(t)
	cases := []struct {
		name        string
		payload     string
		patch       string
		missing     bool // 任务不存在
		wantOK      bool
		wantPayload string
	}{
		{"并入的键换掉同名键的值，其它键留下", `{"xtest": {"a": 1, "b": 2}, "other": {"a": 1}}`, `{"a": 9, "c": 3}`,
			false, true, `{"xtest": {"a": 9, "b": 2, "c": 3}, "other": {"a": 1}}`},
		{"原来没有这一块：加上", `{"other": {"a": 1}}`, `{"a": 9, "c": 3}`,
			false, true, `{"xtest": {"a": 9, "c": 3}, "other": {"a": 1}}`},
		{"任务不存在", `{"other": {"a": 1}}`, `{"a": 9}`, true, false, ``},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := base.forCase(t)
			d.tx(func(tx pgx.Tx) {
				tenant := seedTenant(d, tx)
				task := seedTask(d, tx, tenant, taskOpts{payload: c.payload})
				if c.missing {
					task = d.newID()
				}
				got, err := MergePayloadBlock(d.ctx, tx, task, pgtest.SampleOwner, c.patch)
				d.must(err)
				if got != c.wantOK {
					t.Fatalf("MergePayloadBlock 返回 %v，应为 %v", got, c.wantOK)
				}
				if !c.missing {
					expectJSON(t, "载荷", payloadOf(d, tx, task), c.wantPayload)
				}
			})
		})
	}
}

// ClaimPayloadFlag：把载荷里 owner 那一块的 key 置为真，只有第一次做成（返回 true）；已经是真了、或任务不存在时返回 false。
// 两个事务并发时恰好一个做成：后到的那个等任务行上的锁，等第一个提交之后再做，标记已经是真的了。
func TestClaimPayloadFlag_SucceedsOnlyOnce(t *testing.T) {
	base := newDB(t)
	seeded := `{"xtest": {"keep": 1}}`
	flagged := `{"xtest": {"keep": 1, "claimed": true}}`

	t.Run("第一次做成，第二次不再做", func(t *testing.T) {
		d := base.forCase(t)
		d.tx(func(tx pgx.Tx) {
			tenant := seedTenant(d, tx)
			task := seedTask(d, tx, tenant, taskOpts{payload: seeded})
			got, err := ClaimPayloadFlag(d.ctx, tx, task, pgtest.SampleOwner, "claimed")
			d.must(err)
			if !got {
				t.Fatal("第一次认领应当做成，返回了 false")
			}
			expectJSON(t, "载荷", payloadOf(d, tx, task), flagged)
			got, err = ClaimPayloadFlag(d.ctx, tx, task, pgtest.SampleOwner, "claimed")
			d.must(err)
			if got {
				t.Fatal("标记已经是真的，第二次认领不该做成，返回了 true")
			}
			expectJSON(t, "载荷", payloadOf(d, tx, task), flagged)
		})
	})

	t.Run("任务不存在", func(t *testing.T) {
		d := base.forCase(t)
		d.tx(func(tx pgx.Tx) {
			got, err := ClaimPayloadFlag(d.ctx, tx, d.newID(), pgtest.SampleOwner, "claimed")
			d.must(err)
			if got {
				t.Fatal("任务不存在时不应做成，返回了 true")
			}
		})
	})

	t.Run("并发：两个事务各认领一次，恰好一个做成", func(t *testing.T) {
		d := base.forCase(t)
		d, cancel := d.withTimeout(time.Minute)
		defer cancel()
		var task string
		d.tx(func(tx pgx.Tx) {
			tenant := seedTenant(d, tx)
			task = seedTask(d, tx, tenant, taskOpts{payload: seeded})
		})

		// 第一个事务先做成、先不提交：任务行上的锁在它手里
		first := d.shared().Begin()
		got, err := ClaimPayloadFlag(d.ctx, first.Tx, task, pgtest.SampleOwner, "claimed")
		d.must(err)
		if !got {
			first.Rollback()
			t.Fatal("第一个事务应当做成，返回了 false")
		}
		// 第二个连接上的事务接着做：它会等任务行上的锁，放在 goroutine 里；等它真的等上了，第一个才提交
		type outcome struct {
			got bool
			err error
		}
		second := make(chan outcome, 1)
		go func() {
			got, err := claimFlagAlone(d.ctx, d, task)
			second <- outcome{got, err}
		}()
		if !waitLockWaiter(d) {
			first.Rollback()
			t.Fatal("第二个事务 5 秒内没有在等任务行上的锁")
		}
		first.Commit()
		select {
		case o := <-second:
			d.must(o.err)
			if o.got {
				t.Fatal("第一个事务已经做成并提交，第二个事务也做成了")
			}
		case <-d.ctx.Done():
			t.Fatalf("第二个事务没有结束：%v", d.ctx.Err())
		}
		d.tx(func(tx pgx.Tx) {
			expectJSON(t, "载荷", payloadOf(d, tx, task), flagged)
		})
	})
}

// ClearResume：去掉载荷里 owner 那一块的 resume 键，同块的其他键与别的归属的块不动；本来就没有这个键（整块都没有也算）时
// 返回 false。
func TestClearResume_RemovesOnlyTheResumeKey(t *testing.T) {
	base := newDB(t)
	cases := []struct {
		name        string
		payload     string
		wantOK      bool
		wantPayload string
	}{
		{"块里有 resume 和别的键：去掉 resume，别的键保留",
			`{"xtest": {"resume": {"kind": "children"}, "keep": 1}, "other": {"resume": {"x": 1}}}`,
			true, `{"xtest": {"keep": 1}, "other": {"resume": {"x": 1}}}`},
		{"块里没有 resume 键", `{"xtest": {"keep": 1}}`, false, `{"xtest": {"keep": 1}}`},
		{"整块都没有", `{"other": {"k": 1}}`, false, `{"other": {"k": 1}}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := base.forCase(t)
			d.tx(func(tx pgx.Tx) {
				tenant := seedTenant(d, tx)
				task := seedTask(d, tx, tenant, taskOpts{payload: c.payload})
				got, err := ClearResume(d.ctx, tx, task, pgtest.SampleOwner)
				d.must(err)
				if got != c.wantOK {
					t.Fatalf("ClearResume 返回 %v，应为 %v", got, c.wantOK)
				}
				expectJSON(t, "载荷", payloadOf(d, tx, task), c.wantPayload)
			})
		})
	}
}

// ─────────────────────────────────────────────────────────────
// 取消原因与花费
// ─────────────────────────────────────────────────────────────

// MarkCancelReason：给已经结束的任务补记取消原因——任务在终态（内核的终态只有 completed 与 dead_letter：任务因取消而终结
// 时进的是 dead_letter）且还没有原因时记下；任务不存在或还没有结束时什么都不改，返回 false。
// 已经有原因时原因不变，但返回的是 true：语句的条件只认「在终态」，这一行照样被更新（按代码的实际表现写）。
func TestMarkCancelReason_OnlyForAFinishedTaskWithoutReason(t *testing.T) {
	base := newDB(t)
	cases := []struct {
		name       string
		status     string
		reason     *string // 已经有的原因；nil 是没有
		missing    bool    // 任务不存在
		wantOK     bool
		wantReason *string
	}{
		{"已结束（completed）且没有原因：记下", "completed", nil, false, true, py.Strp("等了太久")},
		{"已结束（dead_letter）且没有原因：记下", "dead_letter", nil, false, true, py.Strp("等了太久")},
		{"已经有原因：原因不变", "completed", py.Strp("原来的原因"), false, true, py.Strp("原来的原因")},
		{"还没有结束（queued）：不写", "queued", nil, false, false, nil},
		{"还没有结束（running）：不写", "running", nil, false, false, nil},
		{"任务不存在", "completed", nil, true, false, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := base.forCase(t)
			d.tx(func(tx pgx.Tx) {
				tenant := seedTenant(d, tx)
				task := seedTask(d, tx, tenant, taskOpts{})
				d.must(execOnly(d.ctx, tx, "UPDATE tasks SET status = $1, cancel_reason = $2 WHERE task_id = $3",
					c.status, c.reason, mustUUID(t, task)))
				if c.missing {
					task = d.newID()
				}
				got, err := MarkCancelReason(d.ctx, tx, task, "等了太久")
				d.must(err)
				if got != c.wantOK {
					t.Fatalf("MarkCancelReason 返回 %v，应为 %v", got, c.wantOK)
				}
				if c.missing {
					return
				}
				if have := cancelReasonOf(d, tx, task); !sameText(have, c.wantReason) {
					t.Fatalf("cancel_reason 是 %s，应为 %s", textShow(have), textShow(c.wantReason))
				}
			})
		})
	}
}

// RecordCost：任务上记的花费每一项取「已有的」与「这次上报的」中较大的一个（按数值比，不按文字比）；没有上报的项是空值，
// 任务上已有的值不动；三项都没有变大（或任务不存在）时不写，返回 false。表上 cost 的缺省是
// {"money": 0.0, "token_in": 0, "token_out": 0}。
func TestRecordCost_KeepsTheLargerValueOfEachItem(t *testing.T) {
	type report struct {
		name              string
		tokenIn, tokenOut string // 十进制数的文本；空串 = 没有上报
		money             string
		wantOK            bool
		wantCost          string
	}
	base := newDB(t)
	t.Run("一项一项地取较大的值", func(t *testing.T) {
		d := base.forCase(t)
		d.tx(func(tx pgx.Tx) {
			tenant := seedTenant(d, tx)
			task := seedTask(d, tx, tenant, taskOpts{})
			expectJSON(t, "花费", costOf(d, tx, task), `{"money": 0, "token_in": 0, "token_out": 0}`)
			for _, r := range []report{
				{"上报 token_in=100（另两项空值）", "100", "", "", true, `{"money": 0, "token_in": 100, "token_out": 0}`},
				{"接着上报 token_in=50、money=1.5", "50", "", "1.5", true, `{"money": 1.5, "token_in": 100, "token_out": 0}`},
				{"三项都没有变大：不写", "50", "", "1.5", false, `{"money": 1.5, "token_in": 100, "token_out": 0}`},
				{"只上报 token_out=7（另两项空值）", "", "7", "", true, `{"money": 1.5, "token_in": 100, "token_out": 7}`},
			} {
				got, err := RecordCost(d.ctx, tx, task, numericOf(t, r.tokenIn), numericOf(t, r.tokenOut), numericOf(t, r.money))
				d.must(err)
				if got != r.wantOK {
					t.Fatalf("%s：RecordCost 返回 %v，应为 %v", r.name, got, r.wantOK)
				}
				expectJSON(t, r.name+"之后的花费", costOf(d, tx, task), r.wantCost)
			}
		})
	})
	t.Run("任务不存在", func(t *testing.T) {
		d := base.forCase(t)
		d.tx(func(tx pgx.Tx) {
			got, err := RecordCost(d.ctx, tx, d.newID(), numericOf(t, "100"), pgtype.Numeric{}, pgtype.Numeric{})
			d.must(err)
			if got {
				t.Fatal("任务不存在时不应写成，返回了 true")
			}
		})
	})
}
