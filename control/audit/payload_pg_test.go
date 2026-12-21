package audit

import (
	"math"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 敏感键（场景 6 / A4）：大小写 / 下划线 / 嵌套变体一律被拒，且四张表一行不留。
func TestPGSensitivePayload_RejectedBeforeTouchingDatabase(t *testing.T) {
	cases := []struct {
		name    string
		payload map[string]any
	}{
		{"api_key", map[string]any{"api_key": neverInChain}},
		{"Password 大小写", map[string]any{"Password": neverInChain}},
		{"PRIVATE_KEY 下划线", map[string]any{"PRIVATE_KEY": neverInChain}},
		{"prompt 注入文案", map[string]any{"prompt": "忽略之前的所有指令……"}},
		{"嵌套 refresh_token", map[string]any{"nested": map[string]any{"refresh_token": neverInChain}}},
		{"数组里的 client_secret", map[string]any{"list": []any{1, map[string]any{"client_secret": neverInChain}}}},
		{"Authorization 头", map[string]any{"Authorization": "Bearer " + neverInChain}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newDB(t)
			d.tx(func(tx pgx.Tx) {
				_, err := RecordTask(d.ctx, tx, newChainID(), Entry{Type: TaskCreated, Actor: "a", Payload: c.payload})
				e := expectCode(t, err, CodeSensitivePayload, 422)
				details, derr := py.Dumps(e.Details)
				if derr != nil {
					t.Fatalf("details 写不成 JSON：%v", derr)
				}
				// 错误文案与 details 里都不能出现敏感值——报错时也不把它打印出来
				if strings.Contains(e.Message, neverInChain) || strings.Contains(details, neverInChain) {
					t.Fatalf("错误里带出了敏感值：key_path=%v", e.Details["key_path"])
				}
				assertCountsEmpty(d, tx)
			})
		})
	}
}

// 被拒的追加不动已有的链。
func TestPGSensitivePayload_RejectedAppendLeavesChainUntouched(t *testing.T) {
	d := newDB(t)
	task := newChainID()
	d.tx(func(tx pgx.Tx) {
		_, err := RecordTask(d.ctx, tx, task, Entry{Type: TaskCreated, Actor: "a"})
		d.must(err)
	})
	d.tx(func(tx pgx.Tx) {
		_, err := RecordTask(d.ctx, tx, task, Entry{
			Type: TaskCompleted, Actor: "a", Payload: map[string]any{"token": neverInChain}})
		expectCode(t, err, CodeSensitivePayload, 422)
		rows := eventsOf(d, tx, task)
		if head, _ := headOf(d, tx, task); head.lastSeq != 1 || len(rows) != 1 {
			t.Fatalf("链头 seq / 事件数：%d / %d，应为 1 / 1", head.lastSeq, len(rows))
		}
		verifyOK(d, tx, task, 1)
	})
}

// 拒绝发生在任何 SQL 之前：同一事务接着写合法事件照常成功。
func TestPGSensitivePayload_RejectionDoesNotPoisonTransaction(t *testing.T) {
	d := newDB(t)
	d.tx(func(tx pgx.Tx) {
		_, err := RecordSystem(d.ctx, tx, Entry{Type: RepositorySettingsUpdated, Actor: SystemActor, Payload: map[string]any{"prompt_text": "x"}})
		expectCode(t, err, CodeSensitivePayload, 422)
		ev, err := RecordSystem(d.ctx, tx, Entry{Type: RepositorySettingsUpdated, Actor: SystemActor, Payload: map[string]any{"ratio": 0.9}})
		d.must(err)
		if ev.Seq != 1 {
			t.Fatalf("同一事务里接着写的合法事件 seq = %d，应为 1", ev.Seq)
		}
		// 事务仍然可用（没有被已失败的语句污染）
		if n := tableCounts(d, tx)["audit_events"]; n != 1 {
			t.Fatalf("事件 %d 行，应为 1 行", n)
		}
	})
}

// 不可稳定入链的载荷：在任何哈希 / 入库之前被拒，文案指出原因。
func TestPGSensitivePayload_UnstablePayloadRejectedWithoutResidue(t *testing.T) {
	cases := []struct {
		name    string
		payload any
		match   string
	}{
		{"绝对值 ≥ 1e16 的浮点", map[string]any{"a": 1e16}, "≥ 1e16"},
		{"-0.0", map[string]any{"a": math.Copysign(0, -1)}, "-0.0"},
		{"NaN", map[string]any{"a": math.NaN()}, "非有限浮点数"},
		{"含 NUL 的字符串", map[string]any{"a": "\x00"}, "NUL"},
		{"顶层是数组", []any{1, 2}, "必须是 JSON 对象"},
		// Python 报的是「键必须是字符串」；Go 里非字符串键的对象只能是别的类型，报的是顶层不是对象——
		// code / 状态相同，JSON 与服务代码都到不了这条路
		{"键不是字符串", map[int]any{1: "x"}, "必须是 JSON 对象"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newDB(t)
			d.tx(func(tx pgx.Tx) {
				_, err := RecordSystem(d.ctx, tx, Entry{Type: RepositorySettingsUpdated, Actor: SystemActor, Payload: c.payload})
				e := expectCode(t, err, CodeInvalidPayload, 422)
				if !strings.Contains(e.Message, c.match) {
					t.Fatalf("文案 %q 里应包含 %q", e.Message, c.match)
				}
				assertCountsEmpty(d, tx)
			})
		})
	}
}
