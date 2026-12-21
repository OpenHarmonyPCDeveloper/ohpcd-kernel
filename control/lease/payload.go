package lease

// 功能包经这些函数改写内核的 tasks 表（设计文档 docs/server-split.md 第 6.6 节）：把停下等待的任务置为可续做或死信、
// 改写载荷里自己的一块（整块、一个键、并进几个键、认领一个标记）、补记取消原因、记下花费。功能包不直接写 tasks。
// 任务树的成员关系（树、父任务、深度）在功能包自己的扩展表里，不经过这里。
//
// 载荷的顶层键归各个功能包：功能包只能改写自己那一块（owner 是它登记的名字），续做内容放在那一块的 resume 键里。
// PayloadStatements 把这里发往数据库的几条语句列给别的包的回放测试，让它们认得出经这些函数发出的语句。

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// parkedOf：核对 from 里的每个状态都是 owner 登记为「停下等待」的。
func parkedOf(owner string, from []string) ([]string, error) {
	if len(from) == 0 {
		return nil, LeaseError("lease: 没有给出任务现在的状态")
	}
	for _, s := range from {
		if domain.StatusOwner(s) != owner || !domain.IsParked(s) {
			return nil, LeaseError("lease: " + owner + " 没有把状态 " + s + " 登记为停下等待")
		}
	}
	return from, nil
}

// claimableOf：owner 登记为「可认领」的状态，应当恰好有一个。
func claimableOf(owner string) (string, error) {
	var found []string
	for _, s := range domain.StatusesOf(owner) {
		if domain.IsClaimable(s) {
			found = append(found, s)
		}
	}
	if len(found) != 1 {
		return "", LeaseError(fmt.Sprintf("lease: %s 登记为可认领的状态有 %d 个，应当只有 1 个", owner, len(found)))
	}
	return found[0], nil
}

// resumeTask：停下等待 → 可续做。续做内容（JSON 的文本）写进载荷里 owner 那一块的 resume 键；没有内容就把这个键去掉。
// 按状态筛选的参数先转成文本数组、再转成枚举 task_status 的数组：枚举与文本数组之间没有比较的运算符。
var resumeTask = control.MustCompile(`
    UPDATE tasks
    SET status = :status,
        payload = jsonb_set(payload, ARRAY[CAST(:owner AS text)],
            (` + payloadBlock + ` - 'resume')
            || CASE WHEN CAST(:resume AS jsonb) IS NULL THEN '{}'::jsonb
                    ELSE jsonb_build_object('resume', CAST(:resume AS jsonb)) END,
            true),
        updated_at = now()
    WHERE task_id = :task_id
      AND status = ANY(CAST(CAST(:from AS text[]) AS task_status[]))
`)

// Resume：置为可续做。处于 from 这几个「停下等待」状态的任务，置为 owner 登记为可认领的状态；resume 是续做时要带的
// 内容（JSON 对象的文本，没有就是 nil），记进载荷里 owner 那一块。任务不在这些状态里时什么都不改，返回 false。
func Resume(ctx context.Context, tx pgx.Tx, taskID, owner string, from []string, resume *string) (bool, error) {
	statuses, err := parkedOf(owner, from)
	if err != nil {
		return false, err
	}
	status, err := claimableOf(owner)
	if err != nil {
		return false, err
	}
	task, err := parseID(taskID, "task_id")
	if err != nil {
		return false, err
	}
	values, err := resumeTask.Args(map[string]any{
		"task_id": task, "owner": owner, "from": statuses, "status": status, "resume": resume,
	})
	if err != nil {
		return false, err
	}
	ct, err := tx.Exec(ctx, resumeTask.SQL, values...)
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() == 1, nil
}

// killParkedTask：停下等待 → dead_letter，写明原因。
var killParkedTask = control.MustCompile(`
    UPDATE tasks
    SET status = 'dead_letter', error = :error, next_retry_at = NULL,
        finished_at = now(), updated_at = now()
    WHERE task_id = :task_id
      AND status = ANY(CAST(CAST(:from AS text[]) AS task_status[]))
`)

// KillParked：置为死信。处于 from 这几个「停下等待」状态的任务置为 dead_letter，errorText 是写明的原因。
// 任务不在这些状态里时什么都不改，返回 false。
func KillParked(ctx context.Context, tx pgx.Tx, taskID, owner string, from []string, errorText string) (bool, error) {
	statuses, err := parkedOf(owner, from)
	if err != nil {
		return false, err
	}
	task, err := parseID(taskID, "task_id")
	if err != nil {
		return false, err
	}
	values, err := killParkedTask.Args(map[string]any{"task_id": task, "from": statuses, "error": errorText})
	if err != nil {
		return false, err
	}
	ct, err := tx.Exec(ctx, killParkedTask.SQL, values...)
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() == 1, nil
}

// setPayloadBlockTask：改写载荷里 owner 那一块（block 是 JSON 对象的文本）；block 为空就把这一块删掉。
var setPayloadBlockTask = control.MustCompile(`
    UPDATE tasks
    SET payload = CASE WHEN jsonb_typeof(payload) <> 'object' THEN payload
                       WHEN CAST(:block AS jsonb) IS NULL THEN payload - CAST(:owner AS text)
                       ELSE jsonb_set(payload, ARRAY[CAST(:owner AS text)], CAST(:block AS jsonb), true) END,
        updated_at = now()
    WHERE task_id = :task_id
`)

// SetPayloadBlock：改写载荷的一块。block 是 JSON 对象的文本，换掉载荷里 owner 那一整块（原来没有这一块就加上）；
// nil 是删掉这一块。任务不存在时返回 false。
func SetPayloadBlock(ctx context.Context, tx pgx.Tx, taskID, owner string, block *string) (bool, error) {
	task, err := parseID(taskID, "task_id")
	if err != nil {
		return false, err
	}
	values, err := setPayloadBlockTask.Args(map[string]any{"task_id": task, "owner": owner, "block": block})
	if err != nil {
		return false, err
	}
	ct, err := tx.Exec(ctx, setPayloadBlockTask.SQL, values...)
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() == 1, nil
}

// setPayloadKeyTask：改写载荷里 owner 那一块的一个键（value 是 JSON 的文本）；value 为空就把这个键删掉——这一块里
// 本来就没有这个键时不写（见 WHERE）。
var setPayloadKeyTask = control.MustCompile(`
    UPDATE tasks
    SET payload = jsonb_set(payload, ARRAY[CAST(:owner AS text)],
            CASE WHEN CAST(:value AS jsonb) IS NULL
                 THEN ` + payloadBlock + ` - CAST(:key AS text)
                 ELSE ` + payloadBlock + ` || jsonb_build_object(CAST(:key AS text), CAST(:value AS jsonb)) END,
            CAST(:value AS jsonb) IS NOT NULL),
        updated_at = now()
    WHERE task_id = :task_id
      AND (CAST(:value AS jsonb) IS NOT NULL
           OR payload #> ARRAY[CAST(:owner AS text), CAST(:key AS text)] IS NOT NULL)
`)

// SetPayloadKey：改写载荷里 owner 那一块的一个键。value 是 JSON 的文本（比如 `"true"`、`123`、`{"a":1}`），换掉这一块里
// key 这个键（这一块或这个键原来没有就加上）；nil 是删掉这个键。什么都没改（任务不存在，或者要删的键本来就没有）时
// 返回 false。
func SetPayloadKey(ctx context.Context, tx pgx.Tx, taskID, owner, key string, value *string) (bool, error) {
	task, err := parseID(taskID, "task_id")
	if err != nil {
		return false, err
	}
	values, err := setPayloadKeyTask.Args(map[string]any{"task_id": task, "owner": owner, "key": key, "value": value})
	if err != nil {
		return false, err
	}
	ct, err := tx.Exec(ctx, setPayloadKeyTask.SQL, values...)
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() == 1, nil
}

// mergePayloadBlockTask：把 patch 里的几个键并进载荷里 owner 那一块——patch 里的键写进去（换掉同名键的值），这一块里
// 其它的键不动。
var mergePayloadBlockTask = control.MustCompile(`
    UPDATE tasks
    SET payload = jsonb_set(payload, ARRAY[CAST(:owner AS text)], ` + payloadBlock + ` || CAST(:patch AS jsonb), true),
        updated_at = now()
    WHERE task_id = :task_id
`)

// MergePayloadBlock：合并进载荷的一块。patch 是 JSON 对象的文本，它的每个键写进载荷里 owner 那一块（换掉同名键的
// 值），这一块里其它的键不动（这一块原来没有就加上）。任务不存在时返回 false。
func MergePayloadBlock(ctx context.Context, tx pgx.Tx, taskID, owner, patch string) (bool, error) {
	task, err := parseID(taskID, "task_id")
	if err != nil {
		return false, err
	}
	values, err := mergePayloadBlockTask.Args(map[string]any{"task_id": task, "owner": owner, "patch": patch})
	if err != nil {
		return false, err
	}
	ct, err := tx.Exec(ctx, mergePayloadBlockTask.SQL, values...)
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() == 1, nil
}

// claimPayloadFlagTask：把载荷里 owner 那一块的 key 置为真；它已经是真的时不写（见 WHERE）。
var claimPayloadFlagTask = control.MustCompile(`
    UPDATE tasks
    SET payload = jsonb_set(payload, ARRAY[CAST(:owner AS text)],
            ` + payloadBlock + ` || jsonb_build_object(CAST(:key AS text), 'true'::jsonb), true),
        updated_at = now()
    WHERE task_id = :task_id
      AND COALESCE(payload #> ARRAY[CAST(:owner AS text), CAST(:key AS text)], 'false'::jsonb) <> 'true'::jsonb
`)

// ClaimPayloadFlag：认领载荷里的一个标记。把载荷里 owner 那一块的 key 置为真。它已经是真的（或任务不存在）时什么都
// 不做，返回 false；做成返回 true。两次并发的调用只有一次做成——要「只做一次」的事靠它去重。
func ClaimPayloadFlag(ctx context.Context, tx pgx.Tx, taskID, owner, key string) (bool, error) {
	task, err := parseID(taskID, "task_id")
	if err != nil {
		return false, err
	}
	values, err := claimPayloadFlagTask.Args(map[string]any{"task_id": task, "owner": owner, "key": key})
	if err != nil {
		return false, err
	}
	ct, err := tx.Exec(ctx, claimPayloadFlagTask.SQL, values...)
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() == 1, nil
}

// resumeKey：续做内容在功能包那一块里的键名。
const resumeKey = "resume"

// ClearResume：去掉续做内容（载荷里 owner 那一块的 resume 键）。本来就没有时什么都不改，返回 false。
func ClearResume(ctx context.Context, tx pgx.Tx, taskID, owner string) (bool, error) {
	return SetPayloadKey(ctx, tx, taskID, owner, resumeKey, nil)
}

// markCancelReasonTask：给已经结束的任务补记取消原因（已经有原因的不改）。
var markCancelReasonTask = control.MustCompile(`
    UPDATE tasks SET cancel_reason = COALESCE(cancel_reason, :reason), updated_at = now()
    WHERE task_id = :task_id AND status = ANY(CAST(CAST(:terminal AS text[]) AS task_status[]))
`)

// MarkCancelReason：补记取消原因。任务已经结束（终态）时记下 reason；已经有原因的不改。任务不存在或还没有结束时
// 什么都不改，返回 false。
func MarkCancelReason(ctx context.Context, tx pgx.Tx, taskID, reason string) (bool, error) {
	task, err := parseID(taskID, "task_id")
	if err != nil {
		return false, err
	}
	values, err := markCancelReasonTask.Args(map[string]any{
		"task_id": task, "reason": reason, "terminal": domain.StatusesOfClass(domain.ClassTerminal),
	})
	if err != nil {
		return false, err
	}
	ct, err := tx.Exec(ctx, markCancelReasonTask.SQL, values...)
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() == 1, nil
}

// recordCostTask：把这一次的花费记到任务到目前为止的花费上——三项各自取「已有的」与「这次的」中较大的一个。
// 没有任何一项变大时不写。
var recordCostTask = control.MustCompile(`
    UPDATE tasks
    SET cost = (CASE WHEN jsonb_typeof(cost) = 'object' THEN cost ELSE '{}'::jsonb END)
              || jsonb_build_object(
            'token_in',  GREATEST(COALESCE((cost->>'token_in')::numeric, 0),
                                  COALESCE(CAST(:token_in AS numeric),
                                           (cost->>'token_in')::numeric, 0)),
            'token_out', GREATEST(COALESCE((cost->>'token_out')::numeric, 0),
                                  COALESCE(CAST(:token_out AS numeric),
                                           (cost->>'token_out')::numeric, 0)),
            'money',     GREATEST(COALESCE((cost->>'money')::numeric, 0),
                                  COALESCE(CAST(:money AS numeric),
                                           (cost->>'money')::numeric, 0))),
        updated_at = now()
    WHERE task_id = :task_id
      AND (COALESCE((cost->>'token_in')::numeric, 0) < COALESCE(CAST(:token_in AS numeric), 0)
        OR COALESCE((cost->>'token_out')::numeric, 0) < COALESCE(CAST(:token_out AS numeric), 0)
        OR COALESCE((cost->>'money')::numeric, 0) < COALESCE(CAST(:money AS numeric), 0))
    `)

// RecordCost：记下任务到目前为止的花费。tokenIn、tokenOut、money 是这一次上报的累计值（十进制数；没有上报的项是
// pgtype.Numeric{}，也就是空值，任务上已有的值不动），任务上记的每一项是已有的值与这次的值中较大的一个。三项都没有
// 变大（或任务不存在）时不写，返回 false。
func RecordCost(ctx context.Context, tx pgx.Tx, taskID string, tokenIn, tokenOut, money pgtype.Numeric) (bool, error) {
	task, err := parseID(taskID, "task_id")
	if err != nil {
		return false, err
	}
	values, err := recordCostTask.Args(map[string]any{
		"task_id": task, "token_in": tokenIn, "token_out": tokenOut, "money": money,
	})
	if err != nil {
		return false, err
	}
	ct, err := tx.Exec(ctx, recordCostTask.SQL, values...)
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() == 1, nil
}

// PayloadStatements：改写载荷、补记取消原因、记下花费这几件事发往数据库的语句，按动作的名字列出。给别的包的回放
// 测试用：它们收到的是展开成 $n 的语句，要从这里认出是哪一条、实参各叫什么。
func PayloadStatements() map[string]*control.Stmt {
	return map[string]*control.Stmt{
		"resume":              resumeTask,
		"kill_parked":         killParkedTask,
		"set_payload_block":   setPayloadBlockTask,
		"set_payload_key":     setPayloadKeyTask,
		"merge_payload_block": mergePayloadBlockTask,
		"claim_payload_flag":  claimPayloadFlagTask,
		"mark_cancel_reason":  markCancelReasonTask,
		"record_cost":         recordCostTask,
	}
}
