-- 010: tasks.idempotency_key —— 提交幂等
--
-- 背景：CI 接入层收到 webhook 后向控制面建任务。webhook 投递是「至少一次」，接入层重试、
-- AtomGit 重发都会让同一事件建出两个任务（CI 跑两遍）。能保证「只建一次」的只有控制面：
-- 提交时带 idempotency_key，同一租户内唯一；重投同一个键返回已建的那条任务。
--
-- 部分唯一索引：只有带键的任务参与唯一性——管理员手工提交的任务、老数据都不受影响。
-- 幂等：ADD COLUMN IF NOT EXISTS / CREATE INDEX IF NOT EXISTS，重复执行是空操作。

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS idempotency_key TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_idempotency_key
    ON tasks (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

COMMENT ON COLUMN tasks.idempotency_key IS
    '提交幂等键：同一租户内唯一，重投返回已建的任务（接入层用 <来源>:<仓库>:<事件类型>:<事件 id>）';
