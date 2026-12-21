-- 008: 工位登记「会执行的任务类型」（runner-protocol/1.0 §3.1 task_types）
--
-- 背景：认领原本只按能力子集 + 隔离级别匹配。一个只会跑 ci.job 的 Linux 工位会把没有能力要求的
-- wish.adapt 任务（种子任务都没有）领走——Runner 没有对应的执行器，只能上报失败白烧一次重试。
-- 工位登记自己带执行器的任务类型；认领时只从这些类型里挑。空数组 = 不限类型（兼容旧工位）。

ALTER TABLE workers
    ADD COLUMN IF NOT EXISTS task_types jsonb NOT NULL DEFAULT '[]'::jsonb;

COMMENT ON COLUMN workers.task_types IS '工位能执行的任务类型（payload.type）；空数组 = 不限';
