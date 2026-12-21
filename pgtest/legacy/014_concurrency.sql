-- 014: 并发组（workflow 的 concurrency）——同一仓库里同一组同时只跑一个 run
--
-- 背景：GitHub Actions 的 concurrency 让同一个并发组里的运行排队：新来的运行等组里正在跑的
-- 那个结束；缺省只留一个等待中的（新来的顶掉旧的），也可以写 queue: max 最多排 100 个，
-- 或者写 cancel-in-progress: true 把正在跑的那个取消。此前控制面接受了这个键但不生效。
--
--   * runs.concurrency_group：并发组名（workflow 里 group 求值之后的值）。比较不分大小写，
--     一律按小写存；空 = 这个 run 没有并发组，不受排队影响；
--   * runs.concurrency_cancel_in_progress：新来的运行是否取消组里正在跑的那个；
--   * runs.concurrency_queue：排队方式，single（缺省，组里只留一个等待中的）或 max。
--
-- 「谁在等」不加列、也不加状态：status = 'queued'、started_at 为空、没有被请求取消、
-- 且有并发组的 run 就是在排队；started_at 非空、还没结束、没有被请求取消的是正在占着组。
--
-- 幂等：ADD COLUMN IF NOT EXISTS / CREATE INDEX IF NOT EXISTS，重复执行是空操作。

ALTER TABLE runs ADD COLUMN IF NOT EXISTS concurrency_group TEXT;
ALTER TABLE runs ADD COLUMN IF NOT EXISTS concurrency_cancel_in_progress BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE runs ADD COLUMN IF NOT EXISTS concurrency_queue TEXT NOT NULL DEFAULT 'single';

COMMENT ON COLUMN runs.concurrency_group IS
    '并发组名（workflow 的 concurrency.group 求值之后的值，一律按小写存）；空 = 没有并发组。'
    ' 同一仓库里同一组同时只跑一个 run，后来的排队：status 为 queued 且 started_at 为空的就是在排队';
COMMENT ON COLUMN runs.concurrency_cancel_in_progress IS
    'true：新来的运行把组里正在跑的那个取消（concurrency.cancel-in-progress）';
COMMENT ON COLUMN runs.concurrency_queue IS
    '排队方式：single（缺省，组里只留一个等待中的运行，新来的顶掉旧的）或 max（最多排 100 个）';

-- 排队判断只看有并发组、还没结束的 run
CREATE INDEX IF NOT EXISTS idx_runs_concurrency ON runs (repo_id, concurrency_group)
    WHERE concurrency_group IS NOT NULL AND status <> 'completed';
