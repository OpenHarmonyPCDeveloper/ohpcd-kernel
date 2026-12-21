-- 013: 取消改为「请求取消」——任务与 run 各记下被请求取消的时间
--
-- 背景：此前取消任务 = 控制面直接收回租约、把任务判成 dead_letter。工位上正在执行的那一步被直接
-- 丢掉，收尾步骤（if: always()）没有机会运行。现在改成与 Actions 一致的两步：控制面只记下
-- 「已请求取消」，租约不动；工位从心跳应答里看到 cancel_requested 后自己收尾并上报，任务才终结。
--
--   * tasks.cancel_requested_at：这条任务被请求取消的时间（空 = 没被请求过取消）；
--   * tasks.cancel_reason：请求取消时给的原因，任务因取消而终结时写进 error；
--   * runs.cancel_requested_at：整个 run 被请求取消的时间——此后不再派发新作业。
--
-- 兜底：请求取消后超过宽限期任务仍在工位上，或工位失联（租约过期），控制面按取消直接终结它。
--
-- 幂等：ADD COLUMN IF NOT EXISTS / CREATE INDEX IF NOT EXISTS，重复执行是空操作。

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS cancel_requested_at TIMESTAMPTZ;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS cancel_reason TEXT;
ALTER TABLE runs  ADD COLUMN IF NOT EXISTS cancel_requested_at TIMESTAMPTZ;

COMMENT ON COLUMN tasks.cancel_requested_at IS
    '被请求取消的时间；空 = 没被请求过取消。请求取消不收回租约：工位执行完收尾步骤、上报之后任务才终结';
COMMENT ON COLUMN tasks.cancel_reason IS '请求取消时给的原因；任务因取消而终结时写进 error';
COMMENT ON COLUMN runs.cancel_requested_at IS
    '整个 run 被请求取消的时间；非空时不再派发新作业，还没开始的作业一律记 cancelled';

-- 兜底清理（宽限期到期仍在工位上的任务）按时间扫：只扫被请求过取消、且还没终结的任务
CREATE INDEX IF NOT EXISTS idx_tasks_cancel_requested ON tasks (cancel_requested_at)
    WHERE cancel_requested_at IS NOT NULL
      AND status IN ('claimed', 'running', 'verifying', 'waiting_human');
