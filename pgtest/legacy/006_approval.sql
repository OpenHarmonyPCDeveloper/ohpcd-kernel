-- 006: approval——人工审批请求（P1-SPEC §4）
--
-- 一条请求 = 工位在执行中申请的一个需要人工放行的动作。状态：
--   pending        等人决；任务同时处于 waiting_human（未决前副作用执行次数 = 0）
--   approved       已批准：任务回到 running，由请求里记录的工位 / fencing_token 继续
--   rejected       已拒绝：任务进 dead_letter（终态，不重试）
--   auto_rejected  疑似提示注入：不进人工队列，任务直接 dead_letter
--   cancelled      系统作废：任务已离开 waiting_human，这条请求失去了意义
--
-- 与规格书 DDL 的差异：risk 多一个取值约束（与 approval/policy.py 的三个级别一致），
-- 防止写入没登记过的风险级别。

CREATE TABLE IF NOT EXISTS approval_requests (
    request_id        UUID PRIMARY KEY,
    task_id           UUID NOT NULL REFERENCES tasks(task_id),
    -- 申请时持有租约的工位与 fencing_token。decide 批准时把它们原样回传给 lease：
    -- 批准只对「申请时那一代租约」有效，租约换代后旧请求自动失效（FencingConflict）。
    worker_id         UUID NOT NULL,
    fencing_token     BIGINT NOT NULL,
    action            TEXT NOT NULL,
    target            TEXT,
    reason            TEXT,
    risk              TEXT NOT NULL DEFAULT 'unknown'
                      CHECK (risk IN ('destructive', 'side_effect', 'unknown')),
    -- 疑似注入时命中的筛查规则名；不是申请原文（原文只留在本表的 target / reason 列）
    injection_signals JSONB NOT NULL DEFAULT '[]',
    status            TEXT NOT NULL DEFAULT 'pending'
                      CHECK (status IN ('pending', 'approved', 'rejected',
                                        'auto_rejected', 'cancelled')),
    requested_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at        TIMESTAMPTZ,
    -- 审批人用户名；自动拒绝与系统作废为 'system'
    decided_by        TEXT,
    decision_note     TEXT
);

-- 待审队列按申请时间先进先出。部分索引只覆盖 pending：队列再大、历史再多，
-- 取待审列表也只扫未决的那几行。
CREATE INDEX IF NOT EXISTS idx_approval_pending
    ON approval_requests (requested_at) WHERE status = 'pending';
