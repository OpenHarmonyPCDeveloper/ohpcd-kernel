-- 007: verifications——独立验收的结论与证据（P1-SPEC §5，开发线 ver）
--
-- 每验收一次写一行：passed 是结论，detail 是证据（逐条规则的检查结果，见 verifier/rules.py）。
-- 同一任务可能有多行——验收不过 → 退避重入队 → 再次验收——「最新一条」按 started_at 取
-- （scheduler._latest_verifications）。旧的那几行不删：回放时要能看到每一次为什么没过。
--
-- 写入方只有验收器（verifier.service）。执行侧没有任何写这张表的入口。

CREATE TABLE IF NOT EXISTS verifications (
    verification_id UUID PRIMARY KEY,
    task_id         UUID NOT NULL REFERENCES tasks(task_id),
    verifier_id     TEXT NOT NULL,                 -- 验收器实例标识（主机名）
    ruleset_version TEXT NOT NULL,                 -- 'm0-1'：结论由哪一版规则集产生
    started_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at     TIMESTAMPTZ,
    passed          BOOLEAN,
    detail          JSONB NOT NULL DEFAULT '{}'
);

-- 「每个任务最新一条结论」的查询（任务列表 / 详情都带）走这个索引。
CREATE INDEX IF NOT EXISTS idx_verifications_task_latest
    ON verifications (task_id, started_at DESC);
