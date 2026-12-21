-- 015: 重新运行 = 多次尝试（与 GitHub Actions 一致）
--
-- 背景：GitHub 的「重新运行」是同一次运行多出一次尝试——编号不变、run_attempt 加 1，不是新建一次
-- 运行。此前控制面的「重新运行」是接入层用原来的事件再建一个 run（新编号）；那个入口保留，改叫
-- 「重新触发」。这个迁移给「多次尝试」落表：
--
--   * run_jobs.attempt：这一行作业属于第几次尝试。重新运行时只为要重跑的作业插新行（尝试号是新的），
--     没有重跑的作业沿用上一次尝试的那一行（同 GitHub：没有重跑的作业保留上一次的输出）。所以
--     「一个作业当前的结果」= 同一个作业名下尝试号最大的那一行。作业名的唯一范围随之从
--     「run 内唯一」改成「run 的一次尝试内唯一」；
--   * run_attempts：每一次尝试的状态、结论、起止时间与发起人（第 1 次是触发构建的人，之后是点
--     重新运行的人）。runs 表上只有最新一次尝试的值，历史尝试从这里查。
--
-- 幂等：ADD COLUMN IF NOT EXISTS / DROP CONSTRAINT IF EXISTS / CREATE ... IF NOT EXISTS / 回填时
-- ON CONFLICT DO NOTHING，重复执行是空操作。

ALTER TABLE run_jobs ADD COLUMN IF NOT EXISTS attempt INTEGER NOT NULL DEFAULT 1;

-- 此前的作业名唯一约束是建表时没起名字的 UNIQUE (run_id, name)，PG 给它的缺省名是 run_jobs_run_id_name_key
ALTER TABLE run_jobs DROP CONSTRAINT IF EXISTS run_jobs_run_id_name_key;
-- 作业名在一次尝试内唯一；按「作业名 + 尝试号」找某个作业最新的那一行也走这个索引
CREATE UNIQUE INDEX IF NOT EXISTS run_jobs_attempt_name_uidx ON run_jobs (run_id, attempt, name);

COMMENT ON COLUMN run_jobs.attempt IS
    '这一行属于第几次尝试（首次运行是 1）。重新运行只为重跑的作业插新行，没有重跑的作业仍是上一次尝试的那一行';

CREATE TABLE IF NOT EXISTS run_attempts (
    run_id       UUID NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    attempt      INTEGER NOT NULL CHECK (attempt > 0),
    -- 与 runs.status 同一组值；一次尝试只会在结束后才成为历史，所以历史的取值都是 completed
    status       TEXT NOT NULL DEFAULT 'queued'
                 CHECK (status IN ('queued', 'action_required', 'completed')),
    conclusion   TEXT CHECK (
        conclusion IS NULL OR conclusion IN (
            'success', 'failure', 'cancelled', 'timed_out', 'skipped', 'startup_failure'
        )
    ),
    error        TEXT,
    started_at   TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    -- 第 1 次尝试是触发构建的人，之后是点重新运行的人（服务令牌调用时是 service:<名>）
    created_by   TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, attempt)
);

COMMENT ON TABLE run_attempts IS
    '一次运行的每一次尝试：runs 表上只有最新一次尝试的值，历史尝试（结论、起止时间、发起人）从这里查';
COMMENT ON COLUMN run_attempts.created_by IS
    '发起这一次尝试的人：第 1 次是触发构建的人，之后是点重新运行的人';

-- 存量 run：按 runs 表上现有的值补出第 1 次尝试的记录（它们都只跑过一次）。
-- 发起人不能直接抄 runs.created_by（那是建 run 的服务身份，如 service:ingress）：取事件上的触发人；
-- 以前「重新运行」出来的 run（事件上带 triggering_actor）第 1 次尝试是点它的那个人发起的
INSERT INTO run_attempts (run_id, attempt, status, conclusion, error, started_at, completed_at,
                          created_by, created_at)
SELECT r.run_id, r.run_attempt, r.status, r.conclusion, r.error, r.started_at, r.completed_at,
       COALESCE(NULLIF(r.event->>'triggering_actor', ''), NULLIF(r.event->>'actor', ''), r.created_by),
       r.created_at
FROM runs r
ON CONFLICT (run_id, attempt) DO NOTHING;
