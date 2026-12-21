-- 011: runs / run_jobs —— CI run 编排（AtomGit 流 Phase 1）
--
-- 背景：控制面是「Actions 服务端」的那一半。接入层把归一化事件 + 仓库里的 workflow 文件送进来，
-- 控制面编译出作业 DAG，每个作业落成一条 ci.actions 任务；任务终态回流到 run_jobs，
-- 再驱动下游作业——一个 run 直到所有作业有结论才收尾。
--
-- 幂等：同一 (租户, 投递 id, workflow 路径) 只建一个 run（webhook 至少一次投递）。
-- run_number 按仓库递增，由应用侧用咨询锁串行分配。

CREATE TABLE IF NOT EXISTS runs (
    run_id        UUID PRIMARY KEY,
    tenant_id     UUID NOT NULL REFERENCES tenants(tenant_id),
    repo_id       UUID NOT NULL REFERENCES repositories(repo_id),
    run_number    INTEGER NOT NULL CHECK (run_number > 0),
    run_attempt   INTEGER NOT NULL DEFAULT 1,
    provider      TEXT NOT NULL,
    delivery_id   TEXT NOT NULL,
    event_name    TEXT NOT NULL,
    event         JSONB NOT NULL DEFAULT '{}',      -- 归一化事件（RunEventBody）
    workflow_path TEXT NOT NULL,
    workflow_name TEXT,
    head_sha      TEXT NOT NULL DEFAULT '',
    head_ref      TEXT NOT NULL DEFAULT '',
    base_ref      TEXT,
    display_title TEXT,
    -- 持久化只记三种；in_progress 是读时按作业派生的
    status        TEXT NOT NULL DEFAULT 'queued'
                  CHECK (status IN ('queued', 'action_required', 'completed')),
    conclusion    TEXT CHECK (
        conclusion IS NULL OR conclusion IN (
            'success', 'failure', 'cancelled', 'timed_out', 'skipped', 'startup_failure'
        )
    ),
    error         TEXT,
    created_by    TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at    TIMESTAMPTZ,
    completed_at  TIMESTAMPTZ,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (repo_id, run_number),
    UNIQUE (tenant_id, delivery_id, workflow_path)
);

CREATE INDEX IF NOT EXISTS idx_runs_repo ON runs (repo_id, run_number DESC);
-- 周期兜底只扫没收尾的 run
CREATE INDEX IF NOT EXISTS idx_runs_open ON runs (updated_at) WHERE status <> 'completed';

CREATE TABLE IF NOT EXISTS run_jobs (
    job_id       UUID PRIMARY KEY,
    run_id       UUID NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    tenant_id    UUID NOT NULL REFERENCES tenants(tenant_id),
    key          TEXT NOT NULL,                      -- 作业 id（矩阵行共用）
    name         TEXT NOT NULL,                      -- 显示名（run 内唯一）
    task_id      UUID REFERENCES tasks(task_id),     -- 对应的 ci.actions 任务
    spec         JSONB NOT NULL,                     -- 编译后的作业（runs.workflow.Job）
    needs        JSONB NOT NULL DEFAULT '[]',
    -- waiting（等依赖 / 等放行）→ queued（任务已提交）→ completed（有结论）
    status       TEXT NOT NULL DEFAULT 'waiting'
                 CHECK (status IN ('waiting', 'queued', 'completed')),
    conclusion   TEXT CHECK (
        conclusion IS NULL OR conclusion IN ('success', 'failure', 'cancelled', 'timed_out', 'skipped')
    ),
    result       JSONB,                              -- Runner 写的作业结果文件（有界副本）
    outputs      JSONB NOT NULL DEFAULT '{}',        -- 作业声明的 outputs
    position     INTEGER NOT NULL DEFAULT 0,         -- 展示顺序（依赖层级）
    error        TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at   TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    UNIQUE (run_id, name),
    UNIQUE (task_id)
);

CREATE INDEX IF NOT EXISTS idx_run_jobs_run ON run_jobs (run_id, position);

COMMENT ON TABLE runs IS '一次 workflow 执行：一个事件 × 一个 workflow 文件';
COMMENT ON TABLE run_jobs IS 'run 里的一个作业（矩阵展开后的每一行各一条）；对应一条 ci.actions 任务';

-- run 的事件按 run 分链（chain_id = 'run:<run_id>'）
ALTER TABLE audit_chains DROP CONSTRAINT IF EXISTS audit_chains_chain_kind_check;
ALTER TABLE audit_chains ADD CONSTRAINT audit_chains_chain_kind_check
    CHECK (chain_kind IN ('task', 'worker', 'system', 'run'));
