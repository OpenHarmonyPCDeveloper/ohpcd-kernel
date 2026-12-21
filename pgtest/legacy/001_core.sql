-- 001: 控制面核心表（任务/工位/租约）
-- 与基线 §2 字段一致；差异见 ADR-001（infra_failures 列）、ADR-002（verifying 状态）。

CREATE TYPE task_status AS ENUM (
    'queued', 'claimed', 'running', 'verifying', 'waiting_human',
    'completed', 'failed', 'lease_expired', 'dead_letter', 'suspended_session'
);
CREATE TYPE task_mode AS ENUM ('batch', 'resident');
CREATE TYPE os_kind AS ENUM (
    'linux', 'windows', 'macos', 'harmonyos', 'arm', 'container', 'browser'
);
CREATE TYPE isolation_level AS ENUM ('strong', 'degraded');

-- ─────────────────────────────────────────────────────────────
-- tenants / repositories：多租户与多仓库从第一天就位
-- ─────────────────────────────────────────────────────────────
CREATE TABLE tenants (
    tenant_id    UUID PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE repositories (
    repo_id      UUID PRIMARY KEY,
    tenant_id    UUID NOT NULL REFERENCES tenants(tenant_id),
    provider     TEXT NOT NULL,                 -- atomgit / github / gitee ...
    full_name    TEXT NOT NULL,                 -- owner/repo
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, provider, full_name)
);

-- ─────────────────────────────────────────────────────────────
-- workers（工位注册信息，字段固定见基线 §2）
-- ─────────────────────────────────────────────────────────────
CREATE TABLE workers (
    worker_id             UUID PRIMARY KEY,
    tenant_id             UUID NOT NULL REFERENCES tenants(tenant_id),
    hostname              TEXT NOT NULL,
    os                    os_kind NOT NULL,
    capabilities          JSONB NOT NULL DEFAULT '[]',
    max_concurrent_tasks  INTEGER NOT NULL DEFAULT 1 CHECK (max_concurrent_tasks > 0),
    available             BOOLEAN NOT NULL DEFAULT TRUE,
    version               TEXT NOT NULL,
    last_heartbeat_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    isolation_level       isolation_level NOT NULL,
    running_tasks         INTEGER NOT NULL DEFAULT 0 CHECK (running_tasks >= 0),
    registered_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_workers_claimable ON workers (tenant_id, available, isolation_level)
    WHERE available = TRUE;

-- ─────────────────────────────────────────────────────────────
-- tasks（一条任务=一行；字段名固定见基线 §2）
-- ─────────────────────────────────────────────────────────────
CREATE TABLE tasks (
    task_id               UUID PRIMARY KEY,
    tenant_id             UUID NOT NULL REFERENCES tenants(tenant_id),
    repo_id               UUID REFERENCES repositories(repo_id),
    mode                  task_mode NOT NULL DEFAULT 'batch',
    session_id            UUID,                                -- resident 归属；batch 可空
    status                task_status NOT NULL DEFAULT 'queued',
    priority              INTEGER NOT NULL DEFAULT 0,          -- 越大越优先
    capabilities_required JSONB NOT NULL DEFAULT '[]',
    payload               JSONB NOT NULL DEFAULT '{}',
    isolation_requirement isolation_level NOT NULL DEFAULT 'strong',
    credentials_scope     JSONB NOT NULL DEFAULT '[]',        -- 标签集合，永不含明文
    attempts              INTEGER NOT NULL DEFAULT 0,
    infra_failures        INTEGER NOT NULL DEFAULT 0,          -- ADR-001：仅观测告警用
    max_attempts          INTEGER NOT NULL DEFAULT 3,
    deadline_at           TIMESTAMPTZ,
    -- 租约（lease 模块是唯一写者）
    lease_owner           UUID,
    lease_expires_at      TIMESTAMPTZ,
    fencing_token         BIGINT NOT NULL DEFAULT 0,
    -- 执行产物
    checkpoint_ref        TEXT,
    result_ref            TEXT,
    cost                  JSONB NOT NULL DEFAULT '{"token_in":0,"token_out":0,"money":0.0}',
    error                 TEXT,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    enqueued_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    next_retry_at         TIMESTAMPTZ,
    CONSTRAINT chk_attempts CHECK (attempts >= 0 AND attempts <= max_attempts)
);

-- 认领查询的索引：queued + 按优先级 + 退避到期
CREATE INDEX idx_tasks_claim
    ON tasks (tenant_id, priority DESC, created_at ASC)
    WHERE status = 'queued';
CREATE INDEX idx_tasks_lease_expiry
    ON tasks (lease_expires_at)
    WHERE status IN ('claimed', 'running', 'verifying', 'waiting_human');

-- ─────────────────────────────────────────────────────────────
-- leases（租约历史；tasks 表记当前租约）
-- ─────────────────────────────────────────────────────────────
CREATE TABLE leases (
    lease_id       UUID PRIMARY KEY,
    task_id        UUID NOT NULL REFERENCES tasks(task_id),
    worker_id      UUID NOT NULL,
    fencing_token  BIGINT NOT NULL,
    issued_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ NOT NULL,
    released_at    TIMESTAMPTZ,
    CONSTRAINT uq_lease_fencing UNIQUE (task_id, fencing_token)
);
