-- 0033: 内核的基线文件——建立内核的全部表、列、索引与枚举类型。
--
-- 服务端拆分（docs/server-split.md 第 5.4 节）之后，迁移文件按归属分成内核、CI、AI 三份，版本号各用一段
-- （内核 1–999，CI 1001–1999，AI 2001–2999），文件名里的编号写四位，每份以一条基线文件开头。
-- 这一份接在拆分前的 032 之后；内核之后的迁移从 034 起编号。
--
-- 每条语句都写成「不存在才建」，所以两种库走的是同一个文件：
--   * 拆分前的版本已经升到 032 的库：对象都在，这个文件只补建一个索引（idx_tasks_claimable），并在登记表里记一行；
--   * 全新的库：这个文件建出内核的全部表。
--
-- 内容是拆分前 001–032 建出的结构里归内核的部分：在测试库上按那 30 个文件建到 032，导出结构，再改成「不存在才建」
-- 的写法。与拆分前相比只有下面几处不同，都是拆分本身的要求：
--   * tasks 上 AI 专用的 10 列不在了，它们在 AI 功能包的扩展表 ai_task_ext 里；resume 不再是一列，续做内容记在
--     任务载荷里 AI 的那一块（payload.ai.resume）；
--   * task_status 里只有内核自己的 10 个取值；功能包登记的状态由迁移程序在执行功能包的文件之前加进枚举；
--   * 审计链的类别只有 task、worker、system 三种；构建（run）这一种由 CI 功能包的基线文件加进去；
--   * tasks 上多一个索引 idx_tasks_claimable：认领除了在排队中的任务里选，还要在功能包登记为可认领的状态里选
--     （docs/server-split.md 第 6.3 节），idx_tasks_claim 只管排队中的任务，而功能包的迁移不能在内核的表上建索引。
--
-- 重复执行是空操作。

DO $$
BEGIN
    CREATE TYPE isolation_level AS ENUM (
        'strong',
        'workspace',
        'degraded'
        );
EXCEPTION
    WHEN duplicate_object THEN NULL;  -- 类型已经存在（拆分前的版本建过）
END
$$;

DO $$
BEGIN
    CREATE TYPE os_kind AS ENUM (
        'linux',
        'windows',
        'macos',
        'harmonyos',
        'arm',
        'container',
        'browser'
        );
EXCEPTION
    WHEN duplicate_object THEN NULL;  -- 类型已经存在（拆分前的版本建过）
END
$$;

DO $$
BEGIN
    CREATE TYPE task_mode AS ENUM (
        'batch',
        'resident'
        );
EXCEPTION
    WHEN duplicate_object THEN NULL;  -- 类型已经存在（拆分前的版本建过）
END
$$;

DO $$
BEGIN
    CREATE TYPE task_status AS ENUM (
        'queued',
        'claimed',
        'running',
        'verifying',
        'waiting_human',
        'completed',
        'failed',
        'lease_expired',
        'dead_letter',
        'suspended_session'
        );
EXCEPTION
    WHEN duplicate_object THEN NULL;  -- 类型已经存在（拆分前的版本建过）
END
$$;

CREATE TABLE IF NOT EXISTS approval_requests (
    request_id uuid NOT NULL,
    task_id uuid NOT NULL,
    worker_id uuid NOT NULL,
    fencing_token bigint NOT NULL,
    action text NOT NULL,
    target text,
    reason text,
    risk text DEFAULT 'unknown'::text NOT NULL,
    injection_signals jsonb DEFAULT '[]'::jsonb NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    decided_at timestamp with time zone,
    decided_by text,
    decision_note text,
    CONSTRAINT approval_requests_risk_check CHECK ((risk = ANY (ARRAY['destructive'::text, 'side_effect'::text, 'unknown'::text]))),
    CONSTRAINT approval_requests_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'approved'::text, 'rejected'::text, 'auto_rejected'::text, 'cancelled'::text])))
);

CREATE TABLE IF NOT EXISTS audit_anchor_leaves (
    anchor_id uuid NOT NULL,
    chain_id text NOT NULL,
    entry_hash text NOT NULL,
    seq bigint NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_anchors (
    anchor_id uuid NOT NULL,
    anchor_seq bigint NOT NULL,
    window_start timestamp with time zone NOT NULL,
    window_end timestamp with time zone NOT NULL,
    chain_count integer NOT NULL,
    merkle_root text NOT NULL,
    prev_anchor_hash text,
    anchor_hash text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_at_iso text NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_chains (
    chain_id text NOT NULL,
    chain_kind text NOT NULL,
    last_seq bigint DEFAULT 0 NOT NULL,
    last_entry_hash text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT audit_chains_chain_kind_check CHECK ((chain_kind = ANY (ARRAY['task'::text, 'worker'::text, 'system'::text]))),
    CONSTRAINT audit_chains_last_seq_check CHECK ((last_seq >= 0))
);

CREATE TABLE IF NOT EXISTS audit_events (
    chain_id text NOT NULL,
    seq bigint NOT NULL,
    event_type text NOT NULL,
    actor text NOT NULL,
    payload jsonb NOT NULL,
    payload_digest text NOT NULL,
    prev_hash text NOT NULL,
    entry_hash text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    created_at_iso text NOT NULL,
    CONSTRAINT audit_events_seq_check CHECK ((seq >= 1))
);

CREATE TABLE IF NOT EXISTS credential_grants (
    grant_id uuid NOT NULL,
    task_id uuid NOT NULL,
    worker_id uuid NOT NULL,
    label text NOT NULL,
    jti text NOT NULL,
    issued_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    status text DEFAULT 'active'::text NOT NULL,
    revoked_at timestamp with time zone,
    revoke_reason text,
    CONSTRAINT credential_grants_status_check CHECK ((status = ANY (ARRAY['active'::text, 'revoked'::text, 'expired'::text])))
);

CREATE TABLE IF NOT EXISTS join_tickets (
    ticket_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    secret_hash text NOT NULL,
    max_uses integer DEFAULT 1 NOT NULL,
    used_count integer DEFAULT 0 NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    created_by text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    worker_group_id uuid,
    hostname text,
    CONSTRAINT join_tickets_check CHECK ((used_count <= max_uses)),
    CONSTRAINT join_tickets_hostname_check CHECK (((char_length(hostname) >= 1) AND (char_length(hostname) <= 253))),
    CONSTRAINT join_tickets_max_uses_check CHECK ((max_uses >= 1)),
    CONSTRAINT join_tickets_used_count_check CHECK ((used_count >= 0))
);

CREATE TABLE IF NOT EXISTS leases (
    lease_id uuid NOT NULL,
    task_id uuid NOT NULL,
    worker_id uuid NOT NULL,
    fencing_token bigint NOT NULL,
    issued_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    released_at timestamp with time zone
);

CREATE TABLE IF NOT EXISTS repo_access_request_tokens (
    request_id uuid NOT NULL,
    ciphertext bytea NOT NULL,
    iv bytea NOT NULL,
    master_key_id text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS repo_access_requests (
    request_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    provider text NOT NULL,
    full_name text NOT NULL,
    purpose text,
    term_days integer NOT NULL,
    requested_by text NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    note text,
    decided_by text,
    decided_at timestamp with time zone,
    repo_id uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT repo_access_requests_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'approved'::text, 'rejected'::text, 'cancelled'::text]))),
    CONSTRAINT repo_access_requests_term_days_check CHECK (((term_days >= 1) AND (term_days <= 365)))
);

CREATE TABLE IF NOT EXISTS repo_forge_tokens (
    repo_id uuid NOT NULL,
    ciphertext bytea NOT NULL,
    iv bytea NOT NULL,
    master_key_id text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_by text NOT NULL
);

CREATE TABLE IF NOT EXISTS repo_members (
    repo_id uuid NOT NULL,
    username text NOT NULL,
    username_lower text NOT NULL,
    role text NOT NULL,
    added_by text,
    added_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT repo_members_role_check CHECK ((role = ANY (ARRAY['owner'::text, 'maintainer'::text, 'reader'::text])))
);

CREATE TABLE IF NOT EXISTS repo_variables (
    repo_id uuid NOT NULL,
    name text NOT NULL,
    value text NOT NULL,
    updated_by text,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS repositories (
    repo_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    provider text NOT NULL,
    full_name text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    status text DEFAULT 'approved'::text NOT NULL,
    requested_by text,
    purpose text,
    expires_at timestamp with time zone,
    min_isolation_level text DEFAULT 'strong'::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_by text,
    visibility text,
    visibility_checked_at timestamp with time zone,
    source_supported boolean,
    source_method text,
    source_archive_prefix text,
    source_git_url text,
    platform_public boolean,
    public_listing boolean DEFAULT false NOT NULL,
    CONSTRAINT repositories_min_isolation_level_check CHECK ((min_isolation_level = ANY (ARRAY['strong'::text, 'workspace'::text, 'degraded'::text]))),
    CONSTRAINT repositories_status_check CHECK ((status = ANY (ARRAY['approved'::text, 'suspended'::text]))),
    CONSTRAINT repositories_visibility_check CHECK ((visibility = ANY (ARRAY['public'::text, 'private'::text])))
);

CREATE TABLE IF NOT EXISTS repository_webhook_keys (
    key_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    repo_id uuid NOT NULL,
    label text NOT NULL,
    fingerprint text NOT NULL,
    ciphertext bytea,
    iv bytea,
    master_key_id text,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone,
    revoked_by text
);

CREATE TABLE IF NOT EXISTS schema_migrations (
    version integer NOT NULL,
    filename text NOT NULL,
    applied_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS secrets (
    secret_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    label text NOT NULL,
    ciphertext bytea NOT NULL,
    iv bytea NOT NULL,
    key_id text NOT NULL,
    description text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_by text
);

CREATE TABLE IF NOT EXISTS task_credentials (
    credential_id uuid NOT NULL,
    task_id uuid NOT NULL,
    worker_id uuid NOT NULL,
    fencing_token bigint NOT NULL,
    jti text NOT NULL,
    issued_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    status text DEFAULT 'active'::text NOT NULL,
    revoked_at timestamp with time zone,
    revoke_reason text,
    token_hash text NOT NULL,
    issued_for text NOT NULL,
    CONSTRAINT task_credentials_issued_for_check CHECK ((issued_for = ANY (ARRAY['claim'::text, 'renew'::text]))),
    CONSTRAINT task_credentials_status_check CHECK ((status = ANY (ARRAY['active'::text, 'revoked'::text])))
);

CREATE TABLE IF NOT EXISTS tasks (
    task_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    repo_id uuid,
    mode task_mode DEFAULT 'batch'::task_mode NOT NULL,
    session_id uuid,
    status task_status DEFAULT 'queued'::task_status NOT NULL,
    priority integer DEFAULT 0 NOT NULL,
    capabilities_required jsonb DEFAULT '[]'::jsonb NOT NULL,
    payload jsonb DEFAULT '{}'::jsonb NOT NULL,
    isolation_requirement isolation_level DEFAULT 'strong'::isolation_level NOT NULL,
    credentials_scope jsonb DEFAULT '[]'::jsonb NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    infra_failures integer DEFAULT 0 NOT NULL,
    max_attempts integer DEFAULT 3 NOT NULL,
    deadline_at timestamp with time zone,
    lease_owner uuid,
    lease_expires_at timestamp with time zone,
    fencing_token bigint DEFAULT 0 NOT NULL,
    checkpoint_ref text,
    result_ref text,
    cost jsonb DEFAULT '{"money": 0.0, "token_in": 0, "token_out": 0}'::jsonb NOT NULL,
    error text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    enqueued_at timestamp with time zone DEFAULT now() NOT NULL,
    next_retry_at timestamp with time zone,
    progress jsonb DEFAULT '{}'::jsonb NOT NULL,
    result_summary jsonb,
    result_sha256 text,
    artifact_bytes bigint,
    started_at timestamp with time zone,
    finished_at timestamp with time zone,
    idempotency_key text,
    cancel_requested_at timestamp with time zone,
    cancel_reason text,
    worker_group_id uuid,
    min_protocol_minor integer DEFAULT 10 NOT NULL,
    title text,
    verifying_since timestamp with time zone,
    artifact_expired_at timestamp with time zone,
    CONSTRAINT chk_attempts CHECK (((attempts >= 0) AND (attempts <= max_attempts))),
    CONSTRAINT tasks_min_protocol_minor_check CHECK ((min_protocol_minor >= 10)),
    CONSTRAINT tasks_title_check CHECK (((title IS NULL) OR (length(title) <= 200)))
);

CREATE TABLE IF NOT EXISTS tenants (
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS verifications (
    verification_id uuid NOT NULL,
    task_id uuid NOT NULL,
    verifier_id text NOT NULL,
    ruleset_version text NOT NULL,
    started_at timestamp with time zone DEFAULT now() NOT NULL,
    finished_at timestamp with time zone,
    passed boolean,
    detail jsonb DEFAULT '{}'::jsonb NOT NULL
);

CREATE TABLE IF NOT EXISTS worker_credentials (
    worker_id uuid NOT NULL,
    jti text NOT NULL,
    token_hash text NOT NULL,
    issued_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    lineage_since timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS worker_group_repositories (
    tenant_id uuid NOT NULL,
    group_id uuid NOT NULL,
    repo_id uuid NOT NULL,
    granted_by text NOT NULL,
    granted_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS worker_groups (
    group_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    visibility text DEFAULT 'selected'::text NOT NULL,
    is_default boolean DEFAULT false NOT NULL,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_by text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    source_direct boolean DEFAULT false NOT NULL,
    CONSTRAINT worker_groups_visibility_check CHECK ((visibility = ANY (ARRAY['all'::text, 'selected'::text])))
);

CREATE TABLE IF NOT EXISTS workers (
    worker_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    hostname text NOT NULL,
    os os_kind NOT NULL,
    capabilities jsonb DEFAULT '[]'::jsonb NOT NULL,
    max_concurrent_tasks integer DEFAULT 1 NOT NULL,
    available boolean DEFAULT true NOT NULL,
    version text NOT NULL,
    last_heartbeat_at timestamp with time zone DEFAULT now() NOT NULL,
    isolation_level isolation_level NOT NULL,
    running_tasks integer DEFAULT 0 NOT NULL,
    registered_at timestamp with time zone DEFAULT now() NOT NULL,
    task_types jsonb DEFAULT '[]'::jsonb NOT NULL,
    worker_group_id uuid NOT NULL,
    protocol_minor integer DEFAULT 10 NOT NULL,
    registered_by text,
    cleaning boolean DEFAULT false NOT NULL,
    CONSTRAINT workers_max_concurrent_tasks_check CHECK ((max_concurrent_tasks > 0)),
    CONSTRAINT workers_protocol_minor_check CHECK ((protocol_minor >= 10)),
    CONSTRAINT workers_running_tasks_check CHECK ((running_tasks >= 0))
);

CREATE TABLE IF NOT EXISTS workflow_states (
    repo_id uuid NOT NULL,
    workflow_path text NOT NULL,
    state text NOT NULL,
    updated_by text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT workflow_states_state_check CHECK ((state = ANY (ARRAY['active'::text, 'disabled_manually'::text])))
);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_attribute
                   WHERE attrelid = 'audit_anchors'::regclass AND attname = 'anchor_seq' AND attidentity <> '') THEN
        ALTER TABLE ONLY audit_anchors ALTER COLUMN anchor_seq ADD GENERATED ALWAYS AS IDENTITY (
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
        );
    END IF;
END
$$;

CREATE INDEX IF NOT EXISTS idx_approval_pending ON approval_requests USING btree (requested_at) WHERE (status = 'pending'::text);

CREATE INDEX IF NOT EXISTS idx_grants_task ON credential_grants USING btree (task_id) WHERE (status = 'active'::text);

CREATE INDEX IF NOT EXISTS idx_grants_worker ON credential_grants USING btree (worker_id) WHERE (status = 'active'::text);

CREATE UNIQUE INDEX IF NOT EXISTS idx_repo_access_requests_pending ON repo_access_requests USING btree (tenant_id, provider, full_name) WHERE (status = 'pending'::text);

CREATE INDEX IF NOT EXISTS idx_repo_access_requests_requested_by ON repo_access_requests USING btree (requested_by, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_repo_members_user ON repo_members USING btree (username_lower, repo_id);

CREATE INDEX IF NOT EXISTS idx_repositories_visibility_checked ON repositories USING btree (visibility_checked_at);

CREATE INDEX IF NOT EXISTS idx_repository_webhook_keys_repo ON repository_webhook_keys USING btree (repo_id) WHERE (revoked_at IS NULL);

CREATE UNIQUE INDEX IF NOT EXISTS idx_task_credentials_jti ON task_credentials USING btree (jti);

CREATE INDEX IF NOT EXISTS idx_task_credentials_task ON task_credentials USING btree (task_id) WHERE (status = 'active'::text);

CREATE INDEX IF NOT EXISTS idx_task_credentials_worker ON task_credentials USING btree (worker_id) WHERE (status = 'active'::text);

CREATE INDEX IF NOT EXISTS idx_tasks_artifact_retention ON tasks USING btree (COALESCE(finished_at, updated_at)) WHERE ((status = ANY (ARRAY['completed'::task_status, 'dead_letter'::task_status])) AND (result_ref IS NOT NULL) AND (artifact_expired_at IS NULL));

CREATE INDEX IF NOT EXISTS idx_tasks_cancel_requested ON tasks USING btree (cancel_requested_at) WHERE ((cancel_requested_at IS NOT NULL) AND (status = ANY (ARRAY['claimed'::task_status, 'running'::task_status, 'verifying'::task_status, 'waiting_human'::task_status])));

CREATE INDEX IF NOT EXISTS idx_tasks_claim ON tasks USING btree (tenant_id, priority DESC, created_at) WHERE (status = 'queued'::task_status);

CREATE INDEX IF NOT EXISTS idx_tasks_claimable ON tasks USING btree (tenant_id, status, priority DESC, created_at);

CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_idempotency_key ON tasks USING btree (tenant_id, idempotency_key) WHERE (idempotency_key IS NOT NULL);

CREATE INDEX IF NOT EXISTS idx_tasks_lease_expiry ON tasks USING btree (lease_expires_at) WHERE (status = ANY (ARRAY['claimed'::task_status, 'running'::task_status, 'verifying'::task_status, 'waiting_human'::task_status]));

CREATE INDEX IF NOT EXISTS idx_tasks_verifying ON tasks USING btree (created_at, task_id) WHERE (status = 'verifying'::task_status);

CREATE INDEX IF NOT EXISTS idx_tasks_verifying_since ON tasks USING btree (verifying_since, created_at, task_id) WHERE (status = 'verifying'::task_status);

CREATE INDEX IF NOT EXISTS idx_verifications_task_latest ON verifications USING btree (task_id, started_at DESC);

CREATE INDEX IF NOT EXISTS idx_workers_claimable ON workers USING btree (tenant_id, available, isolation_level) WHERE (available = true);

CREATE UNIQUE INDEX IF NOT EXISTS uq_join_tickets_secret_hash ON join_tickets USING btree (secret_hash);

CREATE UNIQUE INDEX IF NOT EXISTS worker_groups_one_default_per_tenant ON worker_groups USING btree (tenant_id) WHERE is_default;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'approval_requests_pkey' AND conrelid = 'approval_requests'::regclass) THEN
        ALTER TABLE ONLY approval_requests
            ADD CONSTRAINT approval_requests_pkey PRIMARY KEY (request_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'audit_anchor_leaves_pkey' AND conrelid = 'audit_anchor_leaves'::regclass) THEN
        ALTER TABLE ONLY audit_anchor_leaves
            ADD CONSTRAINT audit_anchor_leaves_pkey PRIMARY KEY (anchor_id, chain_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'audit_anchors_pkey' AND conrelid = 'audit_anchors'::regclass) THEN
        ALTER TABLE ONLY audit_anchors
            ADD CONSTRAINT audit_anchors_pkey PRIMARY KEY (anchor_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'audit_chains_pkey' AND conrelid = 'audit_chains'::regclass) THEN
        ALTER TABLE ONLY audit_chains
            ADD CONSTRAINT audit_chains_pkey PRIMARY KEY (chain_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'audit_events_pkey' AND conrelid = 'audit_events'::regclass) THEN
        ALTER TABLE ONLY audit_events
            ADD CONSTRAINT audit_events_pkey PRIMARY KEY (chain_id, seq);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'credential_grants_pkey' AND conrelid = 'credential_grants'::regclass) THEN
        ALTER TABLE ONLY credential_grants
            ADD CONSTRAINT credential_grants_pkey PRIMARY KEY (grant_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'join_tickets_pkey' AND conrelid = 'join_tickets'::regclass) THEN
        ALTER TABLE ONLY join_tickets
            ADD CONSTRAINT join_tickets_pkey PRIMARY KEY (ticket_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'leases_pkey' AND conrelid = 'leases'::regclass) THEN
        ALTER TABLE ONLY leases
            ADD CONSTRAINT leases_pkey PRIMARY KEY (lease_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'repo_access_request_tokens_pkey' AND conrelid = 'repo_access_request_tokens'::regclass) THEN
        ALTER TABLE ONLY repo_access_request_tokens
            ADD CONSTRAINT repo_access_request_tokens_pkey PRIMARY KEY (request_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'repo_access_requests_pkey' AND conrelid = 'repo_access_requests'::regclass) THEN
        ALTER TABLE ONLY repo_access_requests
            ADD CONSTRAINT repo_access_requests_pkey PRIMARY KEY (request_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'repo_forge_tokens_pkey' AND conrelid = 'repo_forge_tokens'::regclass) THEN
        ALTER TABLE ONLY repo_forge_tokens
            ADD CONSTRAINT repo_forge_tokens_pkey PRIMARY KEY (repo_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'repo_members_pkey' AND conrelid = 'repo_members'::regclass) THEN
        ALTER TABLE ONLY repo_members
            ADD CONSTRAINT repo_members_pkey PRIMARY KEY (repo_id, username_lower);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'repo_variables_pkey' AND conrelid = 'repo_variables'::regclass) THEN
        ALTER TABLE ONLY repo_variables
            ADD CONSTRAINT repo_variables_pkey PRIMARY KEY (repo_id, name);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'repositories_pkey' AND conrelid = 'repositories'::regclass) THEN
        ALTER TABLE ONLY repositories
            ADD CONSTRAINT repositories_pkey PRIMARY KEY (repo_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'repositories_tenant_id_provider_full_name_key' AND conrelid = 'repositories'::regclass) THEN
        ALTER TABLE ONLY repositories
            ADD CONSTRAINT repositories_tenant_id_provider_full_name_key UNIQUE (tenant_id, provider, full_name);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'repository_webhook_keys_pkey' AND conrelid = 'repository_webhook_keys'::regclass) THEN
        ALTER TABLE ONLY repository_webhook_keys
            ADD CONSTRAINT repository_webhook_keys_pkey PRIMARY KEY (key_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'schema_migrations_pkey' AND conrelid = 'schema_migrations'::regclass) THEN
        ALTER TABLE ONLY schema_migrations
            ADD CONSTRAINT schema_migrations_pkey PRIMARY KEY (version);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'secrets_pkey' AND conrelid = 'secrets'::regclass) THEN
        ALTER TABLE ONLY secrets
            ADD CONSTRAINT secrets_pkey PRIMARY KEY (secret_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'secrets_tenant_id_label_key' AND conrelid = 'secrets'::regclass) THEN
        ALTER TABLE ONLY secrets
            ADD CONSTRAINT secrets_tenant_id_label_key UNIQUE (tenant_id, label);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'task_credentials_pkey' AND conrelid = 'task_credentials'::regclass) THEN
        ALTER TABLE ONLY task_credentials
            ADD CONSTRAINT task_credentials_pkey PRIMARY KEY (credential_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'tasks_pkey' AND conrelid = 'tasks'::regclass) THEN
        ALTER TABLE ONLY tasks
            ADD CONSTRAINT tasks_pkey PRIMARY KEY (task_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'tenants_name_key' AND conrelid = 'tenants'::regclass) THEN
        ALTER TABLE ONLY tenants
            ADD CONSTRAINT tenants_name_key UNIQUE (name);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'tenants_pkey' AND conrelid = 'tenants'::regclass) THEN
        ALTER TABLE ONLY tenants
            ADD CONSTRAINT tenants_pkey PRIMARY KEY (tenant_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'uq_lease_fencing' AND conrelid = 'leases'::regclass) THEN
        ALTER TABLE ONLY leases
            ADD CONSTRAINT uq_lease_fencing UNIQUE (task_id, fencing_token);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'verifications_pkey' AND conrelid = 'verifications'::regclass) THEN
        ALTER TABLE ONLY verifications
            ADD CONSTRAINT verifications_pkey PRIMARY KEY (verification_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'worker_credentials_pkey' AND conrelid = 'worker_credentials'::regclass) THEN
        ALTER TABLE ONLY worker_credentials
            ADD CONSTRAINT worker_credentials_pkey PRIMARY KEY (worker_id, jti);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'worker_group_repositories_pkey' AND conrelid = 'worker_group_repositories'::regclass) THEN
        ALTER TABLE ONLY worker_group_repositories
            ADD CONSTRAINT worker_group_repositories_pkey PRIMARY KEY (group_id, repo_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'worker_groups_name_unique' AND conrelid = 'worker_groups'::regclass) THEN
        ALTER TABLE ONLY worker_groups
            ADD CONSTRAINT worker_groups_name_unique UNIQUE (tenant_id, name);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'worker_groups_pkey' AND conrelid = 'worker_groups'::regclass) THEN
        ALTER TABLE ONLY worker_groups
            ADD CONSTRAINT worker_groups_pkey PRIMARY KEY (group_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'workers_pkey' AND conrelid = 'workers'::regclass) THEN
        ALTER TABLE ONLY workers
            ADD CONSTRAINT workers_pkey PRIMARY KEY (worker_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'workflow_states_pkey' AND conrelid = 'workflow_states'::regclass) THEN
        ALTER TABLE ONLY workflow_states
            ADD CONSTRAINT workflow_states_pkey PRIMARY KEY (repo_id, workflow_path);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'approval_requests_task_id_fkey' AND conrelid = 'approval_requests'::regclass) THEN
        ALTER TABLE ONLY approval_requests
            ADD CONSTRAINT approval_requests_task_id_fkey FOREIGN KEY (task_id) REFERENCES tasks(task_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'audit_anchor_leaves_anchor_id_fkey' AND conrelid = 'audit_anchor_leaves'::regclass) THEN
        ALTER TABLE ONLY audit_anchor_leaves
            ADD CONSTRAINT audit_anchor_leaves_anchor_id_fkey FOREIGN KEY (anchor_id) REFERENCES audit_anchors(anchor_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'audit_events_chain_id_fkey' AND conrelid = 'audit_events'::regclass) THEN
        ALTER TABLE ONLY audit_events
            ADD CONSTRAINT audit_events_chain_id_fkey FOREIGN KEY (chain_id) REFERENCES audit_chains(chain_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'credential_grants_task_id_fkey' AND conrelid = 'credential_grants'::regclass) THEN
        ALTER TABLE ONLY credential_grants
            ADD CONSTRAINT credential_grants_task_id_fkey FOREIGN KEY (task_id) REFERENCES tasks(task_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'join_tickets_tenant_id_fkey' AND conrelid = 'join_tickets'::regclass) THEN
        ALTER TABLE ONLY join_tickets
            ADD CONSTRAINT join_tickets_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'join_tickets_worker_group_id_fkey' AND conrelid = 'join_tickets'::regclass) THEN
        ALTER TABLE ONLY join_tickets
            ADD CONSTRAINT join_tickets_worker_group_id_fkey FOREIGN KEY (worker_group_id) REFERENCES worker_groups(group_id) ON DELETE SET NULL;
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'leases_task_id_fkey' AND conrelid = 'leases'::regclass) THEN
        ALTER TABLE ONLY leases
            ADD CONSTRAINT leases_task_id_fkey FOREIGN KEY (task_id) REFERENCES tasks(task_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'repo_access_request_tokens_request_id_fkey' AND conrelid = 'repo_access_request_tokens'::regclass) THEN
        ALTER TABLE ONLY repo_access_request_tokens
            ADD CONSTRAINT repo_access_request_tokens_request_id_fkey FOREIGN KEY (request_id) REFERENCES repo_access_requests(request_id) ON DELETE CASCADE;
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'repo_access_requests_repo_id_fkey' AND conrelid = 'repo_access_requests'::regclass) THEN
        ALTER TABLE ONLY repo_access_requests
            ADD CONSTRAINT repo_access_requests_repo_id_fkey FOREIGN KEY (repo_id) REFERENCES repositories(repo_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'repo_access_requests_tenant_id_fkey' AND conrelid = 'repo_access_requests'::regclass) THEN
        ALTER TABLE ONLY repo_access_requests
            ADD CONSTRAINT repo_access_requests_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'repo_forge_tokens_repo_id_fkey' AND conrelid = 'repo_forge_tokens'::regclass) THEN
        ALTER TABLE ONLY repo_forge_tokens
            ADD CONSTRAINT repo_forge_tokens_repo_id_fkey FOREIGN KEY (repo_id) REFERENCES repositories(repo_id) ON DELETE CASCADE;
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'repo_members_repo_id_fkey' AND conrelid = 'repo_members'::regclass) THEN
        ALTER TABLE ONLY repo_members
            ADD CONSTRAINT repo_members_repo_id_fkey FOREIGN KEY (repo_id) REFERENCES repositories(repo_id) ON DELETE CASCADE;
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'repo_variables_repo_id_fkey' AND conrelid = 'repo_variables'::regclass) THEN
        ALTER TABLE ONLY repo_variables
            ADD CONSTRAINT repo_variables_repo_id_fkey FOREIGN KEY (repo_id) REFERENCES repositories(repo_id) ON DELETE CASCADE;
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'repositories_tenant_id_fkey' AND conrelid = 'repositories'::regclass) THEN
        ALTER TABLE ONLY repositories
            ADD CONSTRAINT repositories_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'repository_webhook_keys_repo_id_fkey' AND conrelid = 'repository_webhook_keys'::regclass) THEN
        ALTER TABLE ONLY repository_webhook_keys
            ADD CONSTRAINT repository_webhook_keys_repo_id_fkey FOREIGN KEY (repo_id) REFERENCES repositories(repo_id) ON DELETE CASCADE;
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'repository_webhook_keys_tenant_id_fkey' AND conrelid = 'repository_webhook_keys'::regclass) THEN
        ALTER TABLE ONLY repository_webhook_keys
            ADD CONSTRAINT repository_webhook_keys_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'secrets_tenant_id_fkey' AND conrelid = 'secrets'::regclass) THEN
        ALTER TABLE ONLY secrets
            ADD CONSTRAINT secrets_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'task_credentials_task_id_fkey' AND conrelid = 'task_credentials'::regclass) THEN
        ALTER TABLE ONLY task_credentials
            ADD CONSTRAINT task_credentials_task_id_fkey FOREIGN KEY (task_id) REFERENCES tasks(task_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'task_credentials_worker_id_fkey' AND conrelid = 'task_credentials'::regclass) THEN
        ALTER TABLE ONLY task_credentials
            ADD CONSTRAINT task_credentials_worker_id_fkey FOREIGN KEY (worker_id) REFERENCES workers(worker_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'tasks_repo_id_fkey' AND conrelid = 'tasks'::regclass) THEN
        ALTER TABLE ONLY tasks
            ADD CONSTRAINT tasks_repo_id_fkey FOREIGN KEY (repo_id) REFERENCES repositories(repo_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'tasks_tenant_id_fkey' AND conrelid = 'tasks'::regclass) THEN
        ALTER TABLE ONLY tasks
            ADD CONSTRAINT tasks_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'tasks_worker_group_id_fkey' AND conrelid = 'tasks'::regclass) THEN
        ALTER TABLE ONLY tasks
            ADD CONSTRAINT tasks_worker_group_id_fkey FOREIGN KEY (worker_group_id) REFERENCES worker_groups(group_id) ON DELETE SET NULL;
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'verifications_task_id_fkey' AND conrelid = 'verifications'::regclass) THEN
        ALTER TABLE ONLY verifications
            ADD CONSTRAINT verifications_task_id_fkey FOREIGN KEY (task_id) REFERENCES tasks(task_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'worker_credentials_worker_id_fkey' AND conrelid = 'worker_credentials'::regclass) THEN
        ALTER TABLE ONLY worker_credentials
            ADD CONSTRAINT worker_credentials_worker_id_fkey FOREIGN KEY (worker_id) REFERENCES workers(worker_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'worker_group_repositories_group_id_fkey' AND conrelid = 'worker_group_repositories'::regclass) THEN
        ALTER TABLE ONLY worker_group_repositories
            ADD CONSTRAINT worker_group_repositories_group_id_fkey FOREIGN KEY (group_id) REFERENCES worker_groups(group_id) ON DELETE CASCADE;
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'worker_group_repositories_repo_id_fkey' AND conrelid = 'worker_group_repositories'::regclass) THEN
        ALTER TABLE ONLY worker_group_repositories
            ADD CONSTRAINT worker_group_repositories_repo_id_fkey FOREIGN KEY (repo_id) REFERENCES repositories(repo_id) ON DELETE CASCADE;
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'worker_groups_tenant_id_fkey' AND conrelid = 'worker_groups'::regclass) THEN
        ALTER TABLE ONLY worker_groups
            ADD CONSTRAINT worker_groups_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'workers_tenant_id_fkey' AND conrelid = 'workers'::regclass) THEN
        ALTER TABLE ONLY workers
            ADD CONSTRAINT workers_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'workers_worker_group_id_fkey' AND conrelid = 'workers'::regclass) THEN
        ALTER TABLE ONLY workers
            ADD CONSTRAINT workers_worker_group_id_fkey FOREIGN KEY (worker_group_id) REFERENCES worker_groups(group_id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'workflow_states_repo_id_fkey' AND conrelid = 'workflow_states'::regclass) THEN
        ALTER TABLE ONLY workflow_states
            ADD CONSTRAINT workflow_states_repo_id_fkey FOREIGN KEY (repo_id) REFERENCES repositories(repo_id) ON DELETE CASCADE;
    END IF;
END
$$;

COMMENT ON COLUMN join_tickets.worker_group_id IS '用这张票据登记的工位进哪个组；空 = 租户的默认组';

COMMENT ON TABLE repo_members IS '仓库成员：一个用户在一个仓库里的角色（owner / maintainer / reader）；角色能做什么由内核的 control/authz 决定';

COMMENT ON COLUMN repo_members.username IS '成员的用户名，照添加时的写法显示';

COMMENT ON COLUMN repo_members.username_lower IS 'lower(username)：用户名不分大小写地比较';

COMMENT ON COLUMN repo_members.added_by IS '谁加的这个成员；空 = 迁移 029 按申请人回填';

COMMENT ON TABLE repo_variables IS '仓库变量：这个仓库的全部构建都拿得到，只经 vars 上下文可用；明文存储（同 GitHub 的配置变量）；同名的环境变量优先';

COMMENT ON COLUMN repositories.status IS 'approved = 已接入；suspended = 管理员停用（不收 webhook、不建 run，可恢复）。到期与否看 expires_at，不单列状态';

COMMENT ON COLUMN repositories.expires_at IS '接入租期到期时间；空 = 不到期。到期后接入层拒收该仓库的 webhook，续期后恢复';

COMMENT ON COLUMN repositories.min_isolation_level IS '该仓库 run 作业的隔离要求，缺省 strong；需要人工放行的运行（fork / 无写权限）不受它影响，一律 strong';

COMMENT ON COLUMN repositories.visibility IS 'public / private；空 = 还不知道（按不能直连处理）。由接入层向托管平台查，周期循环刷新（每个仓库至多 24 小时一次）';

COMMENT ON COLUMN repositories.visibility_checked_at IS '上一次向接入层问到公开 / 私有的时间；空 = 从没问到过';

COMMENT ON COLUMN repositories.source_supported IS '接入层说这个仓库能不能让工位直连取源码；空 = 还没问到';

COMMENT ON COLUMN repositories.source_method IS '直连的取法：archive（按提交号取归档）/ git（用 git 按提交号浅取）';

COMMENT ON COLUMN repositories.platform_public IS '这个仓库在托管平台上是不是公开的：TRUE 公开、FALSE 私有、空 = 还没识别出来（ADR-008）';

COMMENT ON COLUMN repositories.public_listing IS '要不要对外展示（ADR-008）：只有 platform_public 为 TRUE 时才可能为 TRUE；平台上变成私有时随之关闭';

COMMENT ON TABLE repository_webhook_keys IS '每仓 webhook 密钥（每仓最多 2 把未吊销的，由服务层在仓库行锁下保证）。明文只在生成时返回一次，库里只有密文';

COMMENT ON COLUMN tasks.idempotency_key IS '提交幂等键：同一租户内唯一，重投返回已建的任务（接入层用 <来源>:<仓库>:<事件类型>:<事件 id>）';

COMMENT ON COLUMN tasks.cancel_requested_at IS '被请求取消的时间；空 = 没被请求过取消。请求取消不收回租约：工位执行完收尾步骤、上报之后任务才终结';

COMMENT ON COLUMN tasks.cancel_reason IS '请求取消时给的原因；任务因取消而终结时写进 error';

COMMENT ON COLUMN tasks.worker_group_id IS '工作流用 runs-on 的 group: 指定的组；空 = 不指定';

COMMENT ON COLUMN tasks.min_protocol_minor IS '任务要求的最低 Runner 协议次版本（10 = 1.0，11 = 1.1）；只派给讲得不低于它的工位';

COMMENT ON COLUMN tasks.title IS 'AI 任务的标题（不超过 200 字符）；CI 任务为空';

COMMENT ON COLUMN tasks.verifying_since IS '这一轮进入验收中的时间（数据库时钟）；空 = 升级前就在验收中的任务且尚未补记。验收时限从这里起算';

COMMENT ON COLUMN tasks.artifact_expired_at IS '产物因超过保留期被删除的时间；空 = 产物还在，或这条任务没有产物。删除之后下载回 410 artifact_expired';

COMMENT ON COLUMN worker_credentials.lineage_since IS '续期链起点：最近一次凭票据注册的时间；超过上限必须重新注册';

COMMENT ON TABLE worker_group_repositories IS '授权给某个工位组的仓库（只有 visibility = selected 的组需要）';

COMMENT ON TABLE worker_groups IS '工位组：决定哪些仓库可以使用组里的工位（与 GitHub Actions 的 runner 组对应）';

COMMENT ON COLUMN worker_groups.visibility IS 'all = 全部仓库可用；selected = 只有 worker_group_repositories 里授权的仓库可用';

COMMENT ON COLUMN worker_groups.is_default IS '这个租户的默认组：票据没指定组时，登记出来的工位进这里；每个租户至多一个';

COMMENT ON COLUMN worker_groups.source_direct IS '这个组里的工位能不能直接向代码托管平台取源码（协议 1.2）；缺省关闭。还要总开关 OHPCD_CONTROL_SOURCE_DIRECT 也开着';

COMMENT ON COLUMN workers.task_types IS '工位能执行的任务类型（payload.type）；空数组 = 不限';

COMMENT ON COLUMN workers.worker_group_id IS '工位所在的工位组；一个工位同一时间只在一个组里';

COMMENT ON COLUMN workers.protocol_minor IS '工位讲的 Runner 协议次版本（登记时的 protocol_version；没给按 10）';

COMMENT ON COLUMN workers.registered_by IS '登记人（用户名）：登记这台工位所用票据的签发人；重新登记、移组不改。空 = 迁移 031 之前登记、查不到签发人';

COMMENT ON COLUMN workers.cleaning IS '清理未完成（协议 1.4）：为 TRUE 的工位不派任务，直到 Runner 上报清理完成';

COMMENT ON TABLE workflow_states IS '单个工作流的启用 / 停用状态；没有记录的工作流是启用状态';

COMMENT ON COLUMN workflow_states.state IS 'active = 启用；disabled_manually = 手动停用（停用后事件不触发、不能手动触发、不能重新运行）';
