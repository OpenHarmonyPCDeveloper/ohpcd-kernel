-- 012: 仓库接入（多仓接入）——接入申请与审批、租期、每仓最低隔离级别、每仓 webhook 密钥
--
-- 背景：多仓接入之前，仓库行只是建 run / 建任务时的一个外键（迁移 001 的 5 列），谁都能带着
-- repo 建 run，接入层也只认一把实例级密钥。多仓接入要把它做成「申请 → 审批 → 发密钥 → 到期续期」
-- 的完整流程：
--   * 仓库行补上状态 / 申请人 / 用途 / 到期时间 / 最低隔离级别；
--   * repo_access_requests 记接入申请（同一仓库同时最多一条待审）；
--   * repository_webhook_keys 记每仓的 webhook 密钥——只存密文，吊销即清空密文。
--
-- 存量仓库行保持可用：状态缺省 approved、不到期、最低隔离级别 strong（与此前「run 作业一律
-- strong」一致），申请人留空（系统登记的仓库）。
--
-- 幂等：ADD COLUMN IF NOT EXISTS / CREATE TABLE IF NOT EXISTS / CREATE INDEX IF NOT EXISTS，
-- 重复执行是空操作。

ALTER TABLE repositories ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'approved'
    CHECK (status IN ('approved', 'suspended'));           -- suspended = 管理员停用，可恢复
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS requested_by TEXT;      -- 申请人（门户用户名）；系统登记的为空
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS purpose TEXT;           -- 申请时填的用途
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ; -- 空 = 不到期（系统登记的仓库）
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS min_isolation_level TEXT NOT NULL DEFAULT 'strong'
    CHECK (min_isolation_level IN ('strong', 'workspace', 'degraded'));    -- 该仓库 run 作业允许的最低隔离级别
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS updated_by TEXT;

COMMENT ON COLUMN repositories.status IS
    'approved = 已接入；suspended = 管理员停用（不收 webhook、不建 run，可恢复）。到期与否看 expires_at，不单列状态';
COMMENT ON COLUMN repositories.min_isolation_level IS
    '该仓库 run 作业的隔离要求，缺省 strong；需要人工放行的运行（fork / 无写权限）不受它影响，一律 strong';
COMMENT ON COLUMN repositories.expires_at IS
    '接入租期到期时间；空 = 不到期。到期后接入层拒收该仓库的 webhook，续期后恢复';

CREATE TABLE IF NOT EXISTS repo_access_requests (
    request_id   UUID PRIMARY KEY,
    tenant_id    UUID NOT NULL REFERENCES tenants(tenant_id),
    provider     TEXT NOT NULL,
    full_name    TEXT NOT NULL,                 -- 与 repositories 同样存小写
    purpose      TEXT,
    term_days    INTEGER NOT NULL CHECK (term_days BETWEEN 1 AND 365),
    requested_by TEXT NOT NULL,                 -- 申请人（门户用户名）
    status       TEXT NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending', 'approved', 'rejected', 'cancelled')),
    note         TEXT,                          -- 审批意见 / 撤回原因
    decided_by   TEXT,
    decided_at   TIMESTAMPTZ,
    repo_id      UUID REFERENCES repositories(repo_id),   -- 批准后指向仓库行
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 同一仓库同时最多一条待审申请（申请人重复提交时由服务层返回已有那条）
CREATE UNIQUE INDEX IF NOT EXISTS idx_repo_access_requests_pending
    ON repo_access_requests (tenant_id, provider, full_name)
    WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_repo_access_requests_requested_by
    ON repo_access_requests (requested_by, created_at DESC);

CREATE TABLE IF NOT EXISTS repository_webhook_keys (
    key_id        UUID PRIMARY KEY,             -- 即 webhook 地址里的「密钥编号」
    tenant_id     UUID NOT NULL REFERENCES tenants(tenant_id),
    repo_id       UUID NOT NULL REFERENCES repositories(repo_id) ON DELETE CASCADE,
    label         TEXT NOT NULL,                -- 界面上的名字（如「默认」）
    fingerprint   TEXT NOT NULL,                -- 密钥明文 sha256 的前 16 个十六进制字符，只用于辨认
    ciphertext    BYTEA,                        -- AES-256-GCM：密文 || 16 字节 tag；吊销后清空
    iv            BYTEA,                        -- 12 字节随机 nonce；吊销后清空
    master_key_id TEXT,                         -- 加密它的主密钥指纹；吊销后清空
    created_by    TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at    TIMESTAMPTZ,                  -- 非空 = 已吊销；吊销不可恢复，密文已销毁
    revoked_by    TEXT
);

COMMENT ON TABLE repository_webhook_keys IS
    '每仓 webhook 密钥（每仓最多 2 把未吊销的，由服务层在仓库行锁下保证）。明文只在生成时返回一次，库里只有密文';

CREATE INDEX IF NOT EXISTS idx_repository_webhook_keys_repo
    ON repository_webhook_keys (repo_id)
    WHERE revoked_at IS NULL;
