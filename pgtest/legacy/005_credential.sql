-- 005: credential + registry——凭证库 / 加入票据 / 工位令牌 / 任务级 grant（P1-SPEC §3）
--
-- 四张新表，全部 IF NOT EXISTS（幂等）。与规格书 DDL 的差异都是**追加**，不删不改列：
--   1. join_tickets.secret_hash 上加唯一索引：注册接口只收到 secret 本身，查票据
--      只能按它的 sha256 查。唯一索引让这一查走索引、且至多命中一行。
--   2. join_tickets 加 CHECK：max_uses >= 1、0 <= used_count <= max_uses。「用量不超发」
--      由 registry 在行锁下扣减保证；这里是它最后的兜底，服务层有 bug 也超发不了。
--   3. credential_grants 加 (worker_id) WHERE status='active' 的部分索引：
--      credential.revoke_worker 要按工位吊销它名下全部仍然有效的 grant。
--   4. **不**给 workers 加 (tenant_id, hostname) 唯一索引。规格书说「按
--      (tenant_id, hostname) upsert workers」，但 001 的 workers 表没有这个约束，而
--      既有的测试辅助 seed_worker 会在同一租户下插入多行 hostname='h'——加唯一索引
--      会让 lease 的测试全部失败。registry/service.py 改用事务级 advisory 锁把同一
--      (tenant_id, hostname) 的并发注册串行化，再「查到则更新、查不到则插入」。
--      要补这个唯一索引，得先改 seed_worker 让它给每个工位不同的主机名。

CREATE TABLE IF NOT EXISTS join_tickets (
    ticket_id   UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id),
    secret_hash TEXT NOT NULL,                  -- sha256(secret) 的十六进制；明文不落库
    max_uses    INTEGER NOT NULL DEFAULT 1 CHECK (max_uses >= 1),
    used_count  INTEGER NOT NULL DEFAULT 0 CHECK (used_count >= 0),
    expires_at  TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ,
    created_by  TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (used_count <= max_uses)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_join_tickets_secret_hash ON join_tickets (secret_hash);

CREATE TABLE IF NOT EXISTS worker_credentials (
    worker_id  UUID NOT NULL REFERENCES workers(worker_id),
    jti        TEXT NOT NULL,
    token_hash TEXT NOT NULL,                   -- sha256(worker_token)；取证用，不参与认证
    issued_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,                     -- 非空 = 已吊销（revoke_worker）
    PRIMARY KEY (worker_id, jti)
);

CREATE TABLE IF NOT EXISTS secrets (
    secret_id   UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id),
    label       TEXT NOT NULL,                  -- 任务 credentials_scope 里引用的名字
    ciphertext  BYTEA NOT NULL,                 -- AES-256-GCM：密文 || 16 字节 tag
    iv          BYTEA NOT NULL,                 -- 12 字节随机 nonce，每次写入重新生成
    key_id      TEXT NOT NULL,                  -- 加密它的主密钥指纹（轮换时据此选钥）
    description TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by  TEXT,
    UNIQUE (tenant_id, label)
);

CREATE TABLE IF NOT EXISTS credential_grants (
    grant_id      UUID PRIMARY KEY,
    task_id       UUID NOT NULL REFERENCES tasks(task_id),
    worker_id     UUID NOT NULL,
    label         TEXT NOT NULL,
    jti           TEXT NOT NULL,                -- scoped 令牌的 jti；认证时必须与令牌一致
    issued_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL,         -- 对齐租约 ttl
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked','expired')),
    revoked_at    TIMESTAMPTZ,
    revoke_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_grants_task ON credential_grants (task_id) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_grants_worker
    ON credential_grants (worker_id) WHERE status = 'active';
