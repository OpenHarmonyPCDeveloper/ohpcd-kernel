-- 004: audit——按任务 / 工位 / 系统分链的 SHA-256 哈希链 + 周期 Merkle 锚（P1-SPEC §2）
--
-- 与规格书 DDL 的两处差异，都是为了让「写入时算的 hash == 校验时重算的 hash」：
--   1. audit_events / audit_anchors 多一列 created_at_iso（TEXT）：entry_hash 与
--      anchor_hash 直接覆盖这个字符串（应用侧 UTC ISO8601，微秒，Z 结尾）。
--      TIMESTAMPTZ 的 created_at 另存一份供时间范围查询——时区、精度、格式都不该
--      影响 hash，所以 hash 只认文本；verify 时顺带核对两列一致。
--   2. audit_anchors 多一列 anchor_seq（IDENTITY）：「上一个锚」按它取，不受应用
--      时钟回拨影响；锚自身成链靠的是这个顺序，不能依赖 wall clock。

CREATE TABLE IF NOT EXISTS audit_chains (
    chain_id        TEXT PRIMARY KEY,            -- task_id / worker_id / 'system'
    chain_kind      TEXT NOT NULL CHECK (chain_kind IN ('task','worker','system')),
    last_seq        BIGINT NOT NULL DEFAULT 0 CHECK (last_seq >= 0),
    -- 链尾 entry_hash。链刚建、还没有事件时是 genesis 哨兵（audit/hashing.GENESIS_HASH）。
    last_entry_hash TEXT NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_events (
    chain_id       TEXT NOT NULL REFERENCES audit_chains(chain_id),
    seq            BIGINT NOT NULL CHECK (seq >= 1),
    event_type     TEXT NOT NULL,
    actor          TEXT NOT NULL,
    payload        JSONB NOT NULL,
    payload_digest TEXT NOT NULL,
    prev_hash      TEXT NOT NULL,
    entry_hash     TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL,
    -- 进 hash 的那个 ISO 字符串，原样保存；校验时读回它重算
    created_at_iso TEXT NOT NULL,
    PRIMARY KEY (chain_id, seq)
);

CREATE TABLE IF NOT EXISTS audit_anchors (
    anchor_id        UUID PRIMARY KEY,
    anchor_seq       BIGINT GENERATED ALWAYS AS IDENTITY,
    window_start     TIMESTAMPTZ NOT NULL,
    window_end       TIMESTAMPTZ NOT NULL,
    chain_count      INTEGER NOT NULL,
    merkle_root      TEXT NOT NULL,
    prev_anchor_hash TEXT,                       -- 锚自身也成链；首锚为 NULL
    anchor_hash      TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at_iso   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_anchor_leaves (   -- 锚点覆盖的链尾快照，用于重算
    anchor_id  UUID NOT NULL REFERENCES audit_anchors(anchor_id),
    chain_id   TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    seq        BIGINT NOT NULL,
    PRIMARY KEY (anchor_id, chain_id)
);
