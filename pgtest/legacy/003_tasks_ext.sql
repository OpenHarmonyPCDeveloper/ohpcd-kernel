-- 003: tasks 表补充执行期字段（P1）
--
--   progress        工位上报的进度 / 阶段（技术方案 §7.2.4），JSON 原样保存
--   result_summary  工位自报的结果摘要（§7.2.5）——**不是**验收结论
--   result_sha256   工位上报的产物摘要；验收器据此校验完整性
--   artifact_bytes  产物大小
--   started_at / finished_at  端到端时延（M-02：创建到终态）的起止点

ALTER TABLE tasks
    ADD COLUMN IF NOT EXISTS progress       JSONB NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS result_summary JSONB,
    ADD COLUMN IF NOT EXISTS result_sha256  TEXT,
    ADD COLUMN IF NOT EXISTS artifact_bytes BIGINT,
    ADD COLUMN IF NOT EXISTS started_at     TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS finished_at    TIMESTAMPTZ;

-- 迁移登记表：migrate.sh 据此决定哪些文件还没应用。
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    filename    TEXT NOT NULL,
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
