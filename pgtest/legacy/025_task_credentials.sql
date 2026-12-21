-- 025: 按任务的短期凭据（Runner 协议 1.3，控制面一侧；Go 版独有，只加一张表）
--
-- 背景：任务级接口（报告开始 / 进度、上传产物与作业日志、取源码包、上报结果与失败、取模型 key、申请审批、
-- 任务树的委派 / 提问 / 申请审批 / 交还 / 取子任务产物）此前只认长期有效的工位令牌。工位令牌一旦泄露，拿到它的
-- 人得到的是这台工位的全部能力。协议 1.3 起，讲 1.3 的工位认领任务时得到一张只对这一次任务有效的凭据
-- （credential.Service.IssueTaskCredential），任务级接口改用它：
--
--   * 令牌里的声明：typ = task、wid（工位）、tid（租户）、task（任务）、fence（栅栏代数）、jti、iat、exp。
--   * 数据库里只存摘要（token_hash，取证用，不参与认证），认证时按 jti 查记录（见下）。
--   * 凭据能不能用，真正起作用的是任务此刻是否仍在这台工位手上、是不是同一代（tasks.lease_owner /
--     tasks.fencing_token / 任务状态）；到期时间只是兜底。
--   * 任务以任何方式离开工位（上报结果或失败、被取消、租约过期、交还工位、被重新认领、管理员吊销工位），
--     记录被显式吊销（status = revoked）；吊销语句写在 credential.Service 的 RevokeForTask、RevokeWorker 与
--     重新认领时作废上一轮授权的那一段里。
--
-- 这张表的列：
--   * credential_id：记录编号；task_id / worker_id / fencing_token：凭据只对这个任务、这台工位、这一代有效。
--   * jti：这一次签发的编号，令牌里带着它；认证时按它查记录（唯一）。
--   * issued_at / expires_at：签发与到期时间（应用侧时钟）。
--   * status：active 或 revoked；revoked_at / revoke_reason：什么时候、因为什么吊销。
--   * token_hash：令牌的 sha256，只用于事后取证，不参与认证。
--   * issued_for：签发起因，claim（认领时下发）或 renew（心跳换新）。
--
-- 023 这个编号留给另一处改动（见 internal/control/migrate_test.go 的 reservedMigrationVersions）。
--
-- Go 版独有：只在内嵌的 Go 迁移里。Python 版不认识这张表，也不会读它；回退到 Python 版时这张表原样留着即可。
--
-- 幂等：CREATE TABLE IF NOT EXISTS / CREATE INDEX IF NOT EXISTS，重复执行是空操作。

CREATE TABLE IF NOT EXISTS task_credentials (
    credential_id UUID PRIMARY KEY,
    task_id       UUID NOT NULL REFERENCES tasks(task_id),
    worker_id     UUID NOT NULL REFERENCES workers(worker_id),
    fencing_token BIGINT NOT NULL,                 -- 签发时任务的栅栏代数；换代之后凭据即失效
    jti           TEXT NOT NULL,                   -- 令牌里的 jti；认证时按它查
    issued_at     TIMESTAMPTZ NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL,
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    revoked_at    TIMESTAMPTZ,
    revoke_reason TEXT,
    token_hash    TEXT NOT NULL,                   -- sha256(令牌)；取证用，不参与认证
    issued_for    TEXT NOT NULL CHECK (issued_for IN ('claim', 'renew'))
);

-- 认证按 jti 查（唯一）；按任务、按工位吊销时只扫还没吊销的记录。
CREATE UNIQUE INDEX IF NOT EXISTS idx_task_credentials_jti ON task_credentials (jti);
CREATE INDEX IF NOT EXISTS idx_task_credentials_task ON task_credentials (task_id) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_task_credentials_worker ON task_credentials (worker_id) WHERE status = 'active';
