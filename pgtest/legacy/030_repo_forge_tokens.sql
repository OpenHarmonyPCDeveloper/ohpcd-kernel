-- 030: 每个仓库自己的平台访问令牌（ADR-009，Go 版独有）
--
-- 背景：接入层要拿平台（AtomGit）的访问令牌才能读一个仓库的工作流文件、取源码包、回写合并请求评论，以及回答
-- 控制面「这个仓库在平台上是公开还是私有」。此前全平台只有一枚，写在接入层的配置里、由运维保管，所有仓库共用；
-- 平台上的仓库信息接口不带令牌一律 401，公开仓库也不例外。
--
-- 这一份把它改成按仓库：接入仓库的人在门户里填写自己那个仓库的访问令牌，平台按仓库加密保存；接入层处理某个
-- 仓库的请求时按仓库来向控制面取。明文只在收到的那一刻与交给接入层的那一刻存在，库里只有密文——三列与
-- repository_webhook_keys 相同（ciphertext / iv / master_key_id，由 credential.Encrypt / Decrypt 处理）。
--
--   * repo_access_request_tokens：接入申请附带的令牌。提交申请时写入；批准时转到 repo_forge_tokens；
--     申请被撤回或驳回时删掉（随之作废）。审批之前接入层识别仓库公开还是私有时用的就是这一枚。
--   * repo_forge_tokens：已接入的仓库自己的令牌，一个仓库一枚。仓库的负责人可以替换或删除；删除之后接入层
--     退回配置里那一枚（如果有）。
--
-- 两张都是新表，既有的表、视图与扫描函数一个不动。仓库或申请的行删掉时，令牌跟着删掉。

CREATE TABLE IF NOT EXISTS repo_access_request_tokens (
    request_id     UUID PRIMARY KEY REFERENCES repo_access_requests(request_id) ON DELETE CASCADE,
    ciphertext     BYTEA NOT NULL,
    iv             BYTEA NOT NULL,
    master_key_id  TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS repo_forge_tokens (
    repo_id        UUID PRIMARY KEY REFERENCES repositories(repo_id) ON DELETE CASCADE,
    ciphertext     BYTEA NOT NULL,
    iv             BYTEA NOT NULL,
    master_key_id  TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by     TEXT NOT NULL              -- 最近一次写入这枚令牌的人（批准时是申请人）
);
