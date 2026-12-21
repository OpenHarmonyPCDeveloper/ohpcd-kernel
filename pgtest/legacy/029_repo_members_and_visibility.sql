-- 029: 仓库成员与对外展示（ADR-008，Go 版独有）
--
-- 背景：此前一个仓库只认申请人一个人——除平台管理员与服务令牌外，只有 repositories.requested_by 本人看得到这个
-- 仓库、能给它续期、管理密钥与环境、触发或取消构建；仓库的构建记录对外完全不可见。这一份把「谁能看、谁能改」
-- 从申请人这一个字段搬到成员表上，并给仓库行补上「在托管平台上是不是公开的、要不要对外展示」：
--
--   * repo_members：一个用户在一个仓库里的角色。角色三种（负责人 owner / 维护者 maintainer / 只读成员 reader），
--     能做什么由代码里的权限表决定（internal/control/authz），库里只记「谁在这个仓库里是什么角色」。
--     用户名照原样存一份（username，给界面显示），另存一份小写的（username_lower）用于比较——与此前
--     lower(requested_by) = :viewer 的约定一致：用户名不分大小写，一个用户在一个仓库里只有一个角色。
--   * repositories.platform_public：这个仓库在托管平台上是公开（TRUE）还是私有（FALSE）；空 = 还没识别出来
--     （接入层连不上、平台限流、仓库不存在或令牌无权看到它）。
--   * repositories.public_listing：要不要对外展示。缺省 FALSE。对外展示 = 平台上是公开 且 这一项没有被关掉：
--     展示的范围不能超过平台上的范围，所以平台上是私有（或识别不出来）的仓库不能设成对外展示。
--   * repositories.visibility_checked_at：上一次识别的时间。迁移 028 已经为「源码直连」加过这一列，两处问的是
--     同一个事实（仓库在平台上是公开还是私有），共用一份；这里写成 ADD COLUMN IF NOT EXISTS，是空操作。
--
-- 已有仓库的申请人就是负责人：下面按 requested_by 回填——每个有申请人的仓库行补一条 owner 记录（申请人可以是
-- 还没登录过本平台的用户名，登录之后即生效）。此后批准接入时由控制面同步写入（repos.DecideRequest）。
-- 系统登记的仓库（没有申请人）没有成员，照旧只有管理员与服务令牌看得到。
--
-- 回滚：删掉 repo_members 与这三列即可，没有别的表引用它们。仓库行随 repositories 的行删除（ON DELETE CASCADE）。
--
-- 幂等：CREATE TABLE / INDEX IF NOT EXISTS、ADD COLUMN IF NOT EXISTS，回填用 ON CONFLICT DO NOTHING，
-- 重复执行是空操作（每条回填语句单独重跑也只会得到同样的行）。

CREATE TABLE IF NOT EXISTS repo_members (
    repo_id        UUID NOT NULL REFERENCES repositories(repo_id) ON DELETE CASCADE,
    username       TEXT NOT NULL,                       -- 界面上显示的写法（照添加时的原样）
    username_lower TEXT NOT NULL,                       -- lower(username)：比较用
    role           TEXT NOT NULL CHECK (role IN ('owner', 'maintainer', 'reader')),
    added_by       TEXT,                                -- 谁加的；空 = 迁移回填（没有经手人）
    added_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (repo_id, username_lower)               -- 一个用户在一个仓库里只有一个角色
);

-- 按用户名反查（「我在哪些仓库里」：GET /v1/me 与各处按可见范围过滤的 SQL）。
CREATE INDEX IF NOT EXISTS idx_repo_members_user ON repo_members (username_lower, repo_id);

COMMENT ON TABLE repo_members IS
    '仓库成员：一个用户在一个仓库里的角色（owner / maintainer / reader）；角色能做什么由 internal/control/authz 决定';
COMMENT ON COLUMN repo_members.username IS '成员的用户名，照添加时的写法显示';
COMMENT ON COLUMN repo_members.username_lower IS 'lower(username)：用户名不分大小写地比较';
COMMENT ON COLUMN repo_members.added_by IS '谁加的这个成员；空 = 迁移 029 按申请人回填';

ALTER TABLE repositories ADD COLUMN IF NOT EXISTS platform_public BOOLEAN;              -- 空 = 还没识别出来
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS public_listing BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS visibility_checked_at TIMESTAMPTZ;

COMMENT ON COLUMN repositories.platform_public IS
    '这个仓库在托管平台上是不是公开的：TRUE 公开、FALSE 私有、空 = 还没识别出来（ADR-008）';
COMMENT ON COLUMN repositories.public_listing IS
    '要不要对外展示（ADR-008）：只有 platform_public 为 TRUE 时才可能为 TRUE；平台上变成私有时随之关闭';

-- 回填：已有仓库的申请人即负责人。申请人要非空（去掉首尾空白后仍不是空串）；同一个人只补一条。
-- ON CONFLICT DO NOTHING：重复执行、或者这一行已经由别的方式写进去时，不动已有的记录。
INSERT INTO repo_members (repo_id, username, username_lower, role, added_by)
SELECT r.repo_id, r.requested_by, lower(r.requested_by), 'owner', NULL
FROM repositories r
WHERE r.requested_by IS NOT NULL AND btrim(r.requested_by) <> ''
ON CONFLICT (repo_id, username_lower) DO NOTHING;
