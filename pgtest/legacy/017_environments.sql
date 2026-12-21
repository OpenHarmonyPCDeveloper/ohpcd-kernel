-- 017: 环境（Actions 的 deployment environment）与部署保护规则
--
-- 背景：GitHub 里作业可以声明一个环境（jobs.<作业>.environment）。环境带着部署保护规则
-- （必需的审查者、等待计时器、部署的分支与标签）和环境密钥、环境变量；作业要等全部规则都通过
-- 才会派给 Runner，也只有到那时才拿得到环境的密钥。此前控制面只把环境名原样下发给 Runner。
--
--   * repo_environments：每个仓库的环境。规则只做 GitHub 的一部分：必需的审查者、等待计时器、
--     禁止批准自己触发的构建、是否允许管理员绕过、部署的分支与标签（不限制 / 选定的分支与标签）。
--     「只允许受保护的分支」与第三方自定义规则这一版不做；
--   * repo_environment_reviewers：必需的审查者（门户用户名，最多 6 个，由服务层保证）；
--   * repo_environment_branch_rules：选定的分支与标签（分支、标签分别写名字模式）；
--   * repo_environment_variables：环境变量（只经 vars 上下文可用）。
-- 环境密钥不单建表：同仓库密钥，存在租户凭证库里，标签写成 env:<环境 id>:<密钥名>。
--
-- run_jobs.deployment：作业等着环境的保护规则时，记它等的是哪个环境、等到哪一步、审查记录
-- （waiting_review → waiting_timer → passed / rejected）。作业自己的状态这期间仍是 waiting。
--
-- 删除环境时：它的审查者、分支规则、变量随之外键级联删除；环境密钥由服务层显式删掉；
-- 正因为它的规则在等待的作业自动失败（由调度闸门在下一轮推进时发现）。
--
-- 幂等：IF NOT EXISTS，重复执行是空操作。

CREATE TABLE IF NOT EXISTS repo_environments (
    env_id             UUID PRIMARY KEY,
    tenant_id          UUID NOT NULL REFERENCES tenants(tenant_id),
    repo_id            UUID NOT NULL REFERENCES repositories(repo_id) ON DELETE CASCADE,
    name               TEXT NOT NULL,                 -- 界面上的写法；比较不分大小写
    wait_timer_min     INTEGER                        -- 空 = 不等待
                       CHECK (wait_timer_min BETWEEN 1 AND 43200),
    prevent_self_review BOOLEAN NOT NULL DEFAULT FALSE,   -- 禁止批准自己触发的构建
    admin_bypass       BOOLEAN NOT NULL DEFAULT TRUE,     -- 允许管理员绕过保护规则
    branch_policy      TEXT NOT NULL DEFAULT 'none'
                       CHECK (branch_policy IN ('none', 'selected')),  -- 部署的分支与标签
    created_by         TEXT NOT NULL,                 -- 门户用户名；工作流引用时自动建的是 workflow
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by         TEXT,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 环境名在仓库内唯一（不分大小写）
CREATE UNIQUE INDEX IF NOT EXISTS idx_repo_environments_name
    ON repo_environments (repo_id, lower(name));

COMMENT ON TABLE repo_environments IS
    '仓库的环境（Actions 的 deployment environment）：部署保护规则与环境密钥、环境变量的归属';
COMMENT ON COLUMN repo_environments.wait_timer_min IS
    '等待计时器（分钟，1..43200）：审查通过之后作业再等这么久；空 = 不等待';
COMMENT ON COLUMN repo_environments.branch_policy IS
    'none = 不限制；selected = 只有 repo_environment_branch_rules 里匹配这次运行的 ref 的分支 / 标签能部署';

CREATE TABLE IF NOT EXISTS repo_environment_reviewers (
    env_id   UUID NOT NULL REFERENCES repo_environments(env_id) ON DELETE CASCADE,
    username TEXT NOT NULL,                           -- 门户用户名，一律小写存（比较不分大小写）
    PRIMARY KEY (env_id, username)
);

COMMENT ON TABLE repo_environment_reviewers IS
    '环境的必需的审查者：其中一个批准作业就能继续；全部由服务层限定在 6 个以内';

CREATE TABLE IF NOT EXISTS repo_environment_branch_rules (
    rule_id     UUID PRIMARY KEY,
    env_id      UUID NOT NULL REFERENCES repo_environments(env_id) ON DELETE CASCADE,
    ref_type    TEXT NOT NULL CHECK (ref_type IN ('branch', 'tag')),
    pattern     TEXT NOT NULL,                        -- 名字模式：** 跨过 /，* 与 ? 不跨过 /
    created_by  TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (env_id, ref_type, pattern)
);

COMMENT ON TABLE repo_environment_branch_rules IS
    '环境选定的分支与标签：部署的分支与标签规则设为 selected 时，这次运行的 ref 匹配其中一条才能部署';

CREATE TABLE IF NOT EXISTS repo_environment_variables (
    env_id     UUID NOT NULL REFERENCES repo_environments(env_id) ON DELETE CASCADE,
    name       TEXT NOT NULL,                         -- 一律大写存（引用不分大小写）
    value      TEXT NOT NULL,
    updated_by TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, name)
);

COMMENT ON TABLE repo_environment_variables IS
    '环境变量：只给用到这个环境的作业，只经 vars 上下文可用；明文存储（同 GitHub 的配置变量）';

ALTER TABLE run_jobs ADD COLUMN IF NOT EXISTS deployment JSONB;

COMMENT ON COLUMN run_jobs.deployment IS
    '作业声明的环境与它等保护规则的进展：{environment, env_id, state, since, timer_started_at, reviews, bypass}；没声明环境的作业为空';
