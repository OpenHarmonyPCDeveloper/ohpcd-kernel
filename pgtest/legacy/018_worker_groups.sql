-- 018: 工位组（与 GitHub Actions 的 runner 组一致）
--
-- 背景：GitHub 上自托管 runner 属于一个组。组决定哪些仓库可以用这些 runner（全部仓库，或选定的
-- 仓库）；工作流用 runs-on 的 group: 把作业派给指定的组。此前控制面里工位只属于租户：同一租户内
-- 任何在线的工位都能领任何仓库的构建，也没有办法把某台工位专门留给某些仓库。
--
--   * worker_groups：工位组。visibility = all（全部仓库可用）/ selected（只有授权的仓库可用）；
--     is_default = 这个租户的默认组（每个租户至多一个）。票据没指定组时，登记出来的工位进默认组；
--   * worker_group_repositories：授权给「选定的仓库」组的仓库；
--   * workers.worker_group_id：工位所在的组。一个工位同一时间只在一个组里，与 GitHub 相同；
--   * join_tickets.worker_group_id：用这张票据登记的工位进哪个组（空 = 默认组）；
--   * tasks.worker_group_id：工作流用 runs-on 的 group: 指定的组（空 = 不指定，哪个组的工位都行）。
--
-- 认领规则（lease/repo.py 的认领 SQL 与它对应，改一处必须改另一处；控制面 Go 版同理）：
--   * 工位只领「它所在的组用得上的仓库」的任务：组对全部仓库开放，或任务不属于任何仓库，
--     或任务的仓库授权给了这个组；
--   * 任务指定了组时，只有这个组里的工位能领。
-- 组是工位在库里的属性，Runner 的登记、认领、令牌都不带组——客户端不声明自己的权限。
--
-- 旧数据：给每个租户建一个名为 Default 的组（对全部仓库开放、默认组），现有工位全部放进去——
-- 对它们来说新的认领条件恒成立，认领结果与排序不变；现有仓库不用迁移（对全部仓库开放的组
-- 不需要授权记录）。新建租户时（registry.ensure_tenant）同时为它建默认组。
--
-- 组被删除时：授权记录随外键级联删除；组里还有工位时删不掉（服务层先检查并给出明确的原因，
-- 外键是最后一道防线）；票据与历史任务上记的组置空。
--
-- 幂等：IF NOT EXISTS / WHERE NOT EXISTS，重复执行是空操作。

CREATE TABLE IF NOT EXISTS worker_groups (
    group_id     UUID PRIMARY KEY,
    tenant_id    UUID NOT NULL REFERENCES tenants(tenant_id),
    name         TEXT NOT NULL,
    description  TEXT NOT NULL DEFAULT '',
    visibility   TEXT NOT NULL DEFAULT 'selected'
                 CHECK (visibility IN ('all', 'selected')),
    is_default   BOOLEAN NOT NULL DEFAULT FALSE,
    -- 最近一次新建 / 修改这个组的人（门户用户名，或 service:<名>）
    created_by   TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by   TEXT NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT worker_groups_name_unique UNIQUE (tenant_id, name)
);

-- 每个租户至多一个默认组
CREATE UNIQUE INDEX IF NOT EXISTS worker_groups_one_default_per_tenant
    ON worker_groups (tenant_id) WHERE is_default;

CREATE TABLE IF NOT EXISTS worker_group_repositories (
    tenant_id  UUID NOT NULL,
    group_id   UUID NOT NULL REFERENCES worker_groups(group_id) ON DELETE CASCADE,
    repo_id    UUID NOT NULL REFERENCES repositories(repo_id) ON DELETE CASCADE,
    granted_by TEXT NOT NULL,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, repo_id)
);

ALTER TABLE workers ADD COLUMN IF NOT EXISTS worker_group_id UUID
    REFERENCES worker_groups(group_id);
ALTER TABLE join_tickets ADD COLUMN IF NOT EXISTS worker_group_id UUID
    REFERENCES worker_groups(group_id) ON DELETE SET NULL;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS worker_group_id UUID
    REFERENCES worker_groups(group_id) ON DELETE SET NULL;

-- 旧数据：每个租户一个默认组，现有工位放进去
INSERT INTO worker_groups (group_id, tenant_id, name, description, visibility, is_default,
                           created_by, updated_by)
SELECT gen_random_uuid(), t.tenant_id, 'Default',
       '升级时自动建立：对全部仓库可用', 'all', TRUE, 'system', 'system'
FROM tenants t
WHERE NOT EXISTS (
    SELECT 1 FROM worker_groups g WHERE g.tenant_id = t.tenant_id AND g.is_default
);

UPDATE workers w
SET worker_group_id = (
    SELECT g.group_id FROM worker_groups g
    WHERE g.tenant_id = w.tenant_id AND g.is_default
)
WHERE w.worker_group_id IS NULL;

-- 此后每个工位必须在某个组里（登记时由服务层保证）
ALTER TABLE workers ALTER COLUMN worker_group_id SET NOT NULL;

COMMENT ON TABLE worker_groups IS
    '工位组：决定哪些仓库可以使用组里的工位（与 GitHub Actions 的 runner 组对应）';
COMMENT ON COLUMN worker_groups.visibility IS
    'all = 全部仓库可用；selected = 只有 worker_group_repositories 里授权的仓库可用';
COMMENT ON COLUMN worker_groups.is_default IS
    '这个租户的默认组：票据没指定组时，登记出来的工位进这里；每个租户至多一个';
COMMENT ON TABLE worker_group_repositories IS
    '授权给某个工位组的仓库（只有 visibility = selected 的组需要）';
COMMENT ON COLUMN workers.worker_group_id IS
    '工位所在的工位组；一个工位同一时间只在一个组里';
COMMENT ON COLUMN join_tickets.worker_group_id IS
    '用这张票据登记的工位进哪个组；空 = 租户的默认组';
COMMENT ON COLUMN tasks.worker_group_id IS
    '工作流用 runs-on 的 group: 指定的组；空 = 不指定';
