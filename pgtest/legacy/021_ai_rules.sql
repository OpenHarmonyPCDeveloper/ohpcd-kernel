-- 021: AI 任务线阶段 1 甲——规则集、任务类型、团队，以及任务上的路由记录（Go 版独有）
--
-- 背景（规格 dev/research/20261209-ai-task-line-spec.md 第 4、5 节）：AI 任务按「规则集」派发。规则值按作用域
-- 分层（全局 / 团队 / 任务类型），逐项覆盖系统缺省值；每次保存生成新版本并入审计。新建 AI 任务时按路由规则
-- 算出最低隔离级别、目标工位组、目标团队与能力要求，并把这次决定记在任务上。
--
--   * rulesets：某个作用域下设置的规则值（values 只存显式设置的项；同一租户下同一作用域同一对象只有一行）；
--   * ruleset_versions：每次保存追加一行（整份值、改了哪些项、旧值与新值）——页面上的历史靠它；
--   * task_types：任务类型定义，带版本；同一名字同一时刻最多一个未停用的版本（retired_at 为空）；
--   * teams / team_members：团队与成员（成员与角色的管理接口这一版不做，只建表）；
--   * tasks 加七个可空列：team_id、task_type_name、task_type_version、risk_level、data_sensitivity、
--     ruleset_ref（各作用域当时用的版本号与生效值的摘要）、routing_decision（命中的规则与算出的目标）。
--
-- Go 版独有：Python 版的迁移目录停在 020，这一份只在内嵌的 Go 迁移里。回退到 Python 版之后同一个库照常可用——
-- 这里只新增表与可空列，Python 版的代码不读它们，也不检查自己不认识的迁移记录（schema_migrations 里的 021）。
-- 应用的办法：ohpcd-scheduler control --migrate（只应用自己认识的、尚未登记的迁移）。
--
-- 旧数据：给每个已有的租户建一个「默认团队」；登记三个试点任务类型（规格第 9 节），各为版本 1。
--
-- 幂等：IF NOT EXISTS / WHERE NOT EXISTS，重复执行是空操作。

CREATE TABLE IF NOT EXISTS rulesets (
    ruleset_id   UUID PRIMARY KEY,
    tenant_id    UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    scope        TEXT NOT NULL CHECK (scope IN ('global', 'team', 'task_type')),
    -- 全局作用域为空；团队作用域是 team_id；任务类型作用域是任务类型名
    scope_id     TEXT,
    -- 只存这一层显式设置的项（键是规则项的键）；没有的项沿用上一层
    values       JSONB NOT NULL DEFAULT '{}'::jsonb,
    version      INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    -- 最近一次新建 / 保存这个规则集的人（门户用户名，或 service:<名>）
    created_by   TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by   TEXT NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- 全局作用域没有对象，其余作用域必须有
    CONSTRAINT rulesets_scope_id CHECK (
        (scope = 'global' AND scope_id IS NULL) OR (scope <> 'global' AND scope_id IS NOT NULL)
    )
);

-- 同一租户下同一作用域同一对象只有一行。全局作用域的 scope_id 是空值，普通唯一约束拦不住两行全局——
-- 用 COALESCE 把空值折成空串再比（UNIQUE NULLS NOT DISTINCT 要 PG 15，这里不依赖版本）
CREATE UNIQUE INDEX IF NOT EXISTS rulesets_one_per_scope
    ON rulesets (tenant_id, scope, COALESCE(scope_id, ''));

CREATE TABLE IF NOT EXISTS ruleset_versions (
    ruleset_id   UUID NOT NULL REFERENCES rulesets(ruleset_id) ON DELETE CASCADE,
    version      INTEGER NOT NULL CHECK (version >= 1),
    -- 这一版整份值（只含显式设置的项）
    values       JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- 相对上一版改了哪些项：[{"key": "...", "old": <旧值或 null>, "new": <新值或 null>}]；第一版是 []
    diff         JSONB NOT NULL DEFAULT '[]'::jsonb,
    changed_by   TEXT NOT NULL,
    changed_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (ruleset_id, version)
);

CREATE TABLE IF NOT EXISTS task_types (
    name                 TEXT NOT NULL,
    version              INTEGER NOT NULL CHECK (version >= 1),
    -- 中文名
    display_name         TEXT NOT NULL,
    inputs_schema        JSONB NOT NULL DEFAULT '{}'::jsonb,
    deliverable_kinds    JSONB NOT NULL DEFAULT '[]'::jsonb,
    acceptance_defaults  JSONB NOT NULL DEFAULT '{}'::jsonb,
    required_capabilities JSONB NOT NULL DEFAULT '[]'::jsonb,
    default_budget       JSONB NOT NULL DEFAULT '{}'::jsonb,
    risk_level           TEXT NOT NULL CHECK (risk_level IN ('low', 'medium', 'high')),
    data_sensitivity     TEXT NOT NULL CHECK (data_sensitivity IN ('normal', 'sensitive')),
    approval_rules       JSONB NOT NULL DEFAULT '[]'::jsonb,
    -- shell = 用现有的 ci.job 载荷执行；agent = 以后的 ai.task（这一版只登记，不派发）
    executor_kind        TEXT NOT NULL DEFAULT 'shell' CHECK (executor_kind IN ('shell', 'agent')),
    -- 不再用于新任务的时间（空 = 在用）
    retired_at           TIMESTAMPTZ,
    retired_by           TEXT,
    created_by           TEXT NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (name, version)
);

-- 同一名字同一时刻最多一个未停用的版本
CREATE UNIQUE INDEX IF NOT EXISTS task_types_one_live_version
    ON task_types (name) WHERE retired_at IS NULL;

CREATE TABLE IF NOT EXISTS teams (
    team_id      UUID PRIMARY KEY,
    tenant_id    UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    -- 规格里的「覆盖用」规则集。规则集按 (租户, 作用域, 对象) 查找，这一列留作引用，这一版不读它
    ruleset_id   UUID REFERENCES rulesets(ruleset_id) ON DELETE SET NULL,
    is_default   BOOLEAN NOT NULL DEFAULT FALSE,
    created_by   TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT teams_name_unique UNIQUE (tenant_id, name)
);

-- 每个租户至多一个默认团队
CREATE UNIQUE INDEX IF NOT EXISTS teams_one_default_per_tenant
    ON teams (tenant_id) WHERE is_default;

CREATE TABLE IF NOT EXISTS team_members (
    team_id   UUID NOT NULL REFERENCES teams(team_id) ON DELETE CASCADE,
    -- 门户用户名
    user_id   TEXT NOT NULL,
    -- owner = 负责人，member = 成员，observer = 观察者
    role      TEXT NOT NULL CHECK (role IN ('owner', 'member', 'observer')),
    PRIMARY KEY (team_id, user_id)
);

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS team_id UUID REFERENCES teams(team_id) ON DELETE SET NULL;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS task_type_name TEXT;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS task_type_version INTEGER;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS risk_level TEXT;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS data_sensitivity TEXT;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS ruleset_ref JSONB;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS routing_decision JSONB;

-- 旧数据：每个租户一个默认团队
INSERT INTO teams (team_id, tenant_id, name, is_default, created_by)
SELECT gen_random_uuid(), t.tenant_id, '默认团队', TRUE, 'system'
FROM tenants t
WHERE NOT EXISTS (
    SELECT 1 FROM teams x WHERE x.tenant_id = t.tenant_id AND x.is_default
);

-- 三个试点任务类型（规格第 9 节），各为版本 1。能力用英文标识：build = 构建，packaging = 打包，
-- docs-tooling = 文档工具，frontend-build = 前端构建，image-processing = 图像处理。
-- 验收缺省值分三类记（deterministic = 确定性检查，agent_review = agent 评审，human_review = 人工评审）；
-- default_budget 为空对象 = 按规则集的生效值。
-- JSONB 列的字面量逐个写成 ::jsonb：几段 SELECT 用 UNION ALL 接在一起时，PostgreSQL 按第一段定下列的类型，
-- 不标类型的字面量会被当成 text，与列的 jsonb 对不上（SQLSTATE 42804）。
INSERT INTO task_types (name, version, display_name, inputs_schema, deliverable_kinds, acceptance_defaults,
                        required_capabilities, default_budget, risk_level, data_sensitivity, approval_rules,
                        executor_kind, created_by)
SELECT 'third-party-port', 1, '三方库移植',
       '{"type": "object", "required": ["package", "version", "target_platform"], "properties": {"package": {"type": "string", "description": "上游包名"}, "version": {"type": "string", "description": "上游版本"}, "target_platform": {"type": "string", "description": "目标平台"}, "patch_notes": {"type": "string", "description": "补丁说明"}}}'::jsonb,
       '["build_artifact", "patch", "build_log"]'::jsonb,
       '{"deterministic": ["build_passes", "test_report"], "agent_review": ["patch_notes"], "human_review": []}'::jsonb,
       '["build", "packaging"]'::jsonb, '{}'::jsonb, 'medium', 'normal', '[]'::jsonb, 'shell', 'system'
WHERE NOT EXISTS (SELECT 1 FROM task_types WHERE name = 'third-party-port' AND version = 1)
UNION ALL
SELECT 'docs-and-web', 1, '文档与网页',
       '{"type": "object", "required": ["topic", "audience"], "properties": {"topic": {"type": "string", "description": "主题"}, "audience": {"type": "string", "description": "受众"}, "materials": {"type": "array", "items": {"type": "string"}, "description": "素材"}, "site_conventions": {"type": "string", "description": "站点约定"}}}'::jsonb,
       '["page_or_doc_source", "preview"]'::jsonb,
       '{"deterministic": ["links", "build"], "agent_review": ["content_accuracy"], "human_review": ["before_publish"]}'::jsonb,
       '["docs-tooling", "frontend-build"]'::jsonb, '{}'::jsonb, 'low', 'normal', '[]'::jsonb, 'shell', 'system'
WHERE NOT EXISTS (SELECT 1 FROM task_types WHERE name = 'docs-and-web' AND version = 1)
UNION ALL
SELECT 'illustrations-and-icons', 1, '配图与图标',
       '{"type": "object", "required": ["brief", "size"], "properties": {"brief": {"type": "string", "description": "需求描述"}, "style": {"type": "string", "description": "风格约定"}, "size": {"type": "string", "description": "尺寸"}}}'::jsonb,
       '["image_file", "source_file"]'::jsonb,
       '{"deterministic": ["dimensions", "format"], "agent_review": [], "human_review": ["visual_review"]}'::jsonb,
       '["image-processing"]'::jsonb, '{}'::jsonb, 'low', 'normal', '[]'::jsonb, 'shell', 'system'
WHERE NOT EXISTS (SELECT 1 FROM task_types WHERE name = 'illustrations-and-icons' AND version = 1);

COMMENT ON TABLE rulesets IS
    '规则集：某个作用域（全局 / 团队 / 任务类型）下显式设置的规则值；没有的项沿用上一层';
COMMENT ON TABLE ruleset_versions IS
    '规则集的历史版本：每次保存追加一行（整份值与相对上一版的改动）';
COMMENT ON TABLE task_types IS
    '任务类型定义，带版本；同一名字同一时刻最多一个未停用的版本（retired_at 为空）';
COMMENT ON TABLE teams IS
    '团队：每个租户有一个默认团队（is_default）';
COMMENT ON TABLE team_members IS
    '团队成员与角色：owner 负责人 / member 成员 / observer 观察者';
COMMENT ON COLUMN tasks.team_id IS
    'AI 任务所属的团队（路由给了目标团队就用它，否则用请求里的）；CI 任务为空';
COMMENT ON COLUMN tasks.ruleset_ref IS
    'AI 任务：各作用域当时用的规则集版本号与生效值的摘要；CI 任务为空';
COMMENT ON COLUMN tasks.routing_decision IS
    'AI 任务：命中的路由规则（序号与编号）与算出的目标；CI 任务为空';
