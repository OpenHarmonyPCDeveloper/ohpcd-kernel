-- 022: AI 任务线阶段 1 乙——任务树、委派、提问与申请审批、待办、任务树的花费流水（Go 版独有，只增加）
--
-- 背景（规格 dev/research/20261209-ai-task-line-spec.md 第 5、6、8 节；线上格式 dev/handoff/20261209-protocol11-wire.md）：
-- 一个 AI 任务可以委派子任务、向人提问、申请审批，做完这些就把工位交还；子任务结束或人回答之后它重新排队、
-- 被认领时带着结果续做。花费按「任务树」累计，用完整棵树停止。
--
--   * task_status 加三个值：waiting_children（等子任务）、waiting_answer（等回答）、ready_to_resume（可以续做）。
--     三个状态都不持有租约、不占用工位；
--   * task_trees：任务树（根任务一行），记着建树时生效的规则（rules_snapshot）、校验要用的几个数（limits）
--     与累计的花费；
--   * task_usage：任务树的花费流水（令牌、用时；金额这一版没有来源，只留 model_call 这个取值的位置）；
--   * delegations：每一次委派（通过为 open，被拒绝的也留档，state 为 rejected）；
--   * questions：向人的提问与申请审批（含注入筛查的结果、答复与裁决）；
--   * todos：统一的待办（审批、提问、复核、预算告警、预算用完）；
--   * tasks 加列：tree_id、parent_task_id、depth、resume（续做时要带的内容）、min_protocol_minor、title；
--   * workers 加列 protocol_minor；task_types 加列 min_protocol_version。
--
-- 怎么应用（与 002 同一个道理）：本文件里有 ALTER TYPE … ADD VALUE，migrate.go 把这样的文件放在自动提交模式下
-- 执行（一条多语句的简单查询，PostgreSQL 把它当作一个隐式事务）。新加的枚举值要到这个事务提交之后才能使用，
-- 所以**本文件里没有用到这三个新值的语句**：新表的状态列一律是 TEXT 加 CHECK；按这三个状态建的索引这一份里没有
-- （要建得另写一份迁移，019 给 verifying 建索引是同样的做法）。
--
-- Go 版独有：只在内嵌的 Go 迁移里。回退到 Python 版之前要先把处于这三个新状态的任务收尾（见
-- scripts/switch_testbox_control_go.sh 的 to-python 方向与阶段 1 乙的报告），否则旧代码读到它们会出错。
-- 收尾之后回退是安全的：这里只新增表与带缺省值的列，Python 版的代码不读它们。
--
-- 幂等：IF NOT EXISTS，重复执行是空操作。

ALTER TYPE task_status ADD VALUE IF NOT EXISTS 'waiting_children';
ALTER TYPE task_status ADD VALUE IF NOT EXISTS 'waiting_answer';
ALTER TYPE task_status ADD VALUE IF NOT EXISTS 'ready_to_resume';

-- ─────────────────────────────────────────────────────────────
-- 任务树
-- ─────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS task_trees (
    tree_id        UUID PRIMARY KEY,
    tenant_id      UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    -- 一个任务只做一棵树的根
    root_task_id   UUID NOT NULL UNIQUE REFERENCES tasks(task_id),
    team_id        UUID REFERENCES teams(team_id) ON DELETE SET NULL,
    status         TEXT NOT NULL DEFAULT 'open'
                   CHECK (status IN ('open', 'completed', 'failed', 'cancelled', 'stopped_budget')),
    -- 建树时生效的规则值（每一项的取值与来源）与路由规则；之后规则被改不影响这棵树
    rules_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- 校验要用的几个数，从 rules_snapshot 里取出来：max_depth、max_children、max_tree_nodes、cross_team、child_isolation、
    -- max_money、max_tokens、max_duration_minutes、warn_ratio、on_exhausted、approval.timeout_minutes、
    -- approval.required_actions
    limits         JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- 累计的花费（每记一条流水加一次；流水见 task_usage）
    spent_money    NUMERIC(18, 6) NOT NULL DEFAULT 0 CHECK (spent_money >= 0),
    spent_tokens   BIGINT NOT NULL DEFAULT 0 CHECK (spent_tokens >= 0),
    spent_seconds  BIGINT NOT NULL DEFAULT 0 CHECK (spent_seconds >= 0),
    -- 第一次达到告警比例的时间：只告警一次
    warned_at      TIMESTAMPTZ,
    -- 停止或结束时的事由（如 budget_tokens、budget_duration、cancelled）
    stop_reason    TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at       TIMESTAMPTZ
);

-- 周期循环按状态找树（兜底收口、超时的提问、用时超限）
CREATE INDEX IF NOT EXISTS idx_task_trees_status ON task_trees (status);

-- ─────────────────────────────────────────────────────────────
-- 花费流水
-- ─────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS task_usage (
    usage_id    UUID PRIMARY KEY,
    tree_id     UUID NOT NULL REFERENCES task_trees(tree_id) ON DELETE CASCADE,
    task_id     UUID NOT NULL REFERENCES tasks(task_id),
    -- tokens：任务经 /result 交回的令牌数（每个任务按字段取最大值）；duration：一次租约从开始到释放的用时；
    -- model_call：模型网关的记账（这一版没有来源，留位置）
    source      TEXT NOT NULL CHECK (source IN ('tokens', 'duration', 'model_call')),
    tokens_in   BIGINT NOT NULL DEFAULT 0 CHECK (tokens_in >= 0),
    tokens_out  BIGINT NOT NULL DEFAULT 0 CHECK (tokens_out >= 0),
    money       NUMERIC(18, 6) NOT NULL DEFAULT 0 CHECK (money >= 0),
    seconds     BIGINT NOT NULL DEFAULT 0 CHECK (seconds >= 0),
    -- 幂等键：同一个任务的同一种来源、同一个 ref 只记一次（如租约的代号 lease:<fencing_token>、结果 result）
    ref         TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT task_usage_ref_unique UNIQUE (task_id, source, ref)
);

CREATE INDEX IF NOT EXISTS idx_task_usage_tree ON task_usage (tree_id, recorded_at);

-- ─────────────────────────────────────────────────────────────
-- 委派
-- ─────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS delegations (
    delegation_id  UUID PRIMARY KEY,
    tree_id        UUID NOT NULL REFERENCES task_trees(tree_id) ON DELETE CASCADE,
    parent_task_id UUID NOT NULL REFERENCES tasks(task_id),
    -- 被拒绝的委派没有子任务
    child_task_id  UUID REFERENCES tasks(task_id),
    -- 工位交来的要求（原样）
    requirement    JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- rejected：被规则拒绝；open：子任务在进行中；satisfied：子任务完成；failed：子任务失败；
    -- cancelled：子任务被取消
    state          TEXT NOT NULL DEFAULT 'open'
                   CHECK (state IN ('rejected', 'open', 'satisfied', 'failed', 'cancelled')),
    -- 每一项校验的结果（通过与不通过都记）：[{"check": "...", "ok": true, "limit": 4, "actual": 3}]
    rule_check     JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at       TIMESTAMPTZ,
    -- 被拒绝的委派没有子任务；通过的必须有
    CONSTRAINT delegations_child CHECK ((state = 'rejected') = (child_task_id IS NULL))
);

CREATE INDEX IF NOT EXISTS idx_delegations_parent ON delegations (parent_task_id);
CREATE INDEX IF NOT EXISTS idx_delegations_child ON delegations (child_task_id);

-- ─────────────────────────────────────────────────────────────
-- 提问与申请审批
-- ─────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS questions (
    question_id       UUID PRIMARY KEY,
    tenant_id         UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    tree_id           UUID NOT NULL REFERENCES task_trees(tree_id) ON DELETE CASCADE,
    task_id           UUID NOT NULL REFERENCES tasks(task_id),
    -- 提问时持有租约的工位与那一代的 token
    worker_id         UUID NOT NULL REFERENCES workers(worker_id),
    fencing_token     BIGINT NOT NULL,
    -- ask：向人提问；approval：申请审批
    kind              TEXT NOT NULL CHECK (kind IN ('ask', 'approval')),
    title             TEXT NOT NULL,
    body              TEXT,
    -- ask 的选项（字符串数组）；没有选项为空
    options           JSONB,
    -- approval 的四项
    category          TEXT,
    action            TEXT,
    target            TEXT,
    reason            TEXT,
    -- 注入筛查命中的信号（只记信号的种类与位置，不记原文）
    injection_signals JSONB NOT NULL DEFAULT '[]'::jsonb,
    deadline_at       TIMESTAMPTZ,
    state             TEXT NOT NULL DEFAULT 'open'
                       CHECK (state IN ('open', 'answered', 'approved', 'rejected', 'timeout',
                                        'auto_rejected', 'cancelled')),
    answer_value      TEXT,
    answer_note       TEXT,
    answered_by       TEXT,
    answered_at       TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_questions_open ON questions (deadline_at) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS idx_questions_task ON questions (task_id);

-- ─────────────────────────────────────────────────────────────
-- 待办
-- ─────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS todos (
    todo_id     UUID PRIMARY KEY,
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    -- 预算告警与树外的待办没有任务、没有树
    tree_id     UUID REFERENCES task_trees(tree_id) ON DELETE CASCADE,
    task_id     UUID REFERENCES tasks(task_id),
    team_id     UUID REFERENCES teams(team_id) ON DELETE SET NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('approval', 'question', 'review', 'budget_warn', 'budget_exhausted')),
    -- 它指向的那一条记录的编号（提问的编号等）
    ref_id      TEXT,
    title       TEXT NOT NULL,
    body        JSONB NOT NULL DEFAULT '{}'::jsonb,
    state       TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'done', 'dismissed', 'cancelled')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at TIMESTAMPTZ,
    resolved_by TEXT
);

CREATE INDEX IF NOT EXISTS idx_todos_open ON todos (tenant_id, state, kind);

-- ─────────────────────────────────────────────────────────────
-- 已有的表加列
-- ─────────────────────────────────────────────────────────────

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS tree_id UUID REFERENCES task_trees(tree_id);
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS parent_task_id UUID REFERENCES tasks(task_id);
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS depth INTEGER NOT NULL DEFAULT 0 CHECK (depth >= 0);
-- 续做时要带给工位的内容（kind 为 children 或 answer）；任务进入终态时清掉
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS resume JSONB;
-- 任务要求的最低协议次版本（任务类型的 min_protocol_version 折算；CI 任务为 10）
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS min_protocol_minor INTEGER NOT NULL DEFAULT 10 CHECK (min_protocol_minor >= 10);
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS title TEXT CHECK (title IS NULL OR length(title) <= 200);

-- 按任务树找节点（收口、取消传播、看板的任务树详情）
CREATE INDEX IF NOT EXISTS idx_tasks_tree ON tasks (tree_id) WHERE tree_id IS NOT NULL;

ALTER TABLE workers ADD COLUMN IF NOT EXISTS protocol_minor INTEGER NOT NULL DEFAULT 10 CHECK (protocol_minor >= 10);

ALTER TABLE task_types ADD COLUMN IF NOT EXISTS min_protocol_version TEXT NOT NULL DEFAULT '1.0'
    CHECK (min_protocol_version IN ('1.0', '1.1'));

COMMENT ON TABLE task_trees IS
    'AI 任务线阶段 1 乙：任务树——根任务一行，记着建树时生效的规则、校验要用的几个数与累计的花费';
COMMENT ON TABLE task_usage IS
    '任务树的花费流水：令牌（任务经 /result 交回的，按字段取最大值）、用时（一次租约从开始到释放）、金额（留位置）；'
    '（task_id, source, ref）唯一，同一条记录不会记两次';
COMMENT ON TABLE delegations IS
    '委派：每一次都留档（被规则拒绝的也在，state 为 rejected、没有子任务），rule_check 逐项记着每一项校验的结果';
COMMENT ON TABLE questions IS
    '向人的提问与申请审批（协议 1.1）：文本、注入筛查命中的信号、截止时间、答复与裁决';
COMMENT ON TABLE todos IS
    '统一的待办：审批、提问、复核、预算告警、预算用完';
COMMENT ON COLUMN tasks.tree_id IS
    'AI 任务线：所在的任务树；不在任务树里的任务为空';
COMMENT ON COLUMN tasks.parent_task_id IS
    'AI 任务线：委派出它的父任务；根任务为空';
COMMENT ON COLUMN tasks.depth IS
    'AI 任务线：在任务树里的深度（根任务为 0）';
COMMENT ON COLUMN tasks.resume IS
    'AI 任务线：续做时要带给工位的内容（等子任务的结果，或等到的回答）；终态时清掉';
COMMENT ON COLUMN tasks.min_protocol_minor IS
    '任务要求的最低 Runner 协议次版本（10 = 1.0，11 = 1.1）；只派给讲得不低于它的工位';
COMMENT ON COLUMN tasks.title IS
    'AI 任务的标题（不超过 200 字符）；CI 任务为空';
COMMENT ON COLUMN workers.protocol_minor IS
    '工位讲的 Runner 协议次版本（登记时的 protocol_version；没给按 10）';
COMMENT ON COLUMN task_types.min_protocol_version IS
    '这个类型的任务要求的最低 Runner 协议版本（1.0 或 1.1）';
