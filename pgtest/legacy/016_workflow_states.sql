-- 016: 工作流的禁用状态（与 GitHub Actions 一致）
--
-- 背景：GitHub 上可以把一个工作流停用（Disable workflow）：停用后事件不再触发它，也不能手动触发、
-- 重新触发或重新运行它的构建；启用（Enable workflow）后恢复。此前控制面只能整个仓库停用，
-- 没有单个工作流的开关。
--
-- 状态按「仓库 + 工作流文件路径」记。没有记录的工作流就是启用状态，所以存量数据不用回填；
-- 启用一个工作流 = 删掉它的记录（表里只留停用的工作流，谁启用的记在审计里）。
-- 取值同 GitHub 的叫法：active（启用）、disabled_manually（手动停用）。GitHub 还有
-- disabled_inactivity（仓库长期无活动时自动停用定时工作流）等状态，这里不做。
--
-- 幂等：IF NOT EXISTS，重复执行是空操作。

CREATE TABLE IF NOT EXISTS workflow_states (
    repo_id       UUID NOT NULL REFERENCES repositories(repo_id) ON DELETE CASCADE,
    workflow_path TEXT NOT NULL,
    state         TEXT NOT NULL CHECK (state IN ('active', 'disabled_manually')),
    -- 最近一次改这个状态的人（门户用户名，或 service:<名>）
    updated_by    TEXT NOT NULL,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (repo_id, workflow_path)
);

COMMENT ON TABLE workflow_states IS
    '单个工作流的启用 / 停用状态；没有记录的工作流是启用状态';
COMMENT ON COLUMN workflow_states.state IS
    'active = 启用；disabled_manually = 手动停用（停用后事件不触发、不能手动触发、不能重新运行）';
