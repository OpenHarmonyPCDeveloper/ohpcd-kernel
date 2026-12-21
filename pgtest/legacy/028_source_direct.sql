-- 028: 源码直连（Runner 协议次版本 1.2，控制面一侧；Go 版独有，只加列、加索引）
--
-- 背景：此前工位上的作业要用仓库源码时，一律由控制面向接入层要一个 tar.gz，再经任务级接口转发给工位
-- （GET /v1/runners/tasks/{task_id}/source/archive）。工位多了，控制面的出站带宽就成了瓶颈——每个作业的源码都要
-- 经它传一遍。协议 1.2 起控制面多一个选择：让工位自己直接向代码托管平台取源码，控制面只在认领应答里告诉它去哪里
-- 取（可选的顶层字段 source），私有仓库的归档地址带着限时凭据，工位取的时候再经任务级接口 source-ticket 换一个。
--
-- 这一份只动库里的两处：
--
--   * repositories 加六列，记「这个仓库能不能直连」：
--       - visibility：public / private；空 = 还不知道（没问过接入层，或问了平台也说不知道）。
--         不知道的一律按不能直连处理，所以这一列空着不影响任何现有行为。
--       - visibility_checked_at：上一次向接入层问到答案的时间；空 = 从没问到过。周期循环按它挑出该刷新的仓库
--         （每个仓库至多 24 小时问一次）。
--       - source_supported / source_method / source_archive_prefix / source_git_url：接入层对「这个仓库能不能直连、
--         用什么取法、地址从哪里拼」的回答，照它说的记下来（见 internal/ingress 的 POST /v1/repos/source-direct）。
--   * worker_groups 加一列 source_direct：这个组里的工位能不能直连取源码，缺省关闭。两个开关（这一列与总开关
--     OHPCD_CONTROL_SOURCE_DIRECT）都开着、其余条件也都成立时，认领应答里才带 source。
--
-- 旧数据：已有的仓库这几列都是空（不知道），已有的组都是关闭——迁移之后行为与迁移之前完全一样，直到有人打开
-- 组的开关。
--
-- 026、027 这两个编号留给别的改动（见 internal/control/migrate_test.go 的 reservedMigrationVersions）。
--
-- Go 版独有：只在内嵌的 Go 迁移里。Python 版不认识这几列，也不读它们；回退到 Python 版时这几列原样留着即可
-- （Python 版给 worker_groups 插行时不带 source_direct，取的是缺省值）。
--
-- 幂等：ADD COLUMN IF NOT EXISTS / CREATE INDEX IF NOT EXISTS，重复执行是空操作。

ALTER TABLE repositories ADD COLUMN IF NOT EXISTS visibility TEXT
    CHECK (visibility IN ('public', 'private'));                   -- 空 = 还不知道

ALTER TABLE repositories ADD COLUMN IF NOT EXISTS visibility_checked_at TIMESTAMPTZ;

ALTER TABLE repositories ADD COLUMN IF NOT EXISTS source_supported BOOLEAN;      -- 空 = 还没问到
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS source_method TEXT;             -- archive / git；空 = 没问到或不能直连
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS source_archive_prefix TEXT;     -- 归档取法的地址前缀（以 / 结尾）
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS source_git_url TEXT;            -- git 取法的仓库地址

COMMENT ON COLUMN repositories.visibility IS
    'public / private；空 = 还不知道（按不能直连处理）。由接入层向托管平台查，周期循环刷新（每个仓库至多 24 小时一次）';
COMMENT ON COLUMN repositories.visibility_checked_at IS
    '上一次向接入层问到公开 / 私有的时间；空 = 从没问到过';
COMMENT ON COLUMN repositories.source_supported IS
    '接入层说这个仓库能不能让工位直连取源码；空 = 还没问到';
COMMENT ON COLUMN repositories.source_method IS
    '直连的取法：archive（按提交号取归档）/ git（用 git 按提交号浅取）';

-- 周期循环按「上一次问的时间」挑出该刷新的仓库（从没问过的排在最前面）。
CREATE INDEX IF NOT EXISTS idx_repositories_visibility_checked ON repositories (visibility_checked_at);

ALTER TABLE worker_groups ADD COLUMN IF NOT EXISTS source_direct BOOLEAN NOT NULL DEFAULT FALSE;

COMMENT ON COLUMN worker_groups.source_direct IS
    '这个组里的工位能不能直接向代码托管平台取源码（协议 1.2）；缺省关闭。还要总开关 OHPCD_CONTROL_SOURCE_DIRECT 也开着';
