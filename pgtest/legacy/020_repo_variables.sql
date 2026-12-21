-- 020: 仓库变量（Actions 的 vars 上下文的仓库一级）
--
-- GitHub 的配置变量有三个来源：组织、仓库、环境，同名的环境变量优先于仓库变量，仓库变量优先于
-- 组织变量。此前这里只做了环境变量（017 的 repo_environment_variables），作业级 if、并发组名、
-- 环境名、复用工作流的 with 这几处的 vars 都是空的。仓库这一级补上之后，工作流里
-- `${{ vars.<名字> }}` 才有了不依赖环境的来源。组织级要先定「谁是组织管理员」，这一轮不做。
--
-- 明文存储：配置变量是配置、不是密钥，同 GitHub。名字一律大写存（引用不分大小写）。
-- 删除仓库时随仓库行一起删除。
--
-- 幂等：IF NOT EXISTS，重复执行是空操作。控制面 Go 版同步时把本文件原样复制到它的迁移副本目录。

CREATE TABLE IF NOT EXISTS repo_variables (
    repo_id    UUID NOT NULL REFERENCES repositories(repo_id) ON DELETE CASCADE,
    name       TEXT NOT NULL,                         -- 一律大写存（引用不分大小写）
    value      TEXT NOT NULL,
    updated_by TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (repo_id, name)
);

COMMENT ON TABLE repo_variables IS
    '仓库变量：这个仓库的全部构建都拿得到，只经 vars 上下文可用；明文存储（同 GitHub 的配置变量）；同名的环境变量优先';
