-- 002: 隔离级别由两级改三级（ADR-004-isolation-levels.md）
--
-- 新增 `workspace`：干净状态、无内核边界（一次性目录 + Tool Runner 白名单）。
-- 放在 strong 与 degraded 之间只为可读；匹配不依赖枚举顺序，由 lease/repo.py 的认领 SQL 显式表达。
--
-- 注意：ALTER TYPE ... ADD VALUE 在 PostgreSQL 12+ 可在事务内执行，但新值不能在同一事务里使用。
-- 用 psql -f 单独执行（自动提交），不要并入事务性迁移工具。

ALTER TYPE isolation_level ADD VALUE IF NOT EXISTS 'workspace' BEFORE 'degraded';
