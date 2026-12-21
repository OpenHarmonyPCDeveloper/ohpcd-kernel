-- 019: 给「等待验收」的任务补一个索引
--
-- 背景：验收器是独立进程，每一轮都把 status = 'verifying' 的任务整个扫一遍
-- （verifier/service.py 的 _VERIFYING：WHERE status = 'verifying' ORDER BY created_at, task_id）。
-- tasks 上已有的索引都不覆盖这个条件——认领用的 idx_tasks_claim 只管 queued，
-- idx_tasks_lease_expiry 按的是到期时间。于是每一轮都是顺序扫描整张任务表；
-- 任务表随着历史任务累积变大，扫描间隔越短越不划算。
--
-- 这一轮把验收扫描的间隔从 10 秒缩到 2 秒（工位上报结果后要等下一轮扫描才被验收，
-- 间隔就是结果出来之后的平均等待），所以按验收查询的形状补一个部分索引：
-- 只收「等待验收」的行，任何时刻都只有几行，扫描成本不再随任务表的大小变化。
--
-- 幂等：IF NOT EXISTS，重复执行是空操作。控制面 Go 版的迁移副本里是同一个文件。

CREATE INDEX IF NOT EXISTS idx_tasks_verifying
    ON tasks (created_at, task_id)
    WHERE status = 'verifying';
