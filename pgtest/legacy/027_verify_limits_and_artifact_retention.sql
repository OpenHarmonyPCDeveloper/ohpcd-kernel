-- 027: 验收时限与产物保留期需要的两列（Go 版独有，只加两列与两个部分索引）
--
-- 背景（12-10 审计 S-01 / Q-01）：
--
--   * 验收阶段没有时限。任务进入 verifying 之后只靠「代续租」吊着：验收器一直出错（产物读不出来、
--     结论递不回控制面）或整个停掉时，任务永远停在 verifying，占着工位的并发位。现在控制面的周期循环
--     会把验收超过时限、或验收器连续出错达到上限的任务显式终结为失败（dead_letter），不重试。
--     时限从「进入验收中」算起，所以要把这个时刻记下来——tasks.verifying_since。
--   * 产物没有保留期。任务的产物（artifact.bin，CI 任务的结果文件也在这里）一直留在盘上，
--     只有作业日志有保留期。现在过了保留期的产物由周期循环删除，下载回 410 artifact_expired。
--     tasks.artifact_expired_at 记下「这条任务的产物已经因为超过保留期被删除」。
--
-- 两列的含义：
--
--   * tasks.verifying_since：这一轮进入验收中的时间（数据库时钟）。任务每次进入 verifying 都重新记
--     （lease.MarkVerifying）；验收不过被重排、下一次再进入验收中时从新的时刻算起。
--     升级时已经在验收中的任务，这个时刻回填为执行本迁移的时刻——它们在此之前等了多久无从得知，
--     时限从升级这一刻起算。
--   * tasks.artifact_expired_at：产物因超过保留期被删除的时间；空 = 产物还在（或这条任务本来就没有产物）。
--     只对已经终结、且 result_ref 不为空的任务写。
--
-- 这两列只有 Go 版控制面读写；Python 版不认识它们，回退到 Python 版之后这两列原样留着即可。
-- 回退期间进入验收中的任务不会记 verifying_since，再升回 Go 版时由控制面的周期循环补记为当时
-- （见 scheduler/loops.go 的验收时限一步）。
--
-- 023 / 026 / 028 这三个编号留给别的改动（internal/control/migrate_test.go 的 reservedMigrationVersions）。
--
-- 索引：
--   * idx_tasks_verifying_since：验收清单与验收时限都按「进入验收中的先后」取（019 的索引按创建时间排序，
--     留着不动）。只收「等待验收」的行，任何时刻都只有几行。
--   * idx_tasks_artifact_retention：产物清理按终结时间扫「已经终结、有产物、还没删」的任务。终结时间取
--     COALESCE(finished_at, updated_at)：完成时写 finished_at；验收不过与工位上报失败进的 dead_letter 走的
--     失败处置语句不写 finished_at，只能取最后一次更新的时间。删除之后写了 artifact_expired_at，
--     这一行就不再匹配。
--
-- 幂等：ADD COLUMN IF NOT EXISTS / CREATE INDEX IF NOT EXISTS；回填的那条 UPDATE 只动「在验收中且还没有
-- 时间戳」的行，重复执行是空操作。

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS verifying_since TIMESTAMPTZ;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS artifact_expired_at TIMESTAMPTZ;

UPDATE tasks SET verifying_since = now() WHERE status = 'verifying' AND verifying_since IS NULL;

COMMENT ON COLUMN tasks.verifying_since IS
    '这一轮进入验收中的时间（数据库时钟）；空 = 升级前就在验收中的任务且尚未补记。验收时限从这里起算';
COMMENT ON COLUMN tasks.artifact_expired_at IS
    '产物因超过保留期被删除的时间；空 = 产物还在，或这条任务没有产物。删除之后下载回 410 artifact_expired';

CREATE INDEX IF NOT EXISTS idx_tasks_verifying_since
    ON tasks (verifying_since, created_at, task_id)
    WHERE status = 'verifying';

CREATE INDEX IF NOT EXISTS idx_tasks_artifact_retention
    ON tasks (COALESCE(finished_at, updated_at))
    WHERE status IN ('completed', 'dead_letter')
      AND result_ref IS NOT NULL
      AND artifact_expired_at IS NULL;
