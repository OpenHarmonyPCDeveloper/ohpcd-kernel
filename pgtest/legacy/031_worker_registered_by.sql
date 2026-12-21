-- 031: 工位的登记人（放权第二批，Go 版独有）
--
-- 背景：仓库的最低隔离级别要从「只有平台管理员能改」放权给仓库负责人。放权之后，隔离要求不是 strong 的任务
-- （降级任务）不能落到任意一台降级工位上——只派给两类工位：这个仓库的负责人自己登记的工位，以及平台运营的
-- 公共机器（平台管理员登记、所在的工位组对全部仓库开放）。两种判断都要知道一台工位是谁登记的，而 workers 表
-- 此前没有这一项。
--
--   * workers.registered_by：登记人（用户名，可空）。工位登记时取所用登记票据的签发人（join_tickets.created_by）；
--     重新登记、移组都不改这一列。旧的 Runner 与旧的数据不依赖它——为空的工位照旧接 strong 任务，
--     接不到任何仓库的降级任务（见下面「登记人为空的工位」）。
--
-- 回填：这张迁移之前登记的工位没有登记人。登记这件事每次都记在工位自己的审计链上（worker.registered，载荷带
-- 所用票据的编号），票据上记着签发人——下面按这条线回填：每台工位取它链上最早的一条 worker.registered
-- （首次登记），查出那张票据的签发人；签发人为空的（脚本经服务层签发、没有经手人）与查不到的留空。
-- 只填 registered_by 还是空的行，重复执行是空操作。
--
-- 登记人为空的工位：平台管理员可以在门户里给它补写登记人（PATCH /v1/workers/{worker_id} 的 registered_by）。
-- 重新登记不改这一列——负责人拿自己的票据对这台工位再登记一次，登记人也不会变成他，只能由平台管理员补写。
--
-- 回滚：删掉这一列即可；认领语句、登记与各处读取在它不存在时会报错，回滚时一并退回代码。

ALTER TABLE workers ADD COLUMN IF NOT EXISTS registered_by TEXT;

COMMENT ON COLUMN workers.registered_by IS
    '登记人（用户名）：登记这台工位所用票据的签发人；重新登记、移组不改。空 = 迁移 031 之前登记、查不到签发人';

-- 回填：首次登记所用票据的签发人（见上）。DISTINCT ON 取每条工位链上 seq 最小的那一条；
-- 票据编号按文本比较（载荷里是字符串），大小写不影响。
UPDATE workers w
SET registered_by = first.created_by
FROM (
    SELECT DISTINCT ON (e.chain_id) e.chain_id, t.created_by
    FROM audit_events e
    JOIN join_tickets t ON lower(t.ticket_id::text) = lower(e.payload->>'ticket_id')
    WHERE e.event_type = 'worker.registered'
      AND t.created_by IS NOT NULL AND btrim(t.created_by) <> ''
    ORDER BY e.chain_id, e.seq
) first
WHERE w.worker_id::text = first.chain_id
  AND w.registered_by IS NULL;
