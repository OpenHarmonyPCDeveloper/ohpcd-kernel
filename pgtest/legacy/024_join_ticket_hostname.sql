-- 024: 注册票据可以限定主机名（Go 版独有，只加一列）
--
-- 背景（安全审查 R5-08）：注册票据此前不限定主机名，登记时也不看「这个主机名是不是已经有工位记录」。于是拿着一张
-- 不限定主机名的票据，可以用同一个主机名重新登记已有的工位——重新登记会签出一枚新的 worker_token，等于顶掉了
-- 原来那台工位的身份。这一份给票据加一列 hostname：
--
--   * join_tickets.hostname：用这张票据能登记哪个主机名；空 = 不限定（此前签发的票据都是这样）。
--
-- 登记时的规矩（registry.RegisterWorker）：
--   * 票据限定了主机名：登记的主机名必须与它相同，否则拒绝；
--   * 票据没限定主机名：只能用来登记「这个租户里还没有工位记录」的主机名。主机名已经有工位记录的，必须用为这个
--     主机名签发的票据——重新登记已有的工位只有这一条路。
--   * 两种拒绝都是 403 ticket_hostname_mismatch，并且都发生在任何写入之前。
--   * 重新登记成功后，这个工位此前签发、还没有作废的 worker_token 全部作废（这一次签出的那一枚除外）。
--
-- 主机名是登记时客户端自己报的，不是设备认证：限定主机名挡的是「拿一张通用票据顶掉别的工位」，挡不住在同一台
-- 机器上冒用同一个主机名。
--
-- 023 这个编号留给另一处改动，这一份跳过它（internal/control/migrate_test.go 把预留的编号记了下来）。
--
-- Go 版独有：只在内嵌的 Go 迁移里。Python 版的签发票据（credential.create_join_ticket）同样会写这一列，所以
-- 回退到 Python 版之前这一份必须已经应用；Python 版的登记不检查主机名。
--
-- 幂等：ADD COLUMN IF NOT EXISTS，重复执行是空操作。

ALTER TABLE join_tickets ADD COLUMN IF NOT EXISTS hostname TEXT
    CHECK (char_length(hostname) BETWEEN 1 AND 253);
