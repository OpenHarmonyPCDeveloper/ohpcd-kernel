-- 009: worker_credentials.lineage_since —— 续期链的起点
--
-- 背景：工位令牌 24h 到期，之前没有续期端点，工位每天都要凭新票据重新注册（鸿蒙设备要人工
-- 投票）。009 配合 POST /v1/runners/renew：持仍有效的令牌换新令牌，不需要票据。
--
-- 续期链要有上限，否则一枚泄露的令牌可以无限续下去，24h 的有效期就名存实亡：
-- lineage_since = 本链最近一次**凭票据注册**的时间，续期出的新令牌继承它；
-- 离 lineage_since 超过 WORKER_TOKEN_MAX_LINEAGE（credential/service.py，7 天）即拒绝续期，
-- 必须重新注册（票据是人对工位的重新背书）。
--
-- 幂等：ADD COLUMN IF NOT EXISTS；回填只补 NULL；重复执行每一步都是空操作。

ALTER TABLE worker_credentials
    ADD COLUMN IF NOT EXISTS lineage_since TIMESTAMPTZ;

UPDATE worker_credentials SET lineage_since = issued_at WHERE lineage_since IS NULL;

ALTER TABLE worker_credentials ALTER COLUMN lineage_since SET NOT NULL;
ALTER TABLE worker_credentials ALTER COLUMN lineage_since SET DEFAULT now();

COMMENT ON COLUMN worker_credentials.lineage_since IS '续期链起点：最近一次凭票据注册的时间；超过上限必须重新注册';
