-- 032: 工位的清理状态（协议 1.4 的控制面一侧，Go 版独有）
--
-- 背景：任务处理完之后强制清理。Runner 清不掉任务的目录时先重试，仍清不掉就上报「清理未完成」并暂停接新任务，
-- 直到清干净。控制面在这里记下这一项，处于「清理未完成」的工位不派任务——Runner 自己会停，控制面再拦一道。
--
--   * workers.cleaning：清理未完成。工位级心跳（协议 1.4 起）与认领请求带上 cleaning，控制面照它更新这一列；
--     不带的请求不动它（旧 Runner 一律是 false）。缺省 FALSE。
--
-- 任务自己的清理状态不另加列：Runner 在最后一次进度上报里带的 cleaned 原样存在 tasks.progress 里，
-- 任务详情接口从那里读出来给门户看；任务的结论（成功、失败）仍由作业的结果决定，不受清理状态影响。
--
-- 回滚：删掉这一列即可。

ALTER TABLE workers ADD COLUMN IF NOT EXISTS cleaning BOOLEAN NOT NULL DEFAULT FALSE;

COMMENT ON COLUMN workers.cleaning IS
    '清理未完成（协议 1.4）：为 TRUE 的工位不派任务，直到 Runner 上报清理完成';
