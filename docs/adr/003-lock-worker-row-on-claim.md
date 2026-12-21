# ADR-003: 认领时 worker 并发计数必须与任务认领同事务原子更新

> 英文版：[English](003-lock-worker-row-on-claim.en.md)。中文为正本；两份不一致时以中文为准。

- 状态：已采纳
- 日期：2026-11-30
- 关联：`protocol/PROTOCOL.md` §3.2（认领）

## 背景

认领事务分四步：

1. `WITH candidate AS (SELECT … FOR UPDATE OF t SKIP LOCKED LIMIT 1)` 选任务
2. `UPDATE tasks … FROM candidate WHERE status = 'queued'` 置 owner（CAS）
3. 写 `leases` 历史
4. `UPDATE workers SET running_tasks = running_tasks + 1`

步骤 1 的候选筛选包含 `w.running_tasks < w.max_concurrent_tasks`（读 `workers` 行，**没有加锁**）。

## 问题

同一个工位的两个并发认领请求（例如工位开了两个协程同时领任务）会这样交错：

```
请求 A: 读 workers.running_tasks = 0, max = 1  → 0 < 1 通过
请求 B: 读 workers.running_tasks = 0, max = 1  → 0 < 1 通过
请求 A: 认领任务 T1 成功, running_tasks → 1
请求 B: 认领任务 T2 成功（候选筛选早已读过）, running_tasks → 2   ← 超出上限
```

`SKIP LOCKED` 锁的是 **tasks** 行，不同请求选到不同任务行，互不阻塞；`workers` 行从头到尾没被锁过。结果：`max_concurrent_tasks=1` 的工位同时持有两个任务。

工位侧不一定是 bug（有些工位确实能并发跑），但**平台承诺的并发上限被静默突破**，调度器的容量约束失效。

步骤 4 的 `UPDATE workers SET running_tasks = running_tasks + 1` 是原子的，但它在**认领成功之后**才执行，管不到前面的筛选。

## 决定

**认领事务第一步先锁工位行：`SELECT … FROM workers WHERE worker_id = :w FOR UPDATE`。**

效果：

- 同一工位的并发认领请求在工位行上串行化——B 会等 A 提交后再读 `running_tasks`，此时已是 1，筛选不通过，B 领不到任务（正确）
- 不同工位的认领请求锁不同的 `workers` 行，互不阻塞——跨工位的并发度不受影响
- 后续 `running_tasks = running_tasks + 1` 在已持锁下执行，读-改-写不再是竞态

## 代价

同一工位的认领请求串行化。可接受：单个工位的认领频率本来就受心跳间隔（30–60s）制约，不是热点；真正的并发来自多工位，而多工位之间不串行。

## 与「同一任务的租约不被重复持有」的关系

「同一任务的租约被重复持有的次数为 0」由 `SKIP LOCKED` + CAS 保证。本 ADR 解决的是另一个不变量：**任意时刻 `workers.running_tasks ≤ max_concurrent_tasks`**。验收测试要同时覆盖这两个不变量。
