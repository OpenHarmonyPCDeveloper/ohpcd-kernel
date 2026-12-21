# ADR-003: When a task is claimed, the worker's concurrency count has to be updated atomically in the same transaction as the claim

> English translation of [003-lock-worker-row-on-claim.md](003-lock-worker-row-on-claim.md). The Chinese document is the authoritative text; if the two differ, the Chinese one prevails.

- Status: adopted
- Date: 2026-11-30
- Related: `protocol/PROTOCOL.md` §3.2 (claim)

## Context

The claim transaction has four steps:

1. `WITH candidate AS (SELECT … FOR UPDATE OF t SKIP LOCKED LIMIT 1)` selects the task
2. `UPDATE tasks … FROM candidate WHERE status = 'queued'` sets the owner (CAS)
3. The `leases` history is written
4. `UPDATE workers SET running_tasks = running_tasks + 1`

The candidate filter in step 1 contains `w.running_tasks < w.max_concurrent_tasks` (it reads the `workers` row **without locking it**).

## Problem

Two concurrent claim requests of the same worker (when the worker starts two goroutines that claim tasks at the same time, for example) can interleave like this:

```
请求 A: 读 workers.running_tasks = 0, max = 1  → 0 < 1 通过
请求 B: 读 workers.running_tasks = 0, max = 1  → 0 < 1 通过
请求 A: 认领任务 T1 成功, running_tasks → 1
请求 B: 认领任务 T2 成功（候选筛选早已读过）, running_tasks → 2   ← 超出上限
```

`SKIP LOCKED` locks **tasks** rows. Different requests select different task rows and do not block each other, and the `workers` row is never locked from beginning to end. The result: a worker with `max_concurrent_tasks=1` holds two tasks at the same time.

This is not necessarily a bug on the worker side (some workers can indeed run tasks concurrently), but **the concurrency limit the platform promises is silently exceeded**, and the capacity constraint of the scheduler stops working.

The `UPDATE workers SET running_tasks = running_tasks + 1` of step 4 is atomic, but it is executed only **after the claim has succeeded**, so it does not govern the filter before it.

## Decision

**The first step of the claim transaction locks the worker row first: `SELECT … FROM workers WHERE worker_id = :w FOR UPDATE`.**

Effect:

- Concurrent claim requests of the same worker are serialised on the worker row. B waits until A has committed and then reads `running_tasks`, which is now 1. The filter does not pass, and B gets no task (correct)
- Claim requests of different workers lock different `workers` rows and do not block each other. The concurrency across workers is not affected
- The following `running_tasks = running_tasks + 1` is executed with the lock already held, so read-modify-write is no longer a race

## Cost

Claim requests of the same worker are serialised. This is acceptable: the claim rate of a single worker is limited by the heartbeat interval (30–60s) in the first place and is not a hot spot. The real concurrency comes from many workers, and workers are not serialised among themselves.

## Relation to "the same task lease is never held twice"

"The same task lease is never held twice" is guaranteed by `SKIP LOCKED` + CAS. This ADR addresses another invariant: **at any moment `workers.running_tasks ≤ max_concurrent_tasks`**. The acceptance tests have to cover both invariants.
