# ADR-004: Three names for the isolation levels (strong only for kernel-level isolation)

> English translation of [004-isolation-levels.md](004-isolation-levels.md). The Chinese document is the authoritative text; if the two differ, the Chinese one prevails.

- Status: adopted (2026-12-01); **implemented in code** (the isolation levels, the isolation requirement of a task, and filtering by level when a task is claimed)
- Date: 2026-12-01
- Related: `protocol/PROTOCOL.md` §3.1 (`isolation_level` at registration), §3.2 (`isolation_requirement` when a task is claimed), and items 3 and 7 of §5

## Context

The original design labels the "one-off isolated work directory" of a Linux worker as `isolation_level=strong` directly. But what a one-off directory provides is a **clean state** (tasks do not interfere with each other, and it is cleaned up as soon as one ends), not **containment**: without a kernel boundary, the code of a task can read all the files and credentials of the worker user and use its network.

Confusing the two has consequences at the scheduling level: **untrusted code** such as a fork PR is considered fit to be dispatched to any `strong` worker, while in fact that worker offers it no protection at all. This contradicts the principle of "making risks visible and not passing something off as strong isolation".

## Decision

The isolation levels change from two to three, with names that tell the truth:

| Level | Meaning | Hard conditions | Tasks it can take |
|---|---|---|---|
| `strong` | A kernel-enforced boundary | Namespace isolation (containers / bubblewrap and other user namespaces solutions) + cgroup resource limits + outbound network restrictions | Any source, including fork PRs, external contributions and Agent-generated code |
| `workspace` | Clean state, no kernel boundary | One-off work directory + Tool Runner allow list + forced cleanup after the task | Trusted branches of the platform's own repositories, and low-risk tasks |
| `degraded` | Degraded isolation of host-backend | Separate work directory + restricted tool set + forced cleanup after the task (if snapshot restore cannot be done, it is written down as "not implemented") | Owned by the tenant itself and low risk; untrusted code has to be triggered after approval |

Scheduling rules:

- A task carries `isolation_requirement` (a separate column), with one of the three levels above as its value;
- The claim query matches only `worker level >= task requirement`. Workers that do not match do not take part in claiming;
- The default requirement of a task is decided by **the trust level of the task's source**: a trusted branch of this repository → the minimum isolation level set on the repository (`strong` by default, and it can be lowered to `workspace` or `degraded`); a fork PR / a first-time contributor / Agent-generated code → `strong`;
- A task whose isolation requirement is below `strong` and that belongs to a repository has one more rule: it is offered only to workers whose registrant is an owner of the repository, or to public machines operated by the platform (the registrant operates the platform, and the group of the worker is open to all repositories); no other worker can claim it. Before the minimum isolation level of a repository is lowered below `strong`, the repository must already have such a worker.
- The admission conditions for `degraded` workers to take CI work: no long-lived platform credentials, task-level read-only credentials, a one-off directory, the consent of the device owner, and approval required for first-time contributor PRs.

## Comparison with the current state

- A worker that runs inside the host application on a HarmonyOS PC has no kernel-level boundary and can only register as `degraded`. A `strong` worker can only be set up on a Linux host.
- When unprivileged user namespaces and bubblewrap are available on a Linux host, a Linux `strong` worker can be set up.
- A container solution that only provides a consistent environment and no containment does not change the level of a worker.

## Why not other options

| Alternative | Reason for rejecting it |
|---|---|
| Keep two levels and keep calling the one-off directory `strong` | The scheduler would on this basis dispatch untrusted code to an environment without a boundary |
| Two levels renamed `basic` / `degraded` | The residual risk of a Linux one-off directory (a separate user, and a cgroup can be added) differs from that of the HarmonyOS host-backend (inside the application sandbox, with a restricted tool set), and merging them loses information |
| No levels; rely on a task allow list | The allow list is on the control plane and the level is on the worker side. For the two to match, there has to be an enumeration that can be compared |

## Impact

- The `isolation_level` / `isolation_requirement` enums: `strong` / `workspace` / `degraded`
- A Linux one-off directory worker registers as `workspace` by default; only after namespaces + cgroup + network restrictions are added does it register as `strong`
- Acceptance points: the cleanup standard of the one-off directory is unchanged; the labels of the three kinds of worker are 100% accurate; and "the number of times an untrusted task is dispatched to a non-strong worker = 0".
