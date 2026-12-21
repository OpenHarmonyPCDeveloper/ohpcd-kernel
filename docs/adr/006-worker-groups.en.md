# ADR-006: Worker groups: the group is an attribute of the worker in the database, and the control plane filters by group when a task is claimed

> English translation of [006-worker-groups.md](006-worker-groups.md). The Chinese document is the authoritative text; if the two differ, the Chinese one prevails.

- Status: adopted; **implemented in code** (the storage of worker groups and 11 management endpoints)
- Date: 2026-12-08
- Basis: the product direction (2026-12-02: the control plane supplies the half of the Actions server that AtomGit lacks, with behaviour consistent with GitHub, the only difference being the webhook) and "keep aligning the places that differ from GitHub". The concrete trade-offs of this ADR are made within this direction
- Related: ADR-003 (locking the worker row first when claiming), `protocol/PROTOCOL.md` §3.2 (claim)

## Context

On GitHub, a self-hosted runner belongs to a runner group, and the group decides which repositories can use these runners (all repositories, or selected ones). A workflow uses `group:` under `runs-on` to dispatch jobs to a given group. In the control plane a worker belongs only to a tenant: within one tenant, any online worker can claim the builds of any repository, and there is no way to reserve a worker for certain repositories. Multi-tenancy (the `tenants` table, with workers and repositories each carrying `tenant_id`) keeps tenants apart from each other. The layer within a tenant of "which workers serve which repositories" is supplied by worker groups.

Four questions have to be answered: how groups relate to workers; where a worker without a specified group belongs; where "can this worker claim this task" is judged at claim time; and what happens to a job when the group specified by the workflow cannot be used.

## Decision

**D1 A group belongs to a tenant, and a worker is in only one group at a time.** A group has one of two visibility scopes: `all` (the workers in the group can claim the builds of all repositories of this tenant) and `selected` (they can claim only the builds of repositories granted to this group. The list of grants is maintained by an administrator, with at most 500 repositories per group). A new group is `selected` by default. This is decided by this platform: a new group is preferably unusable at first, and a person opens it up afterwards.

- As on GitHub: a runner belongs to only one group. "A worker in several groups at the same time" is not done: then the group at claim time would be a set, groups would also overlap, and "who this worker serves" could no longer be stated clearly.

**D2 Every tenant always has a default group.** When a ticket specifies no group, the worker that registers goes into the default group. The default group cannot be deleted and cannot have its default status removed. When another group is set as the default, the original one automatically stops being the default (the audit payload carries `previous_default_group_id`).

- "At most one default group per tenant" is backed by the partial unique index `worker_groups_one_default_per_tenant`. When two places "set as default" at the same time, the loser hits the unique index, and after checking back to confirm, it gets 409 `default_group_exists`. When the unique key stops some other error, it is raised as usual and is not passed off as a conflict.
- Every worker has to be in some group (`workers.worker_group_id` is non-null). The default group is open to all repositories (a default group created automatically is named `Default`). While the workers are all in the default group, the claim results and the ordering are the same as without groups.
- When a new tenant is created (`registry.Service.EnsureTenant`), a default group is created for it at the same time. It is written as "create only when there is no default group", so concurrent calls are safe as well. When a tenant is inserted directly into the `tenants` table (without going through `EnsureTenant`), the default group is created when its first worker registers.
- When a group is deleted, its grant records are deleted by the foreign key cascade, and the references to it recorded on tickets and past tasks are set to null. A group cannot be deleted while it still has workers in it (the service layer checks first and gives a clear reason; the foreign key is the last line of defence).

**D3 The claim condition is written in the claim SQL, and the control plane reads the group from the database. The registration, claim and token of the Runner carry no group.** The first step of the claim transaction locks the worker row as in ADR-003, and at the same time reads, with a join, the group the worker is in and the visibility scope of the group. When the task is selected there are two more conditions: "the group the worker is in can use the repository of the task" (the group is open to all repositories, or the task belongs to no repository, or the repository of the task is granted to this group) and "the task specifies no group, or specifies exactly the group the worker is in".

- The client does not declare its own permissions. Letting the Runner report which group it belongs to at registration or claim time would mean that any machine that obtains a ticket could write itself into any group. The group is an authorisation decision and can only be recorded by the server.
- Only an administrator can change a group, so the group does not have to be locked at claim time. Moving a worker to another group and deleting a group both lock the group first and then touch the worker. What they lock is the same worker row that a claim locks, so the two do not interleave their changes.
- The shape of the claim request and reply is unchanged, so the Runner does not need to be upgraded.

**D4 `runs-on: {group: <group name>, labels: [...]}` dispatches a job to the given group. When the given group cannot be used, the job ends as a failure and the reason is stated.** The group name cannot be an expression. When the job is about to start, the control plane checks: when the group does not exist, or the group is open only to selected repositories and the repository is not among them → the conclusion is `failure`, and `error` names the job and the group at fault (`jobs.<id>.runs-on.group 指定的工位组不存在: <组名>`, and so on). Downstream jobs that depend on it are skipped as usual.

- On GitHub, a job without an available runner stays in the queue. Here the choice is to fail directly, as in ADR-005 D6, "better to say so plainly": when a group cannot be used here, it is most likely a configuration mistake (a misspelled group name, a forgotten grant to the group). Telling the person at once is better than making them wait for a timeout. The case where no environment branch rule matches is handled in the same way (ADR-005 D14).
- The task row records the group (`tasks.worker_group_id`), the job object carries `runs_on_group`, and the build record page can show "which group it was dispatched to".

**D5 Managing groups accepts only the portal login of a platform operator, and the worker list is also open to platform operators only.** Creating, changing or deleting a group, granting repositories, moving a worker to another group and issuing tickets: which workers serve which repositories is a platform-level decision and should be made by people, not with a service token. `GET /v1/workers` is open to platform operators only: the reply carries which tenant a worker belongs to and which group it is in.

- Every change writes an audit entry: creating, deleting and changing a group, and changes to grants, are recorded on the system chain (`worker_group.created` / `.updated` / `.deleted` / `.repositories_updated`), and moving a worker to another group is recorded on the worker's own chain (`worker_group.moved`). The payload holds only ids, names and the values before and after. A rejected change leaves no event.

**D6 A build that is created belongs to the tenant of the repository.** As on GitHub: a run belongs to the repository that triggered it, and it goes to whoever owns the repository. A build created by `repo_id` uses the tenant of the repository itself. A build created by repository name (which is how the ingress layer creates builds) is decided by the tenant under which the repository is registered: if it is registered under the default tenant, it goes to the default tenant; otherwise, if it is registered under only one tenant, it goes to that one. When it is registered under several tenants, there is no way to tell whose it is, and the answer is 422 with a prompt to specify `tenant_id`.

- When the repository has never been registered: when `tenant_id` is given (or there is a default tenant), it is registered under that tenant; otherwise 422.
- The rule is extracted into the pure function `tenantForNamedRepo` in `runs`, so the ingress layer no longer has to judge for itself.

## Why not other options

| Alternative | Reason for rejecting it |
|---|---|
| The Runner reports its group at registration / claim time, or the group is written into the configuration of the Runner | The client declares its own permissions: any machine that obtains a ticket can write itself into any group |
| The group is made a kind of worker label, matched by label at claim time | Labels say "what this worker can do" (capability), and groups say "who this worker serves" (authorisation). Once mixed together, the label matching of `runs-on` is contaminated by authorisation semantics. GitHub keeps the two apart as well |
| No default group: a worker in no group is treated as "able to claim anything" (`workers.worker_group_id` is nullable) | "Not in a group" and "in the default group" become two states that mean the same thing, and claiming, moving a worker to another group and deleting a group all have to handle them separately |
| The default group can be implicit, and the row is not created in the database | Deleting a group, moving a worker to another group and counting by group all need a special case for the "implicit group". Creating a real row is the simplest |
| A worker can be in several groups at the same time | The group at claim time becomes a set, groups overlap, and "who this worker serves" cannot be stated clearly. On GitHub a runner also belongs to only one group |
| When a group cannot be used, the job keeps queuing until a person deals with it | It is most likely a configuration mistake. Telling the person at once is better than making them wait for a timeout. This keeps the handling consistent with the case where no environment branch rule matches (better to say so plainly) |
| The worker list stays open to all logged-in users (D5) | The reply carries which tenant a worker belongs to and which group it is in, and these are platform-level information |

## Impact

- New tables `worker_groups` / `worker_group_repositories`; `workers.worker_group_id` (non-null), `join_tickets.worker_group_id`, `tasks.worker_group_id`.
- 11 new endpoints, all accepting only the portal login of a platform operator: 9 for worker groups (`/v1/worker-groups…`), moving a worker to another group (`PATCH /v1/workers/{worker_id}`), and issuing registration tickets (`POST /v1/runners/join-tickets`). Repository details gain the field `worker_groups`; worker list items gain `worker_group`; the job object gains `runs_on_group`.
- `GET /v1/workers` is open to platform operators only (other accounts get 403 `forbidden`). `POST /v1/runs` does not require `tenant_id` when a build is created by repository name, but gives 422 when the repository is registered under several tenants and it is not specified.
- The protocol is unchanged (registration, claim and token carry no group).
- A registration ticket can be bound to a hostname: `join_tickets` has a nullable column `hostname` (the `hostname` field of the issuing endpoint `POST /v1/runners/join-tickets`). At registration the control plane checks: a ticket bound to a hostname can only register that hostname. When a worker record already exists for a hostname, registering again must use a ticket issued for it (otherwise 403 `ticket_hostname_mismatch`), and the earlier tokens of this worker are revoked. The page for issuing tickets in the portal does not yet have a "Bind to hostname" input box.
- The runner groups of GitHub Enterprise are not supported.
