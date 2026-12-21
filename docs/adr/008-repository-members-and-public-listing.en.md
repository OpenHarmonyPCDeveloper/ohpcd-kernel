# ADR-008: Repository members, roles, and the public listing scope of public repositories

> English translation of [008-repository-members-and-public-listing.md](008-repository-members-and-public-listing.md). The Chinese document is the authoritative text; if the two differ, the Chinese one prevails.

- Status: adopted; **implemented in code** (decided and implemented on 2026-12-15; the control plane follows this record — see `control/authz`, migration 029, and the corresponding entry in `docs/control-spec.md`; the portal side is not in this repository)
- Date: decided on 2026-12-15
- Basis: the user's three instructions of 2026-12-15 — the user permissions and visibility scope of the continuous integration page must be strictly controlled and designed, using stable, healthy open-source software where complete permission management is needed; the build status of repositories that are public on the hosting platform is visible to everyone, to show how many repositories the platform supports continuous integration for; the page follows GitHub's approach. The plan (keep the existing login, introduce an open-source authorization library into the control plane and add repository member roles; replacing the user-management product across the whole site is left until after launch) was approved by the user ("Plan A ok"). The specific trade-offs in this record are made by the assistant within that direction.
- Related: ADR-006 (worker groups), ADR-007 (GitHub task source), `docs/control-spec.md`, the inventory `dev/research/20261215-user-permissions-inventory.md`

## Context

Previously a repository recognized only its applicant: apart from platform administrators and service tokens, only the user named in `repositories.requested_by` could see the repository, renew it, manage its secrets and environments, and trigger or cancel builds; the repository's build records were invisible to everyone else, and there was no way to show how many repositories the platform supported continuous integration for.

Authorization decisions were scattered: visibility was the single SQL condition "the applicant themself" (written once each in four places — repositories, runs, tasks, workers), and write operations checked "the applicant themself or an administrator"; there was no central table between roles and permissions. On GitHub a repository has collaborators with roles, the Actions page of a public repository can be seen by anyone, only collaborators can trigger and re-run, and only administrators can change secrets and settings. This record adds both.

## Decision

**D1 Roles live on the repository, and there are three: owner, maintainer, and reader.** Members are recorded in the `repo_members` table (repository id, username, role, who added them, when), and a user has exactly one role in a repository. The applicant is always an owner: existing repositories are backfilled from the applicant by migration 029, and from now on the row is written when access is approved.

- Corresponds to GitHub's collaborator roles. Ordinary users are not granted permissions "on the whole platform": which repositories someone can see is decided only by membership.
- Usernames are compared and stored case-insensitively (comparison uses a lowercase copy), consistent with the existing `lower(requested_by) = :viewer` convention. A member can be a username that has never logged in to this platform — it takes effect once they log in; the repository page's member list shows that name as usual.

**D2 What a role may do is decided by one central permission table, evaluated with Casbin (an Apache incubating project, Apache-2.0; Go version `github.com/casbin/casbin/v3`).** The role-to-permission mapping is written as Casbin policy, and roles inherit from one another level by level (owner inherits maintainer, maintainer inherits reader); one decision = "does this role have this permission in this repository". A user's role in a repository is read from the database every time and is not cached — the permission table is a constant in the code, and the user-to-role mapping is always taken from the database.

| Permission | What it allows | Owner | Maintainer | Reader |
|---|---|---|---|---|
| `read` | See the repository, build records, jobs and logs, pending deployments, the workers usable by this repository (redacted), the member list | ✓ | ✓ | ✓ |
| `operate` | Trigger, cancel, and re-run builds; approve or reject pending deployments; enable / disable workflows; manage environments and their reviewers | ✓ | ✓ | |
| `secrets` | Create, replace, and delete the repository's secrets and variables; generate and revoke the Webhook key | ✓ | ✓ | |
| `members` | Add members, change a member's role, remove members | ✓ | | |
| `admin` | Renew; issue single-use registration tickets for this repository; set whether this repository is publicly listed | ✓ | | |

- Decisions are centralized in `control/authz`: the policy, the model, and the decision itself all live here, and nothing else writes "which role may do what" on its own. Casbin only answers "role → permission"; the **user → role** step goes to the database and never passes through Casbin's in-memory policy, so there is no window where "the membership changed but the decision has not been refreshed yet".
- Platform administrators (the configured list `admin_usernames`, as before) may do everything in every repository; the rules for approvers (`approver_usernames`) and platform administrators are unchanged. Platform administrators are not moved into the database this time: they are still decided by configuration, and a management interface comes after launch.
- Two places tighter than GitHub (this platform's own choices): the Webhook key counts under `secrets`, so only owners and maintainers may touch it; registering workers (issuing tickets) is owner-only — as on GitHub, where only repository administrators can add self-hosted runners.

**D3 Every "the applicant themself" decision is replaced by a role decision, and visibility widens from "the applicant" to "members".** The four SQL queries that filter by visibility — repositories, build records, tasks, workers — all become "the applicant themself, or present in the member table"; the same holds for the single-object read endpoints (repository, run, job, log). Someone who is not a member still sees 404, identical to a missing object — it does not reveal whether the repository exists. Insufficient permission (a member whose role is not enough) returns 403 with the error code `repository_role_insufficient`, naming the permission that is needed.

- The path, method, identity dependency, and response shape of the existing endpoints do not change (the replay goldens and the API documents are based on them); only "who counts as one of us" changes.
- Withdrawing an application and viewing one's own applications still recognize only the applicant: members take no part in the application flow.

**D4 Member management has four endpoints; the portal also gets an answer to "who am I and what may I do".**

| Endpoint | Identity | Notes |
|---|---|---|
| `GET /v1/repo-access/{repo_id}/members` | repository visible | The member list, with `can_manage` (whether the caller may change the list) and `is_applicant` on each member |
| `POST /v1/repo-access/{repo_id}/members` | `members` | `{username, role}`; already a member → 409 `member_exists` |
| `PATCH /v1/repo-access/{repo_id}/members/{username}` | `members` | `{role}` |
| `DELETE /v1/repo-access/{repo_id}/members/{username}` | `members` | Remove; the applicant cannot be removed or changed to another role; the last owner of a repository cannot be removed or demoted (409 `last_owner`) |
| `GET /v1/me` | logged-in user | Username, whether the user is a platform administrator, whether the user is an approver, and the user's role and permission list in each repository |

- Only owners and platform administrators may change the list. A maintainer cannot promote themself to owner by changing the list.
- The portal decides which entries and buttons to show from the result of `GET /v1/me`; the control plane does not rely on what the portal hides — every endpoint decides on its own.

**D5 A repository that is public on the hosting platform is publicly listed by default; the applicant may turn listing off, but never beyond the platform's scope.** When access is approved, the control plane asks the ingress once whether the repository is public or private (the ingress asks the hosting platform — the public / private flag in the repository details) and records the answer on the repository row; later the owner or a platform administrator can identify it again.

- Three things are recorded on the repository row: public / private on the platform (`platform_public`, empty when it could not be determined), whether it is publicly listed (`public_listing`, default no), and the time of the last identification. **Publicly listed = public on the platform AND not turned off AND the repository is usable** (a suspended or expired repository is not listed; listing resumes by itself after it is restored or renewed): a repository that is private on the platform (or could not be determined) cannot be set to publicly listed on our side — the listed scope never exceeds the platform's scope. When the identified result is public, public listing is switched on at the moment access is approved (the user's requirement of 2026-12-15: public repositories are visible to everyone by default).
- The owner may turn public listing off at any time and turn it back on (provided the repository is public on the platform; otherwise 409 `repository_not_public`). The platform administrator may set it both ways. When a new identification finds the repository private, public listing is switched off accordingly; when the identification could not determine the result, the repository is merely not listed for the time being and the owner's public-listing setting is kept — the next identification that finds it public restores listing automatically, so a network failure never changes the owner's setting.
- A failed identification (ingress unreachable, platform rate limit) does not affect approving access: `platform_public` is recorded as empty, the repository is not listed, and the next identification fills it in (a newly approved repository has public listing off at this point; the first later identification that finds it public switches listing on automatically).
- Three endpoints: `GET /v1/repo-access/{repo_id}/visibility` (readable whenever the repository is visible: public / private on the platform, whether it is publicly listed, the time of the last identification, and whether the caller may change it); `PUT /v1/repo-access/{repo_id}/visibility` (request body `{public_listing}`); `POST /v1/repo-access/{repo_id}/visibility/refresh` (identify again).

**D6 For publicly listed repositories, visitors who are not logged in can also see the build status, but they can only look, never act.** Four anonymous read-only endpoints with no identity dependency: `GET /v1/public/repos` (the public repository directory: repository name, hosting platform, status, conclusion, and time of the latest build, build count, and the total), `GET /v1/public/repos/{repo_id}/runs` (the build list of a public repository), `GET /v1/public/runs/{run_id}` (build details, with the job list returned together with the details; each job comes without its outputs), and `GET /v1/public/runs/{run_id}/jobs/{job_id}/log` (job logs). The response shapes are respectively the same as the corresponding endpoints for logged-in users. On 2026-12-21 one more anonymous endpoint was added, `GET /v1/public/runs/summary`: it returns only summary numbers for publicly listed repositories (one group each for the last 24 hours, the last 7 days, and all time), without repository names; it is registered by the CI feature package.

- Visitors cannot see: secrets and variables, environments and deployment protection, the Webhook key, member lists, tickets, worker hostnames, or job outputs (the job list in the build details carries no `outputs`). Visitors cannot: trigger, re-run, or cancel builds, or perform any write operation.
- Logs are redacted as usual; for anonymous log reads the per-page limit is smaller than for logged-in users (bandwidth is a scarce resource on this platform).
- The same trade-off as GitHub: build details carry the commit message, the branch name, the committer's name and email, and the triggering user's username on this platform — these are public on the hosting platform anyway.

**D7 The owner may issue single-use registration tickets for their own repository; members can see the workers usable by this repository, but not hostnames.**

- `POST /v1/repo-access/{repo_id}/join-tickets` (`admin`): request body `{worker_group_id?, hostname?}`. The ticket can be used once and is valid for ten minutes; the worker registered with it joins one of the worker groups usable by this repository (the first usable group when unspecified; no usable group for this repository → 409 `no_usable_worker_group`). The response shape is the same as the administrator's endpoint (`POST /v1/runners/join-tickets`), and the secret appears in clear only once. The administrator's route is unchanged.
- `GET /v1/repo-access/{repo_id}/workers` (`read`): the workers in the worker groups usable by this repository — id, group and group name, online status, operating system and architecture, capability labels, version, latest heartbeat; without hostname, tenant, or isolation level.
- There is also `GET /v1/repo-access/{repo_id}/setup` (`read`): the few facts needed by the access-progress panel — the archive URL prefix, whether a Webhook key has been generated, how many workflows the control plane has seen, whether this repository has an online worker, the build count, and the usable worker groups.

**D8 Authorization denials and changes to members and listing all go to the audit log.** New event names (Go only): `repo_member_added`, `repo_member_updated`, `repo_member_removed`, `repo_visibility_updated`; a ticket issued by an owner is recorded in the existing ticket-issued event, with the repository id added to the payload. When a logged-in user is denied in a request because of visibility (404) or an insufficient role (403), one `authz_denied` entry is recorded (who, which route, why); requests that carry no login identity are not recorded when denied — that is the noise of endpoints being scanned, and recording it would only bloat the audit chain.

**D9 At launch the portal's entry is opened last: until the new chain is installed in production and passes verification, the portal is not switched to a build that carries the entry; no separate switch is made.** The portal shows the "Continuous integration" entry only when it detects the control plane, and the probe goes through a forward inside the portal server (the browser's `/control-api/…` is forwarded by the portal process to the control plane on the same machine), not through the reverse proxy. So the order is: first install the control plane, the ingress, and the verifier (at that point the reverse proxy has no entry for them yet, so they cannot be reached from outside), verify them through the endpoints, and only then deploy the portal build that carries the entry; to withdraw the entry, roll the portal back to the previous build (one step). The public repository directory page is open to visitors who are not logged in, and the entry is shown to every logged-in user (anyone may apply for access).

## Not done this time

- Moving platform administrators from the configured list into the database and a management interface; the approver's to-do entry; roles at the multi-tenancy layer.
- Entering the credentials of private repositories in the portal (still configured by an administrator on the server). — Superseded the same day by ADR-009: the access token of each repository is entered by the person connecting it and stored per repository.
- Per-IP rate limiting of the anonymous endpoints is done at the reverse proxy; the control plane does not do it in this version.

## Consequences

- Which repositories a logged-in user can see and what they may do are both decided by the member table and the permission table; no decision anywhere depends on the single "applicant" field any more (the application flow excepted).
- The control plane gains one direct dependency (Casbin); it is used only when deciding, and it never touches the network or reads files — the model and the policy are compiled into the program.
- The portal's "Continuous integration" entry and every button on the repository page follow `GET /v1/me` and each endpoint's own decision; the public repository directory lets visitors see how many repositories the platform supports.
