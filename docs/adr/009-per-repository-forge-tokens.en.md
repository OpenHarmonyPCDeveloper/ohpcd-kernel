# ADR-009: Per-repository platform access tokens

> English translation of [009-per-repository-forge-tokens.md](009-per-repository-forge-tokens.md). The Chinese document is the authoritative text; if the two differ, the Chinese one prevails.

- Status: adopted; **implemented** (decided 2026-12-15; the control plane, the ingress and the portal pages are all done and verified in the test environment. Control plane in `control/repos/forge_token.go`, migration 030 and the matching entry in `docs/control-spec.md`; ingress in `ohpcd-ci/internal/ingress/forge_token.go`; the portal pages are not part of this repository)
- Date: decided 2026-12-15
- Basis: two instructions from the user on 2026-12-15 — "shouldn't the AtomGit access token be filled in by whoever connects the repository, for that repository, and saved by us?" and "change it to per-repository entry first, then continue with the launch." The impact list (data, endpoints, how the ingress obtains tokens, launch order) was approved by the user; the specific trade-offs in this record were decided by the assistant within that direction.
- Related: ADR-008 (repository members and roles; its "not done this time" item of entering private-repository credentials in the portal is replaced by this record)

## Background

The ingress needs an access token for the hosting platform (AtomGit) to read a repository's workflow files, fetch source archives, write back pull-request comments, and answer the control plane's question "is this repository public or private on the platform?" Previously the whole platform had exactly one token: the configuration item `OHPCD_WEBHOOK_ATOMGIT_TOKEN` on the server, kept by an administrator and shared by every repository. Connecting one more repository meant someone had to log in to the server, edit the configuration and restart the ingress; the token could read every repository entrusted to it on the platform, far more permission than any single repository needs; and it did not belong to the person connecting the repository, so when the platform revoked or rotated it no user could handle it from their own pages.

GitHub's approach is that each repository (or organization) holds its own credentials: a repository's Actions secrets are entered by the repository's administrators in the repository settings and act only on that repository. This record moves the AtomGit access token to the same approach.

## Decision

**D1 The access token is entered by the person connecting the repository, stored encrypted per repository by the platform, one token per repository.** It is entered as part of the access request (the "Access token" field in the request dialog) and moves to the repository the moment access is approved; for a connected repository it is replaced or deleted in the settings.

- Two tables (migration 030): `repo_access_request_tokens` (the token attached to a request, primary key the request id) and `repo_forge_tokens` (the repository's own token, primary key the repository id, also recording who set it and when). Both are deleted in cascade when the owning request or repository is deleted.
- The three ciphertext columns (`ciphertext`, `iv`, `master_key_id`) are the same as in `repository_webhook_keys`, using the credential store's existing `Encrypt` / `Decrypt`; there is no new encryption scheme and no new master key.
- Why two tables rather than a column each on requests and repositories: the token is an independent object with its own lifecycle (written, replaced, deleted). In its own tables, cascade deletion, permission checks and auditing all follow the existing request / repository, and no existing table or golden file changes by a single byte.

**D2 Request stage: the applicant writes or replaces the token on their own pending request; nobody else can write it.**

- `PUT /v1/repo-access-requests/{request_id}/forge-token` (body `{value}`): the applicant only. Request missing or someone else's → 404 (same wording, so it does not reveal whether someone else's request exists); request already decided (approved, rejected, cancelled) → 409 `request_not_pending`.
- `GET /v1/repo-access-requests/{request_id}/forge-token` → `{request_id, forge_token_set}`: visible to the applicant and to platform administrators — this is how the approver knows whether the ingress will be able to read the repository after approval.
- When the request is cancelled or rejected the token is deleted with it; on approval it moves to the repository (inside `DecideRequest`, in the same transaction as the decision), replacing any token the repository already had, with `updated_by` recorded as the applicant. A request without a token is approved as usual and leaves the repository's existing token untouched.
- No field was added to the body of the existing "submit a request" endpoint: that body's model is pinned by golden files that must match the Python implementation, and registering a new field would change them; and a two-step submission (request first, then the token) also makes "request now, add the token later" possible.

**D3 Connected repositories: reading the state needs `read`; replacing and deleting need `secrets`.**

| Endpoint | Identity | Description |
|---|---|---|
| `GET /v1/repo-access/{repo_id}/forge-token` | repository visible (`read`) | `{repo_id, forge_token_set, updated_at, updated_by, can_manage}`; answers only whether there is one, when and by whom it was set — **once written, the token cannot be read back** |
| `PUT /v1/repo-access/{repo_id}/forge-token` | `secrets` (owner, maintainer, platform administrator) | body `{value}` → the same response; repository suspended or expired → 409 `repository_not_active` |
| `DELETE /v1/repo-access/{repo_id}/forge-token` | `secrets` | idempotent; audited only when something was actually deleted. Deletion is not restricted by the repository's state |

- Same permission rule as the repository's secrets, variables and Webhook keys (`secrets` in ADR-008): whoever can change those can change the access token; reader members can only view the state.
- Anyone else gets 404 for the same object, worded exactly as when the object does not exist; a member whose role is insufficient → 403 `repository_role_insufficient`.
- Rules for the token: 1–256 characters after trimming surrounding whitespace, with no whitespace or control characters inside (a value containing whitespace or a newline is rejected by the platform once placed in a request header, so it would never be a usable token). **The token is not verified against the hosting platform on submission**: the request path does not call an external platform; a repository whose public/private status cannot be determined can still be approved as usual, and the token can be replaced later in the settings.

**D4 Before the ingress handles a request for a repository, it obtains the token for that repository from the control plane; the platform-level token in the configuration becomes a fallback.**

- The control plane adds one internal endpoint that accepts the service token only: `GET /v1/forge-token?provider=…&full_name=…` → `{repo_id, token}`; it first looks for the token of a usable repository (not suspended, not expired), then for the token attached to that repository's pending request (before approval, this is what the ingress uses to determine whether the repository is public or private on the platform; in that case `repo_id` is null); if there is neither → `data` is null. It is the only endpoint in the whole process that hands out a token in plaintext, and it is left out of the API documentation.
- The ingress wraps the configured adapter with one layer (`perRepoForge`, `ohpcd-ci/internal/ingress/forge_token.go`): every method of `Forge`, the three reconciliation queries, the public/private query and "which account am I on the platform" all pick the adapter by repository name first and then delegate. Results are cached for 30 seconds ("this repository has no token of its own" is cached too), so replacing or deleting a token, or suspending a repository, takes effect in the ingress within 30 seconds at the latest; the cache has a size limit (1024).
- A failed lookup (control plane unreachable, timeout, malformed response) is not cached: the configured token is used for this one call and the ingress asks again next time — when a repository's own token cannot be fetched, "use the fallback" must not be remembered for half a minute. When the control plane answers "no such endpoint" (the ingress is newer than the control plane), the ingress stops asking for 30 seconds.
- Fetched tokens are registered with the log redactor; warnings record only the kind of error and the status code.
- `OHPCD_WEBHOOK_ATOMGIT_TOKEN` remains optional and is used only when a repository has no token of its own or the lookup failed; in production it can be left unset.
- The GitHub adapter does not go through this layer: per ADR-007, GitHub repositories are registered by workers directly with GitHub; the GitHub source inside the ingress is a backup and still uses the configured GitHub token.

**D5 Plaintext appears in exactly two places; neither audit entries nor responses carry the token.** When a request is received before encryption, and in the one endpoint that hands the token to the ingress after decryption. The portal endpoints answer only "whether there is one, when and by whom it was set"; two audit event types are added (Go version only), `repo_forge_token_stored` / `repo_forge_token_deleted`, whose payloads contain only the repository or request id, the provider and the repository name (the entry written on approval additionally carries `via: approval`).

**D6 The launch order is unchanged (D9 of ADR-008 still applies); this item comes before continuing the launch.** The user's decision was "change it to per-repository entry first, then continue with the launch": the control plane and the ingress in production are first upgraded to the version carrying this item, and then the first repository to be connected enters its own token in the portal. Before the upgrade, it is verified again in the test environment; the upgrade and rollback steps are presented to the user before anything is done.

## Alternatives considered

- **Keep the platform-level token, kept by an administrator**: less work, but connecting each repository requires logging in to the server to edit the configuration; the token's permission covers every repository; a rotation affects all repositories at once. The user explicitly rejected this approach.
- **Add an optional field to the "submit a request" body**: a single-step submission, but it would change the golden files that must match the Python implementation and the existing entries of the API documentation, and the applicant would still need a separate endpoint to change the token later. A separate endpoint leaves every existing endpoint unchanged by a single byte.
- **Verify on submission that the token can read the repository on the hosting platform**: it would catch a mistyped token early, but it brings an external platform's availability and latency into the request path, and requests would fail when the platform rate-limits. Left for a future "test connection" button; in this version the public/private determination itself uses the token, and a failure to determine is visible in the repository's state.
- **Have the ingress cache tokens for longer, or push them into the ingress configuration**: the former delays the effect of replacing or deleting; the latter would write plaintext into a configuration file. Fetching per repository from the control plane with a 30-second cache is the trade-off between time-to-take-effect and load on the control plane (the ingress asks at most once per 30 seconds per repository).

## Consequences

- Connecting a new repository no longer requires logging in to the server; the permission scope of the token is controlled by whoever enters it (issuing a token on the platform that can read only that repository is enough).
- The control plane gains one service-token-only endpoint, the only place that hands out a token in plaintext; database and endpoint tests check that tokens never appear in responses or audit entries.
- The ingress makes at most one extra query to the control plane per repository every 30 seconds; when the control plane is unreachable it falls back to the configured token and logs one warning.
- The existing production configuration item `OHPCD_WEBHOOK_ATOMGIT_TOKEN` needs no change; it can be kept, or removed once every repository has entered its own token.
- What the portal has to do: add an "Access token" field to the request dialog (submission is in two steps: request first, then the token; a failed second step must be retryable), show whether a token is attached at the approval step, and add an access-token card to the repository settings (state, replace, delete). These are done and accepted as part of the portal work.
