# ADR-007: GitHub task source: the runner connects to a repository as a self-hosted GitHub runner

> English translation of [007-github-task-source.md](007-github-task-source.md). The Chinese document is the authoritative text; if the two differ, the Chinese one prevails.

- Status: adopted; **implemented in code** (`internal/ghsource`, `internal/ghjob`, and the subcommands `github register` / `github run` / `github forget`, all in the Runner repository); verified against the GitHub service on Linux x86_64 on 2026-12-13 and on a HarmonyOS PC on 2026-12-14
- Date: 2026-12-13
- Related: section 10 of the architecture document, "Credentials of the GitHub task source" in the security model, known limitations

## Context

The runner originally had one task source only: the control plane. There are two ways to run the continuous integration of a repository on GitHub on one's own machines. In one, the code hosting platform hands the events to the control plane, and the control plane dispatches tasks to workers. In the other, the machine itself acts as a self-hosted runner of GitHub Actions and takes jobs from the repository directly. The second way needs no service of ours in between, and is the most direct one for repositories that use GitHub only. Its cost is that the runner has to implement the part between the official actions/runner client and GitHub itself, and the interfaces of that part have no public documentation and no compatibility promise.

## Decision

A GitHub task source is added next to the control plane source. The two share the same executor and the same isolation backends, and what a job may contain does not change.

| Aspect | Decision |
|---|---|
| How it connects | A self-hosted runner of one repository: `github register` registers with a repository, and `github run` waits for the jobs of that repository and runs them, one at a time |
| Basis of the implementation | Written by following the source of the official actions/runner client, version 2.339.0; the same version is reported to GitHub at registration |
| Credentials | The registration token is read from a file (mode 0600, deleted once the registration has succeeded); the registration and its long-lived private key are stored in `github.json` in the state directory (mode 0600) |
| Running jobs | The job message of GitHub is converted and handed to the existing `ci.actions` executor; source archives and remote actions are fetched through the interfaces of GitHub, without `git` |
| Cancellation and the end of a job | When GitHub cancels a job, the wrap-up steps run to their end first; the grace period is 60 seconds by default. When the lease is lost, the job is reported as abandoned |
| Isolation | When no isolation level is given, `github run` uses the `workspace` backend only, because job steps usually need the network. The level it registers is the one that backend reaches on the machine, which is `degraded` on a HarmonyOS PC. Give `strong` where job processes have to be kept apart; job steps then have no network |

## Why not other options

| Alternative | Reason for rejecting it |
|---|---|
| Keep the control plane source only, and connect repositories on GitHub through the control plane | A service has to run in between and hold the access tokens of the repositories; a repository that uses GitHub only has no use for the other functions of the control plane |
| Run the official actions/runner client on the worker | It needs the .NET runtime, which is not available on a HarmonyOS PC. It cannot share the safekeeping of credentials of the host application and the isolation backends of the runner either |
| Let the control plane convert the jobs of GitHub into its own tasks and dispatch them | The control plane would have to keep the long-lived credentials of every repository, and states such as a cancellation on GitHub would have to be synchronised once more |

## Effects

- Documentation: the architecture (section 10), the security model ("Credentials of the GitHub task source") and known limitations each have a part on this topic.
- Known costs: the interfaces carry no compatibility promise, so this part has to change when GitHub changes them. There is no live log, no job summary and no diagnostic log. Job containers, service containers and background steps are not supported. On the `workspace` backend a job process can read the registration saved on the machine.
- Order of verification: first against GitHub on Linux (done on 2026-12-13), then on a HarmonyOS PC (done on 2026-12-14: receiving jobs, check-out, compiling and running a C++ program with its test cases, reporting the result), and only then is it released together with the runner.
