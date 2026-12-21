# ADR-001: Infrastructure errors do not count as retries

> English translation of [001-infra-errors-do-not-count.md](001-infra-errors-do-not-count.md). The Chinese document is the authoritative text; if the two differ, the Chinese one prevails.

- Status: adopted
- Date: 2026-11-30
- Related: `protocol/PROTOCOL.md` §3.8 (failure report) and §4 (task state machine)

## Context

Two kinds of error have to be told apart while a task runs:

- **Infrastructure errors** (a worker goes offline, a lease expires, model gateway 5xx, network jitter)
- **User / task errors** (an invalid payload, a failed verification assertion, a rejected parameter check)

But the original convention does not state whether an infrastructure error consumes attempts. It only says "can be re-queued and returns to queued after backoff", and its acceptance criterion is "after max_attempts=3 is reached, 100% go to dead_letter", without distinguishing the type.

The two readings differ greatly in a real situation:

| Reading | Scenario: a valid task meets model gateway jitter 3 times in a row | Result |
|---|---|---|
| Infrastructure errors count too | Goes to the dead letter queue after the 3rd failure | A completely correct task is abandoned because of environment jitter and has to be brought back by hand |
| Infrastructure errors do not count | Re-queued after each backoff, until it succeeds or passes the deadline | The task recovers by itself; the dead letter queue is left to tasks that really have a problem |

## Decision

**Infrastructure errors do not count towards `attempts` and are always re-queued. Only user / task errors count.**

The dead letter queue means "there is something wrong with this task itself, the machine cannot solve it, and a person has to look". Environment jitter does not fit this meaning. Putting it into the dead letter queue dilutes the signal-to-noise ratio of the queue, and the tasks that really need a person to step in are drowned.

## Backstops needed because of this

Not counting means that an infrastructure error can in theory be re-queued without end. Three constraints keep it from getting out of control:

1. **The `deadline_at` backstop**: a task can declare a deadline. An infrastructure failure that happens after the deadline ends the task directly (it goes to the dead letter queue, with the reason `deadline_exceeded`). The lease module checks before every re-queue.
2. **The count of infrastructure failures** (a separate field, `infra_failures`, not counted in `attempts`): used for **observability and alerts**. When a task has N infrastructure failures in total, the environment has a problem, and an alert should get a person to look at the environment instead of punishing the task.
3. **An upper limit on re-queueing after lease expiry**: a worker going offline so that the lease expires is also treated as an infrastructure error and does not count towards `attempts` either. But once `infra_failures` has reached 3 times `max_attempts`, the next lease expiry ends the task (it goes to the dead letter queue). Otherwise a task that keeps being dispatched to a worker that is never reached would loop without end.

## Acceptance points

One point has to be made clear when the behaviour is accepted: **"persistent failure" means an error of the task itself**. Infrastructure errors are accepted as a separate item: an infrastructure failure reported by a worker does not send the task to the dead letter queue, but the task is ended after the deadline, and re-queueing after lease expiry has an upper limit (see above).

## Consequences

- Benefit: the dead letter queue has a high signal-to-noise ratio, and valid tasks are not abandoned because of environment jitter
- Cost: a task that keeps causing infrastructure errors (a payload that always makes the model gateway time out, for example) is re-queued until the deadline. This is acceptable: such a task is essentially a problem of the task but shows up as an infrastructure error, and the deadline backstop and the `infra_failures` alert let a person find it
- Needs monitoring: tasks with a high `infra_failures`, and tasks that have no deadline and are re-queued again and again
