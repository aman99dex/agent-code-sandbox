# 0004. Containers carry their own expiry time

## Context
The supervisor enforces the time limit. If the supervisor is killed, nobody does, and an endless
loop keeps a CPU busy forever.

## Decision
Every container is labelled with a time after which it may be deleted. Each run starts by deleting
expired ones, whoever started them. `sandbox reap` does the same from a cron job.

## Alternatives rejected
- **A `finally` block alone.** It does not run after `kill -9` or a power cut.
- **A timer inside the container.** The untrusted code runs beside it as the same user and can stop it.

## Consequences
- An orphan lives until the next run or the next `reap`, whichever comes first.
