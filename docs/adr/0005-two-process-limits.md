# 0005. Two process limits under gVisor

## Context
`--pids-limit` caps processes in a container. Under gVisor the "processes" Docker sees are gVisor's
own host threads: 31 for an idle container. A fork bomb hit the limit inside gVisor, which crashed
with exit code 2 and no message. The host was safe, but the caller could not tell what had happened.

## Decision
The guest limit is `--ulimit nproc`, which gVisor enforces for the guest's own processes.
`--pids-limit` stays as a host backstop at `128 + 4 x` the guest limit.

## Consequences
- A fork bomb now sees "Resource temporarily unavailable" at exactly the limit.
- Measured host peak for a guest limit of 64 was 154, against a backstop of 384.
- runc uses `--pids-limit` alone. There `nproc` counts every process of the user on the whole host,
  so concurrent sandboxes would use up each other's allowance.
