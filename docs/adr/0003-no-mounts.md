# 0003. No host mounts: input over stdin, output over stdout

## Context
The usual way to hand a file to a container is a bind mount, which puts a piece of the host's
filesystem inside the sandbox.

## Decision
Code and input files travel as one JSON message over stdin. A small boot script writes them to an
in-memory scratch disk and then replaces itself with the user's program. Results come back over
stdout and stderr. The image is read-only.

## Consequences
- No path on the host is reachable, so there are no mount options to get wrong.
- It works the same when Docker runs on another machine.
- There is no way to return a file. Code has to print its result.
- The scratch disk counts against the memory limit.
