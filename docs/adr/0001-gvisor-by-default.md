# 0001. gVisor by default, and no silent fallback

## Context
A normal container shares the host's kernel. Its isolation is as strong as the kernel's hundreds of
system calls are free of bugs. Agent-written code should be treated as hostile, because anyone who
can put text in front of the agent can influence it.

## Decision
Containers run under gVisor (`runsc`), which answers system calls itself in user space instead of
passing them to the host kernel. If gVisor is not installed, the run fails. `runtime="runc"` exists
for development and has to be asked for by name.

## Alternatives rejected
- **runc with a strict seccomp profile.** Smaller attack surface, same kernel.
- **Firecracker microVMs (what E2B uses).** Stronger, but needs KVM on the host. That means nested
  virtualisation on most cloud machines and laptops.
- **A hosted service.** The point was to build the isolation and be able to explain it.
- **RestrictedPython or other in-process sandboxes.** One missed attribute is a full escape.

## Consequences
- About 0.2 s more per run (0.71 s against 0.54 s, medians on the build machine). Pure computation
  was the same speed. 30 busy threads took about 15% longer.
- gVisor does not claim to stop hardware side channels, and a bug in gVisor is still a bug.
