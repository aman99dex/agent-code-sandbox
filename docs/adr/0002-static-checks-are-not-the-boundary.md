# 0002. Static checks are for feedback, not for safety

## Context
The checks in `policy.py` reject `import socket`, `eval` and `__subclasses__`. It is tempting to
call that a sandbox.

## Decision
Treat it as a fast error message: no container, a line number, something the model can fix. Every
attack in `tests/test_escape.py` runs with the checks turned off.

## Consequences
- `test_static_checks_can_be_bypassed` keeps a working bypass in the repo:
  `getattr((), '__cla' + 'ss__')`.
- The import list can be widened for convenience without weakening isolation.
- `ast.parse` runs on the host, on hostile input. 30 inputs built to exhaust the parser were tried
  on three Python builds without a crash. The source is capped at 100 kB and parser errors are caught.
