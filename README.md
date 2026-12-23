<img src="docs/banner.svg" width="100%" alt="Agent Code Sandbox. AI-written code runs inside gVisor: it cannot reach the network or your files, and only the result comes out.">

# Agent Code Sandbox: run AI-generated Python safely in gVisor

Runs Python written by an AI agent in a throwaway [gVisor](https://gvisor.dev) container: no
network, no host files, hard limits on time, memory, processes, disk and output. Returns one JSON
object that says what happened. No runtime dependencies besides Docker.

The assumption behind it: agent-written code is hostile until proven otherwise, because anyone who
can put text in front of the agent can influence what it writes.

```python
from agent_code_sandbox import Sandbox

r = Sandbox().run("import csv; print(sum(int(r['n']) for r in csv.DictReader(open('d.csv'))))",
                  files={"d.csv": b"n\n1\n41\n"})
r.status, r.stdout     # ('ok', '42\n')
```

| Attack | What stops it |
|---|---|
| Reach the internet, the cloud metadata service or the Docker host | container has no network interface |
| Exploit the host kernel | gVisor answers system calls itself; the code never sees the host kernel |
| Read or change host files | nothing is mounted; the image is read-only |
| Become root, mount, run a dropped binary | unprivileged user, no capabilities, `no-new-privileges`, `noexec` scratch disk, read-only `/tmp` |
| Endless loop, ignoring signals | killed from outside at the time limit |
| Memory bomb, fork bomb, disk fill, output flood | separate limit for each |
| Pretend to be a different failure | status comes from Docker's record, not from the exit code |
| Kill the supervisor and keep running | every container carries an expiry time; the next run removes it |

Each row has tests in [`tests/test_escape.py`](tests/test_escape.py). They run with the static checks
**off**, on gVisor and again on the normal runtime.

## Architecture

```mermaid
flowchart LR
    A[Agent's code + input files] --> P{"Static checks<br/>(fast feedback only)"}
    P -- "import socket, line 1" --> RJ[rejected]
    P --> R[Remove expired containers]
    R --> C["docker create<br/>limits, no network, read-only"]
    C --> S["docker start<br/>clock starts here"]
    S -- "code over stdin" --> G
    subgraph G["gVisor container"]
        B[boot script writes files<br/>to in-memory disk] --> X["python -I main.py<br/>uid 65534"]
    end
    G -- "stdout / stderr, capped" --> W{Supervisor}
    W -- "too long / too much output" --> K[docker kill]
    W --> I["docker inspect:<br/>what really happened?"]
    K --> I --> D[docker rm] --> J[JSON result]
```

`status` is one of `ok`, `error`, `rejected`, `timeout`, `out_of_memory`, `output_limit`. If the
sandbox itself fails, you get a `SandboxError` instead, so "the code failed" and "we could not run
it" are never confused.

## Quick start

Needs Python 3.11+, Docker, and gVisor registered as `runsc`
([install guide](https://gvisor.dev/docs/user_guide/install/)).

```bash
docker pull "$(uv run python -c 'from agent_code_sandbox.sandbox import IMAGE; print(IMAGE)')"
echo 'print(6 * 7)' | uv run sandbox run -
```

Without gVisor the run fails. It does not quietly fall back. For development,
`--runtime runc` uses the normal runtime, where the code shares the host's kernel.

**Try gVisor without changing your machine** (also how it was developed on Windows). The lab is a
privileged container, so use it for tests only:

```bash
docker build -t gvisor-lab lab
docker run -d --name gvisor-lab --privileged -v "$PWD:/repo" gvisor-lab
docker exec gvisor-lab docker pull python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
docker exec gvisor-lab python3 -m pytest -q -n 4 -p no:cacheprovider
```

## Output

```
$ echo "import socket" | sandbox run -
  "status": "rejected", "violations": [{"line": 1, "message": "import of socket is not allowed"}]

$ echo "while True: pass" | sandbox run - --timeout 2
  "status": "timeout", "exit_code": 137, "duration_ms": 2005
```

## Cost

Medians on an idle Windows 11 laptop, Docker nested in Docker, runtimes alternated:

| | gVisor | normal runtime |
|---|---|---|
| Whole call, `print(1)` (n=12) | 0.71 s | 0.54 s |
| 5M-iteration loop (n=7) | 0.29 s | 0.29 s |
| 30 busy threads (n=7) | 0.45 s | 0.39 s |

gVisor costs start-up time and some thread switching, not computation. The slowest call took 1.6 s on
both. If start-up matters, a pool of pre-started containers is the next step.

## Limits, honestly

- gVisor does not claim to stop hardware side channels such as Spectre.
- The Docker daemon runs as root, and whoever can call this library can already control it.
- Text printed without a line break may be missing if the run is killed.
- Code can only return text. There is no way to get a file out ([ADR 0003](docs/adr/0003-no-mounts.md)).
- Only the Python standard library is available. Build an image with more packages and pass `image=`.
- There is no limit on how many sandboxes run at once. The caller has to set one.

## Read more

[`docs/WHAT_BROKE.md`](docs/WHAT_BROKE.md) · [`docs/adr/`](docs/adr/) · [`LEARN.md`](LEARN.md), the project taught from zero

## Related projects

- [durable-agent-team](https://github.com/aman99dex/durable-agent-team): agents that survive crashes, on Temporal and LangGraph
- [postgres-mcp-raw](https://github.com/aman99dex/postgres-mcp-raw): Postgres MCP server in Go with no SDK
- [agent-approval-gate](https://github.com/aman99dex/agent-approval-gate): human approval before an agent does anything risky

## License

[MIT](LICENSE).
