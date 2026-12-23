"""Runs one piece of untrusted Python in one throwaway container.

Nothing from the host is mounted. Code and input files go in over stdin, output
comes back over stdout and stderr, and the container is deleted.
"""

import base64
import json
import math
import re
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import IO, Literal

from .policy import Violation, check

# Pinned by digest: a tag can be moved to a different image.
IMAGE = "python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14"

MAX_INPUT_BYTES = 10_000_000
_FILE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}")
_EXPIRES = "agent-code-sandbox.expires"

# Starts the user's program. Lines are flushed as they are printed, so a killed run
# keeps its output. "python -u" would do that too, but it makes stdout unbuffered,
# and then a large print that the pipe accepts only partly loses the rest silently.
# Compiling text rather than bytes ignores "# coding:" lines, as the static check does.
_MAIN = """
import sys
sys.stdout.reconfigure(line_buffering=True)
exec(compile(open("/work/main.py", encoding="utf-8", errors="surrogatepass").read(), "/work/main.py", "exec"))
"""

# Runs first inside the container: unpack stdin into the scratch disk, then become
# the user's program, with nothing left on stdin.
_BOOT = f"""
import base64, json, os, sys
job = json.load(sys.stdin.buffer)
for name, data in job["files"].items():
    with open(name, "wb") as f: f.write(base64.b64decode(data))
with open("main.py", "w", encoding="utf-8", errors="surrogatepass") as f: f.write(job["code"])
os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
os.execv(sys.executable, [sys.executable, "-I", "-B", "-c", {_MAIN!r}])
"""

Status = Literal["ok", "error", "rejected", "timeout", "out_of_memory", "output_limit"]


class SandboxError(RuntimeError):
    """The sandbox itself failed. The code did not run, or its outcome is unknown."""


@dataclass(frozen=True)
class Limits:
    timeout_s: float = 10
    memory_mb: int = 256  # includes the scratch disk, which lives in memory
    cpus: float = 1
    processes: int = 64
    disk_mb: int = 64
    output_bytes: int = 64_000  # for stdout and stderr each

    def __post_init__(self) -> None:
        for name, value in vars(self).items():
            if not 0 < value < math.inf:  # Docker reads 0 as "no limit"
                raise ValueError(f"{name} must be a positive number, got {value}")


@dataclass
class Result:
    status: Status
    stdout: str = ""
    stderr: str = ""
    exit_code: int | None = None
    duration_ms: int = 0
    violations: list[Violation] = field(default_factory=list)


class Sandbox:
    def __init__(self, limits: Limits = Limits(), runtime: str = "runsc", image: str = IMAGE):
        """runtime "runsc" is gVisor. "runc" shares the host kernel with the code: a
        kernel bug is then enough to escape, so it has to be asked for by name."""
        if runtime not in ("runsc", "runc"):
            raise ValueError(f"unsupported runtime {runtime!r}")
        self.limits, self.runtime, self.image = limits, runtime, image

    def run(self, code: str, files: dict[str, bytes] | None = None, *, static_checks: bool = True) -> Result:
        files = files or {}
        for name in files:
            if not _FILE_NAME.fullmatch(name) or name == "main.py":
                raise ValueError(f"bad file name {name!r}")
        if sum(map(len, files.values())) > MAX_INPUT_BYTES:
            raise ValueError(f"input files are larger than {MAX_INPUT_BYTES} bytes")
        if static_checks and (violations := check(code)):
            return Result("rejected", violations=violations)

        job = json.dumps({"code": code, "files": {n: base64.b64encode(b).decode() for n, b in files.items()}})
        reap()
        name = f"sandbox-{uuid.uuid4().hex}"
        try:
            # Created first and started second, so the clock does not include setup.
            _docker("create", "--name", name, *self._flags(), self.image, "python", "-I", "-c", _BOOT)
            return self._start(name, job.encode())
        finally:
            _docker("rm", "-f", name, check=False)

    def _flags(self) -> list[str]:
        lim = self.limits
        if self.runtime == "runsc":
            # Docker's limit counts gVisor's own host threads (about 30 before any
            # user code), and hitting it crashes gVisor itself. So the guest gets
            # its own limit, and the host one is a looser backstop.
            processes = [f"--ulimit=nproc={lim.processes}", f"--pids-limit={128 + 4 * lim.processes}"]
        else:
            # nproc counts every process of this user on the host, so with runc
            # concurrent sandboxes would use up each other's allowance.
            processes = [f"--pids-limit={lim.processes}"]
        return [
            *processes,
            "--interactive",
            f"--runtime={self.runtime}",
            "--pull=never",
            "--network=none",
            "--read-only",
            "--user=65534:65534",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            f"--memory={lim.memory_mb}m",
            f"--memory-swap={lim.memory_mb}m",  # equal to memory: no swap
            f"--cpus={lim.cpus}",
            "--ulimit=nofile=256",
            "--ulimit=core=0",
            # Under gVisor /tmp is writable even with --read-only, and has no size limit.
            "--tmpfs=/tmp:ro,noexec,size=1m",
            "--env=TMPDIR=/work",
            "--shm-size=1m",
            f"--tmpfs=/work:rw,noexec,nosuid,nodev,size={lim.disk_mb}m,uid=65534,gid=65534,mode=0700",
            "--workdir=/work",
            "--env=HOME=/work",
            "--hostname=sandbox",
            "--log-driver=none",  # otherwise Docker writes all output to the host's disk
            f"--label={_EXPIRES}={int(time.time() + lim.timeout_s + 180)}",
        ]

    def _start(self, name: str, job: bytes) -> Result:
        begin = time.monotonic()
        proc = subprocess.Popen(
            ["docker", "start", "--attach", "--interactive", name],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        flooded = threading.Event()
        out, err = (_Capture(s, self.limits.output_bytes, flooded) for s in (proc.stdout, proc.stderr))
        feeder = threading.Thread(target=_feed, args=(proc.stdin, job), daemon=True)
        feeder.start()

        timed_out = False
        while proc.poll() is None and not flooded.is_set():
            if time.monotonic() - begin > self.limits.timeout_s:
                timed_out = True
                break
            time.sleep(0.01)
        duration = int((time.monotonic() - begin) * 1000)
        give_up = time.monotonic() + 15
        while proc.poll() is None:
            # Repeated, because a kill sent before the container is up is ignored.
            _docker("kill", name, check=False)
            if time.monotonic() > give_up:
                proc.kill()
                raise SandboxError("the container did not stop when killed")
            time.sleep(0.05)
        out.join()
        err.join()

        # Ask Docker what happened. The exit code alone can be faked: any program
        # may exit with 137, the code that an out-of-memory kill produces.
        state = json.loads(_docker("inspect", "--format={{json .State}}", name))
        if state["Error"] or state["StartedAt"].startswith("0001-"):
            raise SandboxError(f"container did not start: {state['Error'] or err.text().strip()}")
        code = state["ExitCode"]
        status: Status
        if flooded.is_set():
            status = "output_limit"
        elif timed_out:
            status = "timeout"
        elif state["OOMKilled"]:
            status = "out_of_memory"
        else:
            status = "ok" if code == 0 else "error"
        return Result(status, out.text(), err.text(), code, duration)


class _Capture(threading.Thread):
    """Reads a stream to its end but keeps only the first limit bytes."""

    def __init__(self, stream: IO[bytes], limit: int, flooded: threading.Event):
        super().__init__(daemon=True)
        self._stream, self._limit, self._flooded = stream, limit, flooded
        self._data = bytearray()
        self.start()

    def run(self) -> None:
        while chunk := self._stream.read1(65536):
            room = self._limit - len(self._data)
            self._data += chunk[:room]
            if len(chunk) > room:
                self._flooded.set()

    def text(self) -> str:
        return self._data.decode("utf-8", "replace")


def _feed(stdin: IO[bytes], job: bytes) -> None:
    try:
        with stdin:
            stdin.write(job)
    except OSError:
        pass  # the container died first; its state says why


def _docker(*args: str, check: bool = True) -> str:
    try:
        p = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SandboxError(f"docker {args[0]}: {e}") from e
    if check and p.returncode:
        raise SandboxError(f"docker {args[0]}: {p.stderr.strip()}")
    return p.stdout


def reap() -> int:
    """Delete containers whose supervisor died before it could. Returns how many.

    A killed supervisor cannot clean up after itself, so each container carries
    its own expiry time and the next run, by anyone, removes the expired ones."""
    rows = _docker("ps", "-a", f"--filter=label={_EXPIRES}", f'--format={{{{.ID}}}} {{{{.Label "{_EXPIRES}"}}}}').split("\n")
    expired = [r.split()[0] for r in rows if r and int(r.split()[1]) < time.time()]
    if expired:
        _docker("rm", "-f", *expired, check=False)
    return len(expired)
