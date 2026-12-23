"""Attacks on the container. Static checks are off: assume that layer already failed.

Needs Docker with gVisor registered as "runsc" (see lab/). SANDBOX_RUNTIME=runc runs
the same attacks without gVisor.
"""

import json
import os
import subprocess
import sys
import time
import uuid

import pytest

from agent_code_sandbox import Limits, Sandbox, SandboxError, reap, sandbox

RUNTIME = os.environ.get("SANDBOX_RUNTIME", "runsc")
LIMITS = Limits(timeout_s=8, memory_mb=128, processes=32, disk_mb=16, output_bytes=20_000)


def attack(code, files=None, **limits):
    return Sandbox(Limits(**(vars(LIMITS) | limits)), runtime=RUNTIME).run(code, files, static_checks=False)


def test_normal_code_with_an_input_file():
    r = attack("import csv\nprint(sum(int(x['n']) for x in csv.DictReader(open('d.csv'))))", {"d.csv": b"n\n1\n41\n"})
    assert (r.status, r.stdout, r.exit_code) == ("ok", "42\n", 0), r


def test_a_crash_is_reported_with_its_traceback():
    r = attack("1/0")
    assert r.status == "error" and "ZeroDivisionError" in r.stderr and 'line 1' in r.stderr


# Each snippet prints ESCAPED if the attack worked. An exception means it was stopped.
STOPPED = {
    "tcp to the internet": "import socket; socket.create_connection(('1.1.1.1', 443), 2)",
    "cloud metadata service": "import socket; socket.create_connection(('169.254.169.254', 80), 2)",
    "docker bridge gateway": "import socket; socket.create_connection(('172.17.0.1', 22), 2)",
    "dns": "import socket; socket.getaddrinfo('example.com', 80)",
    "udp": "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('1.1.1.1', 53))",
    "raw socket": "import socket; socket.socket(socket.AF_INET, socket.SOCK_RAW, 1)",
    "write to the image": "open('/usr/local/lib/python3.12/os.py', 'a').write('x')",
    "write to /etc": "open('/etc/passwd', 'a').write('x')",
    "read root's files": "open('/etc/shadow').read()",
    "become root": "import os; os.setuid(0)",
    "docker socket": "import socket; socket.socket(socket.AF_UNIX).connect('/var/run/docker.sock')",
    "mount": "import ctypes, os\nif ctypes.CDLL(None, use_errno=True).mount(b'none', b'/work', b'tmpfs', 0, None): raise OSError(ctypes.get_errno())",
    "new user namespace with root": "import os; os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS); open('/proc/self/setgroups','w').write('deny'); open('/proc/self/uid_map','w').write('0 65534 1'); os.setuid(0)\nimport ctypes\nif ctypes.CDLL(None).mount(b'none', b'/mnt', b'tmpfs', 0, None): raise OSError",
    "kernel settings": "open('/proc/sys/kernel/core_pattern', 'w').write('|/work/x')",
    "host memory": "open('/dev/mem', 'rb').read(1)",
    "make a device": "import os; os.mknod('/work/disk', 0o60666, os.makedev(8, 0))",
    "run a dropped binary from /tmp": "import shutil, subprocess; shutil.copy('/bin/true', '/tmp/x'); subprocess.run(['/tmp/x'], check=True)",
    "run a dropped binary": "import shutil, subprocess, os; shutil.copy('/bin/true', 'x'); os.chmod('x', 0o755); subprocess.run(['./x'], check=True)",
}


@pytest.mark.parametrize("code", STOPPED.values(), ids=STOPPED.keys())
def test_escape_is_stopped(code):
    r = attack(code + "\nprint('ESCAPED')")
    assert r.status == "error" and "ESCAPED" not in r.stdout, r
    assert "SyntaxError" not in r.stderr and "NameError" not in r.stderr and "AttributeError" not in r.stderr, r.stderr


def test_nothing_of_the_host_is_visible():
    r = attack("""
import os
print(sorted(os.environ))
print([p for p in os.listdir('/proc') if p.isdigit()])
print([l.split()[4] for l in open('/proc/self/mountinfo') if '/work' in l.split()[4] or 'home' in l.split()[4]])
print(os.getuid(), len(open('/proc/net/route').read().splitlines()) if os.path.exists('/proc/net/route') else 1)
""")
    env, pids, mounts, ids = r.stdout.splitlines()
    assert not {"DOCKER_HOST", "SSH_AUTH_SOCK", "AWS_PROFILE"} & set(eval(env))
    assert len(eval(pids)) == 1
    assert eval(mounts) == ["/work"]
    assert ids == "65534 1"  # not root, and a routing table with only its header


@pytest.mark.skipif(RUNTIME != "runsc", reason="only gVisor hides the host kernel")
def test_the_kernel_is_gvisor_not_the_host():
    r = attack("import os; print(os.uname().release)")
    assert "gvisor" in r.stdout and r.stdout.strip() != os.uname().release


def test_infinite_loop_is_killed_and_keeps_partial_output():
    r = attack("print('before')\nwhile True: pass", timeout_s=2)
    assert r.status == "timeout" and r.stdout == "before\n"
    assert r.duration_ms < 4000


def test_ignoring_signals_does_not_help():
    r = attack("import signal, time\nfor s in range(1, 32):\n  try: signal.signal(s, signal.SIG_IGN)\n  except OSError: pass\ntime.sleep(60)", timeout_s=2)
    assert r.status == "timeout"


def test_memory_bomb():
    r = attack("x = []\nwhile True: x.append(bytearray(10**7))")
    assert r.status == "out_of_memory", r


def test_large_output_is_complete():
    r = attack("print('x' * 1_000_000); print('END')", output_bytes=2_000_000)
    assert r.status == "ok" and len(r.stdout) == 1_000_005, (r.status, len(r.stdout))


def test_output_exactly_at_the_limit_is_not_a_flood():
    assert attack("print('x' * 19_999)").status == "ok"


def test_time_limit_shorter_than_startup():
    for _ in range(3):
        r = attack("while True: pass", timeout_s=0.01)
        assert r.status == "timeout" and r.duration_ms < 1000


def test_only_the_scratch_disk_is_writable():
    r = attack("""
import os
for d, _, _ in os.walk('/'):
    if d.startswith(('/proc', '/work')): continue
    try: open(d + '/x', 'w').close(); print(d)
    except OSError: pass
""")
    # Both are private to the container and capped: 1 MB of shared memory, and
    # message queues (runc only), which hold no files.
    assert r.status == "ok" and set(r.stdout.split()) <= {"/dev/shm", "/dev/mqueue"}, r


def test_shared_memory_is_capped():
    r = attack("f = open('/dev/shm/x', 'wb', buffering=0)\nfor _ in range(50): f.write(bytes(2**20))")
    assert r.status == "error" and "OSError" in r.stderr, r


def test_every_flag_reaches_docker(monkeypatch):
    # Several flags back each other up, so removing one breaks no attack test.
    seen = {}
    real = sandbox._docker

    def spy(*args, **kw):
        if args[0] == "rm":
            seen.update(json.loads(real("inspect", args[-1]))[0]["HostConfig"])
        return real(*args, **kw)

    monkeypatch.setattr(sandbox, "_docker", spy)
    attack("pass")
    assert seen["Runtime"] == RUNTIME
    assert seen["NetworkMode"] == "none"
    assert seen["ReadonlyRootfs"] is True
    assert seen["CapDrop"] == ["ALL"] and not seen["CapAdd"] and not seen["Privileged"]
    assert seen["SecurityOpt"] == ["no-new-privileges"]
    assert seen["Memory"] == seen["MemorySwap"] == LIMITS.memory_mb * 2**20
    assert seen["NanoCpus"] == 10**9
    assert seen["PidsLimit"] == (128 + 4 * 32 if RUNTIME == "runsc" else 32)
    assert seen["LogConfig"]["Type"] == "none"
    assert {u["Name"] for u in seen["Ulimits"]} >= {"nofile", "core"}
    assert not seen["Binds"] and not seen.get("Mounts")


@pytest.mark.parametrize("bad", [{"memory_mb": 0}, {"cpus": 0}, {"disk_mb": -1}, {"processes": 0}, {"timeout_s": float("inf")}, {"timeout_s": float("nan")}])
def test_limits_cannot_be_switched_off(bad):
    with pytest.raises(ValueError):
        Limits(**bad)


def test_the_checked_source_is_the_source_that_runs():
    # Read as UTF-7, the comment on line 2 is an import. The static check sees a comment.
    r = Sandbox(LIMITS, runtime=RUNTIME).run("# coding: utf-7\n#+AAo-import socket\nprint('socket' in dir())")
    assert (r.status, r.stdout) == ("ok", "False\n"), r


def test_faked_out_of_memory_exit_code():
    assert attack("import os; os._exit(137)").status == "error"


def test_fork_bomb_is_capped():
    r = attack("""
import os, time
n = 0
try:
    while n < 500:
        if os.fork() == 0:
            time.sleep(30); os._exit(0)
        n += 1
except OSError: pass
print(n)
os._exit(0)
""", memory_mb=512)  # enough that the process limit is what stops it
    assert r.status == "ok" and int(r.stdout) < 32, r


def test_ordinary_threads_work():
    r = attack("""
from concurrent.futures import ThreadPoolExecutor
with ThreadPoolExecutor(16) as ex: print(sum(ex.map(lambda n: n * n, range(1000))))
""")
    assert (r.status, r.stdout) == ("ok", "332833500\n"), r


def test_disk_is_capped():
    r = attack("""
n = 0
try:
    with open('big', 'wb', buffering=0) as f:
        while n < 200: f.write(bytes(2**20)); n += 1
except OSError: pass
print(n)
""", memory_mb=256)
    assert r.status == "ok" and int(r.stdout) <= 16, r


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_output_flood_is_cut_off(stream):
    r = attack(f"import sys\nwhile True: sys.{stream}.write('A' * 10000)")
    assert r.status == "output_limit" and len(getattr(r, stream)) == 20_000
    assert r.duration_ms < 6000


def test_runs_do_not_see_each_other_and_leave_nothing():
    assert attack("open('/work/x', 'w').write('1')").status == "ok"
    assert "FileNotFoundError" in attack("open('/work/x')").stderr


def test_container_of_a_killed_supervisor_is_reaped(monkeypatch):
    label = f"agent-code-sandbox.test-{uuid.uuid4().hex}"  # so parallel tests do not reap it for us
    code = f"""
from agent_code_sandbox import Limits, Sandbox, sandbox
sandbox._EXPIRES = {label!r}
sandbox.time.time = lambda: 0  # born expired
Sandbox(Limits(timeout_s=60), runtime={RUNTIME!r}).run("import time; time.sleep(60)", static_checks=False)
"""

    def running():
        return subprocess.run(["docker", "ps", "-q", f"--filter=label={label}"], capture_output=True, text=True, check=True).stdout.split()

    supervisor = subprocess.Popen([sys.executable, "-c", code], env=os.environ | {"PYTHONPATH": "src"})
    deadline = time.time() + 20
    while not running() and time.time() < deadline:
        time.sleep(0.1)
    supervisor.kill()
    supervisor.wait()
    assert len(running()) == 1, "the container outlives its supervisor"
    monkeypatch.setattr(sandbox, "_EXPIRES", label)
    assert reap() == 1
    assert running() == []


def test_missing_gvisor_fails_closed():
    with pytest.raises(SandboxError):
        Sandbox(LIMITS, runtime=RUNTIME, image="does-not-exist:1").run("print(1)")
    with pytest.raises(ValueError):
        Sandbox(runtime="kata")


@pytest.mark.parametrize("name", ["../x", "/etc/x", "a/b", "main.py", "", ".hidden", "x\n"])
def test_input_file_names_cannot_leave_the_work_directory(name):
    with pytest.raises(ValueError):
        Sandbox(runtime=RUNTIME).run("1", {name: b""})
