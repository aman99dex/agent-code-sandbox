import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from .sandbox import Limits, Sandbox, SandboxError, reap


def main() -> int:
    d = Limits()
    p = argparse.ArgumentParser(prog="sandbox", description="Run untrusted Python in a gVisor container. Prints one JSON object.")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run a script; exit code 0 only if it succeeded")
    r.add_argument("script", help="path to the script, or - for stdin")
    r.add_argument("--file", action="append", default=[], type=Path, help="input file to place next to the script (repeatable)")
    r.add_argument("--timeout", type=float, default=d.timeout_s)
    r.add_argument("--memory-mb", type=int, default=d.memory_mb)
    r.add_argument("--runtime", choices=["runsc", "runc"], default="runsc", help="runc is weaker: the code shares the host kernel")
    r.add_argument("--no-static-checks", action="store_true")
    sub.add_parser("reap", help="delete containers left behind by a crashed run")
    a = p.parse_args()
    try:
        if a.cmd == "reap":
            print(json.dumps({"removed": reap()}))
            return 0
        code = sys.stdin.read() if a.script == "-" else Path(a.script).read_text(encoding="utf-8")
        box = Sandbox(Limits(timeout_s=a.timeout, memory_mb=a.memory_mb), runtime=a.runtime)
        res = box.run(code, {f.name: f.read_bytes() for f in a.file}, static_checks=not a.no_static_checks)
    except (SandboxError, OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(json.dumps(asdict(res), indent=2))
    return 0 if res.status == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
