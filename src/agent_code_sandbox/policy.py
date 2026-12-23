"""Static checks on agent-written code, before it costs a container.

This is not the security boundary. Python can be written so that no static check
sees what it does, and tests/test_escape.py runs everything with this layer off.
It exists to reject the obvious quickly, with a line number the model can act on.
"""

import ast
from dataclasses import dataclass

MAX_SOURCE_BYTES = 100_000

ALLOWED_IMPORTS = frozenset(
    """abc argparse array base64 binascii bisect calendar cmath collections colorsys contextlib copy
    csv dataclasses datetime decimal difflib enum fractions functools graphlib hashlib heapq hmac html
    io itertools json math numbers operator pathlib pprint queue random re secrets statistics string
    struct sys textwrap time timeit traceback types typing unicodedata unittest uuid zlib zoneinfo""".split()
)
BANNED_NAMES = frozenset("eval exec compile __import__ __builtins__ __loader__ globals vars breakpoint input".split())
ALLOWED_DUNDERS = frozenset("__init__ __name__ __class__ __doc__ __len__ __post_init__ __enter__ __exit__ __iter__ __next__".split())


@dataclass(frozen=True)
class Violation:
    line: int
    message: str


def check(source: str, allowed_imports: frozenset[str] = ALLOWED_IMPORTS) -> list[Violation]:
    """Return every rule the source breaks, in line order. Empty means it may run."""
    if len(source.encode("utf-8", "surrogatepass")) > MAX_SOURCE_BYTES:
        return [Violation(0, f"source is larger than {MAX_SOURCE_BYTES} bytes")]
    try:
        tree = ast.parse(source)
    except SyntaxError as e:
        return [Violation(e.lineno or 0, f"syntax error: {e.msg}")]
    except (ValueError, RecursionError, MemoryError):  # NUL bytes, or nesting built to break the parser
        return [Violation(0, "source cannot be parsed")]

    found = []
    for node in ast.walk(tree):
        match node:
            case ast.Import(names=names):
                for a in names:
                    if a.name.split(".")[0] not in allowed_imports:
                        found.append(Violation(node.lineno, f"import of {a.name} is not allowed"))
            case ast.ImportFrom(module=module, level=level):
                if level or (module or "").split(".")[0] not in allowed_imports:
                    found.append(Violation(node.lineno, f"import of {module or '.'} is not allowed"))
            case ast.Name(id=name) if name in BANNED_NAMES:
                found.append(Violation(node.lineno, f"{name} is not allowed"))
            case ast.Attribute(attr=attr) if _dunder(attr) and attr not in ALLOWED_DUNDERS:
                found.append(Violation(node.lineno, f"access to {attr} is not allowed"))
    return sorted(set(found), key=lambda v: (v.line, v.message))


def _dunder(name: str) -> bool:
    return name.startswith("__") and name.endswith("__")
