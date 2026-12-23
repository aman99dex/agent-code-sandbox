import pytest

from agent_code_sandbox import check


@pytest.mark.parametrize("src", [
    "import math, json\nprint(json.dumps({'a': math.pi}))",
    "from collections import Counter\nclass A:\n  def __init__(self): self.x = 1\nif __name__ == '__main__': print(A().x)",
    "with open('data.csv') as f: print(f.read())",
])
def test_ordinary_code_passes(src):
    assert check(src) == []


@pytest.mark.parametrize("src, line, message", [
    ("x = 1\nimport socket", 2, "import of socket"),
    ("import os.path", 1, "import of os.path"),
    ("from subprocess import run", 1, "import of subprocess"),
    ("from . import x", 1, "import of ."),
    ("eval('1')", 1, "eval"),
    ("e = exec", 1, "exec"),
    ("().__class__.__bases__[0].__subclasses__()", 1, "__bases__"),
    ("def f(:", 1, "syntax error"),
])
def test_violations_have_a_line_and_a_reason(src, line, message):
    found = check(src)
    assert any(v.line == line and message in v.message for v in found), found


@pytest.mark.parametrize("src", ["\0", "-" * 90_000 + "1", "(" * 90_000, "a" + ".b" * 40_000, "x" * 200_000, "'\ud800'"])
def test_hostile_source_does_not_break_the_checker(src):
    check(src)  # any answer is fine; raising or crashing is not


def test_static_checks_can_be_bypassed():
    # Why this layer is not the boundary: getattr with a computed name reaches the
    # same attribute the rule above bans, and nothing here can see it.
    assert check("getattr((), '__cla' + 'ss__')") == []
