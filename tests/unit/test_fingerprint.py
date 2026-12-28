from __future__ import annotations

import pytest

from faultcap.core.fingerprint import Outcome, compare, fingerprint

TRACEBACK = """\
Traceback (most recent call last):
  File "<project>\\shop\\cart.py", line 10, in total
    return price(item)
  File "~/venv/lib/python3.12/site-packages/money/core.py", line 88, in price
    raise PriceError("no price for item 0x7f3a at 12:01:09")
money.core.PriceError: no price for item 0x7f3a at 12:01:09
"""
NODE = """\
/srv/app/server.js:4
    throw new TypeError("x is not a function");
    ^

TypeError: x is not a function
    at handler (<project>/server.js:4:11)
    at Object.<anonymous> (C:\\app\\node_modules\\express\\lib\\router.js:1:1)
    at node:internal/main/run_main_module:36:49

Node.js v22.1.0
"""
PYTEST = """\
=========================== short test summary info ============================
FAILED tests/test_a.py::test_two[x y] - AssertionError: assert 1 == 2
FAILED tests/test_a.py::test_one - ValueError: no
========================= 2 failed, 1 passed in 0.12s ==========================
"""


def test_python_traceback() -> None:
    found = fingerprint("", TRACEBACK, 1)
    assert found.kind == "python"
    assert found.error_type == "money.core.PriceError"
    assert found.location == ["shop/cart.py:total", "money/core.py:price"]
    assert found.message == "no price for item <address> at <time>"


def test_chained_tracebacks_use_the_last_one() -> None:
    text = TRACEBACK + (
        "\nDuring handling of the above exception, another exception occurred:\n\n"
        "Traceback (most recent call last):\n  File \"<project>/a.py\", line 1, in f\nKeyError: 'k'\n"
    )
    assert fingerprint("", text, 1).error_type == "KeyError"


def test_syntax_error() -> None:
    text = "  File \"<project>/a.py\", line 3\n    x = (\n        ^\nSyntaxError: '(' was never closed\n"
    found = fingerprint("", text, 1)
    assert (found.error_type, found.location) == ("SyntaxError", ["a.py"])


def test_exception_without_message() -> None:
    text = 'Traceback (most recent call last):\n  File "<project>/a.py", line 1, in f\nKeyboardInterrupt\n'
    assert fingerprint("", text, 1).error_type == "KeyboardInterrupt"


def test_node() -> None:
    found = fingerprint("", NODE, 1)
    assert (found.kind, found.error_type) == ("node", "TypeError")
    assert found.location == ["server.js:handler", "express/lib/router.js:Object.<anonymous>"]


def test_node_error_code() -> None:
    text = "Error [ERR_X]: no\n    at f (<project>/a.js:1:1) {\n  code: 'ERR_X'\n}\n"
    assert fingerprint("", text, 1).error_type == "Error [ERR_X]"


def test_pytest() -> None:
    found = fingerprint(PYTEST, "", 1)
    assert found.kind == "pytest"
    assert found.location == ["tests/test_a.py::test_one", "tests/test_a.py::test_two[x y]"]


def test_generic_uses_the_end_of_both_streams() -> None:
    found = fingerprint("printed\n", "a\nmake: *** [all] Error 2\n", 2)
    assert (found.kind, found.message) == ("generic", "printed\na\nmake: *** [all] Error 2")


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ("took 1.2s", "took 34 s"),
        ("at 0xDEAD", "at 0xBEEF"),
        ("2026-01-01T10:00:00Z x", "2026-02-03 11:22:33.5+02:00 x"),
        ("<tmp>/a1/x failed", "<tmp>\\b2\\y failed"),
        ("pid 41", "pid 977"),
        ("bad <redacted:jwt#1>", "bad <redacted:jwt#4>"),
        ("c:\\x\\y", "c:/x/y"),
    ],
)
def test_volatile_details_do_not_matter(left: str, right: str) -> None:
    assert fingerprint("", left, 1).digest == fingerprint("", right, 1).digest


@pytest.mark.parametrize(
    ("stderr", "code", "outcome"),
    [
        (TRACEBACK, 1, Outcome.REPRODUCED),
        (TRACEBACK.replace("line 10", "line 99"), 1, Outcome.REPRODUCED),
        (TRACEBACK, 2, Outcome.SIMILAR),
        (TRACEBACK.replace("no price", "other"), 1, Outcome.SIMILAR),
        (TRACEBACK.replace("in total", "in other"), 1, Outcome.SIMILAR),
        (TRACEBACK.replace("PriceError:", "OtherError:"), 1, Outcome.DIFFERENT),
        ("command not found", 127, Outcome.DIFFERENT),
        ("", 0, Outcome.NOT_REPRODUCED),
        (TRACEBACK, 0, Outcome.NOT_REPRODUCED),
    ],
)
def test_compare(stderr: str, code: int, outcome: Outcome) -> None:
    result, explanation = compare(fingerprint("", TRACEBACK, 1), fingerprint("", stderr, code))
    assert result is outcome
    assert explanation


LIFECYCLE = "npm error Lifecycle script `build` failed with error:\nnpm error code 2\n"
LOGGED = 'Traceback (most recent call last):\n  File "<project>/a.py", line 3, in f\nConnectionError: refused\n\n'
BARE = 'Traceback (most recent call last):\n  File "<project>/a.py", line 3, in f\n    {}\nAssertionError\n'
CACHE = "Error: cache miss\n    at get (<project>/c.js:1:1)\n\n"


@pytest.mark.parametrize(
    ("left", "right"),
    [
        (("a.ts(1,1): error TS1", LIFECYCLE), ("b.ts(9,9): error TS2", LIFECYCLE)),
        (("", LOGGED + "fatal: config missing"), ("", LOGGED + "fatal: out of disk space")),
        (("", BARE.format("assert user")), ("", BARE.format("assert disk_free > 0"))),
        (("", CACHE + NODE), ("", CACHE + NODE.replace("TypeError", "RangeError"))),
        (("", CACHE + "fatal: a"), ("", CACHE + "fatal: b")),
    ],
)
def test_different_failures_are_never_called_reproduced(
    left: tuple[str, str], right: tuple[str, str]
) -> None:
    assert compare(fingerprint(*left, 1), fingerprint(*right, 1))[0] is not Outcome.REPRODUCED
    assert compare(fingerprint(*left, 1), fingerprint(*left, 1))[0] is Outcome.REPRODUCED


def test_npm_log_names_do_not_matter() -> None:
    line = "npm error A complete log is in: ~/.npm/_logs/2026-12-28T{}_123Z-debug-0.log"
    left, right = line.format("10_11_12"), line.format("20_21_22")
    assert fingerprint("", left, 1).digest == fingerprint("", right, 1).digest


def test_silent_failures_are_never_called_reproduced() -> None:
    silent = fingerprint("", "", 1)
    assert compare(silent, silent)[0] is Outcome.SIMILAR


def test_a_forged_digest_does_not_count() -> None:
    expected = fingerprint("", TRACEBACK, 1)
    actual = fingerprint("", "something else", 1)
    forged = expected.model_copy(update={"digest": actual.digest})
    assert compare(forged, actual)[0] is Outcome.DIFFERENT
