"""Dispatch simple wrapped commands before importing the full CLI."""

from __future__ import annotations

import contextlib
import errno
import io
import os
import sys
from typing import NoReturn

from faultcap.errors import FaultcapError


def _error(problem: FaultcapError) -> None:
    from faultcap.cli import render

    render.error(problem)


def _simple_run(arguments: list[str], *, windows: bool) -> bool:
    if len(arguments) <= 2 or arguments[:2] != ["run", "--"]:
        return False
    # Typer checks completion requests before running anything. Let it do so,
    # even when the completion variable uses a different program invocation.
    if any(name.endswith("_COMPLETE") for name in os.environ):
        return False
    # On Windows Typer also expands home, variables and glob patterns before
    # parsing. Defer these arguments rather than trying to emulate expansion.
    return not windows or all(not any(c in arg for c in "~$%*?[") for arg in arguments[2:])


def main() -> NoReturn:
    for stream in (sys.stdout, sys.stderr):
        # A legacy console code page must not turn output into a crash.
        if isinstance(stream, io.TextIOWrapper):
            with contextlib.suppress(ValueError, OSError):
                stream.reconfigure(errors="replace")
    try:
        arguments = sys.argv[1:]
        # This exact spelling has no Faultcap options to parse; everything
        # following the delimiter belongs to the child. Keep Typer for all
        # other cases, including help and empty commands. On an interactive
        # terminal the success message still uses Typer's console styling,
        # but imports it only after the child has finished.
        if _simple_run(arguments, windows=os.name == "nt"):
            from faultcap.cli.run import execute_run

            plain = isinstance(sys.stderr, io.TextIOWrapper) and not sys.stderr.isatty()
            sys.exit(execute_run(arguments[2:], plain_success=plain))

        from faultcap.cli.app import app

        app()
    except FaultcapError as problem:
        _error(problem)
        sys.exit(problem.exit_code)
    except KeyboardInterrupt:
        sys.exit(130)
    except OSError as problem:
        # The reader of a pipe went away, as in "faultcap inspect x | head".
        # Windows reports that as an invalid argument.
        if problem.errno not in (errno.EPIPE, errno.EINVAL):
            raise
        with contextlib.suppress(OSError):
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(1)
    sys.exit(0)
