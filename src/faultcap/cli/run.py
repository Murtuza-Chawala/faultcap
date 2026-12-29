"""The run workflow, shared by the full CLI and the no-options launch path."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import BinaryIO

from faultcap.core.runner import run_command
from faultcap.core.session import Session
from faultcap.errors import FaultcapError

_SUCCESS = "faultcap: the command succeeded, so no report was written"


def _binary(stream: object) -> BinaryIO | None:
    return getattr(stream, "buffer", None)


def execute_run(
    command: list[str],
    *,
    output: Path | None = None,
    force: bool = False,
    note: str | None = None,
    git: bool | None = None,
    preview: bool = False,
    always: bool = False,
    timeout: float | None = None,
    plain_success: bool = False,
) -> int:
    session = Session.open()
    if output and output.exists() and not force:
        # Find out before a long command, not after it.
        raise FaultcapError(f"{output} already exists.", hint="Use --force to replace it.")
    result = run_command(
        command,
        cwd=Path.cwd(),
        limit=session.config.collect.max_output_kb * 1024,
        timeout=timeout,
        echo_stdout=_binary(sys.stdout),
        echo_stderr=_binary(sys.stderr),
    )
    if not result.failed and not always:
        if plain_success:
            sys.stderr.write(_SUCCESS + "\n")
            sys.stderr.flush()
        else:
            import typer

            typer.secho(_SUCCESS, err=True, dim=True)
        return 0

    from faultcap.cli.app import _save
    from faultcap.cli.entrypoint import _error
    from faultcap.core.capture import build_capsule

    try:
        capsule = build_capsule(session, result=result, note=note, include_git=git)
        _save(session, capsule, output, force=force, preview=preview)
    except FaultcapError as problem:
        # The command's result matters more to a calling script than ours.
        _error(problem)
        return result.shell_exit_code or problem.exit_code
    return result.shell_exit_code
