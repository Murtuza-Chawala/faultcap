"""Run a captured command again and compare the failures."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from faultcap.core.fingerprint import Outcome, compare, fingerprint
from faultcap.core.runner import RunResult, run_command
from faultcap.core.session import Session
from faultcap.errors import FaultcapError
from faultcap.privacy.paths import USER
from faultcap.privacy.redactor import has_placeholder
from faultcap.schema import Fingerprint, Report
from faultcap.verify.compat import resolve_working_directory


@dataclass(frozen=True)
class Plan:
    """Exactly what a replay would run."""

    argv: list[str]
    cwd: Path
    original_command: bool


@dataclass(frozen=True)
class Replay:
    outcome: Outcome
    explanation: str
    expected: Fingerprint
    actual: Fingerprint
    result: RunResult


def plan_replay(report: Report, session: Session, override: Sequence[str]) -> Plan:
    command = report.command
    if command is None or report.fingerprint is None:
        raise FaultcapError(
            "This report has no failed command to replay.",
            hint="It was made with 'faultcap capture', or the command succeeded.",
        )
    if command.timed_out:
        raise FaultcapError(
            "The captured command was stopped by a timeout, so there is no failure to compare."
        )
    if not override and any(has_placeholder(item) or USER in item for item in command.argv):
        raise FaultcapError(
            "The captured command contains redacted values, so it cannot run as it is.",
            hint="Supply the full command: faultcap replay REPORT -- COMMAND",
        )
    cwd = resolve_working_directory(session.project, command.working_directory)
    if cwd is None:
        raise FaultcapError(
            f"The working directory {command.working_directory!r} does not exist in this project."
        )
    argv = list(override) or [session.paths.expand(item) for item in command.argv]
    return Plan(argv, cwd, not override)


def replay(
    report: Report,
    session: Session,
    plan: Plan,
    *,
    timeout: float | None = None,
    echo_stdout: BinaryIO | None = None,
    echo_stderr: BinaryIO | None = None,
) -> Replay:
    if report.fingerprint is None:  # pragma: no cover - plan_replay already refused
        raise FaultcapError("This report has no failure to compare.")
    result = run_command(
        plan.argv,
        cwd=plan.cwd,
        limit=session.config.collect.max_output_kb * 1024,
        timeout=timeout,
        echo_stdout=echo_stdout,
        echo_stderr=echo_stderr,
    )
    redactor = session.redactor()
    actual = fingerprint(
        redactor.redact(result.stdout), redactor.redact(result.stderr), result.exit_code
    )
    if result.timed_out:
        outcome, explanation = Outcome.DIFFERENT, "The command was stopped by the timeout."
    else:
        outcome, explanation = compare(report.fingerprint, actual)
    return Replay(outcome, explanation, report.fingerprint, actual, result)
