"""Assemble a capsule from collected facts and an optional command result."""

from __future__ import annotations

import fnmatch
import os
import shlex
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime

from faultcap import __version__
from faultcap.adapters import ADAPTERS
from faultcap.adapters.base import Collected, Target
from faultcap.collectors.environment import RELEVANT, collect_environment
from faultcap.collectors.git import collect_git
from faultcap.collectors.project import digest_files
from faultcap.collectors.system import collect_os
from faultcap.core.fingerprint import fingerprint
from faultcap.core.runner import RunResult
from faultcap.core.session import Session
from faultcap.errors import LeakError
from faultcap.privacy.redactor import Redactor
from faultcap.schema import (
    Capsule,
    CommandInfo,
    Dependency,
    EnvVar,
    Fingerprint,
    GitInfo,
    PrivacyInfo,
    Report,
    Runtime,
    Step,
    StreamInfo,
)

_LABELS = {"python": "Python", "node": "Node.js", "npm": "npm", "docker": "Docker"}


def runtime_label(name: str) -> str:
    return _LABELS.get(name, name)


def format_command(argv: list[str]) -> str:
    return shlex.join(argv)


def failure_summary(found: Fingerprint) -> str:
    """One line that names the failure."""
    first = found.message.splitlines()[0] if found.message else ""
    if found.kind == "pytest" and found.location:
        count = len(found.location)
        return f"{count} failing test{'s' if count != 1 else ''}, first {found.location[0]}"
    return ": ".join(part for part in (found.error_type, first) if part)


def _steps(
    command: CommandInfo | None,
    found: Fingerprint | None,
    git: GitInfo | None,
    collected: Collected,
    configured: list[EnvVar],
) -> list[Step]:
    steps: list[Step] = []

    def add(text: str, code: str | None = None) -> None:
        steps.append(Step(text=text[:8192], code=code[:8192] if code else None))

    if git is None:
        add("Use the same source code. This report does not identify a commit.")
    else:
        add("Check out the same commit:", f"git checkout {git.commit}")
        if git.dirty:
            add(
                f"Ask the reporter about {git.modified_files} changed file(s). "
                "They are not part of this report."
            )
    versions = [
        f"{runtime_label(item.name)} {item.version}" for item in collected.runtimes if item.version
    ]
    if versions:
        add(f"Use {', '.join(versions)}.")
    for item in collected.setup:
        add("Install the dependencies:", item)
    if names := [item.name for item in configured if item.present]:
        add("Set these environment variables:", " ".join(names))
    if command is not None:
        if command.working_directory == ".":
            add("From the project root, run:", format_command(command.argv))
        else:
            add("Change to this directory of the project:", command.working_directory)
            add("Run:", format_command(command.argv))
        if command.timed_out:
            add("Expect the command to hang.")
        elif command.exit_code != 0:
            summary = failure_summary(found) if found else ""
            add(f"Expect exit code {command.exit_code}{' and:' if summary else '.'}", summary)
    return steps


def _collect(session: Session, argv: list[str]) -> tuple[list[str], Collected]:
    target = Target(session.project, argv, session.config.collect.dependencies)
    names: list[str] = []
    merged = Collected()
    for adapter in ADAPTERS:
        if not adapter.detect(target):
            continue
        found = adapter.collect(target)
        names.append(adapter.name)
        merged.runtimes += found.runtimes
        merged.dependencies += found.dependencies
        merged.manifests += found.manifests
        merged.setup += found.setup
        merged.notes += found.notes
    return names, merged


def _drop_excluded(session: Session, collected: Collected) -> list[Dependency]:
    patterns = session.config.privacy.exclude_packages
    kept = [
        item
        for item in collected.dependencies
        if not any(fnmatch.fnmatch(item.name.lower(), pattern.lower()) for pattern in patterns)
    ]
    if hidden := len(collected.dependencies) - len(kept):
        collected.notes.append(f"{hidden} package(s) were left out by privacy.exclude_packages.")
    if len(kept) > 5000:
        collected.notes.append(f"Only the first 5000 of {len(kept)} packages are listed.")
        # Direct dependencies matter most.
        kept = sorted(kept, key=lambda item: not item.direct)[:5000]
    return kept


def _strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _check_for_leaks(capsule: Capsule, redactor: Redactor) -> None:
    """Search the finished report once more, independently of how it was built."""
    report = capsule.report
    free_text = [capsule.stdout, capsule.stderr, report.note or ""]
    free_text += [step.code for step in report.reproduction if step.code]
    if report.command:
        free_text += [*report.command.argv, report.command.working_directory]
    if report.fingerprint:
        free_text += [report.fingerprint.message, *report.fingerprint.location]
    if report.git and report.git.branch:
        free_text.append(report.git.branch)
    free_text += [item.value for item in report.environment if item.value]
    leaks = {name for value in free_text for name in redactor.find_leaks(value)}
    # Structured fields hold names such as "python", which may equal a weak local
    # password, and digests, which a custom rule may match. Only token shapes count
    # there. Each value is searched alone: JSON would join lines that are separate.
    for value in _strings(report.model_dump(mode="json", exclude={"privacy"})):
        leaks |= set(redactor.find_leaks(value, known=False))
    if leaks:
        raise LeakError(
            "No report was written: the final scan still found secrets "
            f"({', '.join(sorted(leaks))}).",
            hint="This is a bug in Faultcap. Please report it without including the secret.",
        )


def build_capsule(
    session: Session,
    *,
    result: RunResult | None = None,
    note: str | None = None,
    log: str | None = None,
    include_git: bool | None = None,
) -> Capsule:
    """Create a redacted capsule. Nothing is written to disk."""
    config = session.config
    redactor = session.redactor()
    stdout = redactor.redact(result.stdout) if result else ""
    stderr = redactor.redact(result.stderr if result else log or "")

    argv = result.argv if result else []
    ecosystems, collected = _collect(session, argv)
    dependencies = _drop_excluded(session, collected)
    with_git = config.collect.git if include_git is None else include_git
    git = collect_git(session.project) if with_git else None
    if git and git.branch:
        git = git.model_copy(update={"branch": redactor.redact(git.branch)[:512]})
    if with_git and git is None:
        collected.notes.append("Git context was requested, but no commit was found.")
    if result and result.incomplete:
        collected.notes.append(
            "A background process kept the output open, so the end of it may be missing."
        )

    command = None
    if result:
        command = CommandInfo(
            argv=[item[:8192] for item in redactor.redact_argv(result.argv)[:2000]],
            working_directory=redactor.redact(session.relative_cwd)[:8192],
            exit_code=result.exit_code,
            signal=result.signal,
            timed_out=result.timed_out,
            duration_ms=result.duration_ms,
            stdout=StreamInfo(total_bytes=result.stdout_bytes, truncated=result.stdout_truncated),
            stderr=StreamInfo(total_bytes=result.stderr_bytes, truncated=result.stderr_truncated),
        )
    found = None
    if result and result.failed:
        found = fingerprint(stdout, stderr, result.exit_code)
    elif log:
        found = fingerprint("", stderr, None)

    environment = collect_environment(
        os.environ,
        config.environment.include,
        config.environment.include_values,
        redactor.redact,
    )
    configured = [item for item in environment if item.name not in RELEVANT]
    report = Report(
        id=uuid.uuid4().hex,
        created_at=datetime.now(UTC).replace(microsecond=0),
        faultcap_version=__version__,
        kind="run" if result else "capture",
        note=redactor.redact(note)[:8192] if note else None,
        os=collect_os(),
        ecosystems=ecosystems,
        runtimes=_clean_runtimes(collected.runtimes),
        dependencies=dependencies,
        files=digest_files(session.project, collected.manifests),
        git=git,
        environment=environment,
        command=command,
        fingerprint=found,
        reproduction=_steps(command, found, git, collected, configured),
        collection_notes=collected.notes[:100],
        privacy=PrivacyInfo(
            redactions=dict(sorted(redactor.counts.items())),
            guarded_values=redactor.guarded_values,
            disabled_rules=sorted(redactor.disabled),
            custom_rules=sorted(redactor.custom_rules),
            git_included=git is not None,
            environment_values_included=sorted(
                item.name for item in environment if item.value is not None
            ),
        ),
    )
    capsule = Capsule(report=report, stdout=stdout, stderr=stderr)
    _check_for_leaks(capsule, redactor)
    return capsule


def _clean_runtimes(runtimes: list[Runtime]) -> list[Runtime]:
    unique: dict[str, Runtime] = {}
    for item in runtimes:
        unique.setdefault(item.name, item)
    return list(unique.values())
