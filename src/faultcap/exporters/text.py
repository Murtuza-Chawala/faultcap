"""Export a capsule as JSON or as Markdown for an issue tracker."""

from __future__ import annotations

import re

from faultcap.core.capture import failure_summary, format_command, runtime_label
from faultcap.schema import Capsule, Report

OUTPUT_LINES = 60


def to_json(capsule: Capsule) -> str:
    return capsule.model_dump_json(indent=2) + "\n"


def _escape(text: str) -> str:
    """Make text literal in Markdown, including links, mentions and issue references."""
    text = " ".join(text.split())
    text = re.sub(r"([\\`*_{}\[\]()<>#+!|~$&])", r"\\\1", text)
    # GitHub looks for these after rendering, where a backslash is already gone. An
    # empty comment splits the text without being visible or ending up in a copy.
    return re.sub(r"(?i)(@|#|://|www(?=\.)|\bgh(?=-\d))", r"\1<!-- -->", text)


def _cell(text: str) -> str:
    """Tables are the one place where a pipe needs escaping, even inside code."""
    return text.replace("|", "\\|")


def _code(text: str) -> str:
    """An inline code span that text cannot break out of."""
    text = " ".join(text.split())
    if not text:
        return ""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _block(text: str, language: str = "text") -> str:
    """A fenced block that text cannot break out of."""
    longest = max((len(run) for run in re.findall(r"`{3,}", text)), default=2)
    fence = "`" * (longest + 1)
    return f"{fence}{language}\n{text.rstrip()}\n{fence}"


def _tail(text: str, limit: int | None) -> tuple[str, int]:
    lines = text.rstrip().splitlines()
    if limit is None or len(lines) <= limit:
        return "\n".join(lines), 0
    return "\n".join(lines[-limit:]), len(lines) - limit


def _title(report: Report) -> str:
    summary = failure_summary(report.fingerprint) if report.fingerprint else ""
    if summary:
        return summary[:120]
    if report.command:
        name = format_command(report.command.argv)[:80]
        return f"{name} exited with code {report.command.exit_code}"
    return "Diagnostic report"


def describe_result(report: Report) -> str:
    command = report.command
    if command is None:
        return "No command was run"
    if command.timed_out:
        text = "Stopped by the timeout"
    elif command.signal:
        text = f"Ended by {command.signal}"
    else:
        text = f"Exit code {command.exit_code}"
    return f"{text} after {command.duration_ms / 1000:.2f} s"


def to_markdown(capsule: Capsule, *, output_lines: int | None = OUTPUT_LINES) -> str:
    report = capsule.report
    command = report.command
    parts = [f"## {_escape(_title(report))}"]
    if report.note:
        parts.append(_block(report.note))
    if command:
        parts += [
            _block(format_command(command.argv), "sh"),
            f"{_escape(describe_result(report))}.",
        ]
    if report.reproduction:
        steps = "\n".join(
            f"{n}. {_escape(step.text)}" + (f" {_code(step.code)}" if step.code else "")
            for n, step in enumerate(report.reproduction, 1)
        )
        parts += ["### Reproduce", steps]

    for title, text, stream in (
        ("Standard error" if command else "Attached log", capsule.stderr, "stderr"),
        ("Standard output", capsule.stdout, "stdout"),
    ):
        if not text.strip():
            continue
        shown, hidden = _tail(text, output_lines)
        parts.append(f"### {title}")
        if hidden:
            parts.append(f"Last {output_lines} lines. {hidden} earlier lines are in the capsule.")
        if command and getattr(command, stream).truncated:
            parts.append("The captured output was longer than the configured limit.")
        parts.append(_block(shown))

    rows = [
        ("System", f"{report.os.name} ({report.os.version})"),
        (
            "Architecture",
            report.os.architecture + (" in a container" if report.os.container else ""),
        ),
    ]
    if report.os.libc:
        rows.append(("C library", report.os.libc))
    rows += [
        (
            runtime_label(item.name),
            " ".join(p for p in (item.version, item.detail) if p) or "not found",
        )
        for item in report.runtimes
    ]
    if report.git:
        changes = f", {report.git.modified_files} changed file(s)" if report.git.dirty else ""
        rows.append(("Commit", report.git.commit + changes))
    rows = [(_escape(label), value) for label, value in rows]  # escapes pipes as well
    for item in report.environment:
        rows.append((_cell(_code(item.name)), item.value or ("set" if item.present else "not set")))
    parts.append("### Environment")
    parts.append(
        "| | |\n|---|---|\n"
        + "\n".join(f"| {label} | {_cell(_code(value))} |" for label, value in rows)
    )
    direct = [item for item in report.dependencies if item.direct]
    if report.dependencies:
        listed = direct or report.dependencies
        lines = "\n".join(f"{item.name} {item.version or '(not installed)'}" for item in listed)
        others = len(report.dependencies) - len(listed)
        more = f" and {others} indirect" if others else ""
        parts.append(
            f"<details><summary>{len(listed)} dependencies{more}</summary>\n\n"
            f"{_block(lines)}\n\n</details>"
        )
    for note in report.collection_notes:
        parts.append(f"Note: {_escape(note)}")

    privacy = report.privacy
    removed = sum(privacy.redactions.values())
    footer = (
        f"Report {report.id[:12]}, made with faultcap {_escape(report.faultcap_version)} on "
        f"{report.created_at:%Y-%m-%d %H:%M} UTC. {removed} value(s) were redacted."
    )
    if privacy.disabled_rules:
        footer += f" Disabled rules: {_escape(', '.join(privacy.disabled_rules))}."
    parts.append(f"<sub>{footer}</sub>")
    return "\n\n".join(parts) + "\n"
