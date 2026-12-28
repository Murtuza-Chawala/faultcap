"""Build reports for tests without running anything."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from faultcap.core.fingerprint import fingerprint
from faultcap.schema import Capsule, CommandInfo, OsInfo, Report, StreamInfo


def make_report(**changes: Any) -> Report:
    values: dict[str, Any] = {
        "id": "0" * 32,
        "created_at": datetime(2026, 1, 2, 3, 4, tzinfo=UTC),
        "faultcap_version": "0.0.0",
        "kind": "run",
        "os": OsInfo(family="linux", name="Ubuntu 24.04", version="6.8", architecture="x86_64"),
        "command": CommandInfo(
            argv=["python", "app.py"],
            working_directory=".",
            exit_code=1,
            duration_ms=10,
            stdout=StreamInfo(total_bytes=0),
            stderr=StreamInfo(total_bytes=0),
        ),
        "fingerprint": fingerprint("", "ValueError: no", 1),
    }
    return Report(**{**values, **changes})


def make_capsule(stdout: str = "", stderr: str = "", **changes: Any) -> Capsule:
    return Capsule(report=make_report(**changes), stdout=stdout, stderr=stderr)
