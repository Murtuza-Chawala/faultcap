"""Find and query developer tools without running anything from the project."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

PROBE_TIMEOUT = 15


def find_tool(name: str) -> Path | None:
    """Resolve a bare command name through absolute PATH entries only.

    ``shutil.which`` looks in the current directory first on Windows, so a
    repository could plant a ``git.exe``. This never does.
    """
    if not name or Path(name).name != name:
        return None
    suffixes = [""]
    if os.name == "nt":
        known = os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").lower().split(";")
        suffixes = [""] if Path(name).suffix.lower() in known else [item for item in known if item]
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        directory = Path(entry.strip('"'))
        if not entry or not directory.is_absolute():
            continue
        for suffix in suffixes:
            candidate = directory / (name + suffix)
            try:
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    return candidate
            except OSError:
                continue
    return None


def query(
    command: Sequence[str | Path],
    *,
    cwd: Path | None = None,
    environment: Mapping[str, str] | None = None,
    stderr: bool = False,
) -> str | None:
    """Run a read-only tool query and return its output, or None on any failure."""
    try:
        completed = subprocess.run(
            [str(item) for item in command],
            cwd=cwd,
            env={**os.environ, **(environment or {})},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=PROBE_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    if completed.returncode != 0:
        return None
    output = completed.stderr if stderr else completed.stdout
    return output.decode("utf-8", "replace").strip()
