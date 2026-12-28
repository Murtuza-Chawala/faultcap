"""Git context. Only the commit, branch and change counts are read."""

from __future__ import annotations

import os
from pathlib import Path

from faultcap.collectors.tools import find_tool, query
from faultcap.schema import GitInfo

# Repository configuration can name programs for Git to run; switch those off.
_SAFE = ("-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}", "--no-optional-locks")
_ENVIRONMENT = {"GIT_TERMINAL_PROMPT": "0", "GIT_NO_LAZY_FETCH": "1", "LC_ALL": "C"}


def _git(project: Path, *arguments: str) -> str | None:
    executable = find_tool("git")
    if executable is None:
        return None
    return query([executable, *_SAFE, *arguments], cwd=project, environment=_ENVIRONMENT)


def collect_git(project: Path) -> GitInfo | None:
    commit = _git(project, "rev-parse", "--verify", "HEAD")
    if not commit:
        return None
    status = _git(project, "status", "--porcelain=v1", "--untracked-files=normal") or ""
    lines = [line for line in status.splitlines() if line]
    untracked = sum(line.startswith("??") for line in lines)
    branch = _git(project, "symbolic-ref", "--short", "-q", "HEAD")
    return GitInfo(
        commit=commit,
        branch=branch[:512] if branch else None,
        modified_files=len(lines) - untracked,
        untracked_files=untracked,
    )


def has_commit(project: Path, commit: str) -> bool:
    return _git(project, "cat-file", "-e", f"{commit}^{{commit}}") is not None
