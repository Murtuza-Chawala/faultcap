from __future__ import annotations

import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from faultcap.privacy.paths import PathNormaliser
from faultcap.privacy.redactor import Redactor


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "home" / "casey" / "work" / "shop"
    root.mkdir(parents=True)
    (root / "faultcap.toml").write_text("", encoding="utf-8")
    return root


@pytest.fixture
def paths(project: Path) -> PathNormaliser:
    return PathNormaliser(project, home=project.parent.parent)


@pytest.fixture
def redactor(paths: PathNormaliser) -> Redactor:
    return Redactor(paths, username="casey", hostname="casey-laptop")


@pytest.fixture(autouse=True)
def _isolated_environment(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Keep secrets of the machine running the tests out of assertions."""
    import os

    from faultcap.privacy.redactor import is_sensitive_name

    for name in list(os.environ):
        if is_sensitive_name(name):
            monkeypatch.delenv(name)
    yield


@pytest.fixture
def git() -> Callable[..., str]:
    def run(cwd: Path, *arguments: str) -> str:
        identity = ["-c", "user.name=Test", "-c", "user.email=test@example.invalid"]
        return subprocess.run(
            ["git", *identity, *arguments], cwd=cwd, check=True, capture_output=True, text=True
        ).stdout.strip()

    return run


@pytest.fixture
def python() -> str:
    return sys.executable
