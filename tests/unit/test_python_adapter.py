from __future__ import annotations

from pathlib import Path

import pytest

from faultcap.adapters import python
from faultcap.adapters.base import Target
from faultcap.adapters.python import PythonAdapter, declared_requirements


def test_declared_requirements(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        """
[project]
dependencies = ["Requests[socks]>=2", "my_pkg ; python_version > '3'", "direct @ https://x/y.whl"]
[project.optional-dependencies]
extra = ["Extra.One"]
[dependency-groups]
dev = ["pytest", {include-group = "other"}]
[tool.poetry.dependencies]
python = "^3.11"
Poetry_Dep = "*"
[tool.poetry.group.dev.dependencies]
grouped = "1"
""",
        encoding="utf-8",
    )
    (tmp_path / "requirements-dev.txt").write_text(
        "# comment\n-r other.txt\n--index-url https://x\nmypy==1.0  # why\n"
        "git+https://github.com/a/b.git\n\n",
        encoding="utf-8",
    )
    assert declared_requirements(tmp_path) == {
        "requests", "my-pkg", "direct", "extra-one", "pytest", "poetry-dep", "grouped", "mypy",
    }  # fmt: skip


@pytest.mark.parametrize(
    "text", ["not toml [", "[project]\ndependencies = 'x'", "project = 1", "[tool]\npoetry = []"]
)
def test_malformed_manifests(tmp_path: Path, text: str) -> None:
    (tmp_path / "pyproject.toml").write_text(text, encoding="utf-8")
    assert declared_requirements(tmp_path) == set()


@pytest.fixture
def environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A virtual environment that exists only as files, so running it is impossible."""
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    root = tmp_path / ".venv"
    site = root / "lib" / "python3.12" / "site-packages"
    for name, version, requires in (
        ("Web_App", "2.0", ["helper>=1", "optional; extra == 'x'", "absent"]),
        ("helper", "1.5", ["Web-App"]),
        ("optional", "1.0", []),
        ("unrelated", "9.9", []),
    ):
        folder = site / f"{name}-{version}.dist-info"
        folder.mkdir(parents=True)
        lines = ["Metadata-Version: 2.1", f"Name: {name}", f"Version: {version}"]
        lines += [f"Requires-Dist: {item}" for item in requires]
        (folder / "METADATA").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (root / "pyvenv.cfg").write_text("home = /x\nversion = 3.12.4\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("web-app\nnot-here\n", encoding="utf-8")
    return tmp_path


def test_project_scope(environment: Path) -> None:
    found = PythonAdapter().collect(Target(environment, ["uv", "run", "app"]))
    assert [(item.name, item.version) for item in found.runtimes] == [("python", "3.12.4")]
    assert {item.name: (item.version, item.direct) for item in found.dependencies} == {
        "web-app": ("2.0", True),
        "helper": ("1.5", False),
        "not-here": (None, True),
    }
    assert found.setup == ["python -m pip install -r requirements.txt"]


def test_other_scopes(environment: Path) -> None:
    adapter = PythonAdapter()
    every = adapter.collect(Target(environment, ["uv"], "all")).dependencies
    assert {"unrelated", "optional"} < {item.name for item in every}
    assert adapter.collect(Target(environment, ["uv"], "none")).dependencies == []


def test_untrusted_interpreter_path_is_not_run(
    environment: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    called: list[list[object]] = []
    monkeypatch.setattr(python, "query", lambda command, **_: called.append(list(command)))
    argv = [str(environment / "python"), "app.py"]
    PythonAdapter().collect(Target(environment, argv, trusted=False))
    assert called == []
    PythonAdapter().collect(Target(environment, argv, trusted=True))
    assert len(called) == 1
