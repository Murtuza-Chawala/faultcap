from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from faultcap.adapters.base import Collected
from faultcap.collectors.project import digest_files
from faultcap.core.fingerprint import fingerprint
from faultcap.core.session import Session
from faultcap.schema import Dependency, EnvVar, GitInfo, OsInfo, Report, Runtime
from faultcap.verify import compat
from faultcap.verify.compat import Check, Level, Verdict, assess
from tests.factories import make_report

LINUX = OsInfo(family="linux", name="Ubuntu 24.04", version="6.8", architecture="x86_64")


def dependency(name: str, version: str | None, *, direct: bool = True) -> Dependency:
    return Dependency(ecosystem="python", name=name, version=version, direct=direct)


@pytest.fixture
def check(project: Path, monkeypatch: pytest.MonkeyPatch):  # type: ignore[no-untyped-def]
    def run(
        report: Report,
        *,
        system: OsInfo = LINUX,
        runtimes: list[Runtime] | None = None,
        packages: list[Dependency] | None = None,
        git: GitInfo | None = None,
    ) -> dict[str, Check]:
        monkeypatch.setattr(compat, "collect_os", lambda: system)
        monkeypatch.setattr(compat, "find_tool", lambda name: Path("/usr/bin") / name)
        monkeypatch.setattr(compat, "collect_git", lambda _: git)
        monkeypatch.setattr(compat, "has_commit", lambda *_: False)
        local = Collected(runtimes=runtimes or [], dependencies=packages or [])
        monkeypatch.setattr(compat, "_collect_here", lambda *_: local)
        return {item.name: item for item in assess(report, Session.open(project)).checks}

    return run


def test_everything_matches(check, project: Path) -> None:  # type: ignore[no-untyped-def]
    (project / "pyproject.toml").write_text("[project]\n", encoding="utf-8")
    git = GitInfo(commit="a" * 40)
    report = make_report(
        files=digest_files(project, ["pyproject.toml"]),
        git=git,
        runtimes=[Runtime(name="python", version="3.12.1", detail="CPython")],
        dependencies=[dependency("rich", "13.0.0")],
    )
    found = check(
        report,
        git=git,
        runtimes=[Runtime(name="python", version="3.12.1", detail="CPython")],
        packages=[dependency("rich", "13.0.0")],
    )
    assert {item.level for item in found.values()} == {Level.MATCH}


@pytest.mark.parametrize(
    ("changes", "level"),
    [
        ({"family": "macos", "name": "macOS 15"}, Level.MAJOR),
        ({"name": "Ubuntu 22.04"}, Level.MINOR),
        ({"version": "6.9"}, Level.MINOR),
    ],
)
def test_operating_system(check, changes: dict[str, str], level: Level) -> None:  # type: ignore[no-untyped-def]
    found = check(make_report(), system=LINUX.model_copy(update=changes))
    assert found["Operating system"].level is level


def test_architecture_and_libc(check) -> None:  # type: ignore[no-untyped-def]
    report = make_report(os=LINUX.model_copy(update={"libc": "glibc 2.39"}))
    system = LINUX.model_copy(update={"architecture": "arm64", "libc": "musl 1.2"})
    found = check(report, system=system)
    assert found["Architecture"].level is Level.MAJOR
    assert found["C library"].level is Level.MAJOR


@pytest.mark.parametrize(
    ("name", "captured", "here", "level"),
    [
        ("python", "3.12.1", "3.12.1", Level.MATCH),
        ("python", "3.12.1", "3.12.9", Level.MINOR),
        ("python", "3.12.1", "3.13.1", Level.MAJOR),
        ("python", "3.12.1", None, Level.BLOCKER),
        ("node", "22.1.0", "22.9.0", Level.MINOR),
        ("node", "22.1.0", "24.0.0", Level.MAJOR),
        ("docker", "27.0", None, Level.MINOR),
    ],
)
def test_runtimes(check, name: str, captured: str, here: str | None, level: Level) -> None:  # type: ignore[no-untyped-def]
    report = make_report(runtimes=[Runtime(name=name, version=captured)])
    found = check(report, runtimes=[Runtime(name=name, version=here)])
    assert found[compat.runtime_label(name)].level is level


@pytest.mark.parametrize(
    ("captured", "here", "direct", "level"),
    [
        ("1.2.0", "2.0.0", True, Level.MAJOR),
        ("0.2.0", "0.3.0", True, Level.MAJOR),
        ("1.2.0", None, True, Level.BLOCKER),
    ],
)
def test_direct_packages(  # type: ignore[no-untyped-def]
    check, captured: str, here: str | None, direct: bool, level: Level
) -> None:
    report = make_report(dependencies=[dependency("shoplib", captured, direct=direct)])
    found = check(report, packages=[dependency("shoplib", here)] if here else [])
    assert found["shoplib"].level is level


def test_harmless_package_differences_are_grouped(check) -> None:  # type: ignore[no-untyped-def]
    report = make_report(
        dependencies=[
            dependency("a", "1.2.0"),
            dependency("b", "1.0.0", direct=False),
            dependency("c", "1.0.0", direct=False),
            dependency("d", None),
        ]
    )
    found = check(report, packages=[dependency("a", "1.3.0"), dependency("b", "2.0.0")])
    assert found["Other packages"].level is Level.MINOR
    assert found["Indirect packages"].level is Level.MINOR
    assert not {"a", "b", "c", "d"} & set(found)


def test_a_package_in_the_stack_matters_more(check) -> None:  # type: ignore[no-untyped-def]
    text = (
        "Traceback (most recent call last):\n"
        '  File "/x/site-packages/my_lib/core.py", line 1, in f\nValueError: x\n'
    )
    report = make_report(
        fingerprint=fingerprint("", text, 1),
        dependencies=[dependency("my-lib", "1.2.0", direct=False)],
    )
    found = check(report, packages=[dependency("my-lib", "1.2.1")])
    assert found["my-lib"].level is Level.MAJOR
    assert "stack" in found["my-lib"].explanation


def test_a_different_project_is_one_blocker_not_many(check, project: Path) -> None:  # type: ignore[no-untyped-def]
    (project / "package.json").write_text("{}", encoding="utf-8")
    files = digest_files(project, ["package.json"])
    (project / "package.json").unlink()
    report = make_report(files=files, dependencies=[dependency("a", "1"), dependency("b", "1")])
    found = check(report)
    assert found["Project"].level is Level.BLOCKER
    assert "a" not in found


def test_git(check) -> None:  # type: ignore[no-untyped-def]
    clean, other = GitInfo(commit="a" * 40), GitInfo(commit="b" * 40)
    dirty = GitInfo(commit="a" * 40, modified_files=2)
    assert check(make_report(git=clean), git=other)["Commit"].level is Level.MAJOR
    assert check(make_report(git=clean), git=None)["Commit"].level is Level.UNKNOWN
    assert check(make_report(git=dirty), git=clean)["Uncommitted changes"].level is Level.MAJOR
    assert check(make_report(git=clean), git=dirty)["Uncommitted changes"].level is Level.MAJOR
    assert check(make_report(), git=clean)["Source code"].level is Level.UNKNOWN


def test_environment(check, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("MODE", "slow-local-value")
    monkeypatch.delenv("REGION", raising=False)
    monkeypatch.delenv("NODE_ENV", raising=False)
    report = make_report(
        environment=[
            EnvVar(name="MODE", present=True, value="fast"),
            EnvVar(name="REGION", present=True),
            EnvVar(name="NODE_ENV", present=True),
        ]
    )
    found = check(report)
    assert found["MODE"].level is Level.MAJOR
    assert "slow-local-value" not in str(found["MODE"])
    assert found["REGION"].level is Level.MAJOR
    assert found["NODE_ENV"].level is Level.MINOR


@pytest.mark.parametrize(
    "program",
    [
        r"\\attacker.example\share\x.exe",
        "//attacker.example/share/x",
        "/usr/bin/python",
        "../x",
        "C:\\x.exe",
    ],
)
def test_paths_outside_the_project_are_not_even_looked_at(  # type: ignore[no-untyped-def]
    check, monkeypatch: pytest.MonkeyPatch, program: str
) -> None:
    """On Windows, looking at a network path would send credentials to its server."""
    if program[0] in "\\C" and os.name != "nt":
        pytest.skip("an ordinary file name on this system")
    looked_at: list[str] = []
    original = Path.is_file

    def is_file(self: Path) -> bool:
        looked_at.append(str(self))
        return original(self)

    monkeypatch.setattr(Path, "is_file", is_file)
    command = make_report().command
    assert command is not None
    found = check(make_report(command=command.model_copy(update={"argv": [program]})))
    assert found["Program"].level is Level.UNKNOWN
    assert not [path for path in looked_at if Path(path).name == Path(program).name]


def test_a_program_inside_the_project(check, project: Path) -> None:  # type: ignore[no-untyped-def]
    (project / "tool.exe").write_text("", encoding="utf-8")
    command = make_report().command
    assert command is not None
    for program, level in (("./tool.exe", Level.MATCH), ("./other", Level.BLOCKER)):
        report = make_report(command=command.model_copy(update={"argv": [program]}))
        assert check(report)["Program"].level is level


def test_a_large_report_is_assessed_quickly(check) -> None:  # type: ignore[no-untyped-def]
    failure = make_report().fingerprint
    assert failure is not None
    report = make_report(
        fingerprint=failure.model_copy(update={"location": ["\u0130" * 8000] * 50}),
        dependencies=[dependency(f"p{number}", "1") for number in range(5000)],
    )
    started = time.monotonic()
    check(report)
    assert time.monotonic() - started < 10


@pytest.mark.parametrize(
    "place", ["..", "../../work", "/", "C:\\", "a/../../..", "..\\..", "missing"]
)
def test_working_directory_stays_inside_the_project(project: Path, place: str) -> None:
    assert compat.resolve_working_directory(project, place) is None


def test_working_directory(project: Path) -> None:
    (project / "a" / "b").mkdir(parents=True)
    assert compat.resolve_working_directory(project, "a/b") == (project / "a" / "b").resolve()
    assert compat.resolve_working_directory(project, ".") == project.resolve()


@pytest.mark.parametrize(
    ("levels", "verdict"),
    [
        ([Level.MATCH, Level.MINOR, Level.UNKNOWN], Verdict.COMPATIBLE),
        ([Level.MATCH, Level.MAJOR], Verdict.UNCERTAIN),
        ([Level.MAJOR, Level.BLOCKER], Verdict.BLOCKED),
    ],
)
def test_verdict(levels: list[Level], verdict: Verdict) -> None:
    assert compat.Assessment([Check("x", level, "", "") for level in levels]).verdict is verdict
