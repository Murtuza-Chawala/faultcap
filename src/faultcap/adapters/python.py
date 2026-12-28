"""Python: interpreter, installed distributions, tracebacks and pytest results."""

from __future__ import annotations

import json
import os
import re
import tomllib
from collections.abc import Iterable, Mapping
from importlib.metadata import Distribution, distributions
from pathlib import Path
from typing import Any

from faultcap.adapters.base import Collected, ParsedFailure, Scope, Target, last_lines
from faultcap.collectors.tools import find_tool, query
from faultcap.schema import Dependency, Runtime

_MANIFESTS = (
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "requirements.txt",
    "requirements-dev.txt",
    "uv.lock",
    "poetry.lock",
    "pdm.lock",
    "Pipfile.lock",
    "pylock.toml",
    ".python-version",
)
_INTERPRETER = re.compile(r"^(?:python|pypy)[\d.]*w?$")
_LAUNCHERS = {"uv", "poetry", "pdm", "hatch", "pipenv", "tox", "nox"}
_TOOLS = {"pytest", "py.test", "mypy", "ruff", "pip", "django-admin", "flask", "uvicorn"}

# -I ignores PYTHON* variables and the current directory, so nothing in the
# project can take part in the probe.
_PROBE = (
    "import json,platform,site,sys,sysconfig;"
    "paths=[sysconfig.get_path(k) for k in ('purelib','platlib')];"
    "paths+=site.getsitepackages() if hasattr(site,'getsitepackages') else [];"
    "print(json.dumps({'version':platform.python_version(),"
    "'implementation':platform.python_implementation(),'paths':paths}))"
)


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _requirement_name(requirement: str) -> str | None:
    match = re.match(r"\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)", requirement)
    return canonical(match.group(1)) if match else None


def _table(data: object, *keys: str) -> Mapping[str, Any]:
    for key in keys:
        data = data.get(key) if isinstance(data, Mapping) else None
    return data if isinstance(data, Mapping) else {}


def declared_requirements(project: Path) -> set[str]:
    """Names of the distributions the project asks for directly."""
    found: list[str | None] = []
    try:
        data = tomllib.loads((project / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        data = {}
    groups = [
        _table(data, "project").get("dependencies"),
        *_table(data, "project", "optional-dependencies").values(),
        *_table(data, "dependency-groups").values(),
    ]
    for group in groups:
        if isinstance(group, list):
            found += [_requirement_name(item) for item in group if isinstance(item, str)]
    poetry = _table(data, "tool", "poetry")
    tables = [_table(poetry, "dependencies")]
    tables += [_table(group, "dependencies") for group in _table(poetry, "group").values()]
    for table in tables:
        found += [canonical(name) for name in table if name.lower() != "python"]
    for path in sorted(project.glob("requirements*.txt")):
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        found += [
            _requirement_name(line)
            for line in lines
            if not line.lstrip().startswith(("#", "-")) and "://" not in line.split("@")[0]
        ]
    return {name for name in found if name}


def installed_distributions(paths: Iterable[str]) -> dict[str, Distribution]:
    """Read distribution metadata from disk, without running the interpreter."""
    found: dict[str, Distribution] = {}
    for item in distributions(path=list(dict.fromkeys(paths))):
        try:
            name = item.metadata["Name"]
        except (OSError, KeyError, ValueError):
            continue
        if name:
            found.setdefault(canonical(name), item)
    return found


def _site_packages(environment: Path) -> list[str]:
    patterns = ("Lib/site-packages", "lib/python*/site-packages", "lib64/python*/site-packages")
    return [str(path) for pattern in patterns for path in environment.glob(pattern)]


def _virtual_environment(root: Path) -> tuple[Runtime, list[str]] | None:
    """Describe a virtual environment from its files alone."""
    try:
        text = (root / "pyvenv.cfg").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    settings = {
        key.strip().lower(): value.strip()
        for key, _, value in (line.partition("=") for line in text.splitlines())
    }
    version = settings.get("version") or settings.get("version_info", "")
    if not (match := re.match(r"\d+\.\d+(?:\.\d+)?", version)):
        return None
    implementation = settings.get("implementation", "CPython")
    return Runtime(name="python", version=match.group(0), detail=implementation), _site_packages(
        root
    )


def _probe(command: list[str | Path]) -> tuple[Runtime, list[str]] | None:
    output = query([*command, "-I", "-c", _PROBE])
    try:
        data = json.loads(output or "")
        runtime = Runtime(name="python", version=data["version"], detail=data["implementation"])
        return runtime, [str(item) for item in data["paths"] if item]
    except (ValueError, KeyError, TypeError):
        return None


class PythonAdapter:
    name = "python"

    def detect(self, target: Target) -> bool:
        program = target.program
        return (
            program == "py"
            or program in _LAUNCHERS | _TOOLS
            or _INTERPRETER.match(program) is not None
            or any((target.project / name).is_file() for name in _MANIFESTS)
        )

    def _interpreter(self, target: Target) -> tuple[Runtime, list[str]] | None:
        program = target.program
        argv = target.argv
        project_venvs = [target.project / name for name in (".venv", "venv")]

        if _INTERPRETER.match(program) or program == "py":
            executable = find_tool(argv[0]) or (Path(argv[0]) if target.trusted else None)
            # The Windows launcher picks a version from its first argument.
            version = argv[1] if program == "py" and len(argv) > 1 else ""
            selector = [version] if re.fullmatch(r"-[23][\d.\-]*", version) else []
            if executable is not None and (found := _probe([executable, *selector])):
                return found
        if program in _LAUNCHERS:
            for root in project_venvs:
                if found := _virtual_environment(root):
                    return found
        # A console script lives next to the interpreter it uses.
        elif (
            argv
            and (tool := find_tool(argv[0])) is not None
            and (found := _virtual_environment(tool.parent.parent))
        ):
            return found
        active = os.environ.get("VIRTUAL_ENV")
        for root in ([Path(active)] if active else []) + project_venvs:
            if found := _virtual_environment(root):
                return found
        # Virtual environments on Windows contain python.exe but not python3.exe.
        for name in ("python", "python3") if os.name == "nt" else ("python3", "python"):
            if (executable := find_tool(name)) and (found := _probe([executable])):
                return found
        return None

    def _dependencies(self, target: Target, paths: list[str], scope: Scope) -> list[Dependency]:
        if scope == "none":
            return []
        installed = installed_distributions(paths)
        declared = declared_requirements(target.project)
        selected = set(declared)
        if scope == "all" or not declared:
            selected |= set(installed)
        queue = list(declared)
        while queue:
            item = installed.get(queue.pop())
            for requirement in (item.requires or []) if item else []:
                if "extra ==" in requirement:
                    continue
                name = _requirement_name(requirement)
                if name and name in installed and name not in selected:
                    selected.add(name)
                    queue.append(name)
        return [
            Dependency(
                ecosystem=self.name,
                name=name[:512],
                version=str(installed[name].version)[:512] if name in installed else None,
                direct=name in declared,
            )
            for name in sorted(selected)
        ]

    def collect(self, target: Target) -> Collected:
        result = Collected(manifests=[n for n in _MANIFESTS if (target.project / n).is_file()])
        found = self._interpreter(target)
        if found is None:
            result.runtimes.append(Runtime(name="python", version=None))
        else:
            runtime, paths = found
            result.runtimes.append(runtime)
            result.dependencies = self._dependencies(target, paths, target.scope)
        result.setup = self._setup(result.manifests)
        return result

    @staticmethod
    def _setup(manifests: list[str]) -> list[str]:
        for lock, command in (
            ("uv.lock", "uv sync --frozen"),
            ("poetry.lock", "poetry install"),
            ("pdm.lock", "pdm sync"),
            ("Pipfile.lock", "pipenv sync"),
            ("requirements.txt", "python -m pip install -r requirements.txt"),
            ("pyproject.toml", "python -m pip install -e ."),
            ("setup.py", "python -m pip install -e ."),
        ):
            if lock in manifests:
                return [command]
        return []

    # -- failures ----------------------------------------------------------

    def parse_failure(self, stdout: str, stderr: str) -> ParsedFailure | None:
        return _parse_pytest(stdout) or _parse_traceback(stderr) or _parse_traceback(stdout)


_PYTEST = re.compile(r"^(?:FAILED|ERROR) (?P<id>\S+(?:\[.*?\])?)(?: - (?P<message>.*))?$", re.M)
_FRAME = re.compile(r'^\s+File "(?P<file>[^"\n]+)", line \d+(?:, in (?P<function>.+))?$')
_ERROR = re.compile(r"^(?P<type>[A-Za-z_][\w.]*)(?:: (?P<message>.*))?$")


def _parse_pytest(text: str) -> ParsedFailure | None:
    if "short test summary info" not in text:
        return None
    failures = list(_PYTEST.finditer(text.rsplit("short test summary info", 1)[1]))
    if not failures:
        return None
    match = _ERROR.match((failures[0].group("message") or "").strip())
    error_type = match.group("type") if match and match.group("message") is not None else None
    return ParsedFailure(
        kind="pytest",
        error_type=error_type,
        message="\n".join(sorted((item.group("message") or "") for item in failures)[:20]),
        location=sorted(item.group("id") for item in failures)[:200],
    )


def _frame_label(path: str, function: str | None) -> str:
    path = path.replace("\\", "/")
    for marker in ("site-packages/", "<project>/"):
        if marker in path:
            path = path.rsplit(marker, 1)[1]
            break
    else:
        if path.startswith(("/", "~", "<")) or ":" in path:
            path = path.rsplit("/", 1)[-1]
    return f"{path}:{function}" if function else path


def _parse_traceback(text: str) -> ParsedFailure | None:
    """Parse the last traceback: the exception that ended the program."""
    header = "Traceback (most recent call last):"
    if header in text:
        body = text.rsplit(header, 1)[1]
    elif re.search(r"^(?:Syntax|Indentation|Tab)Error: ", text, re.M):
        # A syntax error in the main script is printed without a header.
        body = text
    else:
        return None
    frames: list[str] = []
    source = ""
    lines = body.splitlines()
    for index, line in enumerate(lines):
        if frame := _FRAME.match(line):
            frames.append(_frame_label(frame.group("file"), frame.group("function")))
            source = lines[index + 1].strip() if index + 1 < len(lines) else ""
        elif frames and line and not line[0].isspace() and (error := _ERROR.match(line)):
            message = [error.group("message") or ""]
            end = index + 1
            # Messages may span lines; stop at a blank line.
            while end < len(lines) and lines[end].strip() and len(message) < 10:
                message.append(lines[end])
                end += 1
            if not "".join(message).strip():
                # A bare "assert x" says nothing else about what failed.
                message = [source]
            # Text after the traceback means that it was only logged. What follows
            # is then the reason why the program stopped.
            message.append(last_lines("\n".join(lines[end:])))
            return ParsedFailure(
                "python", error.group("type"), "\n".join(message).strip(), frames[-50:]
            )
    return None
