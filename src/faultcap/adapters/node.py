"""Node.js: runtime, installed package versions and error stacks."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from faultcap.adapters.base import Collected, ParsedFailure, Target, last_lines
from faultcap.collectors.tools import find_tool, query
from faultcap.schema import Dependency, Runtime

_MANIFESTS = (
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "tsconfig.json",
    ".nvmrc",
    ".node-version",
)
_PROGRAMS = {"node", "npm", "npx", "yarn", "pnpm", "corepack", "tsx", "ts-node", "jest", "vitest"}
_GROUPS = ("dependencies", "devDependencies", "optionalDependencies")
_PACKAGE_NAME = re.compile(r"^(?:@[A-Za-z0-9._~\-]+/)?[A-Za-z0-9._~\-]+$")
_MAX_JSON_BYTES = 5_000_000


def _read_json(path: Path) -> dict[str, Any]:
    try:
        if path.stat().st_size > _MAX_JSON_BYTES:
            return {}
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


class NodeAdapter:
    name = "node"

    def detect(self, target: Target) -> bool:
        return target.program in _PROGRAMS or (target.project / "package.json").is_file()

    def collect(self, target: Target) -> Collected:
        result = Collected(manifests=[n for n in _MANIFESTS if (target.project / n).is_file()])
        for tool in ("node", "npm") if target.program in {"npm", "npx"} else ("node",):
            executable = find_tool(tool)
            output = query([executable, "--version"]) if executable else None
            match = re.match(r"v?(\d[\w.\-+]*)", output or "")
            result.runtimes.append(Runtime(name=tool, version=match.group(1) if match else None))
        if target.scope != "none":
            result.dependencies = self._dependencies(target.project)
        for lock, command in (
            ("package-lock.json", "npm ci"),
            ("npm-shrinkwrap.json", "npm ci"),
            ("yarn.lock", "yarn install --frozen-lockfile"),
            ("pnpm-lock.yaml", "pnpm install --frozen-lockfile"),
            ("package.json", "npm install"),
        ):
            if lock in result.manifests:
                result.setup = [command]
                break
        return result

    def _dependencies(self, project: Path) -> list[Dependency]:
        manifest = _read_json(project / "package.json")
        names: set[str] = set()
        for group in _GROUPS:
            if isinstance(table := manifest.get(group), dict):
                # The name becomes part of a path below.
                names |= {name for name in table if _PACKAGE_NAME.match(name)} - {".", ".."}
        found = []
        for name in sorted(names)[:5000]:
            version = _read_json(project / "node_modules" / name / "package.json").get("version")
            found.append(
                Dependency(
                    ecosystem=self.name,
                    name=name[:512],
                    version=version[:512] if isinstance(version, str) else None,
                    direct=True,
                )
            )
        return found

    def parse_failure(self, stdout: str, stderr: str) -> ParsedFailure | None:
        """Parse the last error with a stack. Earlier ones were logged and survived."""
        for text in (stderr, stdout):
            found = None
            position = 0
            while match := _ERROR.search(text, position):
                position = match.end()
                stack = _STACK.match(text, match.end())
                if stack is None:
                    continue
                position = stack.end()
                frames = [label for line in stack.group(0).splitlines() if (label := _frame(line))]
                if frames:
                    found = match, frames
                    end = position
            if found:
                match, frames = found
                after = re.sub(r"^Node\.js v\S+$", "", text[end:], flags=re.M)
                message = f"{match.group('message') or ''}\n{last_lines(after)}".strip()
                return ParsedFailure("node", match.group("type"), message, frames[:50])
        return None


_ERROR = re.compile(
    r"^(?:Uncaught )?(?P<type>[A-Z][\w.]{0,80}(?: \[\w{1,80}\])?)(?:: (?P<message>[^\n]*))?$", re.M
)
# Up to three more message lines, then the stack.
_STACK = re.compile(r"(?:\n(?!    at )[^\n]*){0,3}(?:\n    at [^\n]+)+")
# Node.js prints "{" after the last frame when the error has extra properties.
_FRAME = re.compile(r"^\s+at (?:(?P<function>[^(\n]+?) \()?(?P<file>[^()\n]+?):\d+:\d+\)?(?: \{)?$")


def _frame(line: str) -> str | None:
    match = _FRAME.match(line)
    if match is None:
        return None
    path = match.group("file").replace("\\", "/").removeprefix("file:///").removeprefix("file://")
    if path.startswith("node:"):
        return None  # internal frames change between Node.js releases
    for marker in ("node_modules/", "<project>/"):
        if marker in path:
            path = path.rsplit(marker, 1)[1]
            break
    else:
        path = path.rsplit("/", 1)[-1]
    function = (match.group("function") or "").removeprefix("async ")
    return f"{path}:{function}" if function else path
