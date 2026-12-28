"""Docker: the client version. The Docker daemon is never contacted."""

from __future__ import annotations

import re

from faultcap.adapters.base import Collected, ParsedFailure, Target
from faultcap.collectors.tools import find_tool, query
from faultcap.schema import Runtime

_MANIFESTS = (
    "Dockerfile",
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
)


class DockerAdapter:
    name = "docker"

    def detect(self, target: Target) -> bool:
        return target.program in {"docker", "docker-compose"} or any(
            (target.project / name).is_file() for name in _MANIFESTS
        )

    def collect(self, target: Target) -> Collected:
        executable = find_tool("docker")
        output = query([executable, "--version"]) if executable else None
        match = re.search(r"version (\d[\w.\-]*)", output or "")
        return Collected(
            runtimes=[Runtime(name="docker", version=match.group(1) if match else None)],
            manifests=[name for name in _MANIFESTS if (target.project / name).is_file()],
        )

    def parse_failure(self, stdout: str, stderr: str) -> ParsedFailure | None:
        return None
