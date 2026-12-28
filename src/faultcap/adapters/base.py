"""The interface every ecosystem integration implements."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol

from faultcap.schema import Dependency, Runtime

Scope = Literal["project", "all", "none"]


@dataclass(frozen=True)
class Target:
    """What to collect facts about."""

    project: Path
    argv: Sequence[str] = ()
    scope: Scope = "project"
    trusted: bool = True
    """False when ``argv`` came from a capsule. A path in it is then never run."""

    @property
    def program(self) -> str:
        """The command's base name in lower case, without a Windows suffix."""
        if not self.argv:
            return ""
        name = self.argv[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
        for suffix in (".exe", ".cmd", ".bat"):
            name = name.removesuffix(suffix)
        return name


@dataclass
class Collected:
    """Facts found by one adapter."""

    runtimes: list[Runtime] = field(default_factory=list)
    dependencies: list[Dependency] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    setup: list[str] = field(default_factory=list)
    """Commands that recreate the dependencies."""
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ParsedFailure:
    """A failure recognised in command output."""

    kind: str
    error_type: str | None
    message: str
    location: list[str]


class Adapter(Protocol):
    """One ecosystem. Adapters must not modify the project or use the network."""

    name: str

    def detect(self, target: Target) -> bool:
        """Whether the project or the command belongs to this ecosystem."""

    def collect(self, target: Target) -> Collected:
        """Gather runtimes, dependencies and manifests."""

    def parse_failure(self, stdout: str, stderr: str) -> ParsedFailure | None:
        """Recognise this ecosystem's failure output, already redacted."""


def last_lines(text: str, count: int = 5) -> str:
    """The last lines that are not blank, which usually say what went wrong."""
    return "\n".join([line for line in text.splitlines() if line.strip()][-count:])
