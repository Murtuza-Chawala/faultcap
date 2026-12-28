"""The report schema: everything a capsule can say.

Readers ignore unknown fields, so adding an optional field is compatible.
Removing a field or changing its meaning requires a new ``SCHEMA_VERSION``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = 1

Short = Annotated[str, Field(max_length=512)]
Medium = Annotated[str, Field(max_length=8192)]
# JSON allows integers of any size, which later arithmetic does not.
Count = Annotated[int, Field(ge=0, le=2**53)]
ExitCode = Annotated[int, Field(ge=-(2**31), le=2**32)]


class Model(BaseModel):
    model_config = ConfigDict(extra="ignore")


class OsInfo(Model):
    family: Short = Field(description="windows, linux, macos or another lower-case name")
    name: Short = Field(description="Display name, such as 'Windows 11' or 'Ubuntu 24.04'")
    version: Short
    architecture: Short = Field(description="Normalised: x86_64, arm64, ...")
    libc: Short | None = None
    container: bool = False


class Runtime(Model):
    name: Short = Field(description="python, node, npm, docker, ...")
    version: Short | None = Field(description="None when the runtime was not found")
    detail: Short | None = None


class Dependency(Model):
    ecosystem: Short
    name: Short
    version: Short | None = Field(description="None when declared but not installed")
    direct: bool = Field(description="Declared by the project, not only pulled in by another")


class FileDigest(Model):
    path: Short = Field(description="Path relative to the project root, with forward slashes")
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] = Field(
        description="Digest of the content with line endings normalised to LF"
    )


class GitInfo(Model):
    commit: Annotated[str, Field(pattern=r"^[0-9a-f]{40}([0-9a-f]{24})?$")]
    branch: Short | None = None
    modified_files: Count = 0
    untracked_files: Count = 0

    @property
    def dirty(self) -> bool:
        return self.modified_files > 0


class EnvVar(Model):
    name: Short
    present: bool
    value: Medium | None = Field(
        default=None, description="Only when the variable is listed in environment.include_values"
    )


class StreamInfo(Model):
    total_bytes: Count
    truncated: bool = False


class CommandInfo(Model):
    argv: Annotated[list[Medium], Field(min_length=1, max_length=2000)]
    working_directory: Medium = Field(description="Relative to the project root")
    exit_code: ExitCode
    signal: Short | None = None
    timed_out: bool = False
    duration_ms: Count
    stdout: StreamInfo
    stderr: StreamInfo


class Fingerprint(Model):
    """What makes two failures the same failure."""

    kind: Short = Field(description="pytest, python, node or generic")
    error_type: Short | None = None
    message: Medium = ""
    location: Annotated[list[Medium], Field(max_length=200)] = []
    exit_code: ExitCode | None = None
    digest: Annotated[str, Field(pattern=r"^[0-9a-f]{16}$")]


class PrivacyInfo(Model):
    redactions: dict[Short, int] = Field(default={}, description="Occurrences replaced, per rule")
    guarded_values: Count = Field(
        default=0, description="Local secret values searched for. The values are never stored"
    )
    disabled_rules: list[Short] = []
    custom_rules: list[Short] = []
    git_included: bool = False
    environment_values_included: list[Short] = []


class Step(Model):
    """One reproduction step, optionally with something to run, set or expect."""

    text: Medium
    code: Medium | None = None


class Report(Model):
    schema_version: Literal[1] = 1
    id: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
    created_at: datetime
    faultcap_version: Short
    kind: Literal["run", "capture"]
    note: Medium | None = None
    os: OsInfo
    ecosystems: Annotated[list[Short], Field(max_length=50)] = []
    runtimes: Annotated[list[Runtime], Field(max_length=50)] = []
    dependencies: Annotated[list[Dependency], Field(max_length=5000)] = []
    files: Annotated[list[FileDigest], Field(max_length=200)] = []
    git: GitInfo | None = None
    environment: Annotated[list[EnvVar], Field(max_length=500)] = []
    command: CommandInfo | None = None
    fingerprint: Fingerprint | None = None
    privacy: PrivacyInfo = PrivacyInfo()
    reproduction: Annotated[list[Step], Field(max_length=50)] = []
    collection_notes: Annotated[list[Medium], Field(max_length=100)] = []

    def runtime(self, name: str) -> Runtime | None:
        return next((item for item in self.runtimes if item.name == name), None)


class Capsule(Model):
    """A report together with the captured output."""

    report: Report
    stdout: str = ""
    stderr: str = ""
