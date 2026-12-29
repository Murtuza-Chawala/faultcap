"""Java and Kotlin JVM errors and the installed Java runtime."""

from __future__ import annotations

import re

from faultcap.adapters.base import Collected, ParsedFailure, Target
from faultcap.collectors.tools import find_tool, query
from faultcap.schema import Runtime

_MANIFESTS = ("pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile")
_PROGRAMS = {"java", "javac", "kotlin", "kotlinc", "gradle", "gradlew", "mvn", "mvnw"}
_HEADER = re.compile(
    r'^Exception in thread "[^"\n]+" (?P<type>[\w.$]+)(?:: (?P<message>.*))?$', re.M
)
_CAUSE = re.compile(r"^Caused by: (?P<type>[\w.$]+)(?:: (?P<message>.*))?$")
_FRAME = re.compile(r"^(?:\t| {4})at (?P<method>[^()]+)\((?P<file>[^()]+)\)$")
_MORE = re.compile(r"^(?:\t| {4})\.\.\. (?P<count>\d+) more$")


def _frame(line: str) -> str | None:
    match = _FRAME.match(line)
    if match is None:
        return None
    method = match.group("method").rsplit("/", 1)[-1]
    file = re.sub(r":\d+$", "", match.group("file"))
    return f"{file}:{method}"


class JavaAdapter:
    name = "java"

    def detect(self, target: Target) -> bool:
        return target.program in _PROGRAMS or any(
            (target.project / manifest).is_file() for manifest in _MANIFESTS
        )

    def collect(self, target: Target) -> Collected:
        executable = find_tool("java")
        # Do not load JVM agents or extra options from the environment during a probe.
        output = (
            query(
                [executable, "-version"],
                stderr=True,
                environment={"JAVA_TOOL_OPTIONS": "", "_JAVA_OPTIONS": "", "JDK_JAVA_OPTIONS": ""},
            )
            if executable
            else None
        )
        match = re.search(r'version "([^"]+)"', output or "")
        return Collected(
            runtimes=[Runtime(name="java", version=match.group(1) if match else None)],
            manifests=[n for n in _MANIFESTS if (target.project / n).is_file()],
        )

    def parse_failure(self, stdout: str, stderr: str) -> ParsedFailure | None:
        for text in (stderr, stdout):
            headers = list(_HEADER.finditer(text))
            if not headers:
                continue
            error = headers[-1]
            frames: list[str] = []
            parent: list[str] = []
            for line in text[error.end() :].splitlines():
                if cause := _CAUSE.match(line):
                    parent, frames = frames, []
                    error = cause
                elif label := _frame(line):
                    frames.append(label)
                elif more := _MORE.match(line):
                    raw_count = more.group("count")
                    if len(raw_count) > 6:
                        return None
                    count = int(raw_count)
                    if count > len(parent):
                        return None
                    if count:
                        frames.extend(parent[-count:])
            if frames:
                return ParsedFailure(
                    "java", error.group("type"), error.group("message") or "", frames[:50]
                )
        return None
