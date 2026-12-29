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
# JVM-generated lambda class counters and decimal (Java 8) or hex (hidden class)
# suffixes can differ between runs. Remove these before splitting off module/loader prefixes.
_LAMBDA = re.compile(r"\$\$Lambda(?:\$\d+)?(?:/(?:\d+|0x[0-9a-fA-F]+))?(?=\.)")
_MORE = re.compile(r"^(?:\t| {4})\.\.\. (?P<count>\d+) more$")
_SUPPRESSED = re.compile(r"^(?:\t| {4})+Suppressed: ")
_SUPPRESSED_CAUSE = re.compile(r"^(?:\t| {4})+Caused by: ")
_SUPPRESSED_BODY = re.compile(r"^(?:\t| {4}){2,}(?:at |\.\.\. |\[CIRCULAR REFERENCE:)")
# printStackTrace() without an uncaught-exception header starts with the exception class itself.
_OTHER_TRACE = re.compile(r"^(?:[\w$]+\.)*[\w$]*(?:Exception|Error|Throwable)(?::|$)")


def _frame(line: str) -> str | None:
    match = _FRAME.match(line)
    if match is None:
        return None
    method = _LAMBDA.sub("$$Lambda", match.group("method")).rsplit("/", 1)[-1]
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
            lines = text.splitlines()
            headers = [
                (index, match)
                for index, line in enumerate(lines)
                if (match := _HEADER.fullmatch(line))
            ]
            if not headers:
                continue
            index, error = headers[-1]
            message = [error.group("message") or ""]
            frames: list[str] = []
            parent: list[str] = []
            body_started = False
            suppressed = False
            suppressed_body = False
            for line in lines[index + 1 :]:
                if cause := _CAUSE.match(line):
                    parent, frames = frames, []
                    error = cause
                    message = [error.group("message") or ""]
                    body_started = suppressed = False
                elif _SUPPRESSED.match(line) or (suppressed and _SUPPRESSED_CAUSE.match(line)):
                    # A suppressed error (and any nested causes) is not the primary cause.
                    suppressed = body_started = True
                    suppressed_body = False
                elif suppressed:
                    if _SUPPRESSED_BODY.match(line):
                        suppressed_body = True
                    elif (
                        suppressed_body
                        or _frame(line)
                        or _MORE.match(line)
                        or _OTHER_TRACE.match(line)
                    ):
                        break
                    # Before suppressed frames arrive, a message may span several lines.
                elif label := _frame(line):
                    frames.append(label)
                    body_started = True
                elif more := _MORE.match(line):
                    raw_count = more.group("count")
                    if len(raw_count) > 6:
                        return None
                    count = int(raw_count)
                    if count > len(parent):
                        return None
                    if count:
                        frames.extend(parent[-count:])
                    body_started = True
                elif body_started or _OTHER_TRACE.match(line):
                    # Once the stack has started, unrelated logs and standalone traces end it.
                    break
                else:
                    # The exception constructor's message can include newlines, even blank ones.
                    message.append(line)
            if frames:
                return ParsedFailure("java", error.group("type"), "\n".join(message), frames[:50])
        return None
