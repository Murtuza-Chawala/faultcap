"""Real JVM output and adapter detection tests."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from faultcap.core.fingerprint import Outcome, compare, fingerprint

JAVA = 'Exception in thread "main" java.lang.IllegalStateException: outer failure\n\tat Broken.outer(Broken.java:8)\n\tat Broken.main(Broken.java:12)\nCaused by: java.lang.IllegalArgumentException: leaf failure\n\tat Broken.inner(Broken.java:3)\n\tat Broken.outer(Broken.java:6)\n\tat Broken.main(Broken.java:12)\n\tat java.base/jdk.internal.reflect.DirectMethodHandleAccessor.invoke(DirectMethodHandleAccessor.java:103)\n\tat java.base/java.lang.reflect.Method.invoke(Method.java:580)\n\tat jdk.compiler/com.sun.tools.javac.launcher.Main.execute(Main.java:484)\n\tat jdk.compiler/com.sun.tools.javac.launcher.Main.run(Main.java:208)\n\tat jdk.compiler/com.sun.tools.javac.launcher.Main.main(Main.java:135)\n'
NESTED = """Exception in thread "main" java.lang.IllegalStateException: outer
    at pkg.Example.wrap(Example.java:10)
    at pkg.Example.main(Example.java:20)
Caused by: java.lang.IllegalArgumentException: inner
    at pkg.Example.inner(Example.java:30)
    ... 1 more
"""
KOTLIN = """Exception in thread "main" java.lang.IllegalStateException: missing
    at SampleKt.main(Sample.kt:3)
    at SampleKt.main(Sample.kt)
"""


def test_real_java_traceback() -> None:
    found = fingerprint("", JAVA, 1)
    assert found.kind == "java"
    assert found.error_type == "java.lang.IllegalArgumentException"
    assert found.location[:3] == [
        "Broken.java:Broken.inner",
        "Broken.java:Broken.outer",
        "Broken.java:Broken.main",
    ]
    changed = JAVA.replace('"main"', '"worker"').replace(".java:3)", ".java:99)")
    assert fingerprint("", changed, 1).digest == found.digest
    assert (
        fingerprint("", JAVA.replace("leaf failure", "another failure"), 1).digest != found.digest
    )


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("Example$$Lambda$1/791452441.run", "Example$$Lambda$17/150118530.run"),
        (
            "app/my.module@1.0/pkg.Example$$Lambda$1/0x0000000100a01000.run",
            "app/my.module@1.0/pkg.Example$$Lambda$2/0x0000000200a02000.run",
        ),
        (
            "app//Example$$Lambda/0x0000000100a01000.run",
            "app//Example$$Lambda/0x0000000200a02000.run",
        ),
    ],
)
def test_lambda_frames_have_stable_location(first: str, second: str) -> None:
    output = (
        'Exception in thread "main" java.lang.IllegalStateException: lambda failure\n'
        "    at Example.fail(Example.java:3)\n"
        f"    at {first}(Unknown Source)\n"
        "    at java.base/java.lang.Thread.run(Thread.java:100)\n"
    )
    expected = fingerprint("", output, 1)
    actual = fingerprint("", output.replace(first, second), 1)
    owner = "pkg.Example" if "pkg.Example" in first else "Example"
    assert expected.location == [
        "Example.java:Example.fail",
        f"Unknown Source:{owner}$$Lambda.run",
        "Thread.java:java.lang.Thread.run",
    ]
    assert actual.digest == expected.digest
    assert compare(expected, actual)[0] == Outcome.REPRODUCED
    different_class = fingerprint(
        "", output.replace(first, first.replace("Example$$", "Other$$")), 1
    )
    assert different_class.digest != expected.digest


def test_nested_java_traceback() -> None:
    assert fingerprint(NESTED, "", 1).location == [
        "Example.java:pkg.Example.inner",
        "Example.java:pkg.Example.main",
    ]


def test_kotlin_traceback() -> None:
    assert fingerprint("", KOTLIN, 1).location == ["Sample.kt:SampleKt.main"] * 2


def test_malformed_shared_tail_does_not_crash() -> None:
    output = NESTED.replace("... 1 more", "... " + "9" * 10000 + " more")
    assert fingerprint("", output, 1).kind == "generic"


def test_unrelated_trace_after_uncaught_exception_keeps_original_fingerprint() -> None:
    other = """java.lang.RuntimeException: logged independently
    at Worker.run(Worker.java:42)
Caused by: java.io.IOException: different problem
    at Worker.read(Worker.java:10)
"""
    expected = fingerprint("", NESTED, 1)
    for separator in ("", "\n", "worker logged another exception\n"):
        actual = fingerprint("", NESTED + separator + other, 1)
        assert actual.digest == expected.digest
        assert actual.error_type == "java.lang.IllegalArgumentException"


def test_multiline_exception_message_and_nested_cause() -> None:
    output = """Exception in thread "main" java.lang.RuntimeException: first line
outer explanation
    at Example.main(Example.java:2)
Caused by: java.lang.IllegalArgumentException: inner line
second line

config.value: missing
fifth line
    at Example.work(Example.java:1)
    ... 1 more
"""
    found = fingerprint("", output, 1)
    assert found.error_type == "java.lang.IllegalArgumentException"
    assert found.message == "inner line\nsecond line\n\nconfig.value: missing\nfifth line"
    assert found.location == ["Example.java:Example.work", "Example.java:Example.main"]
    assert (
        fingerprint("", output.replace("second line", "different detail"), 1).digest != found.digest
    )


def test_crlf_jvm_output_has_the_same_fingerprint() -> None:
    assert (
        fingerprint("", NESTED.replace("\n", "\r\n"), 1).digest == fingerprint("", NESTED, 1).digest
    )


def test_suppressed_trace_does_not_pollute_root_or_cause() -> None:
    output = """Exception in thread "main" java.lang.RuntimeException: root
    at Example.main(Example.java:2)
    Suppressed: java.io.IOException: suppressed first line
suppressed continuation
        at Closeable.close(Closeable.java:14)
    Caused by: java.lang.IllegalStateException: suppressed nested
        at Closeable.shutdown(Closeable.java:10)
Caused by: java.lang.IllegalArgumentException: actual failure
    at Example.work(Example.java:1)
    ... 1 more
    Suppressed: java.io.IOException: another suppressed
        at Other.close(Other.java:22)
"""
    found = fingerprint("", output, 1)
    assert found.error_type == "java.lang.IllegalArgumentException"
    assert found.message == "actual failure"
    assert found.location == ["Example.java:Example.work", "Example.java:Example.main"]
    unrelated = "java.lang.IllegalStateException: unrelated\n    at Other.run(Other.java:9)\n"
    assert fingerprint("", output + unrelated, 1).digest == found.digest


def test_suppressed_trace_with_tabs_does_not_pollute_primary_frames() -> None:
    output = (
        'Exception in thread "main" java.lang.RuntimeException: root\n'
        "\tat Example.main(Example.java:2)\n"
        "\tSuppressed: java.io.IOException: suppressed\n"
        "\t\tat Closeable.close(Closeable.java:14)\n"
        "\t\t... 1 more\n"
        "\tCaused by: java.lang.IllegalStateException: suppressed nested\n"
        "\t\tat Closeable.shutdown(Closeable.java:10)\n"
        "java.lang.AssertionError: unrelated\n"
        "\tat Other.run(Other.java:9)\n"
    )
    found = fingerprint("", output, 1)
    assert found.message == "root"
    assert found.location == ["Example.java:Example.main"]


def test_java_runtime_version(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from faultcap.adapters import java
    from faultcap.adapters.base import Target

    calls: list[tuple[Sequence[str | Path], bool, Mapping[str, str] | None]] = []
    monkeypatch.setattr(java, "find_tool", lambda name: Path("/bin") / name)

    def query(
        argv: Sequence[str | Path],
        *,
        stderr: bool = False,
        environment: Mapping[str, str] | None = None,
    ) -> str:
        calls.append((argv, stderr, environment))
        return 'openjdk version "21.0.13.1" 2026-10-20'

    monkeypatch.setattr(java, "query", query)
    (tmp_path / "build.gradle.kts").touch()
    adapter = java.JavaAdapter()
    assert adapter.detect(Target(tmp_path))
    assert adapter.detect(Target(tmp_path, ["java", "Broken"]))
    assert not adapter.detect(Target(tmp_path / "other", ["python"]))
    result = adapter.collect(Target(tmp_path))
    assert [(r.name, r.version) for r in result.runtimes] == [("java", "21.0.13.1")]
    assert result.manifests == ["build.gradle.kts"]
    assert calls == [
        (
            [Path("/bin/java"), "-version"],
            True,
            {"JAVA_TOOL_OPTIONS": "", "_JAVA_OPTIONS": "", "JDK_JAVA_OPTIONS": ""},
        )
    ]


@pytest.mark.parametrize(
    "manifest", ["pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile"]
)
def test_jvm_manifest_marks_project_root(tmp_path: Path, manifest: str) -> None:
    from faultcap.collectors.project import find_project

    (tmp_path / manifest).touch()
    subdir = tmp_path / "src" / "main"
    subdir.mkdir(parents=True)
    assert find_project(subdir) == tmp_path
