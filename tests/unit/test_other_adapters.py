"""Collection for Docker and Node.js with stand-ins for their programs."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from faultcap.adapters import docker, node
from faultcap.adapters.base import Target
from faultcap.adapters.docker import DockerAdapter
from faultcap.adapters.node import NodeAdapter


@pytest.mark.parametrize(
    ("output", "version"),
    [
        ("Docker version 27.3.1, build ce12230\n", "27.3.1"),
        ("Docker version 28.0.0-rc.1, build abc\n", "28.0.0-rc.1"),
        ("something else", None),
        (None, None),
    ],
)
def test_docker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str | None, version: str | None
) -> None:
    asked: list[Sequence[str | Path]] = []

    def query(argv: Sequence[str | Path]) -> str | None:
        asked.append(argv)
        return output

    monkeypatch.setattr(docker, "find_tool", lambda name: Path("/bin") / name)
    monkeypatch.setattr(docker, "query", query)
    (tmp_path / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    target = Target(tmp_path)
    assert DockerAdapter().detect(target)
    found = DockerAdapter().collect(target)
    assert [(item.name, item.version) for item in found.runtimes] == [("docker", version)]
    assert found.manifests == ["compose.yaml"]
    # Only the client may be asked. "docker info" would contact the daemon.
    assert asked == [[Path("/bin/docker"), "--version"]]


def test_docker_is_optional(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(docker, "find_tool", lambda _: None)
    assert not DockerAdapter().detect(Target(tmp_path, ["python", "a.py"]))
    target = Target(tmp_path, ["docker", "run", "x"])
    assert DockerAdapter().detect(target)
    assert DockerAdapter().collect(target).runtimes[0].version is None


@pytest.mark.parametrize(
    ("lock", "command"),
    [
        ("package-lock.json", "npm ci"),
        ("yarn.lock", "yarn install --frozen-lockfile"),
        ("pnpm-lock.yaml", "pnpm install --frozen-lockfile"),
        ("package.json", "npm install"),
    ],
)
def test_node_packages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lock: str, command: str
) -> None:
    monkeypatch.setattr(node, "find_tool", lambda _: None)
    names = {"@scope/lib": "1", "absent": "1", "../../outside": "1", "..": "1"}
    (tmp_path / lock).write_text("{}", encoding="utf-8")
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": names}), encoding="utf-8")
    installed = tmp_path / "node_modules" / "@scope" / "lib"
    installed.mkdir(parents=True)
    (installed / "package.json").write_text('{"version": "2.1.0"}', encoding="utf-8")
    found = NodeAdapter().collect(Target(tmp_path))
    assert found.setup == [command]
    assert {item.name: item.version for item in found.dependencies} == {
        "@scope/lib": "2.1.0",
        "absent": None,
    }


@pytest.mark.parametrize("text", ["", "[]", "not json", '{"dependencies": ["a"]}', "[" * 100_000])
def test_a_broken_package_file_is_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    monkeypatch.setattr(node, "find_tool", lambda _: None)
    (tmp_path / "package.json").write_text(text, encoding="utf-8")
    assert NodeAdapter().collect(Target(tmp_path)).dependencies == []
