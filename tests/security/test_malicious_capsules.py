"""Every capsule here is hostile or damaged, and must be refused cleanly."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import random
import stat
import struct
import warnings
import zipfile
from collections.abc import Callable
from pathlib import Path

import pytest

from faultcap.capsule import archive
from faultcap.errors import CapsuleError
from tests.factories import make_capsule

Files = dict[str, bytes]


def parts() -> Files:
    with zipfile.ZipFile(io.BytesIO(archive.pack(make_capsule(stdout="out"), "readme"))) as handle:
        return {name: handle.read(name) for name in handle.namelist()}


def seal(files: Files) -> Files:
    """Recompute the checksums, as an attacker would."""
    manifest = json.loads(files[archive.MANIFEST])
    manifest["files"] = {
        name: {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
        for name, data in files.items()
        if name != archive.MANIFEST
    }
    return {**files, archive.MANIFEST: json.dumps(manifest).encode()}


def build(files: Files, change: Callable[[zipfile.ZipInfo], None] | None = None) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as handle:
        for name, data in files.items():
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_DEFLATED
            if change:
                change(info)
            handle.writestr(info, data)
    return buffer.getvalue()


def test_the_helpers_build_a_valid_capsule() -> None:
    assert archive.unpack(build(seal(parts()))).stdout == "out"


@pytest.mark.parametrize(
    "name",
    [
        "../evil.txt",
        "/etc/passwd",
        "C:\\Windows\\evil.dll",
        "..\\evil.txt",
        "report.json/../../evil",
        "REPORT.JSON",
        "extra.txt",
        "dir/",
        "\x1b[2Jreport.json",
    ],
)
def test_unexpected_names(name: str) -> None:
    with pytest.raises(CapsuleError, match="unexpected") as caught:
        archive.unpack(build(seal({**parts(), name: b"x"})))
    assert "\x1b" not in caught.value.message


def test_nothing_is_ever_extracted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    archive.unpack(build(seal(parts())))
    assert list(tmp_path.iterdir()) == []


def test_symlink() -> None:
    def link(info: zipfile.ZipInfo) -> None:
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16

    with pytest.raises(CapsuleError, match="not a regular file"):
        archive.unpack(build(seal(parts()), link))


def test_duplicate_member() -> None:
    buffer = io.BytesIO(build(seal(parts())))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(buffer, "a") as handle:
            handle.writestr("report.json", b"{}")
    with pytest.raises(CapsuleError, match="twice"):
        archive.unpack(buffer.getvalue())


def test_missing_member() -> None:
    files = parts()
    del files["stderr.txt"]
    with pytest.raises(CapsuleError, match="incomplete"):
        archive.unpack(build(seal(files)))


def test_decompression_bomb() -> None:
    files = seal({**parts(), "stdout.txt": b"\0" * (archive.MAX_MEMBER_BYTES * 8)})
    data = build(files)
    assert len(data) < 1_000_000
    with pytest.raises(CapsuleError, match="too large"):
        archive.unpack(data)


def test_bomb_with_a_false_size() -> None:
    """The declared size is forged, so only counting real bytes can stop it."""
    size = archive.MAX_MEMBER_BYTES * 4
    data = build(seal({**parts(), "stdout.txt": b"\0" * size}))
    forged = data.replace(struct.pack("<I", size), struct.pack("<I", 10))
    assert forged != data
    with pytest.raises(CapsuleError):
        archive.unpack(forged)


def test_encrypted_flag() -> None:
    data = bytearray(build(seal(parts())))
    position = data.find(b"PK\x01\x02")
    data[position + 8] |= 1
    with pytest.raises(CapsuleError, match="encrypted"):
        archive.unpack(bytes(data))


def test_changed_content_is_detected() -> None:
    with pytest.raises(CapsuleError, match="damaged"):
        archive.unpack(build({**parts(), "stdout.txt": b"changed"}))


def test_oversized_file(tmp_path: Path) -> None:
    path = tmp_path / "big.fcap"
    with path.open("wb") as handle:
        handle.write(b"PK\x03\x04")
        handle.truncate(archive.MAX_ARCHIVE_BYTES + 10)
    with pytest.raises(CapsuleError, match="limit"):
        archive.read_capsule(path)


def test_directory(tmp_path: Path) -> None:
    with pytest.raises(CapsuleError):
        archive.read_capsule(tmp_path)


@pytest.mark.parametrize("data", [b"", b"PK", b"PK\x03\x04", b"hello", b"\0" * 5000, b"PK\x05\x06"])
def test_not_an_archive(data: bytes) -> None:
    with pytest.raises(CapsuleError):
        archive.unpack(data)


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("report.json", b"["),
        ("report.json", b"[]"),
        ("report.json", b"null"),
        ("report.json", b"\xff\xfe"),
        ("report.json", b"[" * 200_000),
        ("report.json", b'{"schema_version":1,"a":' * 5_000),
        ("report.json", b'{"schema_version": 1}'),
        ("report.json", b'{"schema_version": 99}'),
        ("report.json", b'{"schema_version": ' + b"9" * 10_000 + b"}"),
        ("report.json", b'{"schema_version": NaN}'),
        ("stdout.txt", b"\xff\xfe\xfd"),
    ],
)
def test_malformed_content(name: str, content: bytes) -> None:
    with pytest.raises(CapsuleError):
        archive.unpack(build(seal({**parts(), name: content})))


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"format": "other"}, "not a Faultcap"),
        ({"format_version": 2}, "not supported"),
        ({"format_version": "\x1b[2J"}, "not supported"),
        ({"format_version": None}, "not supported"),
        ({"files": []}, "damaged"),
    ],
)
def test_manifest(changes: dict[str, object], message: str) -> None:
    files = parts()
    manifest = json.loads(files[archive.MANIFEST]) | changes
    with pytest.raises(CapsuleError, match=message) as caught:
        archive.unpack(build({**files, archive.MANIFEST: json.dumps(manifest).encode()}))
    assert "\x1b[" not in caught.value.message


@pytest.mark.parametrize(
    "change",
    [
        lambda report: report["command"].update(argv=[]),
        lambda report: report["command"].update(argv="python app.py"),
        lambda report: report["command"].update(duration_ms=-1),
        lambda report: report["command"].update(duration_ms=10**400),
        lambda report: report["command"].update(exit_code=10**400),
        lambda report: report.update(id="../../x"),
        lambda report: report.update(note="x" * 100_000),
        lambda report: report.update(
            dependencies=[{"ecosystem": "e", "name": "n", "version": None, "direct": True}] * 6000
        ),
    ],
)
def test_schema_limits(change: Callable[[dict[str, object]], None]) -> None:
    files = parts()
    report = json.loads(files["report.json"])
    change(report)
    with pytest.raises(CapsuleError, match="invalid at"):
        archive.unpack(build(seal({**files, "report.json": json.dumps(report).encode()})))


def test_random_damage_never_escapes_as_another_exception() -> None:
    original = build(seal(parts()))
    source = random.Random(1)  # noqa: S311
    for _ in range(3000):
        data = bytearray(original)
        for _ in range(source.randint(1, 8)):
            data[source.randrange(len(data))] = source.randrange(256)
        if source.random() < 0.2:
            del data[source.randrange(len(data)) :]
        with contextlib.suppress(CapsuleError):
            archive.unpack(bytes(data))
