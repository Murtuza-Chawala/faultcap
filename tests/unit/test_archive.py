from __future__ import annotations

import os
from pathlib import Path

import pytest

from faultcap.capsule import archive
from faultcap.errors import CapsuleError, FaultcapError
from faultcap.schema import Capsule
from tests.factories import make_capsule


def test_round_trip(tmp_path: Path) -> None:
    capsule = make_capsule(stdout="héllo\nworld\n", stderr="boom\n")
    path = tmp_path / "a.fcap"
    archive.write_private(path, archive.pack(capsule, "# Report\n"))
    assert archive.read_capsule(path) == capsule


def test_packing_is_deterministic() -> None:
    capsule = make_capsule()
    assert archive.pack(capsule, "x") == archive.pack(capsule, "x")


def test_existing_files_are_kept(tmp_path: Path) -> None:
    path = tmp_path / "a.fcap"
    path.write_bytes(b"mine")
    with pytest.raises(FaultcapError, match="already exists"):
        archive.write_private(path, b"new")
    assert path.read_bytes() == b"mine"
    archive.write_private(path, b"new", overwrite=True)
    assert path.read_bytes() == b"new"


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_only_the_owner_can_read(tmp_path: Path) -> None:
    path = tmp_path / "a.fcap"
    path.write_bytes(b"")
    path.chmod(0o644)
    archive.write_private(path, b"new", overwrite=True)
    assert path.stat().st_mode & 0o777 == 0o600


def test_oversized_output_is_refused_when_writing() -> None:
    capsule = make_capsule(stdout="x" * (archive.MAX_MEMBER_BYTES + 1))
    with pytest.raises(CapsuleError, match="too large"):
        archive.pack(capsule, "")


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(CapsuleError, match="No such file"):
        archive.read_capsule(tmp_path / "none.fcap")


def test_control_characters_are_removed_on_read() -> None:
    capsule = make_capsule(stdout="\x1b]0;owned\x07a\x1b[2Jb\u202ec", note="x\x1b[8my")
    read = archive.unpack(archive.pack(capsule, ""))
    assert read.stdout == "abc"
    assert read.report.note == "xy"


def test_unknown_fields_are_ignored() -> None:
    data = make_capsule().model_dump()
    data["report"]["added_later"] = 1
    Capsule.model_validate(data)
