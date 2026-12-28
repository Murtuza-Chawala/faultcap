"""Write and read ``.fcap`` archives.

A capsule is a ZIP file with a fixed set of members. Received capsules are
untrusted: they are parsed in memory, never extracted to disk, and rejected as a
whole when anything about them is unexpected.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import stat
import zipfile
import zlib
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from faultcap import __version__
from faultcap.errors import CapsuleError, FaultcapError
from faultcap.schema import SCHEMA_VERSION, Capsule, Report
from faultcap.textsafe import clean_text

SUFFIX = ".fcap"
FORMAT = "faultcap-capsule"
FORMAT_VERSION = 1

MAX_ARCHIVE_BYTES = 16 * 1024 * 1024
MAX_MEMBER_BYTES = 8 * 1024 * 1024
MANIFEST = "manifest.json"
REPORT = "report.json"
STDOUT = "stdout.txt"
STDERR = "stderr.txt"
README = "README.md"
CONTENT = (REPORT, STDOUT, STDERR, README)
MEMBERS = frozenset((MANIFEST, *CONTENT))

_EPOCH = (1980, 1, 1, 0, 0, 0)


def _digest(data: bytes) -> dict[str, Any]:
    return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def pack(capsule: Capsule, readme: str) -> bytes:
    """Serialise a capsule, then prove that the reader accepts the result."""
    content = {
        REPORT: capsule.report.model_dump_json(indent=2).encode(),
        STDOUT: capsule.stdout.encode(),
        STDERR: capsule.stderr.encode(),
        README: readme.encode(),
    }
    manifest = {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        "created_by": f"faultcap {__version__}",
        "files": {name: _digest(data) for name, data in content.items()},
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        members = {MANIFEST: json.dumps(manifest, indent=2).encode(), **content}
        for name, data in members.items():
            info = zipfile.ZipInfo(name, _EPOCH)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o600 << 16
            archive.writestr(info, data)
    packed = buffer.getvalue()
    unpack(packed)
    return packed


def _check_members(archive: zipfile.ZipFile) -> None:
    names = [info.filename for info in archive.infolist()]
    if len(names) != len(set(names)):
        raise CapsuleError("The capsule contains the same file twice.")
    if unexpected := set(names) - MEMBERS:
        shown = ", ".join(sorted(repr(clean_text(name)[:80]) for name in unexpected)[:3])
        raise CapsuleError(f"The capsule contains unexpected files: {shown}")
    if missing := MEMBERS - set(names):
        raise CapsuleError(f"The capsule is incomplete. Missing: {', '.join(sorted(missing))}")
    for info in archive.infolist():
        if info.flag_bits & 0x1:
            raise CapsuleError(f"{info.filename} is encrypted.")
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise CapsuleError(f"{info.filename} uses an unsupported compression method.")
        mode = info.external_attr >> 16
        if stat.S_IFMT(mode) not in (0, stat.S_IFREG):
            raise CapsuleError(f"{info.filename} is not a regular file.")
        if info.file_size > MAX_MEMBER_BYTES:
            raise CapsuleError(f"{info.filename} is too large.")


def _read_member(archive: zipfile.ZipFile, name: str) -> bytes:
    """Read at most the limit. The size in the header is only a claim."""
    with archive.open(name) as member:
        data = member.read(MAX_MEMBER_BYTES + 1)
    if len(data) > MAX_MEMBER_BYTES:
        raise CapsuleError(f"{name} is too large.")
    return data


def _clean(value: Any) -> Any:
    """Remove control characters from every string, so display is always safe."""
    if isinstance(value, str):
        return clean_text(value)
    if isinstance(value, list):
        return [_clean(item) for item in value]
    if isinstance(value, dict):
        return {clean_text(key): _clean(item) for key, item in value.items()}
    return value


def _check_manifest(data: bytes, content: dict[str, bytes]) -> None:
    manifest = json.loads(data)
    if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
        raise CapsuleError("This is not a Faultcap capsule.")
    version = manifest.get("format_version")
    if version != FORMAT_VERSION:
        newer = isinstance(version, int) and version > FORMAT_VERSION
        raise CapsuleError(
            f"Capsule format version {str(version)[:20]!r} is not supported.",
            hint="Upgrade Faultcap to open it." if newer else None,
        )
    if manifest.get("files") != {name: _digest(item) for name, item in content.items()}:
        raise CapsuleError("The capsule is damaged: its contents do not match the checksums.")


def _parse_report(data: bytes) -> Report:
    raw = json.loads(data)
    version = raw.get("schema_version") if isinstance(raw, dict) else None
    if version != SCHEMA_VERSION:
        raise CapsuleError(f"Report schema version {str(version)[:20]!r} is not supported.")
    try:
        return Report.model_validate_json(json.dumps(_clean(raw)))
    except ValidationError as error:
        first = error.errors()[0]
        place = ".".join(str(part) for part in first["loc"])
        raise CapsuleError(
            f"The report is invalid at {clean_text(place)[:100]}: {first['msg']}"
        ) from error


def unpack(data: bytes) -> Capsule:
    """Validate and parse a capsule held in memory."""
    if not data.startswith(b"PK\x03\x04"):
        raise CapsuleError("This is not a Faultcap capsule.")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            _check_members(archive)
            manifest = _read_member(archive, MANIFEST)
            content = {name: _read_member(archive, name) for name in CONTENT}
        _check_manifest(manifest, content)
        return Capsule(
            report=_parse_report(content[REPORT]),
            stdout=clean_text(content[STDOUT].decode("utf-8")),
            stderr=clean_text(content[STDERR].decode("utf-8")),
        )
    except CapsuleError:
        raise
    except (
        zipfile.BadZipFile,
        zlib.error,
        ValueError,  # includes JSON and UTF-8 errors
        EOFError,
        OSError,
        NotImplementedError,
        RuntimeError,  # includes RecursionError
        OverflowError,
    ) as error:
        raise CapsuleError("The capsule is damaged or malformed.") from error


def read_capsule(path: Path) -> Capsule:
    try:
        with path.open("rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise CapsuleError(f"{path} is not a regular file.")
            data = handle.read(MAX_ARCHIVE_BYTES + 1)
    except FileNotFoundError as error:
        raise CapsuleError(f"No such file: {path}") from error
    except OSError as error:
        raise CapsuleError(f"Cannot read {path}: {error.strerror or error}") from error
    if len(data) > MAX_ARCHIVE_BYTES:
        raise CapsuleError(
            f"{path.name} is larger than the {MAX_ARCHIVE_BYTES // 1024**2} MB limit."
        )
    return unpack(data)


def write_private(path: Path, data: bytes, *, overwrite: bool = False) -> None:
    """Write a file that only its owner can read, without following a planted link."""
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= os.O_TRUNC if overwrite else os.O_EXCL
    try:
        descriptor = os.open(path, flags, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            if hasattr(os, "fchmod"):  # an existing file keeps its old mode otherwise
                with contextlib.suppress(OSError):
                    os.fchmod(handle.fileno(), 0o600)
            handle.write(data)
    except FileExistsError as error:
        raise FaultcapError(f"{path} already exists.", hint="Use --force to replace it.") from error
    except OSError as error:
        raise FaultcapError(f"Cannot write {path}: {error.strerror or error}") from error
