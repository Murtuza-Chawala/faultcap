"""Facts about the operating system."""

from __future__ import annotations

import os
import platform
import sys
from pathlib import Path

from faultcap.collectors.tools import query
from faultcap.schema import OsInfo

_ARCHITECTURES = {
    "amd64": "x86_64",
    "x64": "x86_64",
    "aarch64": "arm64",
    "i386": "x86",
    "i686": "x86",
}


def normalise_architecture(machine: str) -> str:
    machine = machine.lower()
    return _ARCHITECTURES.get(machine, machine or "unknown")


def _windows() -> tuple[str, str]:
    build = 0
    if sys.platform == "win32":
        build = sys.getwindowsversion().build
    release = platform.release()
    # Windows 11 still reports itself as version 10.0.
    if release == "10" and build >= 22000:
        release = "11"
    return f"Windows {release}", platform.version()


def _linux() -> tuple[str, str]:
    try:
        info = platform.freedesktop_os_release()
    except OSError:
        info = {}
    return info.get("PRETTY_NAME", "Linux"), platform.release()


def _macos() -> tuple[str, str, str]:
    version = platform.mac_ver()[0]
    machine = platform.machine()
    # A process running under Rosetta reports x86_64 on Apple Silicon.
    if machine == "x86_64" and query(["/usr/sbin/sysctl", "-n", "sysctl.proc_translated"]) == "1":
        machine = "arm64"
    return f"macOS {version}", version, machine


def in_container() -> bool:
    if platform.system() != "Linux":
        return False
    return (
        Path("/.dockerenv").exists()
        or Path("/run/.containerenv").exists()
        or "KUBERNETES_SERVICE_HOST" in os.environ
    )


def collect_os() -> OsInfo:
    system = platform.system()
    machine = platform.machine()
    libc = None
    if system == "Windows":
        name, version = _windows()
    elif system == "Darwin":
        name, version, machine = _macos()
    elif system == "Linux":
        name, version = _linux()
        libc = " ".join(part for part in platform.libc_ver() if part) or None
    else:
        name, version = system or "Unknown", platform.release()
    return OsInfo(
        family={"Darwin": "macos"}.get(system, system.lower() or "unknown"),
        name=name,
        version=version,
        architecture=normalise_architecture(machine),
        libc=libc,
        container=in_container(),
    )
