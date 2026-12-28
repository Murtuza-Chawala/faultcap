"""Find local secret values, only so that they can be removed from a report."""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from faultcap.privacy.redactor import is_sensitive_name

_MAX_DOTENV_BYTES = 1_000_000
_DOTENV_LINE = re.compile(r"^\s*(?:export\s+)?(?P<name>[A-Za-z_][\w.\-]*)\s*=\s*(?P<value>.*?)\s*$")

SENSITIVE_FILES: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.env",
    ".envrc",
    ".git-credentials",
    ".htpasswd",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pgpass",
    ".pypirc",
    ".yarnrc.yml",
    "*.jks",
    "*.kdbx",
    "*.key",
    "*.keystore",
    "*.p12",
    "*.pem",
    "*.pfx",
    "*.ppk",
    "*.tfstate",
    "*.tfvars",
    "credentials",
    "credentials.*",
    "id_dsa*",
    "id_ecdsa*",
    "id_ed25519*",
    "id_rsa*",
    "kubeconfig",
    "secrets.*",
)


def is_sensitive_file(path: Path, extra: Iterable[str] = ()) -> bool:
    name = path.name.lower()
    return any(fnmatch.fnmatch(name, pattern.lower()) for pattern in (*SENSITIVE_FILES, *extra))


def environment_secrets(environment: Mapping[str, str]) -> set[str]:
    return {value for name, value in environment.items() if value and is_sensitive_name(name)}


def dotenv_secrets(directories: Iterable[Path]) -> set[str]:
    """Read secret values from .env files next to the project."""
    found: set[str] = set()
    for directory in dict.fromkeys(directories):
        try:
            candidates = [
                item
                for item in directory.iterdir()
                if (item.name == ".env" or item.name.startswith(".env."))
                and item.is_file()
                and item.stat().st_size <= _MAX_DOTENV_BYTES
            ]
        except OSError:
            continue
        for path in candidates:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                match = _DOTENV_LINE.match(line)
                if not match or not is_sensitive_name(match.group("name")):
                    continue
                value = match.group("value")
                if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                    found.add(value[1:-1])
                    continue
                found.add(value)
                # An unquoted value may be followed by a comment.
                found.add(re.split(r"\s+#", value, maxsplit=1)[0])
    found.discard("")
    return found
