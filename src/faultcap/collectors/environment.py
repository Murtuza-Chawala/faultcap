"""Record which relevant environment variables exist, without their values."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping

from faultcap.schema import EnvVar

# Variables that change how common tools behave. All others are ignored unless
# the project lists them, because even a variable's name can be revealing.
RELEVANT = (
    "CI",
    "CONDA_DEFAULT_ENV",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "LANG",
    "LC_ALL",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "NODE_ENV",
    "NODE_EXTRA_CA_CERTS",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONHASHSEED",
    "PYTHONHOME",
    "PYTHONIOENCODING",
    "PYTHONOPTIMIZE",
    "PYTHONPATH",
    "PYTHONUTF8",
    "PYTHONWARNINGS",
    "REQUESTS_CA_BUNDLE",
    "SSL_CERT_FILE",
    "TZ",
    "VIRTUAL_ENV",
)


def collect_environment(
    environment: Mapping[str, str],
    include: Iterable[str],
    include_values: Iterable[str],
    redact: Callable[[str], str],
) -> list[EnvVar]:
    """List built-in names that are set, and every configured name either way."""
    values = set(include_values)
    configured = {*include, *values}
    found = []
    for name in sorted({*RELEVANT, *configured}):
        present = name in environment
        if present or name in configured:
            value = redact(environment[name])[:8192] if present and name in values else None
            found.append(EnvVar(name=name, present=present, value=value))
    return found
