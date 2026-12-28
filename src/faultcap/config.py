"""Configuration loaded from ``faultcap.toml`` in the project root."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar, Literal

from faultcap.errors import ConfigError

CONFIG_NAME = "faultcap.toml"

# These are plain dataclasses because importing Pydantic takes longer than many of
# the commands that Faultcap wraps. It is only loaded to validate an existing file.
_FORBID_UNKNOWN: Any = {"extra": "forbid"}


@dataclass(frozen=True)
class CollectConfig:
    __pydantic_config__: ClassVar[Any] = _FORBID_UNKNOWN

    git: bool = False
    dependencies: Literal["project", "all", "none"] = "project"
    max_output_kb: int = 256

    def __post_init__(self) -> None:
        if not 1 <= self.max_output_kb <= 2048:
            raise ValueError("max_output_kb must be between 1 and 2048")


@dataclass(frozen=True)
class EnvironmentConfig:
    __pydantic_config__: ClassVar[Any] = _FORBID_UNKNOWN

    include: list[str] = field(default_factory=list)
    include_values: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class CustomRule:
    __pydantic_config__: ClassVar[Any] = _FORBID_UNKNOWN

    name: str
    pattern: str

    def __post_init__(self) -> None:
        from faultcap.privacy.rules import BUILTIN_NAMES

        if not re.fullmatch(r"[a-z0-9][a-z0-9\-]{0,40}", self.name):
            raise ValueError("a rule name may contain only lower-case letters, digits and hyphens")
        if self.name in BUILTIN_NAMES:
            raise ValueError(f"'{self.name}' is the name of a built-in rule")
        try:
            compiled = re.compile(self.pattern)
        except re.error as error:
            raise ValueError(f"pattern is not a valid regular expression: {error}") from error
        if compiled.search(""):
            raise ValueError("pattern matches the empty string, so it would match everywhere")


@dataclass(frozen=True)
class PrivacyConfig:
    __pydantic_config__: ClassVar[Any] = _FORBID_UNKNOWN

    preview: bool = False
    scan_dotenv: bool = True
    disabled_rules: list[str] = field(default_factory=list)
    exclude_packages: list[str] = field(default_factory=list)
    exclude_files: list[str] = field(default_factory=list)
    rules: list[CustomRule] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.disabled_rules:
            return
        from faultcap.privacy.rules import BUILTIN_NAMES

        if unknown := sorted(set(self.disabled_rules) - BUILTIN_NAMES):
            raise ValueError(f"disabled_rules has an unknown rule: {', '.join(unknown)}")


@dataclass(frozen=True)
class Config:
    __pydantic_config__: ClassVar[Any] = _FORBID_UNKNOWN

    collect: CollectConfig = field(default_factory=CollectConfig)
    environment: EnvironmentConfig = field(default_factory=EnvironmentConfig)
    privacy: PrivacyConfig = field(default_factory=PrivacyConfig)


def load_config(project: Path) -> Config:
    """Load the project's configuration, or the defaults when there is none."""
    path = project / CONFIG_NAME
    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    except FileNotFoundError:
        return Config()
    except (OSError, UnicodeDecodeError) as error:
        raise ConfigError(f"Cannot read {CONFIG_NAME}: {error}") from error
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"{CONFIG_NAME} is not valid TOML: {error}") from error

    from pydantic import TypeAdapter, ValidationError

    try:
        return TypeAdapter(Config).validate_python(data)
    except ValidationError as error:
        problems = "\n".join(
            f"  {'.'.join(str(part) for part in item['loc'])}: "
            f"{item['msg'].removeprefix('Value error, ')}"
            for item in error.errors()
        )
        raise ConfigError(
            f"{CONFIG_NAME} has invalid settings:\n{problems}",
            hint="See docs/configuration.md for every setting.",
        ) from error


TEMPLATE = """\
# Faultcap configuration. Every value below is the default.

[collect]
# Record the commit, branch and number of changed files (never their names or contents).
git = false
# "project": what the project declares and what that pulls in. Also "all" or "none".
dependencies = "project"
# Kept per output stream. Longer output keeps its beginning and end.
max_output_kb = 256

[environment]
# Extra variable names whose presence matters. Values are not recorded.
include = []
# Variables whose value is recorded as well, for example ["NODE_ENV"].
include_values = []

[privacy]
# Always show the full report and ask before writing it.
preview = false
# Read .env files to learn which values to remove. They are never stored.
scan_dotenv = true
# Built-in rules to turn off. List them with: faultcap config --rules
disabled_rules = []
# Package name patterns to leave out, for example ["acme-*"].
exclude_packages = []
# File name patterns that may never be attached with --log.
exclude_files = []

# Add rules for secrets that only your team would recognise.
# [[privacy.rules]]
# name = "employee-id"
# pattern = 'EMP-\\d{6}'
"""
