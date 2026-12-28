"""Exceptions that reach the user as a message instead of a traceback."""

from __future__ import annotations


class FaultcapError(Exception):
    """An expected failure, with an optional hint about what to do next."""

    exit_code = 2

    def __init__(self, message: str, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


class ConfigError(FaultcapError):
    """The configuration file is invalid."""


class CapsuleError(FaultcapError):
    """A capsule is malformed, unsafe or unsupported."""

    exit_code = 3


class CommandNotFoundError(FaultcapError):
    """The command to run does not exist."""

    exit_code = 127


class CommandNotRunnableError(FaultcapError):
    """The command exists but cannot be started."""

    exit_code = 126


class LeakError(FaultcapError):
    """The final scan found a secret that redaction missed."""

    exit_code = 7
