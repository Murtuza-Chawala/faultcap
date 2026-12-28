"""Reduce a failure to the parts that stay the same when it happens again.

Input is always redacted text. Both sides of a comparison go through the same
rules, so machine-specific paths and secrets cannot cause a mismatch.
"""

from __future__ import annotations

import hashlib
import json
import re
from enum import StrEnum

from faultcap.adapters import ADAPTERS
from faultcap.adapters.base import ParsedFailure, last_lines
from faultcap.privacy.redactor import without_numbers
from faultcap.schema import Fingerprint

_VOLATILE: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b", re.I), "<uuid>"),
    # In file names, such as npm's 2026-01-02T03_04_05_678Z-debug-0.log
    (re.compile(r"\b\d{4}-\d\d-\d\dT\d\d_\d\d_\d\d(?:_\d+Z)?"), "<time>"),
    (re.compile(r"\b0x[0-9a-f]+\b", re.I), "<address>"),
    (
        re.compile(
            r"\b\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d(?:[.,]\d+)?)?(?:Z|[+-]\d\d:?\d\d)?)?"
        ),
        "<time>",
    ),
    (re.compile(r"\b\d\d:\d\d:\d\d(?:[.,]\d+)?\b"), "<time>"),
    (re.compile(r"\b\d+(?:\.\d+)?\s?(?:ms|s|secs?|seconds?|minutes?)\b"), "<duration>"),
    (re.compile(r"\b(pid|process|thread)([ =:#]+)\d+\b", re.I), r"\1\2<id>"),
    (re.compile(r"<tmp>[^\s\"']*"), "<tmp>"),
)


def _stable(text: str) -> str:
    text = without_numbers(text).replace("\\", "/")
    for pattern, replacement in _VOLATILE:
        text = pattern.sub(replacement, text)
    return re.sub(r"[ \t]+", " ", text).strip()[:4000]


def _generic(stdout: str, stderr: str) -> ParsedFailure:
    """The end of both streams. Many tools print the error itself to standard output."""
    return ParsedFailure(
        "generic",
        None,
        "\n".join(part for part in (last_lines(stdout), last_lines(stderr)) if part),
        [],
    )


def fingerprint(stdout: str, stderr: str, exit_code: int | None) -> Fingerprint:
    """Fingerprint already redacted output."""
    parsed = next(
        (found for item in ADAPTERS if (found := item.parse_failure(stdout, stderr))), None
    ) or _generic(stdout, stderr)
    message = _stable(parsed.message)
    location = [_stable(item) for item in parsed.location][:200]
    error_type = parsed.error_type[:512] if parsed.error_type else None
    identity = json.dumps([parsed.kind, error_type, message, location, exit_code])
    return Fingerprint(
        kind=parsed.kind,
        error_type=error_type,
        message=message,
        location=location,
        exit_code=exit_code,
        digest=hashlib.sha256(identity.encode()).hexdigest()[:16],
    )


class Outcome(StrEnum):
    REPRODUCED = "reproduced"
    SIMILAR = "similar"
    DIFFERENT = "different"
    NOT_REPRODUCED = "not-reproduced"


def compare(expected: Fingerprint, actual: Fingerprint) -> tuple[Outcome, str]:
    """Decide whether two failures are the same, and say why.

    The fields are compared rather than the digests: a digest inside a received
    capsule is only a claim.
    """
    if actual.exit_code == 0:
        return Outcome.NOT_REPRODUCED, "The command succeeded here."
    same_code = expected.exit_code in (None, actual.exit_code)
    same_failure = (expected.kind, expected.error_type, expected.message, expected.location) == (
        actual.kind,
        actual.error_type,
        actual.message,
        actual.location,
    )
    if same_failure and same_code:
        if not expected.message and not expected.error_type:
            return (
                Outcome.SIMILAR,
                "The exit code matches, but neither run printed anything to compare.",
            )
        return Outcome.REPRODUCED, "The error, its location and the exit code all match."
    if same_failure:
        return (
            Outcome.SIMILAR,
            f"The error matches, but the exit code was {actual.exit_code} "
            f"instead of {expected.exit_code}.",
        )
    if expected.error_type and expected.error_type == actual.error_type:
        differs = [
            label
            for label, left, right in (
                ("message", expected.message, actual.message),
                ("location", expected.location, actual.location),
            )
            if left != right
        ]
        return (
            Outcome.SIMILAR,
            f"Both runs raised {actual.error_type}, but the {' and '.join(differs) or 'kind'} "
            f"{'differ' if len(differs) == 2 else 'differs'}.",
        )
    return Outcome.DIFFERENT, "The command failed here, but in a different way."
