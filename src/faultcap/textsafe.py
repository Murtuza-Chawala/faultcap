"""Remove terminal control sequences and invisible characters from untrusted text.

Command output and received capsules may contain escape sequences that recolour,
move or rewrite the terminal, and invisible characters that split a secret so a
pattern no longer matches it. Both are removed before redaction and before display.
"""

from __future__ import annotations

import re

_ANSI = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"  # CSI: colours, cursor movement
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"  # OSC: titles, hyperlinks, clipboard
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\)?"  # DCS, SOS, PM, APC strings
    r"|\x1b[ -/]*[0-~]"  # remaining two-character escapes
)
# C0 except tab and newline, DEL, C1, zero-width, bidirectional controls, BOM.
_INVISIBLE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u00ad\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]"
)


def clean_text(text: str) -> str:
    """Return ``text`` with only printable characters, tabs and newlines."""
    text = _ANSI.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _INVISIBLE.sub("", text)
    # Lone surrogates cannot be encoded as UTF-8.
    return text.encode("utf-8", "replace").decode("utf-8")


def clean_line(text: str) -> str:
    """Like :func:`clean_text`, but also guarantees a single line."""
    return " ".join(clean_text(text).split("\n"))
