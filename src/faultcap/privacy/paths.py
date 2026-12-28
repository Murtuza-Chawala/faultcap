"""Replace personal path prefixes with stable placeholders, and expand them again."""

from __future__ import annotations

import contextlib
import os
import re
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

PROJECT = "<project>"
HOME = "~"
TEMP = "<tmp>"
USER = "<user>"

# Any other account's home directory: /home/x, /Users/x, C:\\Users\\x, /c/Users/x.
_OTHER_HOME = re.compile(
    r"(?P<prefix>(?:(?<![\w.])|(?<=[\\/][A-Za-z]))[\\/]{1,4}(?:Users|home)[\\/]{1,4})"
    r"(?!<)[^\\/\s:\"'<>|*?]{1,128}",
    re.I,
)


@dataclass(frozen=True)
class KnownPath:
    placeholder: str
    pattern: re.Pattern[str]
    length: int


def _path_pattern(path: str) -> re.Pattern[str]:
    """Match a path in native, forward-slash, escaped, file-URL and MSYS spellings."""
    drive = ""
    if match := re.match(r"^([A-Za-z]):", path):
        letter = match.group(1)
        drive = rf"(?:{letter}:|(?<![\w.])/(?:mnt/|cygdrive/)?{letter}(?=/))"
        path = path[2:]
    parts = [part for part in re.split(r"[\\/]+", path) if part]
    # A URL-encoded space is the only encoding tools commonly print.
    body = "".join(r"[\\/]{1,4}" + re.escape(part).replace(r"\ ", r"(?:\ |%20)") for part in parts)
    start = drive or r"(?<![\w.\-])"
    # A path is only that path when the last component ends here.
    return re.compile(start + body + r"(?![\w\-])", re.I if os.name == "nt" else 0)


def _spellings(path: Path) -> set[str]:
    found = {str(path)}
    with contextlib.suppress(OSError):
        found.add(str(path.resolve()))
    # macOS reports /var and /tmp both with and without their /private prefix.
    found |= {item.removeprefix("/private") for item in found if item.startswith("/private/")}
    return found


class PathNormaliser:
    """Turn personal absolute paths into placeholders."""

    def __init__(self, project: Path | None, home: Path | None = None) -> None:
        if home is None:
            try:
                home = Path.home()
            except RuntimeError:  # no home directory, as in some containers
                home = None
        self.project = project
        self.home = home
        self.temp = Path(tempfile.gettempdir())
        entries: list[tuple[str, str]] = []
        for placeholder, path in ((PROJECT, project), (TEMP, self.temp), (HOME, home)):
            if path is not None:
                entries += [(placeholder, text) for text in _spellings(path)]
        self._known = self._compile(entries)

    @staticmethod
    def _compile(entries: Iterable[tuple[str, str]]) -> list[KnownPath]:
        known = [
            KnownPath(placeholder, _path_pattern(text), len(text))
            for placeholder, text in entries
            # "/" or "C:\\" would match everything.
            if len(re.findall(r"[^\\/:]{2,}", text)) >= 1
        ]
        return sorted(known, key=lambda item: item.length, reverse=True)

    def normalise(self, text: str) -> str:
        for item in self._known:
            text = item.pattern.sub(lambda _, value=item.placeholder: value, text)  # type: ignore[misc]
        return _OTHER_HOME.sub(lambda match: match.group("prefix") + USER, text)

    def expand(self, text: str) -> str:
        """Replace placeholders with this machine's paths, for replay."""
        for placeholder, path in ((PROJECT, self.project), (TEMP, self.temp)):
            if path is not None:
                text = text.replace(placeholder, str(path))
        if self.home is not None:
            text = re.sub(r"^~(?=$|[\\/])|(?<==)~(?=$|[\\/])", lambda _: str(self.home), text)
        return text
