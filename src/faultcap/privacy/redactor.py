"""Apply every redaction rule to captured text."""

from __future__ import annotations

import base64
import getpass
import html
import json
import re
import socket
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from urllib.parse import quote, quote_plus

from faultcap.privacy import rules
from faultcap.privacy.paths import PathNormaliser
from faultcap.textsafe import clean_text

MIN_KNOWN_LENGTH = 6
_PLACEHOLDER = re.compile(r"<redacted:[\w\-]+#\d+>")
_LABEL = re.compile(r"(<redacted:[\w\-]+)#\d+>")

# Account names shared by so many machines that they identify nobody, and that
# also occur as ordinary words in output.
_COMMON_NAMES = frozenset(
    """
    admin administrator app build builder circleci codespace debian default dev developer docker
    guest jenkins local localhost node python root runner runneradmin system test ubuntu user
    vagrant vscode windows
    """.split()
)
# Assigned values that are clearly not secrets.
_HARMLESS = re.compile(
    r"^(?:none|null|nil|true|false|undefined|str|string|int|bool|bytes|any|optional\S*|required"
    r"|\*+|\.{3}|x{3,}|\{.*|\[[\d\s,.\-]*\]?|\(|\||>)$",
    re.I | re.S,
)
# token = get_token(...), in source lines that a traceback quotes
_CALL = re.compile(r"^[A-Za-z_][\w.]*[(\[]")
_HARMLESS_KEY = re.compile(
    r"(?:Error|Exception|Warning)$|(?:count|limit|usage|type|length|len|size|ttl|expiry|expires_in)$",
    re.I,
)
_TRAILING = ",;)}]\"'"


def is_sensitive_name(name: str) -> bool:
    return rules.SENSITIVE_NAME.search(name) is not None


def _variants(value: str) -> set[str]:
    """Encodings in which a tool might print a value."""
    raw = value.encode("utf-8", "replace")
    found = {
        value,
        html.escape(value),
        json.dumps(value)[1:-1],
        json.dumps(value, ensure_ascii=False)[1:-1],
        repr(value)[1:-1],
        base64.b64encode(raw).decode().rstrip("="),
        base64.urlsafe_b64encode(raw).decode().rstrip("="),
    }
    # Python, curl and JavaScript each leave different characters unescaped.
    for encoded in (
        quote(value, safe=""),
        quote(value),
        quote(value, safe="!'()*~"),
        quote(value, safe="!'()*~;,/?:@&=+$#"),
        quote_plus(value),
    ):
        found |= {encoded, re.sub(r"%[0-9A-F]{2}", lambda match: match.group(0).lower(), encoded)}
    # A multi-line secret can be printed one line at a time.
    if "\n" in value:
        found |= {line.strip() for line in value.splitlines() if len(line.strip()) >= 16}
    return {clean_text(item) for item in found}


def _usable(value: str) -> bool:
    return (
        len(value) >= MIN_KNOWN_LENGTH
        and not (value.isdigit() and len(value) < 8)
        and value.lower() not in {"enabled", "disabled", "default", "required", "optional"}
    )


class Redactor:
    """Replaces secrets with numbered placeholders.

    The same secret always gets the same number, so a reader can still see that
    two values were equal. Numbers are assigned in order and reveal nothing else.
    """

    def __init__(
        self,
        paths: PathNormaliser,
        *,
        known_values: Iterable[str] = (),
        custom_rules: Mapping[str, re.Pattern[str]] | None = None,
        disabled: Iterable[str] = (),
        username: str | None = None,
        hostname: str | None = None,
    ) -> None:
        self.paths = paths
        self.disabled = frozenset(disabled)
        self.custom_rules = dict(custom_rules or {})
        self.counts: Counter[str] = Counter()
        self._numbers: dict[str, dict[str, int]] = {}

        values = {value for value in known_values if _usable(value)}
        if rules.KNOWN_VALUE in self.disabled:
            values = set()
        self.guarded_values = len(values)
        self._known: dict[str, str] = {
            variant: value for value in values for variant in _variants(value) if variant
        }
        # Longest first, so a secret that contains another is replaced whole.
        ordered = sorted(self._known, key=len, reverse=True)
        self._known_pattern = (
            re.compile("|".join(re.escape(item) for item in ordered)) if ordered else None
        )
        self._identity = self._identity_patterns(username, hostname)

    @staticmethod
    def _identity_patterns(
        username: str | None, hostname: str | None
    ) -> list[tuple[str, re.Pattern[str]]]:
        found = []
        for placeholder, name in (("<user>", username), ("<host>", hostname)):
            if name and len(name) >= 4 and name.lower() not in _COMMON_NAMES:
                pattern = rf"(?<![\w\-]){re.escape(name)}(?![\w\-])"
                found.append((placeholder, re.compile(pattern, re.I)))
        return found

    # -- replacement -------------------------------------------------------

    def _placeholder(self, rule: str, secret: str) -> str:
        numbers = self._numbers.setdefault(rule, {})
        number = numbers.setdefault(secret, len(numbers) + 1)
        self.counts[rule] += 1
        return f"<redacted:{rule}#{number}>"

    def _apply(self, text: str, name: str, pattern: re.Pattern[str]) -> str:
        has_group = "secret" in pattern.groupindex

        def replace(match: re.Match[str]) -> str:
            whole = match.group(0)
            secret = match.group("secret") if has_group else whole
            if not secret or self._already_redacted(secret):
                return whole
            if not has_group:
                return self._placeholder(name, secret)
            start = match.start("secret") - match.start(0)
            end = match.end("secret") - match.start(0)
            return whole[:start] + self._placeholder(name, secret) + whole[end:]

        return pattern.sub(replace, text)

    @staticmethod
    def _already_redacted(value: str) -> bool:
        """Whether nothing but placeholders and punctuation is left."""
        rest, count = _PLACEHOLDER.subn("", value)
        return count > 0 and re.search(r"\w", rest) is None

    def _assignment(self, match: re.Match[str]) -> str:
        whole, key, value = match.group(0), match.group("key"), match.group("value")
        separator = match.group("sep")
        if _HARMLESS_KEY.search(key) or (key.startswith("-") and ":" in separator):
            return whole
        bare, suffix = self._unwrap(value)
        if not bare or _HARMLESS.match(bare) or self._already_redacted(bare):
            return whole
        if re.search(r"[ \t]=[ \t]", separator) and _CALL.match(value):
            return whole
        # Token counts are numbers, not secrets.
        if bare.isdigit() and re.search(r"tokens?$", key, re.I) and len(bare) < 8:
            return whole
        prefix = whole[: match.start("value") - match.start(0)]
        opening = value[: value.index(bare)]
        return prefix + opening + self._placeholder(rules.ASSIGNMENT, bare) + suffix

    @staticmethod
    def _unwrap(value: str) -> tuple[str, str]:
        """Split quotes and trailing punctuation from an assigned value."""
        if match := re.fullmatch(r"(\"{3}|\\*[\"'])(.*)(\1)", value, re.S):
            return match.group(2), match.group(3)
        if value.startswith("["):
            return value, ""
        bare = value.rstrip(_TRAILING)
        return bare.lstrip("\\\"'"), value[len(bare) :]

    def _flag(self, match: re.Match[str]) -> str:
        value = match.group("value")
        if self._already_redacted(value) or _HARMLESS.match(value):
            return match.group(0)
        prefix = match.group(0)[: match.start("value") - match.start(0)]
        return prefix + self._placeholder(rules.ASSIGNMENT, value)

    def _structured(self, text: str) -> str:
        for pattern in rules.STRUCTURED_PATTERNS:

            def replace(match: re.Match[str]) -> str:
                whole, secret = match.group(0), match.group("secret")
                if self._already_redacted(secret) or not secret.strip():
                    return whole
                start = match.start("secret") - match.start(0)
                end = match.end("secret") - match.start(0)
                # Keep the shape of a block: its indentation and final line break.
                lead = secret[: len(secret) - len(secret.lstrip())]
                tail = "\n" if secret.endswith("\n") else ""
                shown = lead + self._placeholder(rules.ASSIGNMENT, secret.strip()) + tail
                return whole[:start] + shown + whole[end:]

            text = pattern.sub(replace, text)
        return text

    def _truncated_keys(self, text: str) -> str:
        """Remove key material whose header was cut off, by walking up from the footer."""
        for match in reversed(list(rules.KEY_FOOTER.finditer(text))):
            lines = text[: match.start()].split("\n")
            keep = len(lines)
            # Only the last line of a key is short. Any other short line is ordinary text.
            while keep and re.fullmatch(r"\s*[A-Za-z0-9+/=]*\s*", lines[keep - 1]):
                if keep < len(lines) - 1 and len(lines[keep - 1].strip()) < 32:
                    break
                keep -= 1
            body = "\n".join(lines[keep:])
            head = "\n".join(lines[:keep]) + ("\n" if keep else "")
            text = head + self._placeholder(rules.PRIVATE_KEY, body) + text[match.end() :]
        return text

    def redact(self, text: str) -> str:
        """Return ``text`` cleaned of control characters, secrets and personal paths."""
        text = clean_text(text)
        if self._known_pattern is not None:
            text = self._known_pattern.sub(
                lambda match: self._placeholder(rules.KNOWN_VALUE, self._known[match.group(0)]),
                text,
            )
        for name, pattern in self.custom_rules.items():
            text = self._apply(text, name, pattern)
        for rule in (*rules.TOKEN_RULES, *rules.CONTEXT_RULES):
            if rule.name not in self.disabled:
                text = self._apply(text, rule.name, rule.pattern)
        if rules.PRIVATE_KEY not in self.disabled:
            text = self._truncated_keys(text)
        if rules.ASSIGNMENT not in self.disabled:
            text = self._structured(text)
            text = rules.ASSIGNMENT_PATTERN.sub(self._assignment, text)
            text = rules.FLAG_PATTERN.sub(self._flag, text)
        if rules.EMAIL.name not in self.disabled:
            text = self._apply(text, rules.EMAIL.name, rules.EMAIL.pattern)
        return self._personal(text)

    def _personal(self, text: str) -> str:
        text = self.paths.normalise(text)
        for placeholder, pattern in self._identity:
            text = pattern.sub(placeholder, text)
        return text

    def redact_argv(self, argv: Iterable[str]) -> list[str]:
        """Redact an argument list, where a flag and its value are separate items."""
        result: list[str] = []
        previous = ""
        active = rules.ASSIGNMENT not in self.disabled
        for argument in argv:
            replaced: str | None = None
            if active and argument and not argument.startswith("-"):
                user_flag = previous in {"-u", "--user", "--proxy-user"} and ":" in argument
                if user_flag or rules.FLAG_NAME.match(previous):
                    replaced = self._placeholder(rules.ASSIGNMENT, argument)
            if replaced is None and active:
                match = rules.ARG_ASSIGNMENT.match(argument)
                if match and not _HARMLESS_KEY.search(match.group("key").rstrip("=")):
                    key = self.redact(match.group("key"))
                    replaced = key + self._placeholder(rules.ASSIGNMENT, match.group("value"))
            result.append(replaced if replaced is not None else self.redact(argument))
            previous = argument
        return result

    # -- final check -------------------------------------------------------

    def find_leaks(self, text: str, *, known: bool = True) -> list[str]:
        """Return the names of rules that still match text meant for sharing.

        ``known`` also searches for local values and custom patterns. Those could
        equal an ordinary word, so they only make sense for free text.
        """
        leaks = set()
        if known and self._known_pattern is not None and self._known_pattern.search(text):
            leaks.add(rules.KNOWN_VALUE)
        for rule in (*rules.TOKEN_RULES, *rules.CONTEXT_RULES):
            if rule.strong and rule.name not in self.disabled and rule.pattern.search(text):
                leaks.add(rule.name)
        for name, pattern in self.custom_rules.items() if known else ():
            if any(match.group(0) for match in pattern.finditer(_PLACEHOLDER.sub("", text))):
                leaks.add(name)
        return sorted(leaks)


def without_numbers(text: str) -> str:
    """Drop placeholder numbers, which depend on the order of discovery."""
    return _LABEL.sub(r"\1>", text)


def has_placeholder(text: str) -> bool:
    return _PLACEHOLDER.search(text) is not None


def _quietly(function: Callable[[], str]) -> str | None:
    try:
        return function() or None
    except (OSError, KeyError, ImportError):
        return None


def current_username() -> str | None:
    return _quietly(getpass.getuser)


def current_hostname() -> str | None:
    name = _quietly(socket.gethostname)
    return name.split(".")[0] if name else None
