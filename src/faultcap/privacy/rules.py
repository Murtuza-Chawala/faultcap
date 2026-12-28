"""Built-in secret detection rules.

Every quantifier that could backtrack is bounded, because these patterns run on
untrusted output that may contain very long lines.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Words that mark the value next to them as a secret.
KEYWORD = (
    r"(?:pass(?:word|wd|phrase|code)|pwd|secret|token|credentials?|connection[_\-]?string"
    r"|(?:api|access|private|auth|encryption|signing|account|master|service|subscription)"
    r"[_\- ]?key)"
)
# A complete name, for places where a value follows. The second line lists words that
# are too common to match anywhere, so they need a separator in front.
KEY = (
    r"[\w.\-]{0,64}?(?:" + KEYWORD + r"|(?:[_\-]pass|_auth|[_\-]creds?|dsn|jwt)(?![A-Za-z\-])"
    r"|(?-i:[A-Z0-9_]{0,60}_KEY)(?![A-Za-z]))[\w.\-]{0,64}"
)
SENSITIVE_NAME = re.compile(
    KEYWORD + r"|(?:^|_)(?:KEY|PASS|AUTH|DSN|CREDS?|PAT|JWT|COOKIE|SALT|WEBHOOK)(?:_|$)", re.I
)


@dataclass(frozen=True)
class Rule:
    """A pattern whose ``secret`` group (or whole match) is replaced."""

    name: str
    pattern: re.Pattern[str]
    description: str
    strong: bool = True
    """Strong rules have a distinctive shape, so the final leak scan repeats them."""


# Like \b, but also true after an escaped line break or tab, as in "\\r\\nCookie: ...".
_START = r"(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))"


def _rule(
    name: str, pattern: str, description: str, *, strong: bool = True, flags: int = 0
) -> Rule:
    return Rule(name, re.compile(pattern, flags), description, strong)


PRIVATE_KEY = "private-key"
ASSIGNMENT = "assignment"
KNOWN_VALUE = "known-value"

_KEY_HEADER = r"-----BEGIN (?:[A-Z0-9]{1,20} ){0,4}PRIVATE KEY(?: BLOCK)?-----"
_KEY_FOOTER = r"-----END (?:[A-Z0-9]{1,20} ){0,4}PRIVATE KEY(?: BLOCK)?-----"
KEY_FOOTER = re.compile(_KEY_FOOTER)

TOKEN_RULES: tuple[Rule, ...] = (
    _rule(PRIVATE_KEY, _KEY_HEADER + r"[\s\S]{0,16384}?" + _KEY_FOOTER, "PEM and PGP private keys"),
    # The footer can be missing when output was truncated.
    _rule(PRIVATE_KEY, _KEY_HEADER + r"[A-Za-z0-9+/=\\\s:,.\-]{0,16384}", "Truncated private keys"),
    _rule(
        "aws-access-key", _START + r"(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b", "AWS access key IDs"
    ),
    _rule(
        "github-token",
        _START + r"(?:gh[pousr]_[A-Za-z0-9_.\-]{20,512}|github_pat_[A-Za-z0-9_]{20,255})",
        "GitHub tokens",
    ),
    _rule(
        "gitlab-token",
        _START + r"gl(?:pat|ptt|dt|rt|cbt|oas)-[A-Za-z0-9_.\-]{16,255}",
        "GitLab tokens",
    ),
    _rule("slack-token", _START + r"x(?:ox[a-z]|app)-[A-Za-z0-9\-]{10,255}", "Slack tokens"),
    _rule(
        "slack-webhook",
        r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_\-]{10,255}",
        "Slack webhook URLs",
    ),
    _rule(
        "discord-webhook",
        r"https://(?:\w{1,10}\.)?discord(?:app)?\.com/api/webhooks/\d{5,30}/[\w\-]{20,120}",
        "Discord webhook URLs",
    ),
    _rule("google-key", _START + r"AIza[A-Za-z0-9_\-]{35}", "Google API keys"),
    _rule(
        "google-oauth",
        _START + r"(?:ya29\.[A-Za-z0-9_\-.]{20,2048}|GOCSPX-[A-Za-z0-9_\-]{20,64})",
        "Google OAuth tokens and client secrets",
    ),
    _rule(
        "stripe-key",
        _START + r"(?:[sr]k_(?:live|test)|whsec)_[A-Za-z0-9]{16,255}",
        "Stripe secret keys",
    ),
    _rule(
        "ai-provider-key",
        _START + r"sk-[A-Za-z0-9_\-]{20,255}",
        "OpenAI- and Anthropic-style API keys",
    ),
    _rule("huggingface-token", _START + r"hf_[A-Za-z0-9]{20,255}", "Hugging Face tokens"),
    _rule("npm-token", _START + r"npm_[A-Za-z0-9]{36,255}", "npm tokens"),
    _rule("pypi-token", _START + r"pypi-[A-Za-z0-9_\-]{32,1024}", "PyPI tokens"),
    _rule("sendgrid-key", _START + r"SG\.[\w\-]{16,64}\.[\w\-]{16,64}", "SendGrid API keys"),
    _rule("digitalocean-token", _START + r"do[opr]_v1_[a-f0-9]{64}", "DigitalOcean tokens"),
    _rule(
        "jwt",
        _START + r"eyJ[A-Za-z0-9_\-]{8,4096}\.[A-Za-z0-9_\-]{8,8192}(?:\.[A-Za-z0-9_\-]{0,2048})?",
        "JSON Web Tokens",
    ),
)

# A header can be a line of text, an item of a mapping or a tuple of bytes:
#   Cookie: a=b      "cookie": "a=b"      (b'cookie', b'a=b')
_PAIR = (
    r"\\{0,4}[\"'][ \t]{0,8}(?:=>|[:=,])[ \t]{0,8}\[?b?(?P<quote>\\{0,4}[\"'])"
    r"(?P<secret>(?:(?!(?P=quote))[^\r\n]){1,8192})"
)
_TO_LINE_END = r"(?P<secret>(?:(?!\\[rn])[^\r\n]){1,8192})"


def _header_rules(name: str, header: str, description: str) -> tuple[Rule, ...]:
    return tuple(
        _rule(name, pattern, description, strong=False, flags=re.I)
        for pattern in (
            _START + header + _PAIR,
            # The whole header is quoted, as in: curl -H "Authorization: ..." URL
            r"(?P<quote>[\"'])" + header + r"[ \t]{0,8}:[ \t]{0,8}"
            r"(?P<secret>(?:(?!(?P=quote))[^\r\n]){1,8192})(?P=quote)",
            _START
            + header
            + r"[ \t]{0,8}[:=](?![ \t]*<redacted:"
            + name
            + r")[ \t]{0,8}"
            + _TO_LINE_END,
        )
    )


CONTEXT_RULES: tuple[Rule, ...] = (
    *_header_rules(
        "authorization-header", r"(?:proxy-)?authorization", "Authorization header values"
    ),
    *_header_rules("cookie", r"(?:set-)?cookie", "Cookie headers"),
    _rule(
        "bearer-token",
        _START
        + r"Bearer\s{1,8}(?P<secret>(?=[A-Za-z._~+/=\-]{0,64}\d)[A-Za-z0-9._~+/=\-]{8,8192})",
        "Bearer tokens outside a header",
        strong=False,
        flags=re.I,
    ),
    _rule(
        "url-credentials",
        # First form: a password that itself contains "/" or "@". The lookahead keeps
        # URLs such as http://localhost:3000/@vite/client intact.
        _START + r"[a-z][a-z0-9+.\-]{1,20}://(?P<secret>(?!git@)"
        r"(?:[^\s\"'<>@/:]{0,256}:(?!\d{1,5}/)[^\s\"'<>]{1,512}|[^\s\"'<>@/]{1,512}))@",
        "User names and passwords inside URLs",
        flags=re.I,
    ),
    _rule(
        "signed-url",
        r"[?&](?:sig|signature|x-(?:amz|goog)-(?:signature|credential|security-token))="
        r"(?P<secret>[^\s&\"'<>]{1,4096})",
        "Signatures in pre-signed URLs",
        strong=False,
        flags=re.I,
    ),
)

EMAIL = _rule(
    "email",
    r"(?<![\w.+\-])(?!git@)[\w.+\-]{1,64}@(?:[A-Za-z0-9\-]{1,63}\.){1,5}[A-Za-z]{2,24}\b",
    "Email addresses",
    strong=False,
)

_QUOTED = r"\"(?:[^\"\\\r\n]|\\.){0,8192}\"|'(?:[^'\\\r\n]|\\.){0,8192}'"

# KEY=value, key: value, "key": "value", env["KEY"] = "value", key: str = "value",
# key == "value", ("key", "value"), and the same with escaped quotes.
ASSIGNMENT_PATTERN = re.compile(
    r"(?<![\w.\-])(?P<key>" + KEY + r")"
    r"(?P<sep>(?:\\{0,4}[\"'])?\]?[ \t]{0,64}"
    r"(?:=>|:=|={1,3}|!==?|:[ \t]{0,8}[A-Za-z][\w.]{0,40}(?:[ \t]?\|[ \t]?None)?[ \t]{0,8}=(?!=)|:"
    r"|(?<=[\"']),(?=[ \t]{0,8}b?[\"']))[ \t]{0,256}b?)"
    r"(?P<value>(?P<escaped>\\{1,4}[\"'])[^\r\n]{0,4096}?(?<!\\)(?P=escaped)"
    r"|\"{3}[\s\S]{0,8192}?\"{3}|" + _QUOTED + r"|\[[^\]\r\n]{0,8192}\]|[^\s]{1,8192})",
    re.I,
)
# --password hunter2 inside a larger line of text.
FLAG_PATTERN = re.compile(
    r"(?<!\S)--?[\w\-]{0,40}?"
    + KEY
    + r"[ \t]{1,4}(?P<value>"
    + _QUOTED
    + r"|[^\s\-<\[][^\s]{0,8192})",
    re.I,
)
FLAG_NAME = re.compile(r"^--?" + KEY + "$", re.I)
ARG_ASSIGNMENT = re.compile(r"^(?P<key>" + KEY + r"=)(?P<value>.+)$", re.I | re.S)

# Forms in which the name and the value are further apart.
STRUCTURED_PATTERNS = (
    # password: |
    #   hunter2
    re.compile(
        r"^(?P<indent>[ \t]{0,64})(?:-[ ])?[\"']?"
        + KEY
        + r"[\"']?[ \t]{0,8}:[ \t]{0,8}[|>][+\-\d]{0,2}"
        r"[ \t]{0,8}\n(?P<secret>(?:(?P=indent)[ \t]{1,64}[^\n]{0,8192}(?:\n|\Z)){1,200})",
        re.I | re.M,
    ),
    # name: DB_PASSWORD
    # value: hunter2
    re.compile(
        r"\bname\\{0,2}[\"']?[ \t]{0,8}[:=][ \t]{0,8}\\{0,2}[\"']?"
        + KEY
        + r"\\{0,2}[\"']?[ \t]{0,8},?\s{0,64}"
        r"\\{0,2}[\"']?value\\{0,2}[\"']?[ \t]{0,8}[:=][ \t]{0,8}(?P<secret>"
        + _QUOTED
        + r"|[^\s]{1,8192})",
        re.I,
    ),
    # <password>hunter2</password>
    re.compile(r"<" + KEY + r"(?:[ \t][^<>]{0,200})?>(?P<secret>[^<]{1,4096})</", re.I),
    # "auth": "dXNlcjpwYXNz", as in Docker's settings
    re.compile(
        r"[\"'](?:pass|auth|key)\\{0,4}[\"'][ \t]{0,8}:[ \t]{0,8}(?P<quote>\\{0,4}[\"'])"
        r"(?P<secret>(?:(?!(?P=quote))[^\r\n]){6,8192})(?P=quote)"
    ),
)

DESCRIPTIONS: dict[str, str] = {
    KNOWN_VALUE: "Values of sensitive environment variables and .env entries, wherever they appear",
    ASSIGNMENT: "Values assigned to names such as password, token or api_key",
    **{rule.name: rule.description for rule in reversed(TOKEN_RULES)},
    **{rule.name: rule.description for rule in CONTEXT_RULES},
    EMAIL.name: EMAIL.description,
}
BUILTIN_NAMES = frozenset(DESCRIPTIONS)
