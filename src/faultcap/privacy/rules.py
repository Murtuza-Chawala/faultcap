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
    _rule("aws-access-key", r"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b", "AWS access key IDs"),
    _rule(
        "github-token",
        r"\b(?:gh[pousr]_[A-Za-z0-9_.\-]{20,512}|github_pat_[A-Za-z0-9_]{20,255})",
        "GitHub tokens",
    ),
    _rule(
        "gitlab-token", r"\bgl(?:pat|ptt|dt|rt|cbt|oas)-[A-Za-z0-9_.\-]{16,255}", "GitLab tokens"
    ),
    _rule("slack-token", r"\bx(?:ox[a-z]|app)-[A-Za-z0-9\-]{10,255}", "Slack tokens"),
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
    _rule("google-key", r"\bAIza[A-Za-z0-9_\-]{35}", "Google API keys"),
    _rule(
        "google-oauth",
        r"\b(?:ya29\.[A-Za-z0-9_\-.]{20,2048}|GOCSPX-[A-Za-z0-9_\-]{20,64})",
        "Google OAuth tokens and client secrets",
    ),
    _rule(
        "stripe-key", r"\b(?:[sr]k_(?:live|test)|whsec)_[A-Za-z0-9]{16,255}", "Stripe secret keys"
    ),
    _rule(
        "ai-provider-key", r"\bsk-[A-Za-z0-9_\-]{20,255}", "OpenAI- and Anthropic-style API keys"
    ),
    _rule("huggingface-token", r"\bhf_[A-Za-z0-9]{20,255}", "Hugging Face tokens"),
    _rule("npm-token", r"\bnpm_[A-Za-z0-9]{36,255}", "npm tokens"),
    _rule("pypi-token", r"\bpypi-[A-Za-z0-9_\-]{32,1024}", "PyPI tokens"),
    _rule("sendgrid-key", r"\bSG\.[\w\-]{16,64}\.[\w\-]{16,64}", "SendGrid API keys"),
    _rule("digitalocean-token", r"\bdo[opr]_v1_[a-f0-9]{64}", "DigitalOcean tokens"),
    _rule(
        "jwt",
        r"\beyJ[A-Za-z0-9_\-]{8,4096}\.[A-Za-z0-9_\-]{8,8192}(?:\.[A-Za-z0-9_\-]{0,2048})?",
        "JSON Web Tokens",
    ),
)

CONTEXT_RULES: tuple[Rule, ...] = (
    _rule(
        "authorization-header",
        r"\b(?:proxy-)?authorization(?:\\{0,4}[\"'])?\s{0,8}[:=]\s{0,8}(?:\\{0,4}[\"'])?"
        r"(?P<secret>[^\r\n\"']{1,8192})",
        "Authorization header values",
        strong=False,
        flags=re.I,
    ),
    _rule(
        "bearer-token",
        r"\bBearer\s{1,8}(?P<secret>(?=[A-Za-z._~+/=\-]{0,64}\d)[A-Za-z0-9._~+/=\-]{8,8192})",
        "Bearer tokens outside a header",
        strong=False,
        flags=re.I,
    ),
    _rule(
        "cookie",
        r"\b(?:set-)?cookie(?:\\{0,4}[\"'])?\s{0,8}[:=]\s{0,8}(?P<secret>[^\r\n]{1,8192})",
        "Cookie headers",
        strong=False,
        flags=re.I,
    ),
    _rule(
        "url-credentials",
        # First form: a password that itself contains "/" or "@". The lookahead keeps
        # URLs such as http://localhost:3000/@vite/client intact.
        r"\b[a-z][a-z0-9+.\-]{1,20}://(?P<secret>(?!git@)"
        r"(?:[^\s\"'<>@/:]{0,256}:(?!\d{1,5}/)[^\s\"'<>]{1,512}|[^\s\"'<>@/]{1,512}))@",
        "User names and passwords inside URLs",
        flags=re.I,
    ),
)

EMAIL = _rule(
    "email",
    r"(?<![\w.+\-])(?!git@)[\w.+\-]{1,64}@(?:[A-Za-z0-9\-]{1,63}\.){1,5}[A-Za-z]{2,24}\b",
    "Email addresses",
    strong=False,
)

# KEY=value, key: value, "key": "value", and the same with escaped quotes.
ASSIGNMENT_PATTERN = re.compile(
    r"(?<![\w.\-])(?P<key>[\w.\-]{0,64}?" + KEYWORD + r"[\w.\-]{0,64})"
    r"(?:\\{0,4}[\"'])?(?P<sep>\s{0,8}(?:=>|:=|=|:)\s{0,8})"
    r"(?P<value>\\{1,4}[\"'][^\r\n]{0,4096}?\\{1,4}[\"']"
    r"|\"(?:[^\"\\\r\n]|\\.){0,8192}\"|'(?:[^'\\\r\n]|\\.){0,8192}'|[^\s]{1,8192})",
    re.I,
)
# --password hunter2 inside a larger line of text.
FLAG_PATTERN = re.compile(
    r"(?<!\S)--?[\w\-]{0,40}?" + KEYWORD + r"[\w\-]{0,40}\s{1,4}(?P<value>[^\s\-<\[][^\s]{0,8192})",
    re.I,
)
FLAG_NAME = re.compile(r"^--?[\w\-]{0,40}?" + KEYWORD + r"[\w\-]{0,40}$", re.I)
ARG_ASSIGNMENT = re.compile(
    r"^(?P<key>[\w.\-]{0,64}?" + KEYWORD + r"[\w.\-]{0,64}=)(?P<value>.+)$", re.I | re.S
)

DESCRIPTIONS: dict[str, str] = {
    KNOWN_VALUE: "Values of sensitive environment variables and .env entries, wherever they appear",
    ASSIGNMENT: "Values assigned to names such as password, token or api_key",
    **{rule.name: rule.description for rule in reversed(TOKEN_RULES)},
    **{rule.name: rule.description for rule in CONTEXT_RULES},
    EMAIL.name: EMAIL.description,
}
BUILTIN_NAMES = frozenset(DESCRIPTIONS)
