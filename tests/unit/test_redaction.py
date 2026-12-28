"""Redaction tests.

Token-shaped values are assembled at run time so that this file never contains
something a secret scanner would report.
"""

from __future__ import annotations

import base64
import json
import re
import time
from urllib.parse import quote

import pytest

from faultcap.privacy.paths import PathNormaliser
from faultcap.privacy.redactor import Redactor

BODY = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0"

TOKENS = {
    "aws-access-key": "AK" + "IA" + "ABCDEFGH12345678",
    "github-token": "gh" + "p_" + BODY[:36],
    "github-fine-grained": "github" + "_pat_" + BODY,
    "gitlab-token": "gl" + "pat-" + BODY[:20],
    "slack-token": "xo" + "xb-123456789012-" + BODY[:24],
    "slack-webhook": "https://hooks.slack" + ".com/services/T000/B000/" + BODY[:24],
    "google-key": "AI" + "za" + BODY[:35],
    "stripe-key": "sk" + "_live_" + BODY[:24],
    "openai": "sk" + "-proj-" + BODY,
    "anthropic": "sk" + "-ant-api03-" + BODY,
    "huggingface-token": "hf" + "_" + BODY[:34],
    "npm-token": "np" + "m_" + BODY[:36],
    "pypi-token": "py" + "pi-" + BODY,
    "sendgrid-key": "S" + "G." + BODY[:22] + "." + BODY[:32],
    "jwt": "ey" + "JhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0." + BODY[:32],
}


@pytest.mark.parametrize("name", TOKENS)
@pytest.mark.parametrize(
    "template", ["{}", "got {} from server", "url?x={}&y=1", '["{}"]', "({})."]
)
def test_token_shapes_are_removed(redactor: Redactor, name: str, template: str) -> None:
    result = redactor.redact(template.format(TOKENS[name]))
    assert TOKENS[name] not in result
    assert BODY[:16] not in result
    assert "<redacted:" in result


@pytest.mark.parametrize(
    "text",
    [
        "password=hunter2x",
        "PASSWORD: hunter2x",
        "db_password = 'hunter2x'",
        '{"password": "hunter2x", "user": "sam"}',
        r"{\"password\": \"hunter2x\"}",
        "api_key=>hunter2x",
        "X-Api-Key: hunter2x",
        "connect(password='hunter2x', port=1)",
        "Server=db;Password=hunter2x;Port=1",
        "export CLIENT_SECRET=hunter2x",
        "tool --password hunter2x --verbose",
        "tool --auth-token=hunter2x",
        "Authorization: Basic hunter2x",
        "Authorization: Digest username=sam, response=hunter2x",
        "'authorization': 'hunter2x'",
        "Cookie: session=hunter2x; theme=dark",
        "postgres://sam:hunter2x@db.internal/app",
        "postgres://sam:hunter2x/y@db.internal/app",
        "postgres://sam:p@hunter2x@db.internal/app",
        "https://hunter2x@example.com/repo.git",
        "redis://:hunter2x@cache:6379/0",
        "\x1b[31mpassword\x1b[0m=\x1b[1mhunter2x\x1b[0m",
        "pass\u200bword=hunter2x",
        "password=hunt\u200ber2x",
    ],
)
def test_contextual_secrets_are_removed(redactor: Redactor, text: str) -> None:
    result = redactor.redact(text)
    assert "hunter2x" not in result
    assert "<redacted:" in result


@pytest.mark.parametrize(
    "text",
    [
        "InvalidTokenError: Signature has expired",
        "SecretNotFoundException: no such entry",
        "max_tokens=4096",
        "token_count: 12",
        "token = get_token()",
        "password: None",
        "error: argument --token: expected one argument",
        "npm error peer react@18.2.0 from the root project",
        "http://localhost:3000/@vite/client",
        "git clone git@github.com:org/repo.git",
        "ssh://git@github.com/org/repo.git",
        "commit 5f2c6cfa0d1c54b8d7f2a3e1b0c9d8e7f6a5b4c3",
        "sha512-" + "Zm9v" * 20,
    ],
)
def test_useful_diagnostics_survive(redactor: Redactor, text: str) -> None:
    assert redactor.redact(text) == text


def test_private_keys(redactor: Redactor) -> None:
    head, foot = "-----BEGIN RSA " + "PRIVATE KEY-----", "-----END RSA " + "PRIVATE KEY-----"
    body = "\n".join([BODY + BODY[:24]] * 5 + ["shortTail=="])
    assert redactor.redact(f"a\n{head}\n{body}\n{foot}\nb") == "a\n<redacted:private-key#1>\nb"
    for truncated in (f"a\n{head}\n{body}", f"a\n{body}\n{foot}\nb"):
        result = redactor.redact(truncated)
        assert BODY not in result
        assert "shortTail" not in result
        assert result.startswith("a\n")


def test_equal_secrets_share_a_number(redactor: Redactor) -> None:
    result = redactor.redact("password=firstone password=secondone token=firstone")
    assert re.findall(r"#(\d+)", result) == ["1", "2", "1"]
    assert redactor.counts["assignment"] == 3


class TestKnownValues:
    SECRET = "correct horse/battery+staple"  # matches no pattern on its own

    @pytest.fixture
    def guarded(self, paths: PathNormaliser) -> Redactor:
        return Redactor(paths, known_values=[self.SECRET, "short", "123456"])

    @pytest.mark.parametrize(
        "encode",
        [
            str,
            lambda value: quote(value, safe=""),
            lambda value: json.dumps({"k": value}),
            lambda value: base64.b64encode(value.encode()).decode(),
            repr,
        ],
    )
    def test_value_is_found_in_every_encoding(self, guarded: Redactor, encode) -> None:  # type: ignore[no-untyped-def]
        text = f"unexpected reply: {encode(self.SECRET)} (retrying)"
        result = guarded.redact(text)
        assert "<redacted:known-value#1>" in result
        assert guarded.find_leaks(text) == ["known-value"]
        assert guarded.find_leaks(result) == []

    def test_values_too_short_to_be_distinctive_are_ignored(self, guarded: Redactor) -> None:
        assert guarded.redact("a short run of 123456 steps") == "a short run of 123456 steps"
        assert guarded.guarded_values == 1


class TestArguments:
    @pytest.mark.parametrize(
        ("argv", "expected"),
        [
            (["x", "--password", "-", "y"], ["x", "--password", "-", "y"]),
            (["x", "--password", "a b"], ["x", "--password", "<redacted:assignment#1>"]),
            (["x", "--token=a b"], ["x", "--token=<redacted:assignment#1>"]),
            (["env", "DB_PASSWORD=a b", "x"], ["env", "DB_PASSWORD=<redacted:assignment#1>", "x"]),
            (["curl", "-u", "sam:pw"], ["curl", "-u", "<redacted:assignment#1>"]),
            (["python", "-u", "app.py"], ["python", "-u", "app.py"]),
        ],
    )
    def test_arguments(self, redactor: Redactor, argv: list[str], expected: list[str]) -> None:
        assert redactor.redact_argv(argv) == expected


class TestPersonalData:
    def test_project_and_home(self, redactor: Redactor, paths: PathNormaliser) -> None:
        project, home = paths.project, paths.home
        assert (
            redactor.redact(f"at {project / 'app.py'}:3").replace("\\", "/")
            == "at <project>/app.py:3"
        )
        assert redactor.redact(f"{home / 'x.txt'}").replace("\\", "/") == "~/x.txt"
        escaped = json.dumps(str(project / "app.py"))
        assert "casey" not in redactor.redact(escaped)
        assert "casey" not in redactor.redact((project / "a b.py").as_uri())

    def test_sibling_with_same_prefix_is_not_the_project(
        self, redactor: Redactor, paths: PathNormaliser
    ) -> None:
        assert "<project>" not in redactor.redact(f"{paths.project}-old/app.py")

    @pytest.mark.parametrize(
        "text",
        [
            "/home/jordan/app.py",
            "/Users/jordan/app.py",
            r"C:\Users\jordan\app.py",
            r"C:\\Users\\jordan\\app.py",
            "/c/Users/jordan/app.py",
            "file:///home/jordan/app.py",
        ],
    )
    def test_other_accounts(self, redactor: Redactor, text: str) -> None:
        result = redactor.redact(text)
        assert "jordan" not in result
        assert "<user>" in result

    def test_names_and_email(self, redactor: Redactor) -> None:
        result = redactor.redact("casey@casey-laptop: mail sam.smith@example.com")
        assert result == "<user>@<host>: mail <redacted:email#1>"

    def test_common_account_names_stay(self, paths: PathNormaliser) -> None:
        text = "test root runner"
        assert Redactor(paths, username="root", hostname="test").redact(text) == text

    def test_expand_reverses_normalise(self, paths: PathNormaliser) -> None:
        original = str(paths.project / "app.py") if paths.project else ""
        assert paths.expand(paths.normalise(original)) == original


def test_custom_and_disabled_rules(paths: PathNormaliser) -> None:
    redactor = Redactor(
        paths, custom_rules={"employee": re.compile(r"EMP-\d+")}, disabled=["email"]
    )
    assert redactor.redact("EMP-1234 a@example.com") == "<redacted:employee#1> a@example.com"


def test_redaction_is_idempotent(redactor: Redactor) -> None:
    text = "\n".join([*TOKENS.values(), "password=hunter2x", "a@example.com", "Cookie: a=b"])
    once = redactor.redact(text)
    assert redactor.redact(once) == once


@pytest.mark.parametrize(
    "text",
    [
        "token" * 25_000,
        "a" * 125_000,
        "password=" * 12_000,
        "://" * 40_000,
        "ab://" * 25_000,
        "a@a." * 30_000,
        '"' * 125_000,
        "\\" * 125_000,
        'password=\\"' * 10_000,
        ("-----BEGIN " + "PRIVATE KEY-----") * 4_000,
        "/home/" * 20_000,
        "eyJ" + "a" * 125_000,
        "Bearer " * 17_000,
        " " * 125_000,
        "\x1b]" * 50_000,
        "-token " * 17_000,
    ],
)
def test_hostile_input_finishes_quickly(redactor: Redactor, text: str) -> None:
    start = time.perf_counter()
    redactor.redact(text)
    assert time.perf_counter() - start < 20
