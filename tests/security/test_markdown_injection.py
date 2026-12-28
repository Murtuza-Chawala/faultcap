"""A report is pasted into issue trackers, so its text must stay text."""

from __future__ import annotations

import re
from typing import Any

import pytest
from markdown_it import MarkdownIt

from faultcap.exporters.text import to_markdown
from faultcap.schema import (
    Capsule,
    CommandInfo,
    Dependency,
    EnvVar,
    Fingerprint,
    GitInfo,
    OsInfo,
    PrivacyInfo,
    Runtime,
    Step,
    StreamInfo,
)
from tests.factories import make_capsule

PAYLOADS = [
    "x\n\n# Owned\n\n[click](http://evil.example) @someone #1 <img src=x>",
    "A | [click](http://evil.example) <img src=x> | B",
    "` [click](http://evil.example) `` <b>x</b> ``` @someone",
    "```\n[click](http://evil.example)\n~~~\n@someone",
    "</summary></details><script>x</script> http://evil.example www.evil.example",
    "\\` \\| [click](http://evil.example) \\@someone",
    "![x](http://evil.example/x.png) &#64;someone &lt;b&gt; GH-1 gh-2",
]


def hostile(text: str) -> Capsule:
    """Put the text in every field that accepts free text."""
    stream = StreamInfo(total_bytes=1, truncated=True)
    return make_capsule(
        stdout=text,
        stderr=text,
        note=text,
        faultcap_version=text,
        os=OsInfo(family=text, name=text, version=text, architecture=text, libc=text),
        runtimes=[Runtime(name=text, version=text, detail=text)],
        dependencies=[Dependency(ecosystem=text, name=text, version=text, direct=True)],
        git=GitInfo(commit="a" * 40, branch=text, modified_files=1),
        environment=[EnvVar(name=text, present=True, value=text), EnvVar(name=text, present=False)],
        command=CommandInfo(
            argv=[text],
            working_directory=text,
            exit_code=1,
            signal=text,
            duration_ms=1,
            stdout=stream,
            stderr=stream,
        ),
        fingerprint=Fingerprint(
            kind=text, error_type=text, message=text, location=[text], digest="0" * 16
        ),
        privacy=PrivacyInfo(disabled_rules=[text], redactions={text: 1}),
        reproduction=[Step(text=text, code=text)],
        collection_notes=[text],
    )


def tokens(markdown: str) -> list[Any]:
    parser = MarkdownIt("commonmark").enable(["table", "strikethrough"])
    found: list[Any] = []
    for block in parser.parse(markdown):
        found += [block, *(block.children or [])]
    return found


def headings(markdown: str) -> list[str]:
    found = tokens(markdown)
    return [
        found[index + 1].content for index, item in enumerate(found) if item.type == "heading_open"
    ]


@pytest.mark.parametrize("payload", PAYLOADS)
def test_every_field_stays_text(payload: str) -> None:
    allowed_html = re.compile(
        r"(?:<!-- -->|</?sub>|</?details>|<summary>[\w ]+</summary>|\s)*", re.ASCII
    )
    markdown = to_markdown(hostile(payload))
    found = tokens(markdown)
    assert not [item for item in found if item.type in {"link_open", "image"}]
    for item in found:
        if item.type in {"html_inline", "html_block"}:
            assert allowed_html.fullmatch(item.content), item.content
        if item.type == "text":
            # GitHub links these after rendering, so they must be split up.
            assert not re.search(r"(?i)@\w|#\d|\w://\w|www\.|gh-\d", item.content), item.content
    # The first heading quotes the error message. The others are fixed.
    expected = headings(to_markdown(hostile("plain")))
    assert headings(markdown)[1:] == expected[1:]
