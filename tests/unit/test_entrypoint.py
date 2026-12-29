from __future__ import annotations

import os

import pytest

from faultcap.cli.entrypoint import _simple_run


@pytest.mark.parametrize("argument", ["~/file", "$VAR", "%VAR%", "*.txt", "file?.txt", "[ab].txt"])
def test_windows_expansion_is_deferred(argument: str) -> None:
    assert not _simple_run(["run", "--", "program", argument], windows=True)


def test_windows_literal_arguments_can_use_the_fast_path(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.endswith("_COMPLETE"):
            monkeypatch.delenv(name)
    assert _simple_run(["run", "--", "program.exe", r"C:\folder\file.txt"], windows=True)
