"""Create terminal screenshots in build/screenshots/ by running the real program.

Usage: python scripts/make_screenshots.py WORK_DIRECTORY

Nothing is mocked. The demo project is copied to WORK_DIRECTORY, which appears in
the pictures, so choose a path without a personal name. Rich turns the captured
terminal output into SVG files. The PNG files in assets/ are those, opened in a browser.
"""

from __future__ import annotations

import io
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

from rich.console import Console
from rich.terminal_theme import TerminalTheme
from rich.text import Text

ROOT = Path(__file__).parent.parent
WIDTH = 104
# Graphite background with the same restrained palette as the logo.
THEME = TerminalTheme(
    (23, 24, 28),
    (222, 224, 229),
    [(23, 24, 28), (229, 72, 77), (99, 180, 124), (226, 176, 92),
     (112, 160, 220), (190, 140, 200), (110, 190, 200), (200, 202, 208)],
    [(120, 124, 134), (240, 100, 104), (120, 200, 145), (240, 195, 110),
     (140, 180, 235), (210, 165, 220), (135, 210, 220), (240, 241, 244)],
)  # fmt: skip
TOKEN = "tangerine-harbor-42"  # noqa: S105 - made up, to show that it is removed


def main() -> None:
    work = Path(sys.argv[1]).resolve() / "invoice-sync"
    if work.exists():
        sys.exit(f"{work} already exists")
    shutil.copytree(ROOT / "examples" / "invoice-sync", work)
    # The faultcap and python on the PATH are the ones running this script.
    path = os.pathsep.join([str(Path(sys.executable).parent), os.environ["PATH"]])
    base = {**os.environ, "PATH": path, "COLUMNS": str(WIDTH), "PYTHONUTF8": "1"}
    base |= {"FORCE_COLOR": "1", "COLORTERM": "truecolor", "TERM": "xterm-256color"}
    base.pop("VIRTUAL_ENV", None)
    base.pop("PYTHONDONTWRITEBYTECODE", None)
    reporter = {**base, "INVOICE_API_TOKEN": TOKEN}

    def git(*arguments: str) -> None:
        identity = ["-c", "user.name=Demo", "-c", "user.email=demo@example.invalid"]
        subprocess.run(["git", *identity, *arguments], cwd=work, check=True, capture_output=True)

    def shot(name: str, title: str, commands: list[str], environment: dict[str, str]) -> None:
        console = Console(
            record=True,
            width=WIDTH,
            file=io.StringIO(),
            force_terminal=True,
            color_system="truecolor",
        )
        for command in commands:
            console.print(Text.assemble(("$ ", "bold #e5484d"), (command, "bold")))
            done = subprocess.run(
                command.split(),
                cwd=work,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                encoding="utf-8",
                check=False,
                shell=False,
            )
            console.print(Text.from_ansi(done.stdout.rstrip()))
            console.print()
        target = ROOT / "build" / "screenshots" / f"{name}.svg"
        target.parent.mkdir(parents=True, exist_ok=True)
        console.save_svg(str(target), title=title, theme=THEME)
        print("wrote", target.name)

    try:
        git("init", "-q", "-b", "main")
        git("add", ".")
        git("commit", "-qm", "Import invoices")
        shot(
            "cli-run", "Capture a failure", ["faultcap run -o bug.fcap -- python sync.py"], reporter
        )
        shot("cli-inspect", "Read the report", ["faultcap inspect bug.fcap"], reporter)
        shot("cli-replay", "Test it", ["faultcap replay --yes bug.fcap"], reporter)

        # A colleague without the token, on a later commit.
        (work / "notes.txt").write_text("later\n", encoding="utf-8")
        git("add", "notes.txt")
        git("commit", "-qm", "Later work")
        shot("cli-verify", "Compare the conditions", ["faultcap verify bug.fcap"], base)
        shot("cli-rules", "Redaction rules", ["faultcap config --rules"], base)
        exported = subprocess.run(
            ["faultcap", "export", "bug.fcap"],
            cwd=work, env=base, capture_output=True, check=True,
        ).stdout  # fmt: skip
        (ROOT / "examples" / "report.md").write_bytes(exported.replace(b"\r\n", b"\n"))
    finally:
        # Git marks its objects read-only, which stops Windows from deleting them.
        for path in work.rglob("*"):
            path.chmod(path.stat().st_mode | stat.S_IWRITE)
        shutil.rmtree(work)


if __name__ == "__main__":
    main()
