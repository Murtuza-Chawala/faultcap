"""Print the changelog section of one version."""

from __future__ import annotations

import re
import sys
from pathlib import Path


def main() -> None:
    version = sys.argv[1]
    text = (Path(__file__).parent.parent / "CHANGELOG.md").read_text(encoding="utf-8")
    match = re.search(rf"^## {re.escape(version)}\b[^\n]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    if match is None:
        sys.exit(f"CHANGELOG.md has no section for {version}")
    print(match.group(1).strip())


if __name__ == "__main__":
    main()
