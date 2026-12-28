"""Write the JSON Schema of the report format, or check that it is current."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from faultcap.schema import SCHEMA_VERSION, Report

TARGET = Path(__file__).parent.parent / "docs" / "schema" / f"report-v{SCHEMA_VERSION}.json"


def main() -> int:
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        **Report.model_json_schema(mode="serialization"),
        "title": "Faultcap report",
    }
    # Pydantic versions order keys differently.
    text = json.dumps(schema, indent=2, sort_keys=True) + "\n"
    if "--check" in sys.argv:
        if TARGET.read_text(encoding="utf-8") != text:
            print(f"{TARGET.name} is out of date. Run: python scripts/generate_schema.py")
            return 1
        return 0
    TARGET.write_text(text, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
