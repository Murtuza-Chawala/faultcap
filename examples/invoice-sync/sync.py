"""A small program with a real bug, for trying out Faultcap.

It logs more than it should, and it crashes on the second invoice.
"""

import os
import sys
from decimal import Decimal
from pathlib import Path

INVOICES = [
    {"id": "INV-1041", "customer": "sam@example.com", "total": "129.90"},
    {"id": "INV-1042", "customer": "robin@example.com", "total": "1,249.00"},
]


def connect() -> None:
    token = os.environ.get("INVOICE_API_TOKEN", "")
    print(f"config  {Path(__file__).resolve().parent / 'settings.toml'}")
    print(f"connect https://sync:{token}@billing.example.com/v2")


def parse_total(text: str) -> Decimal:
    return Decimal(text)


def sync() -> Decimal:
    total = Decimal(0)
    for invoice in INVOICES:
        print(f"sync    {invoice['id']} for {invoice['customer']}")
        total += parse_total(invoice["total"])
    return total


if __name__ == "__main__":
    connect()
    print(f"total   {sync()}", file=sys.stderr)
