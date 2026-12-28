## decimal.InvalidOperation: \[\<class 'decimal.ConversionSyntax'\>\]

```sh
python sync.py
```

Exit code 1 after 0.47 s.

### Reproduce

1. Check out the same commit: `git checkout 026463ea6bdff93145c20cdc8cdcf1a22a85f9b3`
2. Use Python 3.14.8.
3. Install the dependencies: `python -m pip install -e .`
4. Set these environment variables: `INVOICE_API_TOKEN`
5. From the project root, run: `python sync.py`
6. Expect exit code 1 and: `decimal.InvalidOperation: [<class 'decimal.ConversionSyntax'>]`

### Standard error

```text
Traceback (most recent call last):
  File "<project>\sync.py", line 37, in <module>
    print(f"total   {sync()}", file=sys.stderr)
                     ~~~~^^
  File "<project>\sync.py", line 31, in sync
    total += parse_total(invoice["total"])
             ~~~~~~~~~~~^^^^^^^^^^^^^^^^^^
  File "<project>\sync.py", line 24, in parse_total
    return Decimal(text)
decimal.InvalidOperation: [<class 'decimal.ConversionSyntax'>]
```

### Standard output

```text
config  <project>\settings.toml
connect https://sync:<redacted:known-value#1>@billing.example.com/v2
sync    INV-1041 for <redacted:email#1>
sync    INV-1042 for <redacted:email#2>
```

### Environment

| | |
|---|---|
| System | `Windows 11 (10.0.26200)` |
| Architecture | `x86_64` |
| Python | `3.14.8 CPython` |
| Commit | `026463ea6bdff93145c20cdc8cdcf1a22a85f9b3` |
| `INVOICE_API_TOKEN` | `set` |
| `INVOICE_REGION` | `not set` |
| `PYTHONUTF8` | `set` |

<details><summary>2 dependencies and 7 indirect</summary>

```text
pydantic 2.14.4
rich 15.0.0
```

</details>

<sub>Report bff7cb2fb087, made with faultcap 0.1.0 on 2026-12-28 20:24 UTC. 3 value(s) were redacted.</sub>
