# Capsule format

Version 1. A `.fcap` file is a ZIP archive with exactly these members:

| Member | Content |
|---|---|
| `manifest.json` | Format name, version, and the size and SHA-256 digest of the other members |
| `report.json` | The structured report. See the [JSON Schema](schema/report-v1.json) |
| `stdout.txt`, `stderr.txt` | Redacted output in UTF-8. Possibly empty |
| `README.md` | The same report for people who do not have Faultcap |

So a recipient without Faultcap can still open it with any ZIP program.

```json
{
  "format": "faultcap-capsule",
  "format_version": 1,
  "created_by": "faultcap 0.1.0",
  "files": {
    "report.json": { "sha256": "…", "size": 2104 }
  }
}
```

## Rules for readers

Refuse the file unless all of these hold:

- It starts with a ZIP local file header and is at most 16 MB.
- It has each member exactly once, and no others.
- Members are regular files, stored or deflated, not encrypted, and at most 8 MB after decompression.
  Count the bytes, because the header can lie.
- `format` and `format_version` are supported, and every size and digest matches.
- `report.json` satisfies the schema.

Remove control characters before showing any text.

## Compatibility

Readers ignore unknown fields in `report.json`, so new optional fields can be added. A new member, a
removed field or a changed meaning needs a new version number. Readers refuse versions they do not
know.

## Fingerprint

`fingerprint` describes the failure without the details that change on every run:

| Field | Content |
|---|---|
| `kind` | `pytest`, `python`, `node` or `generic` |
| `error_type` | Exception or error class, if known |
| `message` | The message, with times, durations, addresses, process numbers and temporary paths replaced |
| `location` | Stack frames as `file:function`, or the names of failed tests |
| `exit_code` | As reported by the system |
| `digest` | First 16 hex digits of a SHA-256 over the other fields, for grouping reports |

It is computed from redacted text on both sides. Compare the fields, not the digest: the digest in a
received file is only a claim.
