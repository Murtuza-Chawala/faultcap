# Project status

Last updated: 2026-12-28, for version 0.1.0. Created and led by Kareem, see [AUTHORS.md](AUTHORS.md).

## Done

- Commands: `run`, `capture`, `inspect`, `verify`, `replay`, `export`, `init`, `config`, `doctor`.
- The `.fcap` format, version 1, with a published JSON schema and a reader for untrusted files.
- Redaction by known value, token shape, label and custom rule, a preview, and a final leak scan.
- Integrations for Python, Node.js, Git and Docker.
- Documentation, an example project, contribution guides and release automation.
- One AI-assisted adversarial review of the privacy and archive code. It found 15 problems. All
  are fixed and have regression tests.

## Tested

| System | Result |
|---|---|
| Windows 11, Python 3.14 | Full test suite passes, and the built package was installed and used |
| Linux, macOS, Windows Server | Waiting for the first CI run |
| Windows 10, Linux on Arm | Not tested |

The Docker integration is tested with a stand-in for the Docker client, not with a real one.

## Known limitations

- Redaction is not complete, and cannot be. [Privacy](docs/privacy.md#what-can-be-missed) lists what
  it misses.
- `verify` compares conditions. It cannot see differences in databases, network services, hardware or
  time. `replay` is the only real test.
- Failures are understood in detail for Python and Node.js. For other tools, Faultcap compares the
  last lines of output, so changing values there can turn "reproduced" into "similar".
- Commands do not see a terminal, so full-screen and interactive programs do not work well.
- Starting Faultcap takes 0.5 to 1.5 seconds, most of it loading the command line library.
- Reports are not signed. Checksums detect damage, not forgery.

## Missing for 1.0

- A release on PyPI. It needs a PyPI account with trusted publishing, described in
  [CONTRIBUTING.md](CONTRIBUTING.md).
- Feedback from real use, above all about redaction and about wrong verdicts from `verify`.
- A decision on format changes after 1.0, including how old reports stay readable.
- An outside security review.

## Next

1. Publish on PyPI.
2. Recognise failures from Go, Rust and Java.
3. Compare two reports with each other.
4. Test on Windows 10 and Linux on Arm.
