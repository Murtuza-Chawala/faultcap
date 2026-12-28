# Security policy

## Report a problem

Please report privately through GitHub:
**[Report a vulnerability](https://github.com/__OWNER__/faultcap/security/advisories/new)**.

These count as security problems:

- A realistic secret or personal path that ends up in a report, unless
  [docs/privacy.md](docs/privacy.md#what-can-be-missed) already lists that case.
- A `.fcap` file that writes files, runs something without consent, exhausts memory or controls the
  terminal when it is opened.
- Any way to make `verify` or `inspect` run code from a report or a project.

Describe how to reproduce it with **made-up secrets**. Do not attach a report that contains real ones.

This is a volunteer project. We try to answer within a week, and will tell you what we plan and when a
fix is released. You will be credited if you like.

## If you already shared a report with a secret in it

Revoke or change the secret first. Deleting the file or comment is not enough, because copies may exist.

## Supported versions

Only the latest release receives fixes. The [threat model](docs/security.md) describes what Faultcap
does and does not protect against.
