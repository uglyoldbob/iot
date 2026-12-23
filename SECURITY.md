# Security Policy

This software runs certificate authorities, so treat any issue that can lead to
issuing, signing, unsealing, or exfiltrating key material as **high severity**.

## Supported versions

| Version | Supported          |
| ------- | ------------------ |
| `master` branch / latest tag | :white_check_mark: |
| Development branches (`android`, …) | best effort |
| Anything older                   | :x: |

The project is pre-1.0 (`0.1.0`): security fixes land on the default branch and
are released as point versions.

## Reporting a vulnerability

- **Preferred:** open a [draft security advisory](https://github.com/uglyoldbob/iot/security/advisories/new)
  on GitHub (private disclosure), or file a regular issue if you are comfortable
  with public discussion.
- **Email alternative:** see the contact information on
  [uglyoldbob.com](https://uglyoldbob.com).

Please do not open a public issue for anything that leaks keys, bypasses the
authorization checks, or defeats the TPM/HSM sealing.

Expect an acknowledgement within one week and a fix or first status update
within 90 days (responsible disclosure window).

## Scope notes

- Configuration samples checked into this repository (`answers-ca.toml`,
  `answers-pki.txt` style files, `debug_level`, `[admin] pass`) hold placeholder
  values. They are **not** production defaults and must never be copied as-is.
- The master secret file (`/etc/rust-iot/master.key`) and everything sealed to it
  are out of scope for public disclosure only in the sense that they should never
  appear in a report - redact them.
