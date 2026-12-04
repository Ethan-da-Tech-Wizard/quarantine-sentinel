# Quarantine Sentinel

[![CI](https://github.com/Ethan-da-Tech-Wizard/quarantine-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/Ethan-da-Tech-Wizard/quarantine-sentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Dependencies: Zero | Python Stdlib](https://img.shields.io/badge/Dependencies-Zero%20%7C%20Python%20Stdlib-brightgreen.svg)
![Privacy: 100% Offline](https://img.shields.io/badge/Privacy-100%25%20Offline-success.svg)

A zero-dependency Python security tool for inspecting untrusted files and isolating suspicious items in a hardened quarantine vault, complete with SHA-256 audit receipts and a safe restore workflow.

## Why Use This? (Plain English)

- **Catches disguised files before you click:** Inspects downloads and directories for spoofed extensions, magic-byte mismatches (like an executable disguised as a PDF or image), macro-enabled documents, and symlink tricks.
- **Locks threats in a safe quarantine vault:** Moves suspicious files into an isolated vault with `chmod 0000` permissions (no read, write, or execute) and records SHA-256 audit receipts so you can verify or safely restore files later.
- **100% offline, zero third-party dependencies:** Built strictly on the Python 3.9+ standard library—no cloud uploads, no telemetry, and no external packages to install or trust.

## 30-Second Quickstart

Requires **Python 3.9+** (standard library only, no `pip install` needed):

```sh
git clone https://github.com/Ethan-da-Tech-Wizard/quarantine-sentinel.git
cd quarantine-sentinel

# 1. Scan a file or folder (read-only)
python3 -m sentinel scan ~/Downloads --json

# 2. Preview quarantine without moving files
python3 -m sentinel quarantine ~/Downloads --dry-run

# 3. Isolate flagged files into the chmod 0000 vault & list receipts
python3 -m sentinel quarantine ~/Downloads
python3 -m sentinel receipts
```

## Live Execution Proof (Real Run)

Real terminal output from scanning a clean directory containing a synthetic ELF-header double-extension file (`invoice.pdf.exe`) alongside a benign text file (`notes.txt`), followed by a `--dry-run` quarantine preview:

![Real live terminal run of quarantine-sentinel](assets/live-run-screenshot.png)

## Visual Walkthrough & Execution Previews

### 1. Deep Binary Masquerade Detection
![Binary Masquerade Detection](docs/assets/quarantine_scan_detection.svg)

### 2. Automated Vault Isolation & Audit Receipt
![Quarantine Vault Isolation](docs/assets/quarantine_vault_isolation.svg)

## Getting started

From the repository root, use Python 3.9 or later (standard library only, zero external pip dependencies):

```sh
python3 -m sentinel --help
python3 -m sentinel scan /path/to/file --json
```

The `scan` command accepts a file or directory. The CLI also offers `quarantine`, `receipts`, `receipt`, `verify` and `restore`; see each subcommand’s `--help` for options.

```sh
python3 -m sentinel quarantine /path/to/file --dry-run
python3 -m sentinel receipts
```

Quarantine moves selected files and changes their permissions; restore moves a payload to a destination. The quarantine dry run does not move payloads, but initializes the vault and may create its directories. Review the target, vault location, permissions and recovery process before use.

## Scope

File heuristics can miss threats or flag harmless files. A clean result is not proof that a file is safe. Receipts and hash checks can help investigate changes, but do not make evidence or storage immutable. Handle untrusted files carefully and validate results independently.

## Tests & CI Verification

The repository includes [tests](tests/), runnable with:

```sh
python3 -m unittest discover -s tests -v
```

All 34 test cases run across Python 3.9 through 3.13 on Ubuntu and macOS in GitHub Actions CI (`.github/workflows/ci.yml`).

## Engineering Standards & Magi Bible 📖

All code, documentation, and operational protocols follow the open-source **Magi AI Engineering Standard**:
- **[MAGI_LOOK_HERE.md](MAGI_LOOK_HERE.md):** Contributor & autonomous agent operational rules, code of conduct, and verification criteria.
- **[MAGI_BIBLE.md](MAGI_BIBLE.md):** The Universal Magi Bible establishing Rule 16 commentary ($\ge 25\%$), visual walkthrough previews, fail-closed boundaries, and standard library reliance.

## License

[MIT](LICENSE)
