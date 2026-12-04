# Contributing to Quarantine Sentinel

Thank you for your interest in contributing! Bug reports, documentation improvements, and pull requests are welcome.

## Development Setup

Quarantine Sentinel has **zero external runtime dependencies** and targets **Python 3.9+**.

```sh
git clone https://github.com/Ethan-da-Tech-Wizard/quarantine-sentinel.git
cd quarantine-sentinel
```

## Verification Before Opening a PR

Run the same byte-compile and unit test checks used in GitHub Actions (`.github/workflows/ci.yml`):

```sh
python3 -B -m py_compile sentinel/*.py tests/*.py
python3 -B -m unittest discover -s tests -v
```

## Contribution Guidelines

- **Standard Library Only:** Do not add third-party runtime dependencies. All code must run cleanly on Python 3.9+ using the Python standard library.
- **Offline & Fail-Closed:** Keep all inspection and quarantine workflows 100% local/offline and avoid unsafe assumptions about untrusted files.
- **Tests:** Add or update unit tests in `tests/` for any bug fix or behavioral change.
- **Privacy & Hygiene:** Never commit personal data, local paths, credentials, or real malware samples. Use synthetic test fixtures only.
- **Engineering Standards:** Follow the repository conventions documented in [MAGI_LOOK_HERE.md](MAGI_LOOK_HERE.md) and [MAGI_BIBLE.md](MAGI_BIBLE.md).

## Security Vulnerabilities

Please do **not** report security vulnerabilities through public GitHub issues. Follow the private reporting instructions in [SECURITY.md](SECURITY.md).

## License

By contributing to Quarantine Sentinel, you agree that your contributions will be licensed under the [MIT License](LICENSE).
