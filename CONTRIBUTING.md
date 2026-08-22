# Contributing

Contributions are welcome after the repository is publicly launched.

## Before opening a pull request

1. Open or reference an issue that describes the user problem.
2. Keep changes focused and avoid unrelated formatting rewrites.
3. Add tests for behavior changes.
4. Run `python -m unittest discover -s tests -v`.
5. Update user-facing documentation when CLI behavior changes.

## Adding a detection rule

A rule proposal must include:

- a concrete attack or misuse scenario;
- why the proposed severity matches likely impact;
- at least one positive fixture;
- at least one negative fixture that prevents a plausible false positive;
- limitations and expected bypasses.

Do not submit copied malware, live credentials, weaponized exploits, or tests that
make network requests or modify the host. Use reserved domains such as
`example.invalid` and harmless strings.

## Review expectations

Maintainers may ask contributors to split large changes. Detection changes receive
extra scrutiny because both false negatives and false positives can harm users.
All contributors must follow the code of conduct and the security policy.

