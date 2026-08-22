# Roadmap

The roadmap favors evidence and maintainability over a large rule count.

## 0.1 — usable local baseline

- Local recursive scanning without executing input.
- Explainable findings with source locations and redacted evidence.
- Text, JSON, and SARIF reports.
- Directory-to-directory comparison focused on newly added findings.
- Cross-version unit tests and bilingual getting-started documentation.

## 0.2 — maintainable policy

- Repository configuration file.
- Scoped suppression with an owner, reason, and optional expiry date.
- Git-aware comparison against a branch, tag, or commit.
- Stable JSON Schema for integrations.
- A larger benign/malicious fixture set with false-positive measurements.

## 0.3 — capability inventory

- Separate observable capabilities from suspicious patterns.
- Inventory filesystem, shell, network, credential, and package-manager access.
- Emit a reviewable permission manifest.
- Compare permission manifests across releases and pull requests.

## Later, only with user evidence

- Parsers for specific Agent Skill and plugin formats.
- GitHub annotations and PR summaries.
- Optional semantic review behind explicit opt-in and source-code privacy controls.

## Success signals

The project will track verifiable signals rather than invented usage claims:

- reproducible bug reports and false-positive reports;
- merged contributions from independent users;
- repositories using the CLI in CI;
- releases with documented compatibility and migration notes;
- time to triage issues and security reports.

