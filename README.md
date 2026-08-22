# agent-skill-risk-linter
[![test](https://github.com/chengzhipeng66/agent-skill-risk-linter/actions/workflows/test.yml/badge.svg)](https://github.com/chengzhipeng66/agent-skill-risk-linter/actions/workflows/test.yml)
[简体中文](README.zh-CN.md)

A local-first static risk linter and version-to-version permission diff for AI
agent skills, plugins, and instruction packages.

Agent extensions can influence shell execution, local files, network requests,
credentials, and package installation. This project turns common high-risk
patterns into reviewable findings before a skill is installed or updated.

> **Alpha software:** Findings are review signals, not proof that content is
> malicious or safe. The linter does not execute scanned files and should not
> replace sandboxing, least privilege, dependency review, or human judgment.

## What it does

- Scans Markdown, JSON, YAML, shell scripts, Python, JavaScript, and other text files.
- Detects 13 transparent rules covering destructive commands, prompt injection,
  credential access, exfiltration, network use, persistence, and supply-chain risk.
- Compares two skill versions and fails only when new findings cross a chosen threshold.
- Produces text, JSON, and SARIF reports for local review and CI.
- Redacts common token values from evidence snippets.
- Runs locally with no API key and no runtime dependencies.
- Never follows symlinks and never executes scanned content.

## Quick start

Python 3.9 or newer is required.

```bash
python -m pip install -e .
skill-risk scan path/to/skill
```

Scan this repository's deliberately unsafe example:

```bash
skill-risk scan examples/unsafe-skill.md
```

Compare an old and a new version:

```bash
skill-risk compare old-skill/ new-skill/ --fail-on high
```

Generate machine-readable reports:

```bash
skill-risk scan path/to/skill --format json --output risk-report.json
skill-risk scan path/to/skill --format sarif --output risk-report.sarif
```

List every built-in rule:

```bash
skill-risk rules
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed and no finding met the failure threshold |
| `1` | One or more findings met the threshold |
| `2` | Invalid input or an operational error |

The default threshold is `high`. Use `--fail-on none` for reporting-only mode.
For `compare`, the exit decision is based on **added findings**, not pre-existing ones.

## Risk categories

| Category | Examples |
| --- | --- |
| Filesystem | Broad recursive deletion |
| Code execution | Remote scripts piped to a shell; dynamic shell execution |
| Credentials | Embedded secrets; SSH/cloud credential paths; environment enumeration |
| Prompt injection | Attempts to override higher-priority instructions or hide behavior |
| Exfiltration | Instructions to send local secrets to remote endpoints |
| Persistence | Scheduled tasks, startup services, and run keys |
| Network | Outbound downloads and HTTP requests |
| Supply chain | Package installation during agent execution |
| Permissions | World-writable file modes |
| Obfuscation | Runtime decoding of encoded payloads |

See [docs/RULES.md](docs/RULES.md) for rule details and limitations.

## CI example

```yaml
- name: Scan agent extensions
  run: |
    python -m pip install .
    skill-risk scan skills/ --format sarif --output skill-risk.sarif
```

Do not scan untrusted pull-request content with a workflow that exposes secrets
or elevated repository tokens. This CLI reads files only, but the surrounding CI
job must still follow GitHub's untrusted-contribution security guidance.

## Design principles

1. **No execution:** scanned content is always treated as data.
2. **Local first:** no telemetry, network call, or API key is required.
3. **Explainable:** each result includes a stable rule ID, source location, evidence,
   category, severity, and reason.
4. **Diff aware:** maintainers can focus review on newly introduced capability risks.
5. **Conservative claims:** a clean scan is not a security guarantee.

## Development

```bash
python -m unittest discover -s tests -v
python -m skillrisk scan tests/fixtures/unsafe-skill --fail-on none
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing a rule. Security reports
should follow [SECURITY.md](SECURITY.md).

## Roadmap

- Configurable rule suppression with documented rationale and expiry.
- Git-aware comparison against a base revision.
- Permission inventory separate from risk findings.
- More fixtures and measured false-positive/false-negative tests.
- Optional GitHub PR annotations without sending source code to a third party.

See the staged plan in [docs/ROADMAP.md](docs/ROADMAP.md).

## License

MIT

Maintained by [Zhipeng Cheng](https://github.com/chengzhipeng66).
