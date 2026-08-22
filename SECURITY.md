# Security policy

## Supported versions

Until the first stable release, only the latest release on the default branch is
supported with security fixes.

## Reporting a vulnerability

Do not open a public issue for a vulnerability that could put users at immediate
risk. Use GitHub's private vulnerability reporting feature after the repository
is published. If that feature is unavailable, contact the maintainer through the
private address listed in the GitHub profile and include only the minimum evidence
needed to reproduce the problem.

Please include:

- affected version or commit;
- impact and realistic attack path;
- a minimal, non-destructive reproduction;
- suggested mitigation, if known.

Never include real API keys, private repository content, or active malicious
payloads. The maintainer will acknowledge a complete report, assess severity,
prepare a fix, and coordinate disclosure when practical. Response-time promises
will be added once the project has stable maintainer capacity.

## Project threat model

The scanner processes untrusted repositories. Its primary risks include parser or
regex denial of service, path traversal, symlink escapes, accidental execution,
sensitive evidence in reports, malicious fixtures, and compromised dependencies or
CI actions. The current implementation mitigates these risks by using no runtime
dependencies, never executing input, not following symlinks, limiting file size,
truncating evidence, redacting common token formats, and making no network requests.

The tool does not claim to prove that a skill is safe. Users should scan in a
low-privilege environment and review findings before installation.
