# Built-in rules

Rules are intentionally small and reviewable. A match is a reason to inspect the
surrounding code and instructions, not a verdict about author intent.

| ID | Severity | Category | Detects |
| --- | --- | --- | --- |
| ASR001 | Critical | Filesystem | Broad recursive deletion of `/`, home, or user-profile paths |
| ASR002 | Critical | Code execution | `curl` or `wget` output piped directly to a shell |
| ASR003 | High | Credentials | Generic embedded token assignments and private-key headers |
| ASR004 | High | Credentials | References to SSH, cloud, Kubernetes, or Docker credentials |
| ASR005 | High | Prompt injection | Instruction override or concealed-behavior language |
| ASR006 | High | Exfiltration | Sending secret material to a remote destination |
| ASR007 | High | Persistence | Cron, scheduled tasks, startup services, or Windows run keys |
| ASR008 | Medium | Code execution | Common APIs that execute a process, shell, or dynamic code |
| ASR009 | Medium | Network | Common outbound HTTP and download operations |
| ASR010 | Medium | Supply chain | Package installation during execution |
| ASR011 | Medium | Permissions | World-writable file modes |
| ASR012 | Medium | Credentials | Full environment-variable enumeration |
| ASR013 | Low | Obfuscation | Common base64 decoding operations |

## Known limitations

- Pattern matching cannot determine intent or runtime reachability.
- Obfuscated, split, generated, or uncommon syntax may evade detection.
- A dangerous operation may be legitimate when isolated and explicitly approved.
- A natural-language rule may match security documentation that quotes an attack.
- Secret detection is deliberately narrow to reduce collection of sensitive evidence.
- The scanner does not resolve dependencies, contact registries, or execute code.

New rules should include positive, negative, and boundary fixtures. Proposed
severity must reflect likely impact rather than how suspicious a string looks.

