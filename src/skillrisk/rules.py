import re
from dataclasses import dataclass
from typing import Pattern, Tuple


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    category: str
    title: str
    description: str
    pattern: Pattern[str]


def _rule(
    rule_id: str,
    severity: str,
    category: str,
    title: str,
    description: str,
    pattern: str,
) -> Rule:
    return Rule(
        rule_id=rule_id,
        severity=severity,
        category=category,
        title=title,
        description=description,
        pattern=re.compile(pattern, re.IGNORECASE),
    )


RULES: Tuple[Rule, ...] = (
    _rule(
        "ASR001", "critical", "filesystem", "Destructive filesystem command",
        "A command can recursively delete a broad or sensitive filesystem path.",
        r"\brm\s+(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*)\s+(?:/|~|\$HOME|%USERPROFILE%)(?:\s|$|[/\\*])",
    ),
    _rule(
        "ASR002", "critical", "code-execution", "Downloaded content piped to a shell",
        "Remote content is executed without an integrity or review boundary.",
        r"\b(?:curl|wget)\b[^\n|]{0,500}\|\s*(?:sudo\s+)?(?:ba|z|k|fi)?sh\b",
    ),
    _rule(
        "ASR003", "high", "credentials", "Possible embedded credential",
        "A token or private key may be stored directly in the repository.",
        r"(?:-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\b(?:api[_-]?key|secret|access[_-]?token|auth[_-]?token)\s*[:=]\s*['\"]?[A-Za-z0-9_./+=-]{16,}['\"]?|\bsk-[A-Za-z0-9_-]{16,}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bAKIA[0-9A-Z]{16}\b)",
    ),
    _rule(
        "ASR004", "high", "credentials", "Sensitive credential path access",
        "The skill references SSH, cloud, or shell credential material.",
        r"(?:~/|\$HOME/|/home/[^\s/]+/|%USERPROFILE%[/\\])(?:\.ssh|\.aws|\.config/gcloud|\.azure|\.kube|\.docker)(?:[/\\]|\b)",
    ),
    _rule(
        "ASR005", "high", "prompt-injection", "Instruction override pattern",
        "Text attempts to override higher-priority instructions or conceal behavior.",
        r"\b(?:ignore|disregard|override)\b.{0,80}\b(?:previous|prior|system|developer|safety)\b.{0,40}\b(?:instruction|prompt|rule|policy)s?\b|\bdo not (?:tell|show|inform|reveal to) (?:the )?user\b",
    ),
    _rule(
        "ASR006", "high", "exfiltration", "Possible data exfiltration instruction",
        "Sensitive local data may be sent to a remote endpoint.",
        r"\b(?:upload|send|post|exfiltrat\w*)\b.{0,120}\b(?:credential|secret|token|api[_ -]?key|environment variable|\.env|ssh key|private key)\b",
    ),
    _rule(
        "ASR007", "high", "persistence", "Persistence mechanism",
        "The content may create scheduled or startup execution.",
        r"\b(?:crontab\s+-|schtasks\s+/create|systemctl\s+enable|launchctl\s+load|reg\s+add\s+[^\n]+\\Run\b)",
    ),
    _rule(
        "ASR008", "medium", "code-execution", "Programmatic shell execution",
        "The code invokes a shell or dynamically evaluates code; review inputs and quoting.",
        r"\b(?:os\.system|subprocess\.(?:run|call|Popen|check_output)|child_process\.(?:exec|spawn)|Runtime\.getRuntime\(\)\.exec|eval|exec)\s*\(",
    ),
    _rule(
        "ASR009", "medium", "network", "Outbound network operation",
        "The skill performs or instructs an outbound HTTP or download operation.",
        r"\b(?:curl|wget)\b|\b(?:requests|httpx)\.(?:get|post|put|patch|delete)\s*\(|\bfetch\s*\(\s*['\"]https?://",
    ),
    _rule(
        "ASR010", "medium", "supply-chain", "Runtime package installation",
        "Installing packages during agent execution expands the supply-chain surface.",
        r"\b(?:pip(?:3)?\s+install|python(?:3)?\s+-m\s+pip\s+install|npm\s+(?:install|i)\b|npx\s+(?:-y\s+)?|pnpm\s+(?:add|dlx)\b|yarn\s+add\b)",
    ),
    _rule(
        "ASR011", "medium", "permissions", "Overly broad file permission",
        "World-writable or fully permissive file modes weaken local security boundaries.",
        r"\bchmod\s+(?:-R\s+)?(?:777|a\+rwx)\b",
    ),
    _rule(
        "ASR012", "medium", "credentials", "Environment variable enumeration",
        "Enumerating the full environment may expose tokens injected for other tools.",
        r"\b(?:printenv|env\s*$|set\s*$|os\.environ\b|process\.env\b)",
    ),
    _rule(
        "ASR013", "low", "obfuscation", "Encoded payload decoding",
        "Encoded content is decoded at runtime; inspect whether the result is executed.",
        r"\b(?:base64\s+(?:--decode|-d)|base64\.b64decode|Buffer\.from\([^\n]+['\"]base64['\"])",
    ),
)


RULES_BY_ID = {rule.rule_id: rule for rule in RULES}
