import fnmatch
import os
import re
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Set, Tuple

from .models import Finding, ScanStats
from .rules import RULES, Rule


DEFAULT_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "dist", "build",
    "__pycache__", ".mypy_cache", ".pytest_cache",
}

TEXT_SUFFIXES = {
    ".md", ".mdx", ".txt", ".rst", ".json", ".jsonl", ".yaml", ".yml", ".toml",
    ".ini", ".cfg", ".conf", ".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat",
    ".cmd", ".py", ".pyi", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".rb",
    ".go", ".rs", ".java", ".kt", ".kts", ".c", ".h", ".cpp", ".hpp", ".cs",
    ".xml", ".html", ".env", ".properties",
}

TEXT_FILENAMES = {
    "dockerfile", "makefile", "justfile", "skill.md", "agents.md", "claude.md",
    ".env", ".env.example", ".npmrc", ".pypirc",
}

SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)(\b(?:api[_-]?key|secret|access[_-]?token|auth[_-]?token)\s*[:=]\s*['\"]?)"
    r"([A-Za-z0-9_./+=-]{8,})"
)
KNOWN_TOKEN = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
)


def _is_text_candidate(path: Path) -> bool:
    return path.suffix.lower() in TEXT_SUFFIXES or path.name.lower() in TEXT_FILENAMES


def _matches_any(path: str, patterns: Sequence[str]) -> bool:
    normalized = path.replace(os.sep, "/")
    return any(fnmatch.fnmatch(normalized, pattern) for pattern in patterns)


def _safe_snippet(line: str) -> str:
    redacted = SENSITIVE_ASSIGNMENT.sub(r"\1<redacted>", line.strip())
    redacted = KNOWN_TOKEN.sub("<redacted-token>", redacted)
    return redacted[:240]


def _iter_files(root: Path, exclude_patterns: Sequence[str]) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    for current, dirs, files in os.walk(str(root), followlinks=False):
        dirs[:] = [d for d in dirs if d not in DEFAULT_EXCLUDED_DIRS]
        current_path = Path(current)
        for name in files:
            path = current_path / name
            try:
                relative = path.relative_to(root).as_posix()
            except ValueError:
                relative = path.name
            if not _matches_any(relative, exclude_patterns):
                yield path


def scan_path(
    target: Path,
    *,
    exclude_patterns: Sequence[str] = (),
    max_file_size: int = 1_000_000,
    enabled_rules: Optional[Set[str]] = None,
) -> Tuple[List[Finding], ScanStats]:
    # Check the user-provided path before resolve(), otherwise a symlink passed as
    # the scan root would be silently followed to its target.
    if target.is_symlink():
        return [], ScanStats(files_seen=1, files_scanned=0, files_skipped=1, bytes_scanned=0)
    target = target.resolve()
    if not target.exists():
        raise FileNotFoundError(str(target))

    rules: Iterable[Rule] = RULES
    if enabled_rules is not None:
        rules = tuple(rule for rule in RULES if rule.rule_id in enabled_rules)

    findings: List[Finding] = []
    files_seen = files_scanned = files_skipped = bytes_scanned = 0

    for path in _iter_files(target, exclude_patterns):
        files_seen += 1
        try:
            if path.is_symlink() or not path.is_file() or not _is_text_candidate(path):
                files_skipped += 1
                continue
            size = path.stat().st_size
            if size > max_file_size:
                files_skipped += 1
                continue
            raw = path.read_bytes()
            if b"\x00" in raw[:4096]:
                files_skipped += 1
                continue
            text = raw.decode("utf-8", errors="replace")
        except (OSError, PermissionError):
            files_skipped += 1
            continue

        files_scanned += 1
        bytes_scanned += len(raw)
        display_path = path.name if target.is_file() else path.relative_to(target).as_posix()
        for line_number, line in enumerate(text.splitlines(), start=1):
            for rule in rules:
                for match in rule.pattern.finditer(line):
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            severity=rule.severity,
                            category=rule.category,
                            message=f"{rule.title}: {rule.description}",
                            path=display_path,
                            line=line_number,
                            column=match.start() + 1,
                            snippet=_safe_snippet(line),
                        )
                    )

    findings.sort(key=lambda f: (f.path, f.line, f.column, f.rule_id))
    stats = ScanStats(files_seen, files_scanned, files_skipped, bytes_scanned)
    return findings, stats
