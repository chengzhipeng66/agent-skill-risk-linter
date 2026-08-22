import json
from collections import Counter
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from .models import Finding, ScanStats
from .rules import RULES_BY_ID


def finding_identity(finding: Finding) -> Tuple[str, str, str]:
    return finding.rule_id, finding.path, " ".join(finding.snippet.split())


def diff_findings(
    before: Sequence[Finding], after: Sequence[Finding]
) -> Tuple[List[Finding], List[Finding], List[Finding]]:
    before_map = {finding_identity(item): item for item in before}
    after_map = {finding_identity(item): item for item in after}
    added = [after_map[key] for key in sorted(after_map.keys() - before_map.keys())]
    removed = [before_map[key] for key in sorted(before_map.keys() - after_map.keys())]
    unchanged = [after_map[key] for key in sorted(after_map.keys() & before_map.keys())]
    return added, removed, unchanged


def summary(findings: Iterable[Finding]) -> Dict[str, int]:
    counts = Counter(item.severity for item in findings)
    return {name: counts.get(name, 0) for name in ("critical", "high", "medium", "low", "info")}


def text_report(
    findings: Sequence[Finding],
    stats: ScanStats,
    *,
    title: str = "Scan results",
    show_empty: bool = True,
) -> str:
    lines = [title, "=" * len(title)]
    for finding in findings:
        lines.append(
            f"[{finding.severity.upper():8}] {finding.rule_id} "
            f"{finding.path}:{finding.line}:{finding.column}"
        )
        lines.append(f"  {finding.message}")
        lines.append(f"  > {finding.snippet}")
    if not findings and show_empty:
        lines.append("No matching risk patterns found.")

    counts = summary(findings)
    lines.extend(
        [
            "",
            "Summary: " + ", ".join(f"{key}={value}" for key, value in counts.items()),
            (
                f"Files: seen={stats.files_seen}, scanned={stats.files_scanned}, "
                f"skipped={stats.files_skipped}; bytes={stats.bytes_scanned}"
            ),
            "Note: Findings are review signals, not proof of malicious behavior.",
        ]
    )
    return "\n".join(lines)


def diff_text_report(
    added: Sequence[Finding],
    removed: Sequence[Finding],
    unchanged: Sequence[Finding],
    before_stats: ScanStats,
    after_stats: ScanStats,
) -> str:
    lines = ["Risk diff", "=========", ""]
    if added:
        lines.append("Added findings")
        lines.append("--------------")
        for finding in added:
            lines.append(
                f"+ [{finding.severity.upper():8}] {finding.rule_id} "
                f"{finding.path}:{finding.line}:{finding.column}"
            )
            lines.append(f"  {finding.message}")
            lines.append(f"  > {finding.snippet}")
    else:
        lines.append("No findings were added.")

    if removed:
        lines.extend(["", "Removed findings", "----------------"])
        for finding in removed:
            lines.append(
                f"- [{finding.severity.upper():8}] {finding.rule_id} "
                f"{finding.path}:{finding.line}:{finding.column}"
            )
            lines.append(f"  > {finding.snippet}")

    lines.extend(
        [
            "",
            f"Summary: added={len(added)}, removed={len(removed)}, unchanged={len(unchanged)}",
            f"Before files scanned={before_stats.files_scanned}; after={after_stats.files_scanned}",
            "Note: Findings are review signals, not proof of malicious behavior.",
        ]
    )
    return "\n".join(lines)


def json_report(
    findings: Sequence[Finding],
    stats: ScanStats,
    *,
    target: str,
    metadata: Optional[Mapping[str, object]] = None,
) -> str:
    payload: Dict[str, object] = {
        "schema_version": "1.0",
        "target": target,
        "summary": summary(findings),
        "stats": stats.to_dict(),
        "findings": [item.to_dict() for item in findings],
    }
    if metadata:
        payload["metadata"] = dict(metadata)
    return json.dumps(payload, indent=2, ensure_ascii=False)


def diff_json_report(
    added: Sequence[Finding],
    removed: Sequence[Finding],
    unchanged: Sequence[Finding],
    before_stats: ScanStats,
    after_stats: ScanStats,
    *,
    before_target: str,
    after_target: str,
) -> str:
    payload = {
        "schema_version": "1.0",
        "before_target": before_target,
        "after_target": after_target,
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "unchanged": len(unchanged),
            "added_by_severity": summary(added),
        },
        "stats": {"before": before_stats.to_dict(), "after": after_stats.to_dict()},
        "added": [item.to_dict() for item in added],
        "removed": [item.to_dict() for item in removed],
        "unchanged": [item.to_dict() for item in unchanged],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def sarif_report(findings: Sequence[Finding], *, target: str) -> str:
    used_rule_ids: Set[str] = {finding.rule_id for finding in findings}
    rules = []
    for rule_id in sorted(used_rule_ids):
        rule = RULES_BY_ID[rule_id]
        rules.append(
            {
                "id": rule.rule_id,
                "name": rule.title.replace(" ", ""),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "properties": {"security-severity": rule.severity, "category": rule.category},
            }
        )

    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    results = []
    for finding in findings:
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": level[finding.severity],
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.path},
                            "region": {
                                "startLine": finding.line,
                                "startColumn": finding.column,
                                "snippet": {"text": finding.snippet},
                            },
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": finding.fingerprint},
            }
        )

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-skill-risk-linter",
                        "informationUri": "https://github.com/chengzhipeng66/agent-skill-risk-linter",
                        "rules": rules,
                    }
                },
                "automationDetails": {"description": {"text": f"Scan of {target}"}},
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
