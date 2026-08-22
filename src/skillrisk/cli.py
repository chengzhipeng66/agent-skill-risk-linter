import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence

from . import __version__
from .models import SEVERITY_ORDER
from .reporting import (
    diff_findings,
    diff_json_report,
    diff_text_report,
    json_report,
    sarif_report,
    text_report,
)
from .rules import RULES
from .scanner import scan_path


def _add_scan_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="Exclude a relative path glob (repeatable).")
    parser.add_argument("--max-file-size", type=int, default=1_000_000, metavar="BYTES", help="Skip files larger than this size (default: 1000000).")
    parser.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="high", help="Return exit code 1 at or above this severity (default: high).")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skill-risk",
        description="Static risk linter and permission diff for AI agent skills and plugins.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="Scan a file or directory.")
    scan.add_argument("target", type=Path)
    scan.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    scan.add_argument("--output", type=Path, help="Write the report to a file instead of stdout.")
    _add_scan_options(scan)

    compare = subparsers.add_parser("compare", help="Compare risk findings between two files or directories.")
    compare.add_argument("before", type=Path)
    compare.add_argument("after", type=Path)
    compare.add_argument("--format", choices=["text", "json"], default="text")
    compare.add_argument("--output", type=Path, help="Write the report to a file instead of stdout.")
    _add_scan_options(compare)

    rules = subparsers.add_parser("rules", help="List built-in rules.")
    rules.add_argument("--format", choices=["text", "json"], default="text")
    return parser


def _should_fail(findings: Sequence[object], threshold: str) -> bool:
    if threshold == "none":
        return False
    minimum = SEVERITY_ORDER[threshold]
    return any(SEVERITY_ORDER[getattr(item, "severity")] >= minimum for item in findings)


def _write_report(report: str, output: Optional[Path]) -> None:
    if output is None:
        print(report)
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(report + "\n", encoding="utf-8")


def _run_scan(args: argparse.Namespace) -> int:
    findings, stats = scan_path(
        args.target,
        exclude_patterns=args.exclude,
        max_file_size=args.max_file_size,
    )
    if args.format == "json":
        report = json_report(findings, stats, target=str(args.target))
    elif args.format == "sarif":
        report = sarif_report(findings, target=str(args.target))
    else:
        report = text_report(findings, stats)
    _write_report(report, args.output)
    return 1 if _should_fail(findings, args.fail_on) else 0


def _run_compare(args: argparse.Namespace) -> int:
    before, before_stats = scan_path(
        args.before,
        exclude_patterns=args.exclude,
        max_file_size=args.max_file_size,
    )
    after, after_stats = scan_path(
        args.after,
        exclude_patterns=args.exclude,
        max_file_size=args.max_file_size,
    )
    added, removed, unchanged = diff_findings(before, after)
    if args.format == "json":
        report = diff_json_report(
            added,
            removed,
            unchanged,
            before_stats,
            after_stats,
            before_target=str(args.before),
            after_target=str(args.after),
        )
    else:
        report = diff_text_report(added, removed, unchanged, before_stats, after_stats)
    _write_report(report, args.output)
    return 1 if _should_fail(added, args.fail_on) else 0


def _run_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        import json

        payload = [
            {
                "id": rule.rule_id,
                "severity": rule.severity,
                "category": rule.category,
                "title": rule.title,
                "description": rule.description,
            }
            for rule in RULES
        ]
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for rule in RULES:
            print(f"{rule.rule_id}  {rule.severity.upper():8}  {rule.category:15}  {rule.title}")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            return _run_scan(args)
        if args.command == "compare":
            return _run_compare(args)
        if args.command == "rules":
            return _run_rules(args)
    except FileNotFoundError as exc:
        parser.error(f"target does not exist: {exc}")
    except (OSError, ValueError) as exc:
        print(f"skill-risk: error: {exc}", file=sys.stderr)
        return 2
    return 2

