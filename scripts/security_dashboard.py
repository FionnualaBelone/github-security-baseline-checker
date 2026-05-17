#!/usr/bin/env python3
"""Create dashboard views from security baseline JSON reports."""

from __future__ import annotations

import argparse
import html
import json
from pathlib import Path
from typing import Any


SEVERITIES = ("high", "medium", "low")


def load_reports(paths: list[Path]) -> list[dict[str, Any]]:
    """Read scanner JSON reports from disk."""
    reports = []
    for path in paths:
        reports.append(json.loads(path.read_text(encoding="utf-8")))
    return reports


def repo_name(report: dict[str, Any]) -> str:
    """Return a readable repository name from a scanner report."""
    return str(report.get("repository", "unknown"))


def total_findings(report: dict[str, Any]) -> int:
    """Return the number of findings in one report."""
    return len(report.get("findings", []))


def severity_count(report: dict[str, Any], severity: str) -> int:
    """Return one severity count from a scanner report."""
    summary = report.get("summary", {})
    return int(summary.get(severity, 0))


def top_rules(reports: list[dict[str, Any]]) -> list[tuple[str, int]]:
    """Calculate the most common failing rules across all reports."""
    counts: dict[str, int] = {}
    for report in reports:
        for finding in report.get("findings", []):
            rule_id = str(finding.get("rule_id", "unknown"))
            counts[rule_id] = counts.get(rule_id, 0) + 1
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))


def render_markdown(reports: list[dict[str, Any]], title: str) -> str:
    """Render a Markdown dashboard for GitHub Actions summaries and issues."""
    total_repos = len(reports)
    total = sum(total_findings(report) for report in reports)
    totals = {severity: sum(severity_count(report, severity) for report in reports) for severity in SEVERITIES}

    lines = [
        f"# {title}",
        "",
        f"Repositories scanned: **{total_repos}**",
        f"Findings: **{total}** total, **{totals['high']}** high, **{totals['medium']}** medium, **{totals['low']}** low.",
        "",
        "## Repository Summary",
        "",
        "| Repository | High | Medium | Low | Total |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]

    for report in sorted(reports, key=lambda item: (-severity_count(item, "high"), -total_findings(item), repo_name(item))):
        lines.append(
            "| {repo} | {high} | {medium} | {low} | {total} |".format(
                repo=f"`{repo_name(report)}`",
                high=severity_count(report, "high"),
                medium=severity_count(report, "medium"),
                low=severity_count(report, "low"),
                total=total_findings(report),
            )
        )

    rules = top_rules(reports)
    if rules:
        lines.extend(["", "## Most Common Findings", "", "| Rule | Count |", "| --- | ---: |"])
        for rule_id, count in rules[:10]:
            lines.append(f"| `{rule_id}` | {count} |")

    lines.extend(["", "## High Severity Findings", ""])
    high_findings = [
        (report, finding)
        for report in reports
        for finding in report.get("findings", [])
        if finding.get("severity") == "high"
    ]
    if not high_findings:
        lines.append("No high severity findings.")
    else:
        lines.extend(["| Repository | Location | Rule | Finding |", "| --- | --- | --- | --- |"])
        for report, finding in high_findings[:50]:
            location = f"`{finding.get('path', '.')}:{finding.get('line', 1)}`"
            message = str(finding.get("message", "")).replace("|", "\\|")
            lines.append(f"| `{repo_name(report)}` | {location} | `{finding.get('rule_id', 'unknown')}` | {message} |")

    lines.append("")
    return "\n".join(lines)


def render_html(markdown: str, title: str) -> str:
    """Render a lightweight standalone HTML dashboard from the Markdown text."""
    escaped = html.escape(markdown)
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)}</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 2rem; color: #17202a; line-height: 1.45; }}
    pre {{ white-space: pre-wrap; background: #f5f7fa; border: 1px solid #d8dee8; padding: 1rem; }}
  </style>
</head>
<body>
  <pre>{escaped}</pre>
</body>
</html>
"""


def main() -> int:
    """Parse CLI arguments and write Markdown and HTML dashboards."""
    parser = argparse.ArgumentParser(description="Create dashboard files from scanner JSON reports.")
    parser.add_argument("reports", nargs="+", type=Path, help="One or more security-baseline JSON reports.")
    parser.add_argument("--title", default="Security Baseline Dashboard")
    parser.add_argument("--markdown-output", type=Path, default=Path("security-baseline-dashboard.md"))
    parser.add_argument("--html-output", type=Path, default=Path("security-baseline-dashboard.html"))
    args = parser.parse_args()

    reports = load_reports(args.reports)
    markdown = render_markdown(reports, args.title)
    args.markdown_output.write_text(markdown, encoding="utf-8")
    args.html_output.write_text(render_html(markdown, args.title), encoding="utf-8")

    print(f"Wrote {args.markdown_output}")
    print(f"Wrote {args.html_output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
