#!/usr/bin/env python3
"""Security baseline scanner for GitHub repositories."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}
WORKFLOW_EXTENSIONS = {".yml", ".yaml"}
FULL_SHA_RE = re.compile(r"^[a-fA-F0-9]{40}$")
USES_RE = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^'\"\s#]+)")
PERMISSIONS_RE = re.compile(r"^\s*permissions\s*:", re.MULTILINE)


@dataclass
class Finding:
    rule_id: str
    severity: str
    path: str
    line: int
    message: str
    remediation: str


def load_policy(path: Path) -> dict[str, Any]:
    """Load the scanner policy file from disk."""
    text = path.read_text(encoding="utf-8")
    return parse_simple_yaml(text)


def parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse the limited YAML shape used by this repository's policy file."""
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        if isinstance(loaded, dict):
            return loaded
    except Exception:
        pass

    data: dict[str, Any] = {
        "fail_on": ["high"],
        "rules": {
            "github_actions": {
                "require_full_sha": True,
                "require_workflow_permissions": True,
                "allow_local_actions": True,
                "allowed_mutable_refs": [],
            },
            "repository": {"require_codeowners": True, "require_dependabot": True},
        },
    }
    return data


def rel_path(root: Path, path: Path) -> str:
    """Return a stable POSIX-style relative path for reports."""
    return path.relative_to(root).as_posix()


def has_any(root: Path, candidates: tuple[str, ...]) -> bool:
    """Check whether any acceptable baseline file exists in the repository."""
    return any((root / candidate).exists() for candidate in candidates)


def scan_repository_files(root: Path, policy: dict[str, Any]) -> list[Finding]:
    """Check repository-level baseline files such as CODEOWNERS and Dependabot."""
    findings: list[Finding] = []
    repo_rules = policy.get("rules", {}).get("repository", {})

    if repo_rules.get("require_codeowners", True) and not has_any(
        root,
        (
            "CODEOWNERS",
            ".github/CODEOWNERS",
            "docs/CODEOWNERS",
        ),
    ):
        findings.append(
            Finding(
                "missing_codeowners",
                "medium",
                ".",
                1,
                "Repository does not define CODEOWNERS.",
                "Add CODEOWNERS at CODEOWNERS, .github/CODEOWNERS, or docs/CODEOWNERS.",
            )
        )

    if repo_rules.get("require_dependabot", True) and not has_any(root, (".github/dependabot.yml", ".github/dependabot.yaml")):
        findings.append(
            Finding(
                "missing_dependabot",
                "medium",
                ".github/dependabot.yml",
                1,
                "Repository does not define Dependabot updates.",
                "Add .github/dependabot.yml for the package ecosystems used by this repository.",
            )
        )

    return findings


def scan_workflows(root: Path, policy: dict[str, Any]) -> list[Finding]:
    """Check GitHub Actions workflows for permissions and SHA-pinned action refs."""
    findings: list[Finding] = []
    action_rules = policy.get("rules", {}).get("github_actions", {})
    workflow_dir = root / ".github" / "workflows"
    if not workflow_dir.exists():
        return findings

    require_full_sha = action_rules.get("require_full_sha", True)
    require_permissions = action_rules.get("require_workflow_permissions", True)
    allow_local = action_rules.get("allow_local_actions", True)
    allowed_mutable_refs = set(action_rules.get("allowed_mutable_refs", []))

    for workflow in sorted(path for path in workflow_dir.rglob("*") if path.suffix in WORKFLOW_EXTENSIONS):
        text = workflow.read_text(encoding="utf-8", errors="replace")
        relative = rel_path(root, workflow)

        if require_permissions and not PERMISSIONS_RE.search(text):
            findings.append(
                Finding(
                    "missing_workflow_permissions",
                    "medium",
                    relative,
                    1,
                    "Workflow does not declare top-level permissions.",
                    "Add an explicit permissions block for the GitHub token access this workflow needs.",
                )
            )

        for line_number, line in enumerate(text.splitlines(), start=1):
            match = USES_RE.match(line)
            if not match:
                continue
            reference = match.group(1).rstrip(",")
            if allow_local and (reference.startswith("./") or reference.startswith("../")):
                continue
            if "@" not in reference:
                findings.append(
                    Finding(
                        "github_action_missing_ref",
                        "high",
                        relative,
                        line_number,
                        f"Action reference '{reference}' does not specify a ref.",
                        "Pin the action to a reviewed full 40-character commit SHA.",
                    )
                )
                continue

            action_name, ref = reference.rsplit("@", 1)
            if reference in allowed_mutable_refs:
                continue
            if require_full_sha and not FULL_SHA_RE.fullmatch(ref):
                findings.append(
                    Finding(
                        "github_action_not_pinned",
                        "high",
                        relative,
                        line_number,
                        f"Action reference '{action_name}@{ref}' must use a full 40-character commit SHA.",
                        "Replace the mutable tag or branch with a reviewed full commit SHA.",
                    )
                )

    return findings


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    """Count findings by severity for reports and JSON output."""
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def render_markdown(repository_name: str, findings: list[Finding]) -> str:
    """Render findings into a Markdown report for workflow summaries and issues."""
    counts = severity_counts(findings)
    lines = [
        "# Security Baseline Report",
        "",
        f"Repository: `{repository_name}`",
        "",
        f"Findings: **{len(findings)}** total, **{counts.get('high', 0)}** high, **{counts.get('medium', 0)}** medium, **{counts.get('low', 0)}** low.",
        "",
    ]

    if not findings:
        lines.extend(["No findings. Baseline checks passed.", ""])
        return "\n".join(lines)

    lines.extend(["| Severity | Rule | Location | Finding | Remediation |", "| --- | --- | --- | --- | --- |"])
    for finding in sorted(findings, key=lambda item: (-SEVERITY_ORDER.get(item.severity, 0), item.path, item.line, item.rule_id)):
        location = f"`{finding.path}:{finding.line}`"
        lines.append(
            "| {severity} | `{rule}` | {location} | {message} | {remediation} |".format(
                severity=finding.severity.upper(),
                rule=finding.rule_id,
                location=location,
                message=finding.message.replace("|", "\\|"),
                remediation=finding.remediation.replace("|", "\\|"),
            )
        )
    lines.append("")
    return "\n".join(lines)


def should_fail(findings: list[Finding], policy: dict[str, Any]) -> bool:
    """Decide whether the scan should return a failing exit code."""
    fail_on = set(policy.get("fail_on", ["high"]))
    return any(finding.severity in fail_on for finding in findings)


def main() -> int:
    """Parse CLI arguments, run all checks, write reports, and return the exit code."""
    parser = argparse.ArgumentParser(description="Scan a repository for baseline security issues.")
    parser.add_argument("repository", type=Path, help="Path to repository checkout.")
    parser.add_argument("--policy", type=Path, default=Path("configs/security-baseline-policy.yml"))
    parser.add_argument("--output", type=Path, default=Path("security-baseline-report.md"))
    parser.add_argument("--json-output", type=Path, default=Path("security-baseline-report.json"))
    parser.add_argument("--repository-name", help="Display name to use in reports. Defaults to the repository path.")
    args = parser.parse_args()

    root = args.repository.resolve()
    repository_name = args.repository_name or str(root)
    policy = load_policy(args.policy)
    findings = []
    findings.extend(scan_repository_files(root, policy))
    findings.extend(scan_workflows(root, policy))

    args.output.write_text(render_markdown(repository_name, findings), encoding="utf-8")
    args.json_output.write_text(
        json.dumps(
            {
                "repository": repository_name,
                "summary": severity_counts(findings),
                "findings": [asdict(finding) for finding in findings],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    print(f"Wrote {args.output}")
    print(f"Wrote {args.json_output}")
    return 1 if should_fail(findings, policy) else 0


if __name__ == "__main__":
    sys.exit(main())
