# GitHub Security Baseline Automation

This repository contains a GitHub Actions based security baseline check designed to run across many repositories with a low amount of developer friction.

The automation focuses on repository hygiene that is cheap to detect and expensive to miss:

- GitHub Actions must be pinned to full commit SHAs, not mutable tags such as `@v4`.
- Workflows should explicitly declare GitHub token `permissions` so they do not rely on repository defaults.
- Repositories should have `CODEOWNERS`.
- Repositories should have Dependabot configuration.

## Why This Problem

I prioritised GitHub Actions and repository hygiene because CI/CD workflows are a high-leverage security boundary. A small number of cheap checks can catch risky patterns across many repositories without introducing heavy tooling or slowing teams down.

For example, if a workflow imports an action using a mutable ref like `actions/checkout@v4`, that ref can move over time. Pinning to a full SHA makes the executed code reviewable and repeatable. The same baseline also catches missing ownership and dependency update hygiene, which are common gaps across large organisations.

This is intentionally not exhaustive. The goal is to create useful, actionable output that teams can adopt quickly, then harden over time.

## Repository Layout

```text
.github/workflows/security-baseline-reusable.yml  # reusable scanner workflow for one repository
.github/workflows/security-baseline-fleet.yml     # scheduled/manual central fan-out workflow
configs/security-baseline-policy.yml              # policy-as-code rules used by the scanner
docs/checks/*.txt                                 # plain-English explainer for each active check
scripts/security_baseline_scan.py                 # dependency-free scanner
scripts/security_dashboard.py                     # dashboard generator for scan JSON output
examples/insecure-workflow.yml                    # sample input demonstrating detections
```

## How It Works

### Reusable workflow

`.github/workflows/security-baseline-reusable.yml` accepts a target repository, clones it, runs the scanner, writes a Markdown summary to the workflow run, and optionally opens or updates a tracking issue in the target repository when findings are present.

It does not rely on third-party GitHub Actions. The workflow uses shell, Python, `git`, and the GitHub CLI already available on hosted runners, which avoids the bootstrap problem of needing to pin actions inside the security scanner itself.

The workflow also builds a small dashboard from the JSON scan result. The dashboard appears in the GitHub Actions job summary and in the tracking issue, showing repository totals, severity counts, common failing rules, and high-severity findings.

When a tracking issue is created or updated, the workflow adds it to the GitHub Project named `security test` by default. Set the `project_name` workflow input to another Project title, or to an empty value to skip Project attachment. The token used as `SECURITY_BASELINE_TOKEN` must have permission to edit issues and add items to GitHub Projects.

### Fleet workflow

`.github/workflows/security-baseline-fleet.yml` runs on a schedule or manually. By default, it queries the GitHub API for all non-archived repositories in the selected organisation and calls the reusable workflow for each repository in a matrix.

The fleet workflow also builds an aggregate dashboard in the GitHub Actions job summary. It shows the number of repositories scanned, total findings by severity, the most common failing rules, and the highest-priority findings across the fleet.

The included schedule is only an example. In a real environment, the right cadence depends on repository count, team ownership, token limits, and how quickly teams are expected to respond. The workflow can also be run manually, and the same scanner can be wired into pull request or push workflows for more immediate feedback.

If this were used as an enforcement control, GitHub branch protection or rulesets should require the security baseline workflow to pass before changes are merged to `master`. A workflow cannot approve or reject a push that has already happened, so enforcement is normally done by protecting the branch and requiring the check before merge.

Manual runs can provide an organisation name:

```text
octo-org
```

Manual runs can also override discovery with a specific JSON repository list:

```json
["octo-org/service-a", "octo-org/service-b", "octo-org/platform-tools"]
```

## Running Locally

Scan the current checkout:

```powershell
python scripts/security_baseline_scan.py . --policy configs/security-baseline-policy.yml --output security-baseline-report.md --json-output security-baseline-report.json
```

The command exits non-zero when high-severity findings are present.

Use `--repository-name OWNER/REPO` when scanning a cloned checkout but you want reports and dashboards to show the GitHub repository name instead of the local filesystem path.

Build a dashboard from one or more JSON reports:

```powershell
python scripts/security_dashboard.py security-baseline-report.json --markdown-output security-baseline-dashboard.md --html-output security-baseline-dashboard.html
```

## Example Finding

For a workflow step like:

```yaml
- uses: actions/checkout@v4
```

The scanner reports: 

```text
HIGH github_action_not_pinned
.github/workflows/build.yml:12
Action reference 'actions/checkout@v4' must use a full 40-character commit SHA.
```

The expected fix is to review the action version and replace the mutable tag with a full commit SHA:

```yaml
- uses: actions/checkout@692973e3d937129bcbf40652eb9f2f61becf3332
```

## Trade-Offs

- The scanner uses Python standard-library parsing plus focused checks instead of pulling in heavyweight scanners. This makes it portable and easy to run anywhere, but less comprehensive than Semgrep, CodeQL, or a commercial security platform.
- The workflow creates actionable summaries and optional tracking issues, but it does not block merges by default. For initial rollout, visibility is usually easier to adopt than hard enforcement.
- The dashboard is intentionally simple Markdown/HTML generated from JSON reports. This keeps it portable, but a production rollout would likely publish the data to GitHub Pages, a SIEM, or a BI dashboard.
- The SHA pinning rule is strict for third-party actions and intentionally allows local actions such as `./.github/actions/build`.

## Scaling and Production Hardening

To productionise this:

- Store the repository list in an org-owned inventory file or query it from the GitHub API by topic/team.
- Protect the reusable workflow repository so only the security team can modify the scanner.
- Run in observation mode first, then make high-severity findings required checks for sensitive repositories.
- Add allowlists with expiry dates for known exceptions.
- Add SARIF output and upload it to code scanning.
- Supplement this baseline with CodeQL, Semgrep, secret scanning, or GitHub dependency alert APIs once teams are ready for deeper coverage.
- Pin and periodically review every external action used by other organisation workflows.
