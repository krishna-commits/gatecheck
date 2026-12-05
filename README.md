# gatecheck

Pilot tool for *Security gates or security theatre?*: do security scanners in GitHub Actions actually block insecure builds?

It finds public workflows that use Trivy, Grype, Snyk, Gitleaks, Checkov, Semgrep, Sonar or CodeQL, and classifies every scanner step:

| Class | Meaning |
| --- | --- |
| Blocking | can fail the build, nothing suppresses it, runs on push / pull_request |
| Weakened | blocks only above a high threshold (CRITICAL only, ignore-unfixed, severity-threshold=high) |
| Advisory | can never fail the build (exit code 0, `continue-on-error`, `soft_fail`, `|| true`, gate not awaited) |
| Unenforceable | runs only on schedule / manual / other events, so it can never stop a change |
| Unknown | decided by an expression, repository rules (CodeQL) or something outside the file |

## Run it (about one day for a 1,000-workflow pilot)

```bash
pip install pyyaml requests
export GITHUB_TOKEN=ghp_xxx          # Settings > Developer settings > Tokens (classic), public_repo read
python gatecheck.py collect --out data --per-tool 150   # filters: not fork/archived, >=10 stars, pushed in last 12 months
python gatecheck.py classify --data data --csv results.csv
```

`collect` can be stopped and restarted; it skips files it already has. Code search allows about 10 requests a minute, so it sleeps between pages.

## Before you quote any number

1. **Check the defaults** in `DEFAULT_BLOCKS` (top of `gatecheck.py`) against each action's README for the versions you see. The report says how many steps depend on a default.
2. **Hand-check a random sample** of about 50 rows of `results.csv` and note how many the tool got right. Report that accuracy with the numbers.
3. Keep `data/manifest.csv`: it records the repo, path and commit SHA of every file, so the pilot is reproducible.

## Test

```bash
python gatecheck.py classify --local tests/wf --csv /tmp/t.csv
```

## Pilot results (6 Dec 2026, gatecheck v0.2.0)

117 active workflows from 115 public repositories, 151 scanner steps
(forks, archived, demo repos and files GitHub never runs are excluded).

| Scanner | Workflows | Has a blocking gate | Can never fail the build |
|---|---|---|---|
| Gitleaks | 13 | 12 (92%) | 1 (8%) |
| Checkov | 16 | 14 (88%) | 2 (12%) |
| Semgrep | 19 | 16 (84%) | 3 (16%) |
| Trivy | 25 | 13 (52%) | 9 (36%) |
| Grype | 17 | 8 (47%) | 8 (47%) |
| Snyk | 15 | 7 (47%) | 8 (53%) |

Vulnerability scanners (Trivy, Grype, Snyk) never fail the build in 44% of uses (25/57),
versus 12% (6/48) for secret, code and IaC scanners.

"Has a blocking gate" includes gates limited to fixable or critical findings.
Release-only scans count as "can never fail the build" for merges. Workflows whose enforcement
depends on a caller, a config file, repository rules (CodeQL) or a required check (SonarCloud)
are reported as unclear and not counted in either column.

## Validation
- Round 1: 39/50 (78%) correct; 6 rule gaps fixed in v0.2.0, with regression tests in `tests/handcheck1/`.
- Round 2 (fresh sample): in progress.

This is a small pilot; a larger study (2,000+ workflows) is in progress.



