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

The 13 sample steps in `tests/wf` cover every class.
