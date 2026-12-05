#!/usr/bin/env python3
"""
gatecheck - pilot tool for "Security gates or security theatre?"

Finds GitHub Actions workflows that run security scanners and classifies each
scanner step as Blocking / Weakened / Advisory / Unenforceable / Unknown,
following the Paper A codebook.

Usage
  export GITHUB_TOKEN=ghp_...            # a classic token with public_repo read is enough
  python gatecheck.py collect --out data --per-tool 150
  python gatecheck.py classify --data data --csv results.csv
  python gatecheck.py classify --local path/to/.github/workflows --csv local.csv

Only the Python standard library, PyYAML and requests are needed.
"""
import argparse, csv, json, os, re, sys, time
from collections import Counter, defaultdict
from datetime import datetime, timezone

import yaml

# ---------------------------------------------------------------- scanners

# (tool name, matcher on `uses:` value, matcher on `run:` text)
TOOLS = [
    ("Trivy",    r"^aquasecurity/trivy-action",                 r"\btrivy\s+(image|fs|repo|config|sbom|k8s|rootfs)\b"),
    ("Grype",    r"^anchore/scan-action",                       r"\bgrype\s+\S"),
    ("Snyk",     r"^snyk/actions/",                             r"\bsnyk\s+(test|container\s+test|iac\s+test|code\s+test)\b"),
    ("Gitleaks", r"^(gitleaks|zricethezav)/gitleaks-action",    r"\bgitleaks\s+(detect|protect|git|dir)\b"),
    ("Checkov",  r"^bridgecrewio/checkov-action",               r"\bcheckov\s+(-d|--directory|-f|--file)\b"),
    ("Semgrep",  r"^(returntocorp|semgrep)/semgrep-action",     r"\bsemgrep\s+(ci|scan|--config)\b"),
    ("Sonar",    r"^SonarSource/(sonarcloud-github-action|sonarqube-scan-action|sonarqube-quality-gate-action)",
                 r"\bsonar-scanner\b"),
    ("CodeQL",   r"^github/codeql-action/analyze",              None),
]

# Defaults that decide the class when a parameter is absent.
# CHECK THESE against each action's README before you publish numbers.
DEFAULT_BLOCKS = {
    "Trivy": False,     # trivy-action exit-code defaults to 0
    "Grype": True,      # scan-action fail-build: verify the default for the version used
    "Snyk": True,       # snyk exits non-zero when issues are found
    "Gitleaks": True,   # fails when leaks are found
    "Checkov": True,    # fails on failed checks unless soft_fail
    "Semgrep": True,    # semgrep ci exits non-zero on blocking findings
    "Sonar": False,     # report-only unless the quality gate is awaited
}

GATING_EVENTS = {"push", "pull_request", "pull_request_target", "merge_group"}
SUPPRESS_RUN = re.compile(r"(\|\|\s*(true|:|exit\s+0)\b|;\s*exit\s+0\b|set\s+\+e\b)")
EXPR = re.compile(r"\$\{\{")


def truthy(v):
    return str(v).strip().lower() in {"true", "1", "yes"}


def get_events(doc):
    # PyYAML (YAML 1.1) reads the key `on` as boolean True
    on = doc.get("on", doc.get(True))
    if on is None:
        return set()
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(e) for e in on}
    if isinstance(on, dict):
        return {str(k) for k in on.keys()}
    return set()


def identify(step):
    uses = str(step.get("uses", "") or "")
    run = str(step.get("run", "") or "")
    for name, u_re, r_re in TOOLS:
        if uses and re.search(u_re, uses, re.I):
            return name, "uses"
        if run and r_re and re.search(r_re, run, re.I):
            return name, "run"
    return None, None


def classify_step(tool, how, step, job, events):
    """Return (class, reason, relies_on_default)."""
    w = step.get("with", {}) or {}
    run = str(step.get("run", "") or "")
    args = " ".join(str(w.get(k, "")) for k in ("args", "extra_args", "command", "scanArgs")) + " " + run

    if not (events & GATING_EVENTS):
        return "Unenforceable", "only runs on " + (",".join(sorted(events)) or "unknown events"), False
    for scope, obj in (("step", step), ("job", job)):
        coe = obj.get("continue-on-error")
        if coe is not None:
            if EXPR.search(str(coe)):
                return "Unknown", f"{scope} continue-on-error is an expression", False
            if truthy(coe):
                return "Advisory", f"{scope} continue-on-error: true", False
    if how == "run" and SUPPRESS_RUN.search(run):
        return "Advisory", "failure suppressed in run command", False

    if tool == "CodeQL":
        return "Unknown", "enforced by repository rules, not the YAML", False

    if tool == "Trivy":
        if how == "uses":
            ec = w.get("exit-code")
            if ec is None:
                return "Advisory", "exit-code not set (default 0)", True
            if EXPR.search(str(ec)):
                return "Unknown", "exit-code is an expression", False
            if str(ec).strip() == "0":
                return "Advisory", "exit-code: 0", False
            sev = str(w.get("severity", "")).upper()
            if sev and set(s.strip() for s in sev.split(",")) <= {"CRITICAL"}:
                return "Weakened", "blocks on CRITICAL only", False
            if truthy(w.get("ignore-unfixed", False)):
                return "Weakened", "ignore-unfixed: true", False
            return "Blocking", "exit-code set non-zero", False
        m = re.search(r"--exit-code[ =](\S+)", run)
        if not m:
            return "Advisory", "trivy CLI without --exit-code (default 0)", True
        if m.group(1) == "0":
            return "Advisory", "--exit-code 0", False
        if re.search(r"--severity[ =]CRITICAL(\s|$)", run):
            return "Weakened", "blocks on CRITICAL only", False
        if "--ignore-unfixed" in run:
            return "Weakened", "--ignore-unfixed", False
        return "Blocking", "--exit-code non-zero", False

    if tool == "Grype":
        fb = w.get("fail-build")
        if fb is None and how == "uses":
            cls = "Blocking" if DEFAULT_BLOCKS["Grype"] else "Advisory"
            return cls, "fail-build not set (default)", True
        if how == "run":
            if re.search(r"--fail-on[ =](\w+)", run):
                sev = re.search(r"--fail-on[ =](\w+)", run).group(1).lower()
                return ("Weakened" if sev == "critical" else "Blocking"), f"--fail-on {sev}", False
            return "Advisory", "grype CLI without --fail-on", False
        if EXPR.search(str(fb)):
            return "Unknown", "fail-build is an expression", False
        if not truthy(fb):
            return "Advisory", "fail-build: false", False
        if str(w.get("severity-cutoff", "")).lower() == "critical":
            return "Weakened", "severity-cutoff: critical", False
        return "Blocking", "fail-build: true", False

    if tool == "Checkov":
        sf = w.get("soft_fail")
        if sf is not None and truthy(sf):
            return "Advisory", "soft_fail: true", False
        if w.get("soft_fail_on") or "--soft-fail" in args:
            return "Weakened", "soft-fail on some checks", False
        if w.get("skip_check") or "--skip-check" in args:
            return "Weakened", "checks skipped", False
        return "Blocking", "no soft_fail", sf is None

    if tool == "Snyk":
        m = re.search(r"--severity-threshold[ =](\w+)", args)
        if m and m.group(1).lower() in {"high", "critical"}:
            return "Weakened", f"--severity-threshold={m.group(1)}", False
        return "Blocking", "snyk fails on issues", True

    if tool == "Gitleaks":
        return "Blocking", "fails on detected leaks", True

    if tool == "Semgrep":
        if "semgrep scan" in args and "--error" not in args:
            return "Advisory", "semgrep scan without --error", False
        return "Blocking", "semgrep ci / --error", True

    if tool == "Sonar":
        if "quality-gate-action" in str(step.get("uses", "")):
            return "Blocking", "quality gate action", False
        if re.search(r"sonar\.qualitygate\.wait\s*=\s*true", args, re.I):
            return "Blocking", "sonar.qualitygate.wait=true", False
        return "Advisory", "quality gate not awaited", True

    return "Unknown", "no rule", False


def analyse_workflow(text, meta):
    rows = []
    try:
        doc = yaml.safe_load(text)
    except Exception as e:
        return [dict(meta, tool="", how="", job="", step="", cls="ParseError", reason=str(e)[:80], default="")]
    if not isinstance(doc, dict):
        return rows
    events = get_events(doc)
    for job_id, job in (doc.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        if "uses" in job and "steps" not in job:   # reusable workflow call: cannot resolve here
            continue
        for i, step in enumerate(job.get("steps") or []):
            if not isinstance(step, dict):
                continue
            tool, how = identify(step)
            if not tool:
                continue
            cls, reason, dflt = classify_step(tool, how, step, job, events)
            rows.append(dict(meta, tool=tool, how=how, job=job_id,
                             step=str(step.get("name") or step.get("uses") or f"step{i}")[:60],
                             cls=cls, reason=reason, default="yes" if dflt else ""))
    return rows


# ---------------------------------------------------------------- collection (GitHub API)

def gh(session, url, params=None):
    while True:
        r = session.get(url, params=params, timeout=30)
        if r.status_code in (403, 429) and "rate limit" in r.text.lower():
            reset = int(r.headers.get("X-RateLimit-Reset", time.time() + 60))
            wait = max(5, reset - int(time.time()) + 2)
            print(f"  rate limited, sleeping {wait}s", file=sys.stderr)
            time.sleep(wait)
            continue
        r.raise_for_status()
        return r


def collect(out, per_tool, min_stars, months):
    import requests
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        sys.exit("Set GITHUB_TOKEN first (code search needs authentication).")
    s = requests.Session()
    s.headers.update({"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"})
    os.makedirs(os.path.join(out, "workflows"), exist_ok=True)
    manifest_path = os.path.join(out, "manifest.csv")
    seen, repo_cache = set(), {}
    if os.path.exists(manifest_path):
        with open(manifest_path) as f:
            seen = {r["file"] for r in csv.DictReader(f)}
    mf = open(manifest_path, "a", newline="")
    mw = csv.DictWriter(mf, fieldnames=["file", "repo", "path", "sha", "stars", "query", "fetched_at"])
    if not seen:
        mw.writeheader()
    queries = ["aquasecurity/trivy-action", "anchore/scan-action", "gitleaks/gitleaks-action",
               "bridgecrewio/checkov-action", "snyk/actions", "semgrep ci",
               "SonarSource/sonarcloud-github-action", "trivy image --exit-code"]
    cutoff = time.time() - months * 30 * 86400
    skip_name = re.compile(r"(demo|example|sample|test|template|tutorial|workshop|course)", re.I)
    for q in queries:
        got, page = 0, 1
        print(f"query: {q}", file=sys.stderr)
        while got < per_tool and page <= 10:
            r = gh(s, "https://api.github.com/search/code",
                   {"q": f'"{q}" path:.github/workflows', "per_page": 100, "page": page})
            items = r.json().get("items", [])
            if not items:
                break
            for it in items:
                repo = it["repository"]["full_name"]
                key = f"{repo.replace('/', '__')}__{it['path'].replace('/', '__')}"
                if key in seen or skip_name.search(repo):
                    continue
                if repo not in repo_cache:
                    meta = gh(s, f"https://api.github.com/repos/{repo}").json()
                    repo_cache[repo] = meta
                meta = repo_cache[repo]
                pushed = datetime.fromisoformat(meta["pushed_at"].replace("Z", "+00:00")).timestamp()
                if meta.get("fork") or meta.get("archived") or meta.get("stargazers_count", 0) < min_stars or pushed < cutoff:
                    continue
                branch = meta.get("default_branch", "main")
                head = gh(s, f"https://api.github.com/repos/{repo}/commits/{branch}").json()["sha"]
                raw = gh(s, f"https://raw.githubusercontent.com/{repo}/{head}/{it['path']}").text
                with open(os.path.join(out, "workflows", key), "w") as f:
                    f.write(raw)
                mw.writerow(dict(file=key, repo=repo, path=it["path"], sha=head,
                                 stars=meta.get("stargazers_count", 0), query=q,
                                 fetched_at=datetime.now(timezone.utc).isoformat(timespec="seconds")))
                mf.flush()
                seen.add(key)
                got += 1
                if got >= per_tool:
                    break
            page += 1
            time.sleep(6)      # code search allows ~10 requests per minute
        print(f"  kept {got}", file=sys.stderr)
    mf.close()


# ---------------------------------------------------------------- report

def report(rows, out_csv):
    fields = ["repo", "path", "sha", "stars", "tool", "how", "job", "step", "cls", "reason", "default"]
    with open(out_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    steps = [r for r in rows if r["cls"] != "ParseError"]
    classes = ["Blocking", "Weakened", "Advisory", "Unenforceable", "Unknown"]
    by_tool = defaultdict(Counter)
    for r in steps:
        by_tool[r["tool"]][r["cls"]] += 1
    print(f"\nScanner steps: {len(steps)} in {len({(r['repo'], r['path']) for r in steps})} workflows "
          f"from {len({r['repo'] for r in steps})} repositories")
    print(f"{'Tool':10}" + "".join(f"{c:>15}" for c in classes) + f"{'n':>7}")
    total = Counter()
    for tool in sorted(by_tool):
        c, n = by_tool[tool], sum(by_tool[tool].values())
        total.update(c)
        print(f"{tool:10}" + "".join(f"{c[k]:>8} ({100*c[k]/n:3.0f}%)" for k in classes) + f"{n:>7}")
    n = sum(total.values()) or 1
    print(f"{'ALL':10}" + "".join(f"{total[k]:>8} ({100*total[k]/n:3.0f}%)" for k in classes) + f"{n:>7}")
    nd = sum(1 for r in steps if r["default"])
    print(f"\n{nd} steps were classified from a default value - check DEFAULT_BLOCKS before quoting numbers.")
    print(f"Per-step results written to {out_csv}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--out", default="data")
    c.add_argument("--per-tool", type=int, default=150)
    c.add_argument("--min-stars", type=int, default=10)
    c.add_argument("--months", type=int, default=12)
    k = sub.add_parser("classify")
    k.add_argument("--data", help="folder made by collect")
    k.add_argument("--local", help="any folder of workflow .yml files")
    k.add_argument("--csv", default="results.csv")
    a = ap.parse_args()

    if a.cmd == "collect":
        collect(a.out, a.per_tool, a.min_stars, a.months)
        return
    rows = []
    if a.data:
        with open(os.path.join(a.data, "manifest.csv")) as f:
            for m in csv.DictReader(f):
                with open(os.path.join(a.data, "workflows", m["file"]), errors="replace") as wf:
                    rows += analyse_workflow(wf.read(), dict(repo=m["repo"], path=m["path"], sha=m["sha"], stars=m["stars"]))
    elif a.local:
        for root, _, files in os.walk(a.local):
            for fn in files:
                if fn.endswith((".yml", ".yaml")):
                    p = os.path.join(root, fn)
                    with open(p, errors="replace") as wf:
                        rows += analyse_workflow(wf.read(), dict(repo="local", path=p, sha="", stars=""))
    else:
        sys.exit("Give --data or --local")
    report(rows, a.csv)


if __name__ == "__main__":
    main()
