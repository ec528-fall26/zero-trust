#!/usr/bin/env python3
"""List the runs recorded on AWS, with where each one came from.

    python3 proof/aws_runs.py              # one line per AWS run
    python3 proof/aws_runs.py ima-tamper   # every scenario of one run, in plain words

The AWS machines were deleted after each run, so the result files in results/
are the only copies. For each one this prints what it claims, the code commit
it says it ran, whether that code had unsaved changes, when the file was first
committed to Git, and whether it was edited after that.
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
AWS_HINTS = ("aws", "nitrotpm", "end-to-end", "attestation", "ima-tamper", "bootstrap", "verifier-placement")


def git(*args):
    out = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)
    return out.stdout.strip() if out.returncode == 0 else ""


def is_aws(name, data):
    return data.get("mode") == "aws" or any(h in name for h in AWS_HINTS)


def counts(data):
    if "totals" in data and "scenario_runs" in data["totals"]:
        t = data["totals"]
        return t["scenario_runs_passed"], t["scenario_runs"], 0
    if isinstance(data.get("checks"), dict):  # aws-verifier-placement: named true/false checks
        checks = data["checks"].values()
        return sum(v is True for v in checks), len(data["checks"]), 0
    sc = [s for s in data.get("scenarios") or [] if isinstance(s, dict)]
    not_run = sum(s.get("observed") == "not_run" for s in sc)
    return sum(s.get("passed") is True for s in sc), len(sc) - not_run, not_run


def history(path):
    rel = str(path.relative_to(ROOT))
    commits = git("log", "--follow", "--format=%h %cs", "--", rel).splitlines()
    first = commits[-1] if commits else "not committed"
    return first, len(commits)


def summary():
    print(f"{'Run':38} {'Result':10} {'Code':9} {'Unsaved':8} {'Ran on':11} {'First committed':17} Edits")
    for path in sorted(RESULTS.glob("*.json")):
        try:
            data = json.loads(path.read_text())
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(data, dict) or not is_aws(path.stem, data):
            continue
        ok, total, not_run = counts(data)
        status = data.get("status") or ("pass" if data.get("passed") is True else "?")
        rev = (data.get("repository_revision") or data.get("commit") or "")[:7]
        exists = "" if not rev or git("cat-file", "-t", rev) == "commit" else " (missing!)"
        first, n = history(path)
        when = (data.get("generated_at") or data.get("started_at") or data.get("recorded_at") or "")[:10]
        result = f"{status} {ok}/{total}" + (f"+{not_run}nr" if not_run else "")
        dirty = {True: "yes", False: "no"}.get(data.get("repository_dirty"), "?")
        print(f"{path.stem:38} {result:10} {rev + exists:9} {dirty:8} {when:11} {first:17} {n - 1}")
    print("\nUnsaved = the code had changes not yet committed when it ran. Edits = commits that changed the file after it was added."
          "\nnr = scenarios not run on AWS by design. Details: python3 proof/aws_runs.py <run>")


def detail(name):
    path = RESULTS / f"{name.removesuffix('.json')}.json"
    data = json.loads(path.read_text())
    print(f"{path.name}  ({data.get('status')}, generated {data.get('generated_at') or data.get('started_at')})")
    for k, v in (data.get("checks") or {}).items():
        print(f"  {'✔' if v is True else '✘'} {k.replace('_', ' ')}")
    for s in data.get("scenarios") or []:
        if not isinstance(s, dict):
            continue
        mark = "✔" if s.get("passed") is True else ("–" if s.get("observed") == "not_run" else "✘")
        print(f"  {mark} {str(s.get('name', '')).replace('_', ' '):45} {s.get('observed', '')}")
    for line in data.get("limitations") or []:
        print(f"  limit: {line}")
    first, n = history(path)
    print(f"\nFirst committed {first}; changed in {n - 1} later commit(s). See: git log --follow -p {path.relative_to(ROOT)}")


if __name__ == "__main__":
    detail(sys.argv[1]) if len(sys.argv) > 1 else summary()
