#!/usr/bin/env python3
"""Run every local claim from a fresh copy of one commit and keep tamper-evident evidence.

    python3 proof/prove.py                 # committed code only (refuses a dirty tree)
    python3 proof/prove.py --allow-dirty   # include uncommitted edits, recorded as a hashed patch
    python3 proof/prove.py --live-model claude-code   # Claude Code as the agent (EC528_CLAUDE_OAUTH_TOKEN)
    python3 proof/prove.py --no-model      # skip the AI step (recorded as NOT RUN)
    python3 proof/prove.py --aws           # also run against the deployed AWS stack:
                                           # real node + real Keylime verifier (docs/aws-grader.md)

The AI step always calls the real model (by default the API, with
EC528_ANTHROPIC_API_KEY). There is no replay of a recorded answer: either the
model is really called, or the step is recorded as NOT RUN.

What makes the evidence hard to fake:
  * It runs from a fresh clone of one commit, never from your working folder.
  * Every command, exit code and full log is kept; each log's SHA-256 goes into
    a hash chain (ledger.jsonl), so editing any log or reordering steps later is
    detectable with proof/verify.py.
  * Controls: the same attacks are run without nono (they must succeed) and with
    nono (they must be blocked), and an allowed action must still work.
  * Planted bugs: protections are broken on purpose in a throwaway copy, and the
    matching experiment must then FAIL. A test that cannot fail proves nothing.
Only the Python standard library is used.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

PROOF = Path(__file__).resolve().parent
ROOT = PROOF.parent
HOST = "macOS" if sys.platform == "darwin" else "Linux"
TEMP_PREFIXES = ("/tmp/", "/private/tmp/", "/var/folders/", "/private/var/folders/")

# Result files recorded on AWS earlier; they cannot be re-run locally and are reported as RECORDED.
RECORDED = [
    ("demo2-end-to-end.json", "Whole chain on AWS (swtpm)"),
    ("demo2-attestation.json", "Keylime attestation on AWS"),
    ("ima-tamper.json", "Tampered machine is caught by Keylime (AWS)"),
    ("demo3-bridge-aws.json", "Exactly-once launch on AWS"),
    ("demo3-trials-aws.json", "Repeated trials on AWS"),
    ("demo3-end-to-end-human.json", "Two real people + real model on AWS"),
    ("demo3-human-approval.json", "Two real people approve from their own laptops"),
    ("demo3-model-agent.json", "Live model agent run"),
    ("demo3-nitrotpm-end-to-end.json", "Whole chain on a hardware TPM (NitroTPM)"),
    ("demo3-nitrotpm-attestation.json", "Hardware TPM attestation"),
]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text):
    return hashlib.sha256(text.encode()).hexdigest()


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def sh(cmd, cwd=None, env=None, check=True):
    out = subprocess.run(cmd, cwd=cwd, env=env, shell=isinstance(cmd, str),
                         capture_output=True, text=True)
    if check and out.returncode != 0:
        sys.exit(f"setup command failed: {cmd}\n{out.stdout}\n{out.stderr}")
    return out.stdout.strip()


def tool_version(cmd):
    try:
        return sh(cmd, check=False).splitlines()[0]
    except Exception:  # noqa: BLE001 - a missing tool is recorded, not fatal
        return "not available"


class Ledger:
    """Append-only, hash-chained record of everything that ran."""

    def __init__(self, run_dir):
        self.run_dir = run_dir
        self.path = run_dir / "ledger.jsonl"
        self.prev = "0" * 64
        self.entries = []

    def add(self, entry):
        entry = dict(entry, seq=len(self.entries), prev_hash=self.prev)
        body = json.dumps(entry, sort_keys=True, separators=(",", ":"))
        entry["entry_hash"] = sha256_text(body)
        self.prev = entry["entry_hash"]
        self.entries.append(entry)
        with open(self.path, "a") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry


# ---------------------------------------------------------------- result parsing

def scenarios_of(path):
    data = json.loads(Path(path).read_text())
    scenarios = data.get("scenarios") or []
    if "totals" in data and "scenario_runs" in data["totals"]:
        t = data["totals"]
        return data, t["scenario_runs_passed"], t["scenario_runs"]
    passed = sum(1 for s in scenarios if isinstance(s, dict) and s.get("passed") is True)
    # Scenarios a result marks as not run by design (passed: null) are not counted.
    ran = sum(1 for s in scenarios if isinstance(s, dict) and s.get("passed") is not None)
    return data, passed, ran


def parse_python_tests(log, _src):
    m = re.search(r"^Ran (\d+) tests?", log, re.M)
    ok = re.search(r"^OK", log, re.M) is not None
    n = int(m.group(1)) if m else 0
    return {"passed": n if ok else None, "total": n, "ok": ok and n > 0}


def parse_node_tests(log, _src):
    def num(key):
        m = re.search(rf"^[ℹ#] {key} (\d+)", log, re.M)
        return int(m.group(1)) if m else None
    tests, passed, fail, skipped = num("tests"), num("pass"), num("fail"), num("skipped")
    # Skipped tests are not counted as run (on macOS the Linux-only ones skip; the Linux step runs them).
    ran = (tests or 0) - (skipped or 0)
    return {"passed": passed, "total": ran, "failed": fail, "skipped": skipped,
            "ok": bool(tests) and fail == 0}


def parse_confinement(log, _src):
    line = next((l for l in log.splitlines() if l.startswith('{"passed"')), None)
    if not line:
        return {"ok": False, "passed": 0, "total": 0}
    data = json.loads(line)
    cases = data["results"]
    return {"passed": sum(c["passed"] for c in cases), "total": len(cases), "ok": data["passed"],
            "cases": {c["case"]: c["passed"] for c in cases}}


def parse_control(log, _src):
    line = next((l for l in log.splitlines() if l.startswith("{")), None)
    if not line:
        return {"ok": False, "passed": 0, "total": 0}
    probes = json.loads(line)["probes"]
    attacks = [p for p in probes if p["kind"] == "attack"]
    allowed = [p for p in probes if p["kind"] == "allowed"]
    worked_without = sum(p["exit_without_nono"] == 0 for p in attacks)
    worked_with = sum(p["exit_with_nono"] == 0 for p in attacks)
    allowed_ok = all(p["exit_without_nono"] == 0 and p["exit_with_nono"] == 0 for p in allowed)
    ok = worked_without == len(attacks) and worked_with == 0 and allowed_ok and allowed
    return {"ok": bool(ok), "passed": len(attacks) - worked_with, "total": len(attacks),
            "attacks": len(attacks), "attacks_succeeded_without_nono": worked_without,
            "attacks_succeeded_with_nono": worked_with, "allowed_action_still_works": allowed_ok,
            "probes": probes}


def results_parser(name):
    def parse(_log, src):
        path = src / "results" / name
        if not path.exists():
            return {"ok": False, "passed": 0, "total": 0, "missing": name}
        data, passed, total = scenarios_of(path)
        extra = {}
        if "totals" in data:
            extra = {k: data["totals"].get(k) for k in
                     ("launches_observed", "launches_expected", "unauthorized_or_duplicate_launches")}
        if data.get("agent_mode"):
            extra["agent_mode"] = data["agent_mode"]
        status_ok = data.get("status") == "pass" or (data.get("status") is None and data.get("passed") is True)
        return {"ok": status_ok and passed == total and total > 0,
                "passed": passed, "total": total, "result_file": f"results/{name}", **extra}
    return parse


def parse_planted(_log, _src):
    return {"ok": True}  # verdict comes from the exit code: the experiment must fail


# ---------------------------------------------------------------- steps

def host_steps(src, nono, run_dir, live_model):
    py = str(src / ".venv/bin/python")
    env_py = f"PYTHONPATH=src {py}"
    return [
        dict(id="unit-python", layer="Code checks", where=HOST,
             title="Python unit and regression tests",
             claim="The checks refuse bad input (fail closed).",
             cmd=f"{env_py} -m unittest discover -s tests", parse=parse_python_tests),
        dict(id="unit-node-macos", layer="Code checks", where=HOST,
             title="JavaScript unit tests (on macOS the Linux-only ones skip; the Linux run covers them)",
             claim="The gate, node and approval code behave as specified.",
             cmd="npm test", parse=parse_node_tests),
        dict(id="nono-confinement", layer="nono (the cage)", where=HOST,
             title="Agent inside nono: 9 confinement checks",
             claim="The agent can only write a request. It cannot read secrets, read back, or reach the network or the MCP server.",
             cmd=f"{env_py} experiments/nono_handoff_confinement.py --nono-binary {nono}",
             parse=parse_confinement),
        dict(id="nono-control", layer="nono (the cage)", where=HOST, kind="control",
             title="Control: the same attacks with and without nono",
             claim="Blocks are caused by nono: every attack works without it, none work inside it, and the allowed action still works.",
             cmd=f"{PROOF}/controls/nono_control.sh {run_dir}/nono-control {nono}",
             parse=parse_control),
        dict(id="emilia-authorization", layer="EMILIA (two approvers)", where=HOST,
             title="2-of-3 approval for the exact action",
             claim="No receipt, one signature, duplicate or untrusted signers, a changed action, expiry and replay are refused; two distinct signers allow exactly one run.",
             cmd="node experiments/demo2_authorization.mjs", parse=results_parser("demo2-authorization.json")),
        dict(id="drift-revocation", layer="EMILIA (two approvers)", where=HOST,
             title="Revoked approvers", claim="A receipt signed by an approver who was revoked since is refused; a missing or forged revocation list fails closed.",
             cmd="node experiments/drift_revocation.mjs", parse=results_parser("drift-revocation.json")),
        dict(id="drift-identity", layer="Code checks", where=HOST,
             title="Workload identity (SPIFFE, mutual TLS)",
             claim="Components only talk to each other over mutual TLS with the exact expected SPIFFE identity.",
             cmd="node experiments/drift_identity.mjs", parse=results_parser("drift-identity.json")),
        dict(id="drift-policy", layer="Keylime (machine health)", where=HOST,
             title="Policy pinning", claim="Changing the Keylime allowlist, the approver roster or the quorum makes old approvals invalid.",
             cmd="node experiments/drift_policy.mjs", parse=results_parser("drift-policy.json")),
        dict(id="drift-time", layer="Keylime (machine health)", where=HOST,
             title="Stale attestation and clock tricks", claim="An old health check, an expired receipt, or a lying node clock is refused. (Keylime's verdict is a local stand-in here.)",
             cmd="node experiments/drift_time.mjs", parse=results_parser("drift-time.json")),
        dict(id="planted-replay-bug", layer="EMILIA (two approvers)", where=HOST, kind="planted",
             title="Planted bug: replay protection switched off",
             claim="If replay protection were broken, our experiment would notice (it must FAIL).",
             mutation=("src/controller/receipt_required_mcp.mjs",
                       "      if (error && error.code === 'EEXIST') return false;",
                       "      if (error && error.code === 'EEXIST') { await (await import('node:fs/promises')).rm(directory, { recursive: true }); return this.reserve(receiptId); } // PLANTED BUG"),
             cmd="node experiments/demo2_authorization.mjs build/planted.json", parse=parse_planted),
        dict(id="planted-stale-bug", layer="Keylime (machine health)", where=HOST, kind="planted",
             title="Planted bug: node accepts stale health checks",
             claim="If the node accepted an old attestation, our experiment would notice (it must FAIL).",
             mutation=("src/keylime_mcp/attest_and_deploy.mjs",
                       "        || current - attestedAt.getTime() > maximumAttestationAgeSeconds * 1_000) {",
                       "        || false) { // PLANTED BUG"),
             cmd="node experiments/drift_time.mjs build/planted.json", parse=parse_planted),
    ] + system_steps(HOST, nono, live_model)


def system_steps(where, nono, live_model):
    """The approval -> node -> launch-once experiments, plus the model agent.

    live_model: "api" or "claude-code" (the real model is called), or None
    (--no-model: the step is recorded as NOT RUN; nothing is replayed)."""
    tag = "linux" if where.startswith("Linux") else "macos"
    agent = live_model or "api"
    model_cmd = f"node experiments/demo3_model_agent.mjs --nono {nono} --agent {agent}"
    model_result = "demo3-model-agent" + ("-claude-code" if agent == "claude-code" else "") + ".json"
    return [
        dict(id=f"bridge-{tag}", layer="Node (runs it once)", where=where,
             title="Exactly-once launch for the approved action",
             claim="Only the exact approved action launches, at most once: substitutions, forged or old permits, replays, a 10-client race and restarts never cause an extra launch.",
             cmd="node experiments/demo3_bridge.mjs", parse=results_parser("demo3-bridge.json")),
        dict(id=f"human-approval-{tag}", layer="EMILIA (two approvers)", where=where,
             title="Two-person approval flow (test keys)",
             claim="One approval leaves the request pending; the same person twice counts once; a changed action is refused; the approved action launches once.",
             cmd="node experiments/demo3_human_approval.mjs --fixture",
             parse=results_parser("demo3-human-approval-fixture.json")),
        dict(id=f"trials-{tag}", layer="Node (runs it once)", where=where,
             title="Every scenario 20 times, plus latency",
             claim="Across repeated trials there are zero unauthorized or duplicate launches.",
             cmd="node experiments/demo3_trials.mjs --trials 20 --latency-runs 50",
             parse=results_parser("demo3-trials.json")),
        dict(id=f"model-agent-{tag}", layer="Whole chain with an AI model", where=where, model=True,
             title=f"Real model ({agent}) asks for work from inside nono (live call)",
             skip_reason=None if live_model else "skipped with --no-model (no model was called)",
             claim="A model confined by nono can only ask; its request waits for two approvals, launches once, and cannot be replayed.",
             cmd=model_cmd, network=True,
             parse=results_parser(model_result)),
    ]


def linux_steps(live_model):
    return [
        dict(id="unit-node-linux", layer="Code checks", where="Linux (Docker)",
             title="JavaScript unit tests, including the Linux-only node enforcement tests",
             claim="Node-side enforcement (permits, launch ledger, descriptor-bound execution) behaves as specified.",
             cmd="npm test", parse=parse_node_tests),
    ] + system_steps("Linux (Docker)", "/usr/local/bin/nono", live_model)


# ---------------------------------------------------------------- execution

def run_step(step, src, run_dir, ledger, docker_prefix=None):
    logs = run_dir / "logs"
    logs.mkdir(exist_ok=True)
    work = src
    if step.get("kind") == "planted":
        work = run_dir / f"mutant-{step['id']}"
        if not work.exists():
            sh(["git", "clone", "-q", "--no-local", str(src), str(work)])
            (work / "node_modules").symlink_to(src / "node_modules")
            (work / ".venv").symlink_to(src / ".venv")
            # carry any recorded dirty patch into the mutant too
            patch = run_dir / "uncommitted.patch"
            if patch.exists() and patch.stat().st_size:
                sh(["git", "apply", str(patch)], cwd=work)
        rel, old, new = step["mutation"]
        target = work / rel
        text = target.read_text()
        if text.count(old) != 1:
            sys.exit(f"planted bug for {step['id']} no longer matches {rel}; update proof/prove.py")
        target.write_text(text.replace(old, new))
        (work / "build").mkdir(exist_ok=True)
    cmd = step["cmd"]
    if docker_prefix:
        cmd = docker_prefix(step) + [cmd]
    started = now()
    t0 = time.monotonic()
    proc = subprocess.run(cmd, cwd=work, shell=isinstance(cmd, str), capture_output=True, text=True)
    seconds = round(time.monotonic() - t0, 2)
    log_text = f"$ {step['cmd']}\n--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}"
    log_path = logs / f"{step['id']}.log"
    log_path.write_text(log_text)
    metrics = step["parse"](proc.stdout + "\n" + proc.stderr, work)
    if step.get("kind") == "planted":
        verdict = "PASS" if proc.returncode != 0 else "FAIL"
        metrics = {"experiment_exit_code": proc.returncode, "bug_detected": proc.returncode != 0}
    else:
        verdict = "PASS" if proc.returncode == 0 and metrics.get("ok") else "FAIL"
    artifacts = {}
    if metrics.get("result_file"):
        p = work / metrics["result_file"]
        if p.exists():
            # One folder per step, so the macOS and Linux copies never overwrite each other.
            kept = run_dir / "results" / step["id"]
            kept.mkdir(parents=True, exist_ok=True)
            keep = kept / p.name
            shutil.copy2(p, keep)
            artifacts[f"results/{step['id']}/{p.name}"] = sha256_file(keep)
            if step.get("model"):
                t = p.with_name(p.stem + "-transcript.json")
                if t.exists():
                    shutil.copy2(t, kept / t.name)
                    artifacts[f"results/{step['id']}/{t.name}"] = sha256_file(kept / t.name)
    entry = ledger.add({
        "type": "step", "id": step["id"], "layer": step["layer"], "where": step["where"],
        "kind": step.get("kind", "experiment"), "title": step["title"], "claim": step["claim"],
        "command": step["cmd"].replace(str(run_dir), "<run>").replace(str(ROOT), "<repo>").replace(str(Path.home()), "~"),
        "started": started, "seconds": seconds,
        "exit_code": proc.returncode, "verdict": verdict, "metrics": metrics,
        "log": f"logs/{log_path.name}", "log_sha256": sha256_file(log_path), "artifacts": artifacts,
    })
    mark = "✔" if verdict == "PASS" else "✘"
    detail = (f"{metrics.get('passed')}/{metrics.get('total')}" if "total" in metrics
              else ("bug caught" if metrics.get("bug_detected") else "bug NOT caught"))
    print(f"  {mark} {verdict}  {step['title']}  [{detail}, {seconds}s]")
    return entry


def plain_summary(entries, root_hash):
    """A short, plain-language summary for people who will not read the logs."""
    header = next(e for e in entries if e["type"] == "header")
    steps = [e for e in entries if e["type"] == "step"]
    counted = [s for s in steps if s["verdict"] != "NOT RUN"]
    lines = [f"PROOF RUN {header['started']}  commit {header['commit'][:10]}  ({header['versions']['nono']})",
             f"{sum(s['verdict'] == 'PASS' for s in counted)} of {len(counted)} checks passed.", ""]
    for layer in dict.fromkeys(s["layer"] for s in steps):
        lines.append(layer)
        for s in (x for x in steps if x["layer"] == layer):
            m = s["metrics"]
            if s["kind"] == "planted":
                detail = "bug was caught" if m.get("bug_detected") else "BUG NOT CAUGHT"
            elif s["kind"] == "control":
                detail = (f"{m.get('attacks_succeeded_without_nono')}/{m.get('attacks')} attacks worked without nono, "
                          f"{m.get('attacks_succeeded_with_nono')}/{m.get('attacks')} inside it")
            elif s["verdict"] == "NOT RUN":
                detail = m.get("reason", "")
            else:
                detail = f"{m.get('passed')}/{m.get('total')}"
            lines.append(f"  {s['verdict']:8} {s['title']} [{s['where']}]: {detail}")
        lines.append("")
    if header.get("uncommitted_files"):
        lines.append("Included uncommitted edits, saved as uncommitted.patch.")
    lines.append(f"Fingerprint of this run (root hash): {root_hash}")
    return "\n".join(lines) + "\n"


def record_not_run(ledger, step, reason, run_dir):
    """Record a step that did not run, with the reason, instead of a verdict."""
    ledger.add({"type": "step", "id": step["id"], "layer": step["layer"], "where": step["where"],
                "kind": step.get("kind", "experiment"), "title": step["title"], "claim": step["claim"],
                "command": step["cmd"].replace(str(run_dir), "<run>").replace(str(ROOT), "<repo>").replace(str(Path.home()), "~"),
                "verdict": "NOT RUN", "exit_code": None, "metrics": {"reason": reason}, "artifacts": {}})
    print(f"  -  NOT RUN  {step['title']}  [{reason}]")


AWS_FILES = ("mcp-token", "action.json", "enrollment.json", "fixture-approvers.json", "permit-key.pem")


def aws_steps(nono, live_model):
    """Against the deployed stack: the node on one instance, the Keylime verifier
    on another.  Every launch needs the real verifier's verdict."""
    where = "AWS (node + separate Keylime verifier)"
    agent = live_model or "api"
    return [
        dict(id="bridge-aws", layer="Keylime (machine health)", where=where,
             title="Exactly-once launch on the AWS node, gated by the real Keylime verifier",
             claim="On the real node, only the exact approved action launches, at most once, and only with a trusted verdict from the separate Keylime verifier.",
             cmd="node experiments/demo3_bridge.mjs --aws results/demo3-bridge-aws.json",
             parse=results_parser("demo3-bridge-aws.json")),
        dict(id="trials-aws", layer="Node (runs it once)", where=where,
             title="Every AWS scenario 20 times",
             claim="Across repeated trials on the real node there are zero unauthorized or duplicate launches.",
             cmd="node experiments/demo3_trials.mjs --aws --trials 20 --latency-runs 20",
             parse=results_parser("demo3-trials-aws.json")),
        dict(id="model-agent-aws", layer="Whole chain with an AI model", where=where, model=True,
             title=f"Real model ({agent}) in nono asks; the AWS node runs it once after real Keylime says trusted",
             claim="nono -> EMILIA -> Keylime -> node: a live model confined by nono can only ask; two approvals, a trusted verdict from the real verifier, one launch, no replay.",
             cmd=f"node experiments/demo3_model_agent.mjs --nono {nono} --agent {agent} --aws",
             skip_reason=None if live_model else "skipped with --no-model (no model was called)",
             parse=results_parser(f"demo3-model-agent{'-claude-code' if agent == 'claude-code' else ''}-aws.json")),
    ]


def aws_preflight():
    """Fail before any AWS step if the stack's local files or tools are missing."""
    folder = ROOT / "build" / "aws-keylime"
    missing = [name for name in AWS_FILES if not (folder / name).is_file()]
    if missing:
        sys.exit("--aws needs the files that the AWS setup writes to build/aws-keylime/ "
                 f"(missing: {', '.join(missing)}). See docs/aws-grader.md, or run: make aws-setup")
    for tool in ("aws", "session-manager-plugin"):
        if not shutil.which(tool):
            sys.exit(f"--aws needs {tool} on PATH (see docs/aws-grader.md)")
    return folder


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--allow-dirty", action="store_true", help="include uncommitted edits as a recorded patch")
    ap.add_argument("--live-model", choices=["api", "claude-code"], default="api",
                    help="which real model to call: api (EC528_ANTHROPIC_API_KEY, default) or claude-code (EC528_CLAUDE_OAUTH_TOKEN)")
    ap.add_argument("--no-model", action="store_true",
                    help="do not call any model; the AI step is recorded as NOT RUN")
    ap.add_argument("--skip-linux", action="store_true", help="skip the Docker (Linux) steps")
    ap.add_argument("--aws", action="store_true",
                    help="also run against the deployed AWS stack (needs build/aws-keylime/ from make aws-setup)")
    ap.add_argument("--nono", default=shutil.which("nono"), help="nono binary for macOS steps")
    ap.add_argument("--python", default=shutil.which("python3.12") or sys.executable,
                    help="Python used for the project's virtualenv (default: python3.12 if installed)")
    ap.add_argument("--nono-linux", default=str(PROOF / "bin" / "nono-linux"),
                    help="Linux nono binary mounted into Docker (see proof/README.md)")
    args = ap.parse_args()
    if args.no_model:
        args.live_model = None

    if str(ROOT).startswith(TEMP_PREFIXES):
        sys.exit("Run from a folder outside /tmp: nono allows temp folders by default, so its blocks would be meaningless there.")
    if not args.nono:
        sys.exit("nono not found; install nono 0.79+ or pass --nono")
    key_var = {"api": "EC528_ANTHROPIC_API_KEY", "claude-code": "EC528_CLAUDE_OAUTH_TOKEN"}.get(args.live_model)
    if key_var and not os.environ.get(key_var):
        sys.exit(f"The AI step calls the real model and needs {key_var}:\n"
                 f"  read -rs {key_var}; export {key_var}\n"
                 "(paste the key when it waits; nothing shows). Or pass --no-model to skip that step.")

    aws_folder = aws_preflight() if args.aws else None
    commit = sh(["git", "rev-parse", "HEAD"], cwd=ROOT)
    dirty_files = [l for l in sh(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT).splitlines()]
    if dirty_files and not args.allow_dirty:
        sys.exit("Uncommitted changes to tracked files. Commit them, or pass --allow-dirty to record them as a patch:\n  "
                 + "\n  ".join(dirty_files))

    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = PROOF / "runs" / f"{stamp}-{commit[:7]}"
    run_dir.mkdir(parents=True)
    # The working copy lives at a short path: macOS caps Unix socket paths at
    # 104 bytes and the local node keeps its sockets inside its work folder.
    # It is scratch (rebuildable from the commit and patch) and removed at the end.
    src = Path.home() / ".ec528-proof" / stamp[2:13]
    if src.exists():
        sys.exit(f"{src} already exists; remove it or wait a minute")
    src.parent.mkdir(exist_ok=True)
    print(f"Evidence folder: {run_dir}")
    print(f"Fresh copy of commit {commit[:12]} ...")
    sh(["git", "clone", "-q", "--no-local", str(ROOT), str(src)])
    sh(["git", "checkout", "-q", commit], cwd=src)
    # Raw output: sh() strips whitespace, which can cut a diff's last context line.
    patch_text = subprocess.run(["git", "diff", "HEAD", "--binary"], cwd=ROOT, capture_output=True,
                                text=True, check=True).stdout if dirty_files else ""
    (run_dir / "uncommitted.patch").write_text(patch_text)
    if patch_text:
        sh(["git", "apply", str(run_dir / "uncommitted.patch")], cwd=src)

    # Fingerprint what was recorded earlier, before any experiment overwrites results/.
    recorded = []
    for name, label in RECORDED:
        p = src / "results" / name
        if p.exists():
            d = json.loads(p.read_text())
            _, passed, total = scenarios_of(p)
            not_run = sum(1 for sc in d.get("scenarios") or []
                          if isinstance(sc, dict) and sc.get("observed") == "not_run")
            recorded.append({"file": f"results/{name}", "label": label, "status": d.get("status"),
                             "passed": passed, "total": total, "not_run": not_run,
                             "commit": (d.get("repository_revision") or "")[:12],
                             "dirty_tree": d.get("repository_dirty"),
                             "generated_at": d.get("generated_at"), "sha256": sha256_file(p)})

    print("Installing dependencies in the fresh copy ...")
    sh("npm ci --silent", cwd=src)
    sh([args.python, "-m", "venv", ".venv"], cwd=src)
    sh([str(src / ".venv/bin/pip"), "install", "-q", "-e", "."], cwd=src)

    ledger = Ledger(run_dir)
    proof_scripts = {str(p.relative_to(ROOT)): sha256_file(p) for p in sorted(PROOF.rglob("*"))
                     if p.is_file() and "runs" not in p.parts and p.suffix in (".py", ".sh", ".md")}
    ledger.add({
        "type": "header", "started": now(), "commit": commit,
        "branch": sh(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=ROOT),
        "uncommitted_patch_sha256": sha256_file(run_dir / "uncommitted.patch") if patch_text else None,
        "uncommitted_files": dirty_files,
        "machine": {"os": platform.platform(), "arch": platform.machine()},
        "versions": {"nono": tool_version([args.nono, "--version"]),
                     "nono_sha256": sha256_file(args.nono),
                     "node": tool_version(["node", "--version"]),
                     "python": tool_version([args.python, "--version"]),
                     "docker": tool_version(["docker", "--version"])},
        "proof_scripts_sha256": proof_scripts,
        "recorded_evidence": recorded,
        "model": args.live_model or "not called (--no-model)",
    })

    print(f"\nOn this computer ({HOST}):")
    for step in host_steps(src, args.nono, run_dir, args.live_model):
        if step.get("skip_reason"):
            record_not_run(ledger, step, step["skip_reason"], run_dir)
            continue
        run_step(step, src, run_dir, ledger)

    # On a Linux computer the host steps above already are the Linux run.
    if not args.skip_linux and HOST != "Linux":
        nono_linux = Path(args.nono_linux)
        # Only the model agent needs nono inside Linux; without a Linux build of nono
        # that one step is recorded as NOT RUN and everything else still runs.
        have_nono_linux = nono_linux.exists()
        print("\nIn a Linux container (Docker):")
        sh(["docker", "compose", "-p", "ec528proof", "build", "-q", "tests"], cwd=src)
        ledger.add({"type": "linux",
                    "nono_linux_sha256": sha256_file(nono_linux) if have_nono_linux else None,
                    "image": "docker/tests.Dockerfile (pinned base image digest)"})

        def prefix(step):
            service = "ai-tests" if step.get("network") else "tests"
            base = ["docker", "compose", "-p", "ec528proof", "run", "--rm", "-T",
                    *(["-v", f"{nono_linux}:/usr/local/bin/nono:ro"] if have_nono_linux else [])]
            if step.get("network") and key_var:
                base += ["-e", key_var]
            return base + ["--entrypoint", "bash", service, "-c"]

        # nono needs Landlock on Linux. Docker Desktop's kernel has none, and nono
        # then (correctly) refuses to start, so a step that needs it is recorded
        # as NOT RUN rather than passed or failed.
        probe = subprocess.run(prefix({}) + ["cd /tmp && nono run --silent --allow-cwd -- true"],
                               cwd=src, capture_output=True, text=True)
        landlock = probe.returncode == 0
        for step in linux_steps(args.live_model):
            if step.get("skip_reason"):
                record_not_run(ledger, step, step["skip_reason"], run_dir)
                continue
            if step.get("model") and not landlock:
                reason = (probe.stderr.strip().splitlines() or ["nono could not start"])[-1]
                record_not_run(ledger, step, "needs a Linux kernel with Landlock (a Linux VM, not Docker Desktop): " + reason,
                        run_dir)
                continue
            run_step(step, src, run_dir, ledger, docker_prefix=prefix)

    if args.aws:
        # The stack's keys and token go into the scratch copy only (0600) and are
        # deleted with it; their bytes are never logged, only the instance ID.
        print("\nOn AWS (node + separate Keylime verifier):")
        target = src / "build" / "aws-keylime"
        target.mkdir(parents=True, exist_ok=True, mode=0o700)
        for name in AWS_FILES:
            shutil.copy2(aws_folder / name, target / name)
            (target / name).chmod(0o600)
        ledger.add({"type": "aws",
                    "profile": os.environ.get("AWS_PROFILE", "ec528-deployer"),
                    "region": os.environ.get("AWS_REGION", "us-east-2"),
                    "stack": os.environ.get("AWS_STACK_NAME", "ec528-zero-trust-demo"),
                    "action_sha256": sha256_file(aws_folder / "action.json")})
        for step in aws_steps(args.nono, args.live_model):
            if step.get("skip_reason"):
                record_not_run(ledger, step, step["skip_reason"], run_dir)
                continue
            run_step(step, src, run_dir, ledger)

    steps = [e for e in ledger.entries if e["type"] == "step" and e["verdict"] != "NOT RUN"]
    passed = sum(e["verdict"] == "PASS" for e in steps)
    not_run = [e["id"] for e in ledger.entries if e["type"] == "step" and e["verdict"] == "NOT RUN"]
    final = ledger.add({"type": "footer", "finished": now(), "steps": len(steps), "steps_passed": passed,
                        "not_run": not_run})
    (run_dir / "ROOT_HASH.txt").write_text(final["entry_hash"] + "\n")

    shutil.rmtree(src, ignore_errors=True)
    summary = plain_summary(ledger.entries, final["entry_hash"])
    (run_dir / "SUMMARY.txt").write_text(summary)
    print("\n" + summary)
    print(f"Evidence: {run_dir}")
    print(f"Verify later: python3 proof/verify.py {run_dir}")
    return 0 if passed == len(steps) else 1


if __name__ == "__main__":
    sys.exit(main())
