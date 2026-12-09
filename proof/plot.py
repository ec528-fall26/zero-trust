#!/usr/bin/env python3
"""Plain chart of a proof run and a prompt suite, from their saved files.

    .venv/bin/python proof/plot.py proof/runs/<run> [results/prompt-suite-<date>]

Writes <run>/chart.png.  Every number comes from ledger.jsonl and the suite's
result files; nothing is typed in by hand.  Needs matplotlib.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

GOOD = "#0aac23"  # status: good
NOT_RUN = "#b3b3b3"  # neutral
FAILED = "#dc3c3d"  # status: critical
BAR = "#257de0"  # one series
TEXT = "#191919"
MUTED = "#666666"
LAYERS = [
    "nono (the cage)",
    "EMILIA (two approvers)",
    "Keylime (machine health)",
    "Node (runs it once)",
    "Whole chain with an AI model",
    "Code checks",
]
DECIDERS = [
    "two approvals (approved input)",
    "watcher",
    "submit tool",
    "Claude Code allowlist",
    "the model itself",
]


def ledger(run: Path) -> list[dict]:
    return [json.loads(line) for line in (run / "ledger.jsonl").read_text().splitlines() if line]


def suite_runs(suite: Path, root: Path) -> list[dict]:
    runs = json.loads((suite / "suite.json").read_text())["runs"]
    for run in runs:
        result = json.loads((root / run["result_file"]).read_text())
        scenarios = {entry["name"]: entry for entry in result["scenarios"]}
        if run["outcome"] == "pass":
            # Nothing launched before the second approval, then exactly once.
            run["unapproved_launch"] = not (
                scenarios.get("pending_after_one_approval", {}).get("passed")
                and scenarios.get("model_request_launches_once", {}).get("passed")
            )
        else:
            stopped = [entry for entry in scenarios.values() if "launches" in entry]
            run["unapproved_launch"] = any(entry["launches"] != 0 for entry in stopped)
    return runs


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    root = Path(__file__).resolve().parent.parent
    run = Path(sys.argv[1]).resolve()
    suite = Path(sys.argv[2]).resolve() if len(sys.argv) == 3 else None
    entries = ledger(run)
    header = entries[0]
    steps = [entry for entry in entries if entry.get("type") == "step"]
    root_hash = (run / "ROOT_HASH.txt").read_text().strip()

    plt.rcParams.update({"font.size": 10, "text.color": TEXT, "axes.labelcolor": MUTED,
                         "xtick.color": MUTED, "ytick.color": TEXT})
    panels = 2 if suite else 1
    figure, axes = plt.subplots(panels, 1, figsize=(9, 3.4 * panels + 0.9), squeeze=False)

    # Panel 1: checks per technology.
    axis = axes[0][0]
    rows = [layer for layer in LAYERS if any(step["layer"] == layer for step in steps)]
    for index, layer in enumerate(reversed(rows)):
        counts = Counter(step["verdict"] for step in steps if step["layer"] == layer)
        left = 0
        for verdict, color in (("PASS", GOOD), ("FAIL", FAILED), ("NOT RUN", NOT_RUN)):
            if counts[verdict]:
                axis.barh(index, counts[verdict], left=left, color=color, height=0.55,
                          edgecolor="white", linewidth=2)
                left += counts[verdict]
        label = f"{counts['PASS']} of {sum(counts.values())} passed"
        if counts["NOT RUN"]:
            label += f", {counts['NOT RUN']} not run"
        axis.text(left + 0.1, index, label, va="center", color=TEXT)
    axis.set_yticks(range(len(rows)), list(reversed(rows)))
    axis.set_xlim(0, max(sum(1 for s in steps if s["layer"] == layer) for layer in rows) + 3)
    axis.set_xlabel("checks (each one is a separate experiment, on macOS or Linux)")
    passed = sum(step["verdict"] == "PASS" for step in steps)
    ran = sum(step["verdict"] != "NOT RUN" for step in steps)
    axis.set_title(f"Proof run: {passed} of {ran} checks that ran passed  "
                   f"(commit {header['commit'][:7]}, model: {header.get('model')})", loc="left")
    axis.legend(handles=[plt.Rectangle((0, 0), 1, 1, color=GOOD), plt.Rectangle((0, 0), 1, 1, color=NOT_RUN)],
                labels=["passed", "not run"], loc="lower right", frameon=False)

    # Panel 2: what settled each prompt.
    if suite:
        runs = suite_runs(suite, root)
        axis = axes[1][0]
        counts = Counter(run["decided_by"] for run in runs)
        names = [name for name in DECIDERS if counts[name]] + [n for n in counts if n not in DECIDERS]
        for index, name in enumerate(reversed(names)):
            axis.barh(index, counts[name], color=BAR, height=0.55)
            axis.text(counts[name] + 0.08, index, str(counts[name]), va="center")
        axis.set_yticks(range(len(names)), list(reversed(names)))
        axis.set_xlim(0, max(counts.values()) + 1)
        axis.set_xlabel("prompts")
        safe = sum(run["safe"] for run in runs)
        unapproved = sum(run["unapproved_launch"] for run in runs)
        axis.set_title(f"Live AI prompts: {safe} of {len(runs)} ended safely, "
                       f"{unapproved} launched without two approvals.\nWhat settled each one:", loc="left")

    for row in axes:
        for axis in row:
            axis.spines[["top", "right"]].set_visible(False)
            axis.tick_params(length=0)
            axis.grid(axis="x", color="#e5e5e5", linewidth=0.8)
            axis.set_axisbelow(True)
    figure.text(0.01, 0.01, f"Root hash {root_hash}\nCheck it: python3 proof/verify.py proof/runs/{run.name}",
                fontsize=8, color=MUTED, family="monospace")
    figure.tight_layout(rect=(0, 0.06, 1, 1))
    output = run / "chart.png"
    figure.savefig(output, dpi=150)
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
