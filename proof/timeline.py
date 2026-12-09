#!/usr/bin/env python3
"""Where and when each step of a recorded run happened, from its own timestamps.

    .venv/bin/python proof/timeline.py results/otel-demo2-end-to-end.json [out.png]

Rows are machines. Placement follows the code: nono, the watcher and EMILIA
run on the controller laptop; the node's MCP server and the Keylime agent run
on the AWS node, and the node asks the Keylime verifier for its verdict. A
refusal measured in under 10 ms cannot have crossed the SSM tunnel, so it is
drawn on the laptop (an inference from timing, labelled as such).
"""

import json
import sys
from datetime import datetime
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

LANES = ["Laptop: nono, watcher, EMILIA", "Network: SSM tunnel", "AWS: node + Keylime"]
COLORS = ["#257de0", "#f47230", "#008a17"]  # categorical slots 1, 2, 6
LANE_OF_STEP = {
    "nono_profile_generated": 0, "nono_agent_request_written": 0, "watcher_action_constructed": 0,
    "emilia_first_distinct_signature": 0, "emilia_second_distinct_signature": 0,
    "ssm_tunnel_ready": 1, "readonly_inbox_status_observed": 0,
}
LABEL = {
    "nono_profile_generated": "nono sandbox made", "nono_agent_request_written": "agent wrote request",
    "watcher_action_constructed": "watcher rebuilt action", "ssm_tunnel_ready": "tunnel to AWS ready",
    "emilia_first_distinct_signature": "1st signature (pending)",
    "emilia_second_distinct_signature": "2nd signature (receipt)",
    "keylime_agent_stopped": "Keylime agent stopped", "keylime_agent_recovery_started": "recovery started",
    "keylime_agent_restarted": "Keylime agent back",
}


def when(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def main():
    source = Path(sys.argv[1])
    output = Path(sys.argv[2]) if len(sys.argv) > 2 else source.with_suffix(".timeline.png")
    data = json.loads(source.read_text())
    start = min([when(e["at"]) for e in data.get("timeline", [])]
                + [when(s["started_at"]) for s in data["scenarios"]])

    figure, axes = plt.subplots(2, 1, figsize=(11, 6.5))
    for axis, (low, high, title) in zip(axes, [(0, 5.5, "The main request: first 5.5 seconds"),
                                                (0, None, "The whole run, including a Keylime outage")]):
        lifts = {}
        for event in data.get("timeline", []):
            lane = LANE_OF_STEP.get(event["step"], 2)
            x = when(event["at"]) - start
            axis.plot(x, lane, "o", color=COLORS[lane], markersize=8, markeredgecolor="white", markeredgewidth=2)
            if high is not None or event["step"].startswith("keylime"):
                # Stack labels of events that are close together instead of overlapping them.
                key = (lane, round(x / (0.6 if high is not None else 8)))
                lifts[key] = lifts.get(key, -1) + 1
                axis.annotate(LABEL.get(event["step"], event["step"]), (x, lane),
                              xytext=(4, 8 + 11 * lifts[key]), textcoords="offset points",
                              fontsize=7.5, color="#191919")
        quick = []
        for scenario in data["scenarios"]:
            begin, end = when(scenario["started_at"]) - start, when(scenario["completed_at"]) - start
            lane = 0 if end - begin < 0.010 else 2
            axis.barh(lane - 0.3, max(end - begin, 0.02), left=begin, height=0.16, color=COLORS[lane], alpha=0.85)
            if lane == 0:
                quick.append(f"{scenario['name'].replace('_', ' ')} {(end - begin) * 1000:.0f} ms")
            elif high is not None:
                axis.annotate(f"approved action: {(end - begin):.2f} s\n(tunnel, node asks Keylime, runs)",
                              (begin, lane - 0.3), xytext=(0, -24), textcoords="offset points",
                              fontsize=7.5, color="#666666")
        if high is not None and quick:
            axis.text(0.0, -0.95, "refused on the laptop (too fast to cross the network):\n" + "; ".join(quick),
                      fontsize=7.5, color="#666666")
        axis.set_yticks(range(3), LANES)
        axis.set_ylim(-1.1, 2.9)
        axis.set_xlim(low, high if high is not None else axis.get_xlim()[1])
        axis.set_xlabel("seconds since the run started")
        axis.set_title(title, loc="left")
        axis.spines[["top", "right"]].set_visible(False)
        axis.grid(axis="x", color="#e5e5e5", linewidth=0.8)
        axis.set_axisbelow(True)
    figure.suptitle(f"{data['experiment']} on AWS, {data['generated_at'][:10]}, commit "
                    f"{str(data.get('repository_revision'))[:7]}  (dots: events; bars: scenarios)", x=0.01,
                    ha="left", fontsize=11)
    figure.tight_layout()
    figure.savefig(output, dpi=150)
    print(output)


if __name__ == "__main__":
    main()
