#!/usr/bin/env python3
"""Check that an evidence folder has not been edited since proof/prove.py wrote it.

    python3 proof/verify.py proof/runs/<run>

Recomputes the hash chain in ledger.jsonl and the SHA-256 of every log and
result file it names. Any edited log, edited result, removed step, inserted
step or reordered step makes this fail. It cannot stop someone from re-running
the whole thing and writing a new chain, which is why you also publish the
root hash (commit it, or post it somewhere timestamped) right after a run.
"""
import hashlib
import json
import sys
from pathlib import Path


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main(run_dir):
    run_dir = Path(run_dir)
    problems = []
    prev = "0" * 64
    entries = [json.loads(line) for line in (run_dir / "ledger.jsonl").read_text().splitlines() if line.strip()]
    for i, entry in enumerate(entries):
        claimed = entry.pop("entry_hash")
        if entry.get("seq") != i:
            problems.append(f"entry {i}: sequence number is {entry.get('seq')}")
        if entry.get("prev_hash") != prev:
            problems.append(f"entry {i}: does not link to the entry before it")
        actual = hashlib.sha256(json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        if actual != claimed:
            problems.append(f"entry {i} ({entry.get('id', entry['type'])}): contents changed after it was written")
        prev = claimed
        if entry["type"] == "step" and entry.get("log"):
            log = run_dir / entry["log"]
            if not log.exists() or sha256_file(log) != entry["log_sha256"]:
                problems.append(f"{entry['log']}: missing or edited")
            for rel, digest in entry.get("artifacts", {}).items():
                p = run_dir / rel
                if not p.exists() or sha256_file(p) != digest:
                    problems.append(f"{rel}: missing or edited")
    root_file = run_dir / "ROOT_HASH.txt"
    if root_file.exists() and root_file.read_text().strip() != prev:
        problems.append("ROOT_HASH.txt does not match the end of the chain")
    if problems:
        print("NOT VERIFIED")
        for p in problems:
            print("  -", p)
        return 1
    print(f"VERIFIED: {len(entries)} entries, every log and result file matches.")
    print(f"Root hash: {prev}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
