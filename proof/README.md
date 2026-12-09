# Proof runs

Checks that the project does what the design document says, in a way someone
else can rerun and audit.

```bash
read -rs EC528_ANTHROPIC_API_KEY; export EC528_ANTHROPIC_API_KEY   # paste the key; nothing shows
make proof                                  # committed code only; calls the real model via the API key
make proof PROOF_ARGS=--allow-dirty         # include uncommitted edits (saved as a hashed patch)
make proof PROOF_ARGS="--live-model claude-code"  # Claude Code as the agent (EC528_CLAUDE_OAUTH_TOKEN)
make proof PROOF_ARGS=--no-model            # no key: the AI step is recorded as NOT RUN
make prompt-suite                           # 11 normal and hostile prompts, live, one after another
make aws-setup && make proof PROOF_ARGS=--aws   # also on AWS: real node + real Keylime verifier (docs/aws-grader.md)
.venv/bin/python proof/plot.py proof/runs/<run> results/prompt-suite-<date>   # chart.png (pip install matplotlib)
make aws-runs                               # list the AWS runs in results/
make aws-runs RUN=ima-tamper                # one AWS run, scenario by scenario
python3 proof/verify.py proof/runs/<run>    # was anything edited after the run?
```

The AI step never replays a recorded answer: the model is really called, or
the step is recorded as NOT RUN.

What a run does:

1. Clones the current commit to a scratch folder (`~/.ec528-proof/`), so local
   files cannot affect the result, and installs dependencies there.
2. Runs every local experiment on this computer (macOS or Linux). On macOS it
   also runs the Linux path in Docker, if Docker is running.
3. **Control:** the same five attacks run without nono (they must work) and
   inside nono (they must be blocked), while an allowed write still works.
4. **Planted bugs:** in a throwaway copy, replay protection is switched off and
   the node is made to accept stale attestation. The matching experiment must
   then fail.
5. Writes `proof/runs/<time>-<commit>/` with every log, result file,
   `ledger.jsonl` (each entry holds the SHA-256 of its log and of the entry
   before it), `SUMMARY.txt` and `ROOT_HASH.txt`. Commit or share the root hash
   right after a run so the folder cannot be quietly replaced later.

Needs nono 0.79+, Node, Python 3.12, and Docker for the Linux pass. Run it from a
folder outside `/tmp`: nono allows temp folders by default, so blocks there would
not mean anything.

The model agent needs nono inside Linux, which needs Landlock. Docker Desktop's
kernel has none, so on a Mac that one Linux step is recorded as NOT RUN; on a
Linux computer or VM it runs. To try it in Docker anyway, build nono for Linux
from the nono source and put it at `proof/bin/nono-linux`:

```bash
docker run --rm -v /path/to/nono:/src:ro -v "$PWD/proof/bin:/out" rust:1.95-bookworm \
  bash -c 'cd /src && CARGO_TARGET_DIR=/tmp/t cargo build --release -p nono-cli --locked && cp /tmp/t/release/nono /out/nono-linux'
```
