# EC528 Project — Zero Trust Cryptographic Confinement for AI Agents

**Team:** EC528 Zero Trust team

**Mentor:** Charles Munson (MIT Lincoln Laboratory)

**Demo 3:** [video](slides/demo-3.mp4) · [slides](slides/demo-3-slides.pdf) · [replay page](docs/demo3-replay.html)

**Demo 2:** [silent end-to-end recording](slides/demo-2.mp4)

## What this is

This project prevents an untrusted AI agent from directly executing a cloud
workload. **nono** confines the agent, **EMILIA** requires a receipt signed by
two distinct approvers for the exact action, and **Keylime** verifies the target
node before the receipt-gated MCP server runs digest-verified workload bytes.

The implementation fails closed: missing or altered approvals, replayed
receipts, unavailable attestation, and runtime-integrity failures all deny
execution.

## Quick start

```bash
git clone https://github.com/ec528-fall26/zero-trust.git
cd zero-trust
git checkout demo-2

npm ci
python3 -m venv .venv
.venv/bin/pip install -e .

make ci PYTHON=.venv/bin/python
make demo PYTHON=.venv/bin/python
```

On Windows, run everything inside an AlmaLinux 10 VM: WSL2 cannot run the nono
confinement experiment. See [`docs/windows-vm-setup.md`](docs/windows-vm-setup.md).

The local dashboard demonstrates receipt issuance, exact-action binding, and
replay protection without cloud credentials. Since Demo 3 it also runs the
node's permit check and launch ledger on your machine (only Keylime's PASS or
FAIL verdict is simulated, and the page says so), has a Recorded Results
tab that reads `results/`, shows the Demo 3 replay page
(`docs/demo3-replay.html`) in a Demo 3 Replay tab, and shows a 3D project
explainer (`docs/explainer.html`) in an Explainer tab. The explainer loads
three.js and GSAP from public CDNs, so it needs an internet connection. Options:

- `make demo-approvers PYTHON=.venv/bin/python`: the enrolled people in
  `config/approvers/` sign with `tools/approver.mjs` instead of the page's
  fixture buttons.
- `experiments/live_demo.py --node stand-in`: the Demo 2 Keylime stand-in.
- `--skip-confinement`: start without nono (the nono check is then not run).

On macOS the node hashes the verified input in-process instead of executing
the workload, because descriptor-bound execution needs Linux. The recorded results and demo
video use the AWS/Keylime path. See the design document for cloud setup,
limitations, and teardown instructions.

## Approving requests

Enrolled approvers answer requests in the approver console, which runs on
their own computer and holds their key. The controller sends requests to a
shared S3 approval mailbox by itself. See
[`docs/approver-console.md`](docs/approver-console.md).

```bash
node tools/approver-console.mjs --mailbox s3://<bucket> --profile ec528-approver
```

## Run the tests on any computer

With Docker installed, one command checks your setup on Windows, macOS or Linux:

```bash
docker compose run --rm tests check
```

See the [test guide](experiments/bench/README.md) to run benchmarks, add tests
and share results.

## Repository layout

| Path | Contents |
| --- | --- |
| `docs/` | Design proposal and design document |
| `slides/` | Demo recording and presentation support files |
| `src/` | Agent handoff, controller, receipt gate, and Keylime MCP code |
| `experiments/` | Scripts that reproduce every result you claim |
| `infra/aws/` | CloudFormation deployment, SSM tunnel, and teardown scripts |
| `results/` | Sanitized, versioned evidence from reproducible runs |
| `public/` | Browser demo UI |

## Reproducing our results

See [`docs/design-document.md`](docs/design-document.md). Every security claim
has a corresponding script in `experiments/` and sanitized evidence in
`results/`. The latest live run shows:

- a nono-confined agent cannot read controller state or reach the MCP server;
- one approval remains pending, while two distinct approvals issue a receipt;
- changing the action or replaying the receipt is denied;
- a fresh Keylime `PASS` permits the exact workload;
- an unapproved executable changes Keylime to `FAIL`, after which an otherwise
  approved request is denied.

## Scope

The Demo 2 cloud node uses `swtpm`, not a hardware TPM. The verifier, agent,
software TPM, and MCP server run on one EC2 instance, and the three demo signing
keys live on one controller. These runs prove the protocol and enforcement
flow, not independent hardware attestation or independent human custody. Full
limitations are recorded in the design document and every relevant result
file.

## Submission checklist

Deliverables are collected from a **branch named for the demo**, at **12:00 noon**
on the day of that demo. See the
[submission instructions](https://ec528.github.io/ec528/fall26/setup/).

| Deliverable | Branch | Must contain |
| --- | --- | --- |
| Demo 1 | `demo-1` | slides, code, `docs/design-proposal.md` |
| Demo 2 | `demo-2` | slides, code, `docs/design-document.md`, demo video |
| Demo 3 | `demo-3` | slides, code, updated `docs/design-document.md`, demo video |
| Final | `final-demo` | slides, code, artifact documentation, recorded video presentation |
