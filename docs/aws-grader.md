# Running the AWS part yourself (for a grader)

The AWS stack has two instances in `us-east-2`: the **node** (runs the
workload, holds a TPM) and a separate **Keylime verifier** (holds the Keylime
CA and decides whether the node is trusted). The team deploys it; you get a
login that can only reach those two instances. You then run everything from
your own clean clone, with keys made on your own machine, and a live model.

Nothing is replayed. The model is really called, the node really asks the
verifier, and every step is written to a hash-chained ledger you can check.

## What the team does (once, before grading)

1. Deploy the stack: `./infra/aws/deploy.sh --apply` (about 15 minutes).
2. In IAM Identity Center, make a permission set from
   [`infra/aws/grader-policy.json`](../infra/aws/grader-policy.json), with
   `ACCOUNT_ID` replaced by the account number, and assign it to the grader.
   It can read the stack, send shell commands to and port-forward into the
   instances tagged with an `ec528-zero-trust-*` stack, and read CloudTrail. It
   cannot create, change or delete any AWS resource, so it cannot add cost.
3. Make a separate API key with prepaid credits and a spend limit in the
   Claude Console, and send it to the grader privately.
4. Set an AWS Budget alarm. Two `t3.small` instances cost about $1 a day.
   After grading: `./infra/aws/teardown.sh` and remove the permission set.

Be aware: sending shell commands is root on those two instances. That is what
the experiments need (restart the node service, read its launch ledger), and
it is limited to the demo instances. Do not reuse them for anything else.

## What the grader does

Needs: AWS CLI v2, the Session Manager plugin, `uvx` (or `cfn-lint`), Node 22,
Python 3.12, Docker, and nono 0.79 or newer. On macOS, `brew install expat` too.

```bash
git clone --branch final-demo https://github.com/ec528-fall26/zero-trust.git && cd zero-trust
npm ci && python3.12 -m venv .venv && .venv/bin/pip install -e .
aws configure sso --profile ec528-deployer      # region us-east-2; use the team's SSO start URL
read -rs EC528_ANTHROPIC_API_KEY; export EC528_ANTHROPIC_API_KEY   # paste; nothing shows
make aws-setup                                  # about 5 minutes
make proof PROOF_ARGS=--aws                     # local steps, Linux steps, then AWS steps
python3 proof/verify.py proof/runs/<newest run> # anything edited afterwards?
```

`make aws-setup` installs this commit's node code on the existing stack and
pins **your** controller and approver public keys on the node (the private
halves stay in your `build/aws-keylime/`). It also enrolls the node with
Keylime under a 2-of-3 approval and writes the action file. This replaces the
team's keys on the node; the team runs `make aws-setup` again afterwards.

`make proof PROOF_ARGS=--aws` adds three steps after the local ones:

| Step | What it shows |
|---|---|
| `bridge-aws` | On the real node, only the exact approved action runs, once, and only with a trusted verdict from the separate verifier |
| `trials-aws` | The same scenarios 20 times: no unauthorized or duplicate launch |
| `model-agent-aws` | A live model inside nono asks; two approvals; the real verifier says trusted; the node runs it once; a replay is refused |

## Checking it independently of our code

AWS records every command sent to the instances. With the same login:

```bash
aws ssm list-commands --profile ec528-deployer --region us-east-2 --max-items 20
aws cloudtrail lookup-events --profile ec528-deployer --region us-east-2 \
  --lookup-attributes AttributeKey=EventName,AttributeValue=SendCommand --max-items 20
```

Their times should match the step times in the run's `ledger.jsonl`. These logs
are written by AWS, not by this repository, so they cannot be edited by us.

## Known limits

- The verifier and the node are separate instances but in the same account
  and subnet; separation is by instance and security group.
- The node holds a Keylime tenant client certificate, so a node with root could
  ask the verifier to re-enroll it with another policy.
- The default deployment uses swtpm, a software TPM. NitroTPM (hardware) needs
  the custom AMI described in the design document.
- Approvals use keys made by automation on your machine. For two real people,
  deploy with `EC528_NODE_APPROVERS=people` and run the model step with
  `--human-approvers`.
