# Approver console and approval mailbox

When the AI agent asks to run an action that needs two people, the controller
puts an approval request into the **approval mailbox**. Each approver runs the
**approver console** on their own computer. The console shows waiting requests,
explains each one in plain language, and sends back a signed **Approve** or
**Deny** once you confirm. Nobody copies files or sends them through chat.

```
Requesting machine                     AWS S3                    Each approver's computer
(controller, outside the sandbox)                                (approver console + your key)
  publishes requests/<id>.json   ──▶  s3://ec528-zero-trust-  ──▶  inbox, summary, details
  reads signoffs/ and denials/   ◀──  approvals-...           ◀──  Approve / Deny (signed here)
  writes status/<id>.json        ──▶                          ──▶  history (kept locally)
```

## What protects what

- **Your private key never leaves your computer.** The console signs on your
  machine with `~/.ec528-approver/approver-key.pem`.
- **The summary is written by your console, not by the requester.** It
  recomputes the request's hashes and fills fixed templates from the signed
  fields. The **Reported by the requesting machine** box (program, machine,
  user) is not signed, and the page says so.
- **The mailbox is trusted for nothing.** The controller and the node check
  every signature against the enrolled keys in `config/approvers/`. Anyone who
  could write to the bucket could at most delay a request or leave junk that
  verification refuses.
- **A denial can never count as an approval.** It is signed over a different
  message. One denial does not block a 2-of-3 request. Once two of the three
  approvers have denied, two approvals can no longer be reached, so the
  controller stops the request.

## One-time setup (team)

1. **Enroll the three approvers** if not done already; see
   `config/approvers/README.md`. The console uses that same key.
2. **Create the mailbox bucket** (one person with deploy rights, once):

   ```bash
   EC528_OPERATOR_USER=<operator's IAM user name> \
   EC528_SECURITY_USER=<security's IAM user name> \
   EC528_REVIEWER_USER=<reviewer's IAM user name> \
   ./infra/aws/deploy-approvals-mailbox.sh            # dry run: shows what it will do
   ./infra/aws/deploy-approvals-mailbox.sh --apply    # same variables, creates the stack
   ```

   It prints the mailbox address, `s3://ec528-zero-trust-approvals-<account>-<region>`.
   The bucket policy lets each approver's IAM user write **only** their own
   role's answers. The requesters (by default, whoever deploys; set
   `EC528_MAILBOX_REQUESTERS` to a comma-separated list of IAM user or role
   ARNs to add others) write requests and outcomes. The bucket is private and
   encrypted, and entries are deleted after 7 days. It lives in its own stack
   (`ec528-zero-trust-approvals`), so `teardown.sh` does not remove it. Cost:
   a few cents a month at most.

## One-time setup (each approver)

1. In the AWS console, open **IAM → Users → your user → Security credentials →
   Create access key** (choose "Command Line Interface"). Then:

   ```bash
   aws configure --profile ec528-approver    # region us-east-2, output json
   aws sts get-caller-identity --profile ec528-approver   # should show user/<your name>
   ```

2. In your checkout of this repository: `npm ci`.

## Approving requests

```bash
node tools/approver-console.mjs --mailbox s3://<bucket> --profile ec528-approver
```

The console opens in your browser and remembers these options in
`~/.ec528-approver/console.json`. After the first run, start it with
`node tools/approver-console.mjs` or `make approver-console`. Keep the terminal open
while approving; Ctrl+C stops it.

- **Waiting for you** lists open requests with when they were requested, by
  which machine, and how long is left. Select one to see:
  - **What this request asks for**: the plain-language summary, with warnings
    for look-alike characters or anything unrecognized. An action the console
    has no template for is labelled **UNRECOGNIZED ACTION**. Do not approve it
    without reading the details.
  - **Others so far**: answers from the other approvers, shown only after your
    console has verified their signatures.
  - **Approve** / **Deny**, each with a confirmation dialog that repeats the
    summary. Nothing is signed until you press **Yes, approve** or **Yes, deny**.
  - **Technical details** (collapsed): every signed field, the hashes, the raw
    request, and **Copy for AI review**. That button copies a self-contained
    description of the request that you can paste into another AI or send to
    a reviewer.
- **History** lists requests you answered, or that closed or timed out while
  waiting, with your answer and the final result. It is stored only on your
  computer, in `~/.ec528-approver/history/`. **Clear history** deletes it, as
  does `node tools/approver-console.mjs clear-history`. Requests still waiting
  are kept.

Optional: `--approved settings.json` adds a field-by-field comparison with the
team's approved settings (`tools/approval_diff.mjs`). The format is the same
as `approvedSettings` in `experiments/bench/tests/ai-approver.json`.

## Requesting approval (controller side)

The experiments publish to the mailbox automatically. Pass the bucket once:

```bash
make demo3-human-approval MAILBOX=s3://<bucket>
node experiments/demo3_model_agent.mjs --human-approvers --mailbox s3://<bucket> ...
node experiments/demo2_end_to_end.mjs --human-approvers --mailbox s3://<bucket> ...
```

or set `EC528_APPROVAL_MAILBOX=s3://<bucket>`. The AWS profile comes from
`EC528_MAILBOX_PROFILE`, else `AWS_PROFILE`. On AWS, deploy the node with
`EC528_NODE_APPROVERS=people` so that it pins the enrolled people's keys (see
the design document, Section 3).

If the agent runs on this machine inside nono, the AWS credentials must stay
outside the sandbox. The controller holds them; the agent's profile must not be
able to read `~/.aws`.

Without `--mailbox`, the mailbox is the local folder `build/approvals/`, which
is useful for testing on one machine. Start the console with
`--mailbox build/approvals` against that folder.

## Fallback

`node tools/approver.mjs review|sign <file>` still works on a request file
copied out of the mailbox. Put the signoff it writes into
`signoffs/<receipt_id>/<role>.json` in the mailbox.
