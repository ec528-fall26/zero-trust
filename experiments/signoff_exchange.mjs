// The controller's side of the approval mailbox (src/controller/approval_mailbox.mjs).
//
// The controller publishes the approval request to the mailbox (a local folder
// or an S3 bucket) by itself: nobody forwards files.  Each approver sees it in
// their approver console (tools/approver-console.mjs), or signs it with
// tools/approver.mjs, and their signed approval or denial lands back in the
// mailbox.  The mailbox needs no trust: every signoff and denial is verified
// against the pinned roster before it counts.
import { requesterIdentity } from '../src/controller/approval_mailbox.mjs';

const sleep = (milliseconds) => new Promise((resolve) => { setTimeout(resolve, milliseconds); });

export async function publishApprovalRequest(mailbox, request, { program, ...extra } = {}) {
  await mailbox.publishRequest(request, requesterIdentity(program || 'controller', extra));
  return { mailbox: mailbox.describe(), receiptId: request.receipt_id };
}

export function approvalInstructions(mailbox, request) {
  return [
    '',
    `Approval request ${request.receipt_id} is in the mailbox ${mailbox.describe()}.`,
    'Approvers see it in their approver console:',
    `  node tools/approver-console.mjs --mailbox ${mailbox.describe()}`,
    `Waiting until ${request.expires_at} for two approvals...`,
    '',
  ].join('\n');
}

// Yields each new signoff or denial in arrival order until the deadline.
export async function* mailboxDecisions(mailbox, receiptId, deadline, pollMilliseconds = 1_000) {
  const seen = new Set();
  while (Date.now() < deadline) {
    const { signoffs, denials } = await mailbox.listDecisions(receiptId);
    // Denials first: when answers arrive together, every "no" is recorded
    // before the quorum can close the request.
    const fresh = [
      ...denials.map((entry) => ({ ...entry, kind: 'denial' })),
      ...signoffs.map((entry) => ({ ...entry, kind: 'signoff' })),
    ].filter((entry) => !seen.has(entry.key));
    for (const entry of fresh) {
      seen.add(entry.key);
      const envelope = await mailbox.getEntry(entry.key);
      yield { ...entry, envelope: envelope ?? null };
    }
    await sleep(pollMilliseconds);
  }
}

// Feeds arriving signoffs and denials to the controller until two distinct
// people have approved, the request is denied, or the window ends.  The
// outcome is written to the mailbox's status/ so approvers' consoles can file
// the request away.  `afterFirst(envelope)` runs once, while the request is
// pending.
export async function collectTwoApprovals(controller, mailbox, request, {
  afterFirst, log = () => {}, pollMilliseconds = 1_000,
} = {}) {
  const accepted = [];
  const rejected = [];
  const denied = [];
  const startedAt = Date.now();
  const deadline = Date.parse(request.expires_at);
  const close = async (status) => {
    try {
      await mailbox.putStatus(request.receipt_id, status, {
        approvals: accepted.map((entry) => entry.role),
        denials: denied.map((entry) => entry.role),
      });
    } catch (error) {
      log(`could not write the request status to the mailbox: ${error.message}\n`);
    }
  };
  try {
    for await (const { key, kind, envelope } of mailboxDecisions(mailbox, request.receipt_id, deadline, pollMilliseconds)) {
      let outcome;
      if (envelope === null || envelope === undefined) outcome = { accepted: false, reason: `${kind}_unreadable` };
      else outcome = kind === 'denial' ? controller.submitDenial(envelope) : controller.submitSignoff(envelope);
      if (!outcome.accepted) {
        rejected.push({ entry: key, kind, reason: outcome.reason });
        log(`${key}: refused: ${outcome.reason}\n`);
        continue;
      }
      const snapshot = controller.snapshot();
      if (kind === 'denial') {
        const role = snapshot.denials.at(-1);
        denied.push({ entry: key, role, seconds_after_request: (Date.now() - startedAt) / 1000 });
        log(`${key}: denied (${role})\n`);
        if (snapshot.approval_status === 'denied') {
          await close('denied');
          const error = new Error(`approval request denied by ${denied.map((entry) => entry.role).join(' and ')}`);
          error.code = 'APPROVAL_DENIED';
          throw error;
        }
        continue;
      }
      const role = snapshot.approvals.at(-1);
      accepted.push({ entry: key, role, seconds_after_request: (Date.now() - startedAt) / 1000 });
      log(`${key}: accepted (${role})\n`);
      if (accepted.length === 1 && afterFirst) await afterFirst(envelope);
      if (accepted.length === 2) {
        await close('approved');
        return { accepted, rejected, denied };
      }
    }
  } catch (error) {
    if (error.code !== 'APPROVAL_DENIED') await close('abandoned');
    throw error;
  }
  await close('expired');
  throw new Error('approval window ended without two distinct approvals');
}
