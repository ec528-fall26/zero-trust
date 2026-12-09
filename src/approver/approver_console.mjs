// The approver console's logic: one approver, on their own machine.
//
// It reads approval requests from the mailbox, checks each one here (hashes
// recomputed, eligibility, expiry), describes it in plain language, and signs
// an approval or denial only after the person confirms.  The private key never
// leaves this machine and nothing the requester wrote is trusted.
//
// Local storage, under the approver's directory (default ~/.ec528-approver):
//   inbox/<receipt_id>.json     requests waiting for this person
//   history/<receipt_id>.json   requests this person answered, or that closed
//                               or timed out while waiting (cleared on request)
//   seen.json                   ids already filed, so a cleared history does
//                               not refill from the mailbox
import { mkdir, readdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import crypto from 'node:crypto';
import path from 'node:path';

import {
  createDenial,
  createSignoff,
  reviewApprovalRequest,
  verifyDenial,
  verifySignoff,
} from '../controller/approver_signoff.mjs';
import { MailboxConflict, MAILBOX_REQUEST_SCHEMA } from '../controller/approval_mailbox.mjs';
import { aiReviewText, describeAction } from './describe_action.mjs';

const RECEIPT_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

async function readJson(file) {
  try {
    return JSON.parse(await readFile(file, 'utf8'));
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    return undefined;
  }
}

async function writeJson(file, value) {
  await mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
  const temporary = `${file}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  await writeFile(temporary, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  await rename(temporary, file);
}

async function listJson(directory) {
  try {
    return (await readdir(directory)).filter((name) => name.endsWith('.json')).sort();
  } catch (error) {
    if (error.code === 'ENOENT') return [];
    throw error;
  }
}

export class ConsoleRefusal extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ConsoleRefusal';
    this.code = code;
  }
}

// mailbox: from openMailbox().  record/privateKey: this approver.  roster:
// optional enrolled records (config/approvers/), used to verify the other
// approvers' answers before showing them.
export function createApproverConsole({
  mailbox, record, privateKey, directory, roster = null, approvedSettings = null, now = () => Date.now(),
}) {
  const inboxDirectory = path.join(directory, 'inbox');
  const historyDirectory = path.join(directory, 'history');
  const seenFile = path.join(directory, 'seen.json');
  const rosterByRole = new Map((roster || []).map((entry) => [entry.role, entry]));
  const verifiedEntries = new Map(); // mailbox key -> verified? (entries never change)
  let lastPoll = null;
  let pollError = null;
  let polling = null;

  const inboxFile = (id) => path.join(inboxDirectory, `${id}.json`);
  const historyFile = (id) => path.join(historyDirectory, `${id}.json`);

  // Everything the page shows about one request, worked out on this machine.
  function view(entry) {
    const { envelope } = entry;
    const base = {
      receipt_id: entry.receipt_id,
      requested_at: envelope?.published_at ?? null,
      requested_by: envelope?.requested_by ?? null,
      first_seen_at: entry.first_seen_at,
    };
    let review;
    try {
      if (envelope?.schema !== MAILBOX_REQUEST_SCHEMA) throw new TypeError('not an approval request');
      if (envelope.request?.receipt_id !== entry.receipt_id) throw new TypeError('request id does not match its mailbox entry');
      review = reviewApprovalRequest(envelope.request);
    } catch (error) {
      return {
        ...base,
        valid: false,
        problem: `This request failed the checks on this machine (${error.message}). Do not approve it.`,
        can_decide: false,
        technical: { raw: envelope ?? null },
      };
    }
    const description = describeAction(review, { me: record, approvedSettings, now: now() });
    const eligible = review.eligible.includes(record.approver_id);
    const expired = Number.isNaN(Date.parse(review.expires_at)) || Date.parse(review.expires_at) <= now();
    return {
      ...base,
      valid: true,
      problem: null,
      eligible,
      expired,
      can_decide: eligible && !expired,
      expires_at: review.expires_at,
      summary: description,
      technical: {
        receipt_id: review.receipt_id,
        subject: envelope.request.subject,
        action_hash: review.action_hash,
        context_hash: envelope.request.context_hash,
        rp_id: envelope.request.rp_id,
        origin: envelope.request.origin,
        canonical_action: review.action,
        request: envelope.request,
      },
      ai_review_text: aiReviewText({ envelope, review, description }),
    };
  }

  async function seenIds() {
    const seen = await readJson(seenFile);
    return new Set(Array.isArray(seen) ? seen : []);
  }

  async function fileAway(entry, details) {
    const filed = {
      receipt_id: entry.receipt_id,
      envelope: entry.envelope,
      first_seen_at: entry.first_seen_at ?? null,
      my_decision: null,
      decided_at: null,
      outcome: 'pending',
      outcome_at: null,
      filed_at: new Date(now()).toISOString(),
      ...details,
    };
    await writeJson(historyFile(entry.receipt_id), filed);
    await rm(inboxFile(entry.receipt_id), { force: true });
    return filed;
  }

  // Other approvers' answers in the mailbox, shown only once verified here.
  async function othersAnswers(receiptId, request) {
    const { signoffs, denials } = await mailbox.listDecisions(receiptId);
    const result = { approved: [], denied: [], unverified: 0 };
    for (const [kind, entries] of [['signoff', signoffs], ['denial', denials]]) {
      for (const { key, role } of entries) {
        if (role === record.role) continue;
        if (!verifiedEntries.has(key)) {
          const enrolled = rosterByRole.get(role);
          const envelope = enrolled ? await mailbox.getEntry(key) : null;
          const failure = !enrolled || !envelope ? 'unverifiable'
            : (kind === 'signoff' ? verifySignoff(envelope, request, enrolled) : verifyDenial(envelope, request, enrolled));
          verifiedEntries.set(key, failure === null);
        }
        if (!verifiedEntries.get(key)) result.unverified += 1;
        else result[kind === 'signoff' ? 'approved' : 'denied'].push(role);
      }
    }
    return result;
  }

  async function myAnswerInMailbox(receiptId) {
    const { signoffs, denials } = await mailbox.listDecisions(receiptId);
    if (signoffs.some((entry) => entry.role === record.role)) return 'approved';
    if (denials.some((entry) => entry.role === record.role)) return 'denied';
    return null;
  }

  async function pollOnce() {
    const ids = (await mailbox.listRequests()).filter((id) => RECEIPT_ID.test(id));
    const listed = new Set(ids);
    const seen = await seenIds();
    const inInbox = new Set((await listJson(inboxDirectory)).map((name) => path.basename(name, '.json')));

    // Answered requests waiting for their final outcome.
    for (const name of await listJson(historyDirectory)) {
      const file = path.join(historyDirectory, name);
      const entry = await readJson(file);
      if (!entry || entry.outcome !== 'pending') continue;
      const status = await mailbox.getStatus(entry.receipt_id);
      if (status) {
        await writeJson(file, { ...entry, outcome: status.status, outcome_at: status.closed_at });
      } else if (Date.parse(entry.envelope?.request?.expires_at) <= now() - 60_000) {
        // The requester wrote no outcome within a minute of the deadline.
        await writeJson(file, { ...entry, outcome: 'expired', outcome_at: new Date(now()).toISOString() });
      }
    }

    for (const id of ids) {
      if (seen.has(id) && !inInbox.has(id)) continue;
      const cached = await readJson(inboxFile(id));
      const entry = cached || {
        receipt_id: id,
        envelope: await mailbox.getRequest(id),
        first_seen_at: new Date(now()).toISOString(),
      };
      const status = await mailbox.getStatus(id);
      const expiresAt = Date.parse(entry.envelope?.request?.expires_at);
      if (!cached && (status || expiresAt <= now())) {
        // Closed before this console ever showed it: not this person's history.
        seen.add(id);
        continue;
      }
      seen.add(id);
      if (status) {
        await fileAway(entry, { my_decision: await myAnswerInMailbox(id), outcome: status.status, outcome_at: status.closed_at });
        continue;
      }
      if (expiresAt <= now()) {
        await fileAway(entry, { my_decision: await myAnswerInMailbox(id), outcome: 'expired', outcome_at: new Date(now()).toISOString() });
        continue;
      }
      const mine = await myAnswerInMailbox(id);
      if (mine) {
        // Answered elsewhere (for example with tools/approver.mjs).
        await fileAway(entry, { my_decision: mine, decided_at: null });
        continue;
      }
      if (!cached) await writeJson(inboxFile(id), entry);
    }

    // Requests that left the mailbox (lifecycle cleanup) while still waiting here.
    for (const id of inInbox) {
      if (listed.has(id)) continue;
      const entry = await readJson(inboxFile(id));
      if (entry) await fileAway(entry, { outcome: 'expired', outcome_at: new Date(now()).toISOString() });
    }
    // Remember only ids the mailbox still holds, so seen.json stays small.
    await writeJson(seenFile, [...seen].filter((id) => listed.has(id)).sort());
  }

  async function poll() {
    if (polling) return polling;
    polling = (async () => {
      try {
        await pollOnce();
        pollError = null;
      } catch (error) {
        pollError = error.message;
      } finally {
        lastPoll = new Date(now()).toISOString();
        polling = null;
      }
    })();
    return polling;
  }

  async function state() {
    const inbox = [];
    for (const name of await listJson(inboxDirectory)) {
      const entry = await readJson(path.join(inboxDirectory, name));
      if (!entry) continue;
      const shown = view(entry);
      if (shown.valid) {
        try {
          shown.others = await othersAnswers(entry.receipt_id, entry.envelope.request);
        } catch {
          shown.others = null;
        }
      }
      inbox.push(shown);
    }
    inbox.sort((a, b) => String(b.requested_at).localeCompare(String(a.requested_at)));
    const history = [];
    for (const name of await listJson(historyDirectory)) {
      const entry = await readJson(path.join(historyDirectory, name));
      if (!entry) continue;
      history.push({
        ...view(entry),
        can_decide: false,
        my_decision: entry.my_decision,
        decided_at: entry.decided_at,
        outcome: entry.outcome,
        outcome_at: entry.outcome_at,
        filed_at: entry.filed_at,
      });
    }
    history.sort((a, b) => String(b.filed_at).localeCompare(String(a.filed_at)));
    return {
      me: { name: record.name, role: record.role, approver_id: record.approver_id, key_id: record.key_id },
      mailbox: mailbox.describe(),
      last_poll_at: lastPoll,
      poll_error: pollError,
      now: new Date(now()).toISOString(),
      inbox,
      history,
    };
  }

  // decision: "approve" or "deny".  confirmed must be true: the page sends it
  // only from its confirmation dialog.
  async function decide(receiptId, decision, { confirmed = false } = {}) {
    if (!['approve', 'deny'].includes(decision)) throw new ConsoleRefusal('bad_decision', 'decision must be approve or deny');
    if (confirmed !== true) throw new ConsoleRefusal('not_confirmed', 'confirm the decision first');
    if (typeof receiptId !== 'string' || !RECEIPT_ID.test(receiptId)) throw new ConsoleRefusal('bad_request', 'invalid request id');
    const entry = await readJson(inboxFile(receiptId));
    if (!entry) throw new ConsoleRefusal('not_in_inbox', 'this request is no longer waiting for you');
    const shown = view(entry);
    if (!shown.valid) throw new ConsoleRefusal('invalid_request', shown.problem);
    if (!shown.eligible) throw new ConsoleRefusal('not_eligible', 'you are not one of the approvers for this request');
    if (shown.expired) throw new ConsoleRefusal('expired', 'this request has expired');
    const status = await mailbox.getStatus(receiptId);
    if (status) {
      await fileAway(entry, { outcome: status.status, outcome_at: status.closed_at });
      throw new ConsoleRefusal('closed', `this request was already closed (${status.status})`);
    }
    const request = entry.envelope.request;
    const decidedAt = new Date(now()).toISOString();
    try {
      if (decision === 'approve') {
        await mailbox.putSignoff(receiptId, record.role, createSignoff(request, { privateKey, keyId: record.key_id }));
      } else {
        await mailbox.putDenial(receiptId, record.role, createDenial(request, {
          privateKey, keyId: record.key_id, deniedAt: decidedAt,
        }));
      }
    } catch (error) {
      if (error instanceof MailboxConflict) {
        await fileAway(entry, { my_decision: await myAnswerInMailbox(receiptId) });
        throw new ConsoleRefusal('already_answered', 'you already answered this request');
      }
      throw error;
    }
    await fileAway(entry, { my_decision: decision === 'approve' ? 'approved' : 'denied', decided_at: decidedAt });
    return { receipt_id: receiptId, decision };
  }

  async function clearHistory() {
    const names = await listJson(historyDirectory);
    await Promise.all(names.map((name) => rm(path.join(historyDirectory, name), { force: true })));
    return { removed: names.length };
  }

  return Object.freeze({ poll, state, decide, clearHistory });
}
