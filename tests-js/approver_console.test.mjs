// The approver console: inbox, plain-language summary, confirm-then-sign,
// history, and its local web server.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { APPROVER_RECORD_SCHEMA, publicKeyFingerprint, reviewApprovalRequest } from '../src/controller/approver_signoff.mjs';
import { openMailbox } from '../src/controller/approval_mailbox.mjs';
import { createApproverConsole } from '../src/approver/approver_console.mjs';
import { describeAction } from '../src/approver/describe_action.mjs';
import { createDemoController } from '../src/demo/demo_controller.mjs';
import { publishApprovalRequest } from '../experiments/signoff_exchange.mjs';
import { startConsoleServer } from '../tools/approver-console.mjs';

const digest = (bytes) => `sha256:${crypto.createHash('sha256').update(bytes).digest('hex')}`;

function person(role) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const publicKeyText = publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
  return {
    privateKey,
    record: {
      schema: APPROVER_RECORD_SCHEMA,
      role,
      name: `Test ${role}`,
      approver_id: `ep:approver:${role}`,
      key_id: `${role}-${publicKeyFingerprint(publicKeyText).slice(7, 15)}`,
      public_key: publicKeyText,
    },
  };
}

async function setup(t, controllerOptions = {}) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'ec528-console-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const artifactPath = path.join(root, 'artifact.sh');
  const inputPath = path.join(root, 'input.txt');
  const artifact = Buffer.from('#!/bin/sh\nexit 0\n', 'utf8');
  const input = Buffer.from('approved input\n', 'utf8');
  await Promise.all([writeFile(artifactPath, artifact, { mode: 0o700 }), writeFile(inputPath, input, { mode: 0o600 })]);
  const manifest = JSON.parse(await readFile(new URL('../public/.well-known/agent-actions.json', import.meta.url), 'utf8'));
  const people = { operator: person('operator'), security: person('security'), reviewer: person('reviewer') };
  const roster = Object.values(people).map((entry) => entry.record);
  const controller = await createDemoController({
    action: {
      action_type: 'workload.execute',
      operation: 'checksum.sha256',
      target: 'aws-node-demo-01',
      artifact_sha256: digest(artifact),
      input_sha256: digest(input),
      occurrence_id: crypto.randomUUID(),
      policy_version: 'demo-3.0',
    },
    artifactPath,
    inputPath,
    manifest,
    stateDirectory: path.join(root, 'state'),
    approverRoster: roster,
    ...controllerOptions,
  });
  const mailboxPath = path.join(root, 'mailbox');
  const mailbox = await openMailbox(mailboxPath);
  const consoleFor = (role, options = {}) => createApproverConsole({
    mailbox,
    record: people[role].record,
    privateKey: people[role].privateKey,
    directory: path.join(root, `approver-${role}`),
    roster,
    ...options,
  });
  return { root, controller, people, mailbox, consoleFor };
}

test('a new request appears in the inbox, checked and described on this machine', async (t) => {
  const { controller, mailbox, consoleFor } = await setup(t);
  const request = controller.approvalRequest();
  await publishApprovalRequest(mailbox, request, { program: 'demo3_human_approval' });
  const security = consoleFor('security');
  await security.poll();
  const state = await security.state();
  assert.equal(state.poll_error, null);
  assert.equal(state.inbox.length, 1);
  assert.equal(state.history.length, 0);
  const item = state.inbox[0];
  assert.equal(item.valid, true);
  assert.equal(item.can_decide, true);
  assert.equal(item.summary.recognized, true);
  assert.match(item.summary.headline, /aws-node-demo-01/);
  assert.match(item.summary.quorum, /Needs 2 of 3 .*you are security/);
  assert.equal(item.requested_by.program, 'demo3_human_approval');
  assert.equal(item.technical.action_hash, request.claim.action_hash);
  assert.match(item.ai_review_text, /NOT signed/);
  assert.match(item.ai_review_text, /"target": "aws-node-demo-01"/);
  assert.deepEqual(item.others, { approved: [], denied: [], unverified: 0 });
});

test('nothing is signed without confirmation; approving signs, sends and files the request', async (t) => {
  const { controller, mailbox, consoleFor } = await setup(t);
  const request = controller.approvalRequest();
  await publishApprovalRequest(mailbox, request);
  const security = consoleFor('security');
  await security.poll();

  await assert.rejects(security.decide(request.receipt_id, 'approve'), { code: 'not_confirmed' });
  assert.deepEqual((await mailbox.listDecisions(request.receipt_id)).signoffs, []);

  await security.decide(request.receipt_id, 'approve', { confirmed: true });
  const { signoffs } = await mailbox.listDecisions(request.receipt_id);
  assert.deepEqual(signoffs.map((entry) => entry.role), ['security']);
  // The controller accepts what the console sent.
  assert.equal(controller.submitSignoff(await mailbox.getEntry(signoffs[0].key)).accepted, true);

  let state = await security.state();
  assert.equal(state.inbox.length, 0);
  assert.equal(state.history.length, 1);
  assert.equal(state.history[0].my_decision, 'approved');
  assert.equal(state.history[0].outcome, 'pending');

  // A second answer is refused: the request is no longer waiting.
  await assert.rejects(security.decide(request.receipt_id, 'deny', { confirmed: true }), { code: 'not_in_inbox' });

  // When the controller closes the request, history shows the result.
  await mailbox.putStatus(request.receipt_id, 'approved');
  await security.poll();
  state = await security.state();
  assert.equal(state.history[0].outcome, 'approved');
});

test('other approvers see verified answers; a denial is signed and filed', async (t) => {
  const { controller, mailbox, consoleFor } = await setup(t);
  const request = controller.approvalRequest();
  await publishApprovalRequest(mailbox, request);
  const security = consoleFor('security');
  const operator = consoleFor('operator');
  await Promise.all([security.poll(), operator.poll()]);
  await security.decide(request.receipt_id, 'approve', { confirmed: true });

  const before = (await operator.state()).inbox[0];
  assert.deepEqual(before.others, { approved: ['security'], denied: [], unverified: 0 });

  await operator.decide(request.receipt_id, 'deny', { confirmed: true });
  const { denials } = await mailbox.listDecisions(request.receipt_id);
  assert.deepEqual(denials.map((entry) => entry.role), ['operator']);
  assert.equal(controller.submitDenial(await mailbox.getEntry(denials[0].key)).accepted, true);
  assert.equal((await operator.state()).history[0].my_decision, 'denied');
});

test('an expired request moves to history as timed out and cannot be answered', async (t) => {
  let clock = Date.now();
  const { controller, mailbox, consoleFor } = await setup(t, { approvalWindowMs: 60_000 });
  const request = controller.approvalRequest();
  await publishApprovalRequest(mailbox, request);
  const reviewer = consoleFor('reviewer', { now: () => clock });
  await reviewer.poll();
  assert.equal((await reviewer.state()).inbox.length, 1);
  clock += 61_000;
  assert.equal((await reviewer.state()).inbox[0].can_decide, false);
  await assert.rejects(reviewer.decide(request.receipt_id, 'approve', { confirmed: true }), { code: 'expired' });
  await reviewer.poll();
  const state = await reviewer.state();
  assert.equal(state.inbox.length, 0);
  assert.equal(state.history[0].outcome, 'expired');
  assert.equal(state.history[0].my_decision, null);
});

test('a tampered request is shown as failing the checks and cannot be signed', async (t) => {
  const { controller, mailbox, consoleFor } = await setup(t);
  const request = structuredClone(controller.approvalRequest());
  request.claim.canonical_action.target = 'attacker-node';
  await mailbox.publishRequest(request, { program: 'evil' });
  const security = consoleFor('security');
  await security.poll();
  const item = (await security.state()).inbox[0];
  assert.equal(item.valid, false);
  assert.equal(item.can_decide, false);
  assert.match(item.problem, /Do not approve/);
  await assert.rejects(security.decide(request.receipt_id, 'approve', { confirmed: true }), { code: 'invalid_request' });
  assert.deepEqual((await mailbox.listDecisions(request.receipt_id)).signoffs, []);
});

test('clearing history empties it, and closed requests do not come back', async (t) => {
  const { controller, mailbox, consoleFor, root } = await setup(t);
  const request = controller.approvalRequest();
  await publishApprovalRequest(mailbox, request);
  const security = consoleFor('security');
  await security.poll();
  await security.decide(request.receipt_id, 'approve', { confirmed: true });
  await mailbox.putStatus(request.receipt_id, 'approved');
  assert.equal((await security.clearHistory()).removed, 1);
  await security.poll();
  const state = await security.state();
  assert.equal(state.history.length, 0);
  assert.equal(state.inbox.length, 0);
  assert.deepEqual(await readdir(path.join(root, 'approver-security', 'history')), []);

  // A console started after a request closed never shows it.
  const reviewer = consoleFor('reviewer');
  await reviewer.poll();
  assert.equal((await reviewer.state()).history.length, 0);
});

test('unknown actions and look-alike characters are flagged in the summary', async (t) => {
  const { controller } = await setup(t);
  const review = reviewApprovalRequest(controller.approvalRequest());
  const lookalike = describeAction({ ...review, action: { ...review.action, target: 'aws-node-dеmo-01' } });
  assert.equal(lookalike.recognized, true);
  assert.match(lookalike.warnings.join(' '), /U\+0435/);

  const unknown = describeAction({ ...review, action: { ...review.action, action_type: 'shell.run', command: 'rm -rf /' } });
  assert.equal(unknown.recognized, false);
  assert.match(unknown.headline, /UNRECOGNIZED ACTION/);
  const extraField = describeAction({ ...review, action: { ...review.action, extra: 'x' } });
  assert.equal(extraField.recognized, false);
});

test('the console web server needs the token, the right host and same-origin posts', async (t) => {
  const { controller, mailbox, consoleFor } = await setup(t);
  const request = controller.approvalRequest();
  await publishApprovalRequest(mailbox, request);
  const security = consoleFor('security');
  await security.poll();
  const server = await startConsoleServer({ approverConsole: security, token: 'test-token' });
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.port}`;

  const page = await fetch(`${base}/`);
  assert.equal(page.status, 200);
  assert.match(page.headers.get('content-security-policy'), /script-src 'self'/);

  assert.equal((await fetch(`${base}/api/state`)).status, 401);
  const state = await fetch(`${base}/api/state`, { headers: { 'X-Console-Token': 'test-token' } });
  assert.equal(state.status, 200);
  assert.equal((await state.json()).inbox.length, 1);

  // A browser tab on another site cannot post decisions.
  const crossSite = await fetch(`${base}/api/decide`, {
    method: 'POST',
    headers: { 'X-Console-Token': 'test-token', 'Content-Type': 'application/json', Origin: 'https://evil.example' },
    body: JSON.stringify({ receipt_id: request.receipt_id, decision: 'approve', confirmed: true }),
  });
  assert.equal(crossSite.status, 403);

  const unconfirmed = await fetch(`${base}/api/decide`, {
    method: 'POST',
    headers: { 'X-Console-Token': 'test-token', 'Content-Type': 'application/json', Origin: base },
    body: JSON.stringify({ receipt_id: request.receipt_id, decision: 'approve' }),
  });
  assert.equal(unconfirmed.status, 409);
  assert.equal((await unconfirmed.json()).error, 'not_confirmed');

  const approved = await fetch(`${base}/api/decide`, {
    method: 'POST',
    headers: { 'X-Console-Token': 'test-token', 'Content-Type': 'application/json', Origin: base },
    body: JSON.stringify({ receipt_id: request.receipt_id, decision: 'approve', confirmed: true }),
  });
  assert.equal(approved.status, 200);
  assert.equal((await approved.json()).state.history[0].my_decision, 'approved');
});
