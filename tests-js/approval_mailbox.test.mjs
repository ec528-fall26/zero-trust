// The approval mailbox (folder and S3), the controller's side of it, and
// signed denials.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  APPROVER_RECORD_SCHEMA,
  createDenial,
  createSignoff,
  publicKeyFingerprint,
  verifyDenial,
  verifySignoff,
} from '../src/controller/approver_signoff.mjs';
import {
  createMailbox, createS3Store, MailboxConflict, MAILBOX_REQUEST_SCHEMA, openMailbox,
} from '../src/controller/approval_mailbox.mjs';
import { createApprovalVerifier, NODE_APPROVERS_SCHEMA } from '../src/keylime_mcp/approval_check.mjs';
import { createDemoController, DEMO_ORIGIN, DEMO_RP_ID } from '../src/demo/demo_controller.mjs';
import { collectTwoApprovals, publishApprovalRequest } from '../experiments/signoff_exchange.mjs';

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

const sign = (request, signer) => createSignoff(request, { privateKey: signer.privateKey, keyId: signer.record.key_id });
const deny = (request, signer) => createDenial(request, { privateKey: signer.privateKey, keyId: signer.record.key_id });

async function temporaryDirectory(t, prefix) {
  const root = await mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(() => rm(root, { recursive: true, force: true }));
  return root;
}

async function fixture(t, options = {}) {
  const root = await temporaryDirectory(t, 'ec528-mailbox-');
  const artifactPath = path.join(root, 'artifact.sh');
  const inputPath = path.join(root, 'input.txt');
  const artifact = Buffer.from('#!/bin/sh\nexit 0\n', 'utf8');
  const input = Buffer.from('approved input\n', 'utf8');
  await Promise.all([
    writeFile(artifactPath, artifact, { mode: 0o700 }),
    writeFile(inputPath, input, { mode: 0o600 }),
  ]);
  const manifest = JSON.parse(await readFile(new URL('../public/.well-known/agent-actions.json', import.meta.url), 'utf8'));
  const people = { operator: person('operator'), security: person('security'), reviewer: person('reviewer') };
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
    approverRoster: Object.values(people).map((entry) => entry.record),
    ...options,
  });
  const mailbox = await openMailbox(path.join(root, 'mailbox'));
  return { controller, people, mailbox, root };
}

// An in-memory S3 that understands the four commands the store sends.
function fakeS3() {
  const objects = new Map();
  const calls = [];
  return {
    objects,
    calls,
    async send(command) {
      const name = command.constructor.name;
      const input = command.input;
      calls.push({ name, input });
      if (name === 'PutObjectCommand') {
        if (input.IfNoneMatch === '*' && objects.has(input.Key)) {
          throw Object.assign(new Error('precondition failed'), { name: 'PreconditionFailed', $metadata: { httpStatusCode: 412 } });
        }
        objects.set(input.Key, String(input.Body));
        return {};
      }
      if (name === 'GetObjectCommand') {
        if (!objects.has(input.Key)) throw Object.assign(new Error('no such key'), { name: 'NoSuchKey' });
        const body = objects.get(input.Key);
        return { ContentLength: Buffer.byteLength(body), Body: { transformToString: async () => body } };
      }
      if (name === 'ListObjectsV2Command') {
        const keys = [...objects.keys()].filter((key) => key.startsWith(input.Prefix)
          && !key.slice(input.Prefix.length).includes('/')).sort();
        return { Contents: keys.map((Key) => ({ Key })), IsTruncated: false };
      }
      throw new Error(`unexpected command ${name}`);
    },
  };
}

test('a folder mailbox stores requests and answers and never replaces an entry', async (t) => {
  const { controller, people, mailbox } = await fixture(t);
  const request = controller.approvalRequest();
  await publishApprovalRequest(mailbox, request, { program: 'test' });

  assert.deepEqual(await mailbox.listRequests(), [request.receipt_id]);
  const stored = await mailbox.getRequest(request.receipt_id);
  assert.equal(stored.schema, MAILBOX_REQUEST_SCHEMA);
  assert.deepEqual(stored.request, JSON.parse(JSON.stringify(request)));
  assert.equal(stored.requested_by.program, 'test');
  assert.equal(stored.requested_by.host, os.hostname());

  await mailbox.putSignoff(request.receipt_id, 'operator', sign(request, people.operator));
  await assert.rejects(
    mailbox.putSignoff(request.receipt_id, 'operator', sign(request, people.operator)),
    MailboxConflict,
  );
  await mailbox.putDenial(request.receipt_id, 'reviewer', deny(request, people.reviewer));
  const decisions = await mailbox.listDecisions(request.receipt_id);
  assert.deepEqual(decisions.signoffs.map((entry) => entry.role), ['operator']);
  assert.deepEqual(decisions.denials.map((entry) => entry.role), ['reviewer']);

  assert.equal(await mailbox.getStatus(request.receipt_id), null);
  await mailbox.putStatus(request.receipt_id, 'approved');
  assert.equal((await mailbox.getStatus(request.receipt_id)).status, 'approved');
});

test('mailbox keys cannot leave the mailbox', async (t) => {
  const { mailbox, people, controller } = await fixture(t);
  const request = controller.approvalRequest();
  await assert.rejects(mailbox.getRequest('../secret'), /invalid receipt id/);
  await assert.rejects(mailbox.putSignoff(request.receipt_id, '../operator', sign(request, people.operator)), /invalid approver role/);
  await assert.rejects(mailbox.publishRequest({ ...request, receipt_id: 'a/../../b' }), /invalid receipt id/);
});

test('an S3 mailbox uses conditional writes and the same layout', async (t) => {
  const { controller, people } = await fixture(t);
  const s3 = fakeS3();
  const mailbox = createMailbox(await createS3Store({ bucket: 'ec528-test-bucket', prefix: 'team', client: s3 }));
  assert.equal(mailbox.describe(), 's3://ec528-test-bucket/team');
  const request = controller.approvalRequest();
  await mailbox.publishRequest(request, { program: 'test' });
  assert.ok(s3.objects.has(`team/requests/${request.receipt_id}.json`));
  assert.equal(s3.calls[0].input.IfNoneMatch, '*');
  assert.deepEqual(await mailbox.listRequests(), [request.receipt_id]);
  assert.equal((await mailbox.getRequest(request.receipt_id)).request.receipt_id, request.receipt_id);
  assert.equal(await mailbox.getRequest('ep-missing'), null);

  await mailbox.putSignoff(request.receipt_id, 'security', sign(request, people.security));
  await assert.rejects(mailbox.putSignoff(request.receipt_id, 'security', sign(request, people.security)), MailboxConflict);
  assert.deepEqual((await mailbox.listDecisions(request.receipt_id)).signoffs.map((entry) => entry.role), ['security']);
});

test('one denial and a junk file do not stop a 2-of-3 approval', async (t) => {
  const { controller, people, mailbox } = await fixture(t);
  const request = controller.approvalRequest();
  await publishApprovalRequest(mailbox, request, { program: 'test' });
  await mailbox.putDenial(request.receipt_id, 'operator', { schema: 'nonsense' });
  await mailbox.putSignoff(request.receipt_id, 'security', sign(request, people.security));
  let firstSeen = 0;
  const collected = collectTwoApprovals(controller, mailbox, request, {
    pollMilliseconds: 10,
    afterFirst: async () => {
      firstSeen += 1;
      assert.equal(controller.snapshot().approval_status, 'pending');
      // The reviewer answers while the request is pending.
      await mailbox.putSignoff(request.receipt_id, 'reviewer', sign(request, people.reviewer));
    },
  });
  const { accepted, rejected } = await collected;
  assert.equal(firstSeen, 1);
  assert.deepEqual(accepted.map((entry) => entry.role).sort(), ['reviewer', 'security']);
  assert.deepEqual(rejected.map((entry) => entry.reason), ['approver_not_enrolled']);
  assert.equal((await mailbox.getStatus(request.receipt_id)).status, 'approved');
});

test('a single valid denial leaves a 2-of-3 request pending', async (t) => {
  const { controller, people } = await fixture(t);
  const request = controller.approvalRequest();
  assert.equal(controller.submitDenial(deny(request, people.operator)).accepted, true);
  assert.equal(controller.snapshot().approval_status, 'pending');
  assert.deepEqual(controller.snapshot().denials, ['operator']);
  assert.equal(controller.submitSignoff(sign(request, people.security)).accepted, true);
  assert.equal(controller.submitSignoff(sign(request, people.reviewer)).accepted, true);
  assert.equal(controller.snapshot().approval_status, 'approved');
});

test('two approvals close the request as approved', async (t) => {
  const { controller, people, mailbox } = await fixture(t);
  const request = controller.approvalRequest();
  await publishApprovalRequest(mailbox, request);
  await mailbox.putSignoff(request.receipt_id, 'operator', sign(request, people.operator));
  await mailbox.putSignoff(request.receipt_id, 'reviewer', sign(request, people.reviewer));
  const { accepted } = await collectTwoApprovals(controller, mailbox, request, { pollMilliseconds: 10 });
  assert.deepEqual(accepted.map((entry) => entry.role).sort(), ['operator', 'reviewer']);
  assert.equal(controller.snapshot().receipt_ready, true);
  const status = await mailbox.getStatus(request.receipt_id);
  assert.equal(status.status, 'approved');
  assert.deepEqual(status.approvals.sort(), ['operator', 'reviewer']);
  assert.equal((await controller.execute('approved')).last_response.status, 200);
});

test('two denials close the request as denied and nothing can run', async (t) => {
  const { controller, people, mailbox } = await fixture(t);
  const request = controller.approvalRequest();
  await publishApprovalRequest(mailbox, request);
  await mailbox.putDenial(request.receipt_id, 'operator', deny(request, people.operator));
  await mailbox.putDenial(request.receipt_id, 'security', deny(request, people.security));
  await assert.rejects(
    collectTwoApprovals(controller, mailbox, request, { pollMilliseconds: 10 }),
    /denied by operator and security/,
  );
  assert.equal(controller.snapshot().approval_status, 'denied');
  assert.equal((await mailbox.getStatus(request.receipt_id)).status, 'denied');
  // The remaining approver can no longer approve.
  assert.equal(controller.submitSignoff(sign(request, people.reviewer)).reason, 'approval_denied');
  assert.equal((await controller.execute('missing')).last_response.status, 428);
});

test('the window ending is recorded as expired', async (t) => {
  const { controller, mailbox } = await fixture(t, { approvalWindowMs: 50 });
  const request = controller.approvalRequest();
  await publishApprovalRequest(mailbox, request);
  await assert.rejects(
    collectTwoApprovals(controller, mailbox, request, { pollMilliseconds: 10 }),
    /window ended/,
  );
  assert.equal((await mailbox.getStatus(request.receipt_id)).status, 'expired');
});

test('a person cannot both approve and deny, and denials are verified', async (t) => {
  const { controller, people } = await fixture(t);
  const request = controller.approvalRequest();
  assert.equal(controller.submitSignoff(sign(request, people.operator)).accepted, true);
  assert.equal(controller.submitDenial(deny(request, people.operator)).reason, 'approver_already_approved');
  assert.equal(controller.submitDenial(deny(request, people.security)).accepted, true);
  assert.equal(controller.submitSignoff(sign(request, people.security)).reason, 'approver_already_denied');

  const outsider = person('outsider');
  const forged = createDenial(request, { privateKey: outsider.privateKey, keyId: people.reviewer.record.key_id });
  assert.equal(verifyDenial(forged, request, people.reviewer.record), 'denial_signature_invalid');
  assert.equal(controller.submitDenial(forged).reason, 'denial_signature_invalid');
  const moved = { ...deny(request, people.reviewer), denial: { ...deny(request, people.reviewer).denial, denied_at: '2020-01-01T00:00:00.000Z' } };
  assert.equal(verifyDenial(moved, request, people.reviewer.record), 'denial_signature_invalid');
});

test('a denial signature never counts as an approval, at the controller or the node', async (t) => {
  const { controller, people } = await fixture(t);
  const request = controller.approvalRequest();
  const denial = deny(request, people.reviewer);
  // Put the denial's signature where an approval's goes.
  const approval = sign(request, people.reviewer);
  const swapped = structuredClone(approval);
  swapped.signoff.webauthn.signature = denial.denial.signature;
  assert.equal(verifySignoff(swapped, request, people.reviewer.record), 'signoff_signature_invalid');
  assert.equal(controller.submitSignoff(swapped).reason, 'signoff_signature_invalid');

  // Build a quorum receipt, then swap one approval for the denial signature:
  // the node's own check refuses it.
  assert.equal(controller.submitSignoff(sign(request, people.operator)).accepted, true);
  assert.equal(controller.submitSignoff(approval).accepted, true);
  const receipt = controller.evidence();
  const verifier = createApprovalVerifier({
    policy: {
      schema: NODE_APPROVERS_SCHEMA,
      rp_id: DEMO_RP_ID,
      allowed_origins: [DEMO_ORIGIN],
      required: 2,
      approvers: Object.values(people).map((entry) => entry.record),
    },
  });
  const action = request.claim.canonical_action;
  const receiptSha256 = digest(Buffer.from(receipt.payload.receipt_id, 'utf8'));
  assert.equal(verifier.verify(receipt, { action, receiptSha256 }).approvers.length, 2);
  const tampered = structuredClone(receipt);
  const reviewerSignoff = tampered.payload.assurance_proof.signoffs
    .find((entry) => entry.approver_key_id === people.reviewer.record.key_id);
  reviewerSignoff.webauthn.signature = denial.denial.signature;
  assert.throws(() => verifier.verify(tampered, { action, receiptSha256 }), /approval_quorum_not_met|approval_malformed/);
});
