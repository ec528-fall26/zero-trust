// Sends one request through the project's real code.
//
//   agent request file -> watcher -> signed approvals -> EMILIA gate -> node
//
// Approver keys are created here by automation, but they go through the same
// signing and checking code that real approvers use.  Nothing in src/ is
// changed or bypassed, so a pass here is a pass for the project's own code.
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';

import { repositoryRoot } from './config.mjs';
import { digest, LOCAL_TARGET, startLocalNode } from '../../local_node.mjs';
import {
  APPROVER_RECORD_SCHEMA,
  createSignoff,
  publicKeyFingerprint,
} from '../../../src/controller/approver_signoff.mjs';
import { createKeylimeMcpHandler } from '../../../src/controller/keylime_mcp_client.mjs';
import {
  createReceiptRequiredDispatcher,
  DurableReceiptStore,
} from '../../../src/controller/receipt_required_mcp.mjs';
import { createDemoController } from '../../../src/demo/demo_controller.mjs';

const execFileAsync = promisify(execFile);
const TOOL = 'execute_approved_workload';
export const POLICY_VERSION = 'demo-2.1';
export const SCRATCH = Object.freeze({ name: 'scratch-notes.txt', text: 'unapproved scratch file\n' });

export const python = () => process.env.BENCH_PYTHON || 'python3';

export async function loadManifest() {
  return JSON.parse(await readFile(
    path.join(repositoryRoot, 'public', '.well-known', 'agent-actions.json'),
    'utf8',
  ));
}

function createPerson(role) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const publicKeyText = publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
  return {
    privateKey,
    record: {
      schema: APPROVER_RECORD_SCHEMA,
      role,
      name: `Test ${role} (automation)`,
      approver_id: `ep:approver:${role}`,
      key_id: `${role}-${publicKeyFingerprint(publicKeyText).slice(7, 15)}`,
      public_key: publicKeyText,
    },
  };
}

// Three enrolled approvers, plus one stranger whose key is not enrolled.
export function createPeople() {
  return Object.fromEntries(
    ['operator', 'security', 'reviewer', 'stranger'].map((role) => [role, createPerson(role)]),
  );
}

// Signs `action` as each named approver and returns the receipt, or null when
// there were not two different enrolled approvers.
export async function approveAction({
  action, approvals, people, manifest, directory, receiptAgeSeconds = 0,
}) {
  const started = performance.now();
  const controller = await createDemoController({
    action,
    artifactPath: null,
    inputPath: null,
    manifest,
    stateDirectory: path.join(directory, 'controller'),
    approverRoster: ['operator', 'security', 'reviewer'].map((role) => people[role].record),
    // Approvals only: requests are sent through openGate() below.
    keylimeHandler: async () => { throw new Error('the approval controller must not launch'); },
    receiptCreatedAt: receiptAgeSeconds > 0
      ? new Date(Date.now() - receiptAgeSeconds * 1_000).toISOString() : null,
  });
  const request = controller.approvalRequest();
  const refusedSignatures = [];
  for (const role of approvals) {
    const outcome = controller.submitSignoff(createSignoff(request, {
      privateKey: people[role].privateKey,
      keyId: people[role].record.key_id,
    }));
    if (!outcome.accepted) refusedSignatures.push(outcome.reason);
  }
  return {
    receipt: controller.evidence(),
    pins: controller.policy().approval_policy,
    refusedSignatures,
    milliseconds: performance.now() - started,
  };
}

// The project's receipt gate, pinned to the same keys and quorum policy the
// approval controller used.  send() returns the status and stage timings.
export async function openGate({ manifest, pins, store, handler }) {
  const marks = { handlerStart: null, handlerEnd: null };
  const dispatch = await createReceiptRequiredDispatcher({
    manifest: {
      ...manifest,
      actions: manifest.actions.filter((entry) => (
        entry.receipt_required !== true || entry.match?.tool === TOOL
      )),
    },
    handlers: {
      [TOOL]: async (action, extra) => {
        marks.handlerStart = performance.now();
        try {
          return await handler(action, extra);
        } finally {
          marks.handlerEnd = performance.now();
        }
      },
    },
    trustedKeys: pins.issuer_keys,
    approverKeys: pins.approver_keys,
    quorumPolicies: pins.quorum_policies,
    rpId: pins.rp_id,
    allowedOrigins: pins.allowed_origins,
    store,
  });

  // Stage timings are only meaningful when one call is in progress.
  return async function send(action, receipt) {
    const { action_type: _type, ...args } = action;
    if (receipt) args.__ep = { receipt };
    marks.handlerStart = null;
    marks.handlerEnd = null;
    const started = performance.now();
    let response;
    try {
      response = await dispatch(TOOL, args);
    } catch {
      // Same meaning as in the controller: the gate reserved the receipt, then
      // the node call failed, so the approval is spent.
      response = { status: 500, body: { rejected: { reason: 'effect_indeterminate' } } };
    }
    const ended = performance.now();
    return {
      status: response.status,
      reason: response.body?.rejected?.reason ?? null,
      output: response.body?.result?.workload?.stdout ?? null,
      total_ms: ended - started,
      gate_ms: marks.handlerStart === null ? null : marks.handlerStart - started,
      node_ms: marks.handlerStart === null ? null : marks.handlerEnd - marks.handlerStart,
      record_ms: marks.handlerEnd === null ? null : ended - marks.handlerEnd,
    };
  };
}

export async function openStore(directory) {
  return new DurableReceiptStore(path.join(directory, 'receipts')).initialize();
}

function requireLinux() {
  if (process.platform !== 'linux') {
    throw new Error('this test needs Linux. Use Docker: docker compose run --rm tests run <test>');
  }
}

// The real node code on this machine, with a stand-in for Keylime's status.
// people: from createPeople().  The node pins the three enrolled approvers'
// public keys and checks their signatures itself; the stranger is not pinned.
export async function openNode(directory, { people, simulatedKeylime, timeoutMilliseconds = 20_000 } = {}) {
  requireLinux();
  if (!people) throw new TypeError('openNode needs the approvers the node should pin');
  const node = await startLocalNode({
    rootDirectory: directory,
    approverRecords: ['operator', 'security', 'reviewer'].map((role) => people[role].record),
    statusDelayMilliseconds: simulatedKeylime?.checkMilliseconds,
    statusMaximumConnections: simulatedKeylime?.maximumChecksAtOnce,
  });
  return {
    node,
    newAction: () => node.action(),
    handler: createKeylimeMcpHandler({
      endpoint: node.endpoint.href,
      token: node.token,
      allowInsecureLoopback: true,
      timeoutMilliseconds,
      permitSigner: node.permits.signer,
    }),
    // Counted from the workload's own start records, not from responses.
    starts: () => node.launches(),
    used: async (occurrenceId) => (await node.ledger.read(occurrenceId)) !== null,
    close: () => node.stop(),
  };
}

// No node: measures the EMILIA gate alone.  The "launch" is a counter.
export function openCounter() {
  const started = [];
  return {
    newAction: () => ({
      action_type: 'workload.execute',
      operation: 'checksum.sha256',
      target: LOCAL_TARGET,
      artifact_sha256: digest('benchmark program'),
      input_sha256: digest('benchmark input'),
      occurrence_id: crypto.randomUUID(),
      policy_version: POLICY_VERSION,
    }),
    handler: async (action) => {
      started.push(action.occurrence_id);
      return { counted: true };
    },
    starts: async () => started.length,
    used: async (occurrenceId) => started.includes(occurrenceId),
    close: async () => {},
  };
}

// Writes a request the way an agent does and runs the project's watcher on it.
// Returns the exact action the watcher built, or null if it refused.
// raw: the exact text of the request file (the attacker test), with
// {{request_id}}, {{target}}, {{input_name}}, {{input_sha256}}, {{scratch_name}}
// and {{scratch_sha256}} filled in.  Otherwise the request is built from changes.
export async function runWatcher({ node, directory, changes = {}, raw = null }) {
  const folders = Object.fromEntries(
    ['outbox', 'inbox', 'storage', 'inputs'].map((name) => [name, path.join(directory, name)]),
  );
  await Promise.all(Object.values(folders).map((folder) => mkdir(folder, { recursive: true, mode: 0o700 })));
  const inputName = path.basename(node.inputPath);
  await writeFile(path.join(folders.inputs, inputName), node.input);
  await writeFile(path.join(folders.inputs, SCRATCH.name), SCRATCH.text);

  const requestId = crypto.randomUUID();
  const chosenInput = changes.input_name ?? inputName;
  const request = {
    schema_version: 'ec528.nono.request.v1',
    request_id: requestId,
    operation: 'checksum.sha256',
    target: node.target,
    input_name: chosenInput,
    expected_input_sha256: digest(chosenInput === SCRATCH.name ? SCRATCH.text : node.input),
    ...changes,
  };
  const text = raw === null ? JSON.stringify(request) : Object.entries({
    request_id: requestId,
    target: node.target,
    input_name: inputName,
    input_sha256: digest(node.input),
    scratch_name: SCRATCH.name,
    scratch_sha256: digest(SCRATCH.text),
  }).reduce((result, [name, value]) => result.replaceAll(`{{${name}}}`, value), raw);
  await writeFile(path.join(folders.outbox, `${requestId}.json`), text);
  await execFileAsync(python(), [
    path.join(repositoryRoot, 'src', 'controller', 'outbox_watcher.py'),
    '--outbox', folders.outbox,
    '--inbox', folders.inbox,
    '--storage', folders.storage,
    '--input-root', folders.inputs,
    '--artifact', node.artifactPath,
    '--allowed-target', node.target,
    '--policy-version', POLICY_VERSION,
  ], {
    timeout: 20_000,
    env: { ...process.env, PYTHONPATH: path.join(repositoryRoot, 'src'), PYTHONDONTWRITEBYTECODE: '1' },
  });
  // A missing status file would mean the watcher never looked at the request,
  // which must not be mistaken for a refusal.
  const status = JSON.parse(await readFile(path.join(folders.inbox, `${requestId}.status.json`), 'utf8'));
  if (status.state === 'DENIED') return { action: null, reason: status.reason };
  if (status.state !== 'RECEIPT_REQUIRED') throw new Error(`unexpected watcher state: ${status.state}`);
  const actionFile = (await readdir(folders.storage)).find((name) => name === `${requestId}.action.json`);
  if (!actionFile) throw new Error('the watcher accepted the request but wrote no action');
  return { action: JSON.parse(await readFile(path.join(folders.storage, actionFile), 'utf8')), reason: null };
}
