import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { startDemoNode } from '../src/demo/demo_node.mjs';
import { startDemoServer } from '../src/demo/demo_server.mjs';
import { LOCAL_TARGET } from '../experiments/local_node.mjs';

// macOS caps Unix socket paths at 104 bytes and its default temp folder is
// long, so the node's sockets would not fit; /tmp is short on every system.
const SHORT_TEMP = process.platform === 'darwin' ? '/tmp' : os.tmpdir();

function digest(bytes) {
  return `sha256:${crypto.createHash('sha256').update(bytes).digest('hex')}`;
}

// The dashboard's local node runs the AWS node's permit, ledger and
// attestation code.  This checks what the dashboard shows matches what the
// node did: one launch per occurrence, and a Keylime FAIL stops before the
// ledger.  macOS hashes in-process instead of exec, so the same flow runs there.
for (const inProcess of [false, true]) {
test(`dashboard local node (${inProcess ? 'in-process hash, as on macOS' : 'platform default'}): permit, one launch per occurrence, Keylime FAIL refuses`, async () => {
  const root = await mkdtemp(path.join(SHORT_TEMP, 'ec528-dashboard-node-'));
  const artifact = await readFile(new URL('../infra/aws/workload/checksum.sh', import.meta.url));
  const input = Buffer.from('dashboard input\n', 'utf8');
  const artifactPath = path.join(root, 'checksum.sh');
  const inputPath = path.join(root, 'input.txt');
  await writeFile(artifactPath, artifact, { mode: 0o755 });
  await writeFile(inputPath, input, { mode: 0o644 });
  const manifest = JSON.parse(await readFile(
    new URL('../public/.well-known/agent-actions.json', import.meta.url),
    'utf8',
  ));
  const action = {
    action_type: 'workload.execute',
    operation: 'checksum.sha256',
    target: LOCAL_TARGET,
    artifact_sha256: digest(artifact),
    input_sha256: digest(input),
    occurrence_id: crypto.randomUUID(),
    policy_version: 'demo-2.1',
  };
  const demoNode = await startDemoNode({
    stateDirectory: root, artifactPath, inputPath, ...(inProcess ? { inProcess } : {}),
  });
  const server = await startDemoServer({
    action,
    artifactPath,
    inputPath,
    manifest,
    stateDirectory: path.join(root, 'controller'),
    port: 0,
    demoNode,
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = async (url, body = {}) => {
    const response = await fetch(`${base}${url}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    assert.equal(response.status, 200, url);
    return response.json();
  };
  try {
    const replay = await fetch(`${base}/replay`);
    assert.equal(replay.status, 200);
    assert.match(await replay.text(), /Replay of recorded runs/);
    assert.match(replay.headers.get('content-security-policy'), /frame-ancestors 'self'/);
    const explainer = await fetch(`${base}/explainer`);
    assert.equal(explainer.status, 200);
    assert.match(await explainer.text(), /Actuator Space Explorer/);
    assert.match(explainer.headers.get('content-security-policy'), /frame-ancestors 'self'/);
    assert.equal((await fetch(`${base}/explainer/../package.json`)).status, 404);
    let state = await (await fetch(`${base}/api/state`)).json();
    assert.equal(state.keylime_mode, 'local-node');
    assert.deepEqual(state.node.ledger, []);

    await post('/api/approve', { role: 'operator' });
    await post('/api/approve', { role: 'security' });
    state = await post('/api/execute', { mode: 'approved' });
    assert.equal(state.last_response.status, 200);
    assert.equal(state.node.permits.length, 1);
    assert.equal(state.node.permits[0].lifetime_ms, 10_000);
    assert.deepEqual(state.node.ledger.map((entry) => entry.state), ['succeeded']);
    assert.match(state.last_response.body.result.workload.stdout, new RegExp(digest(input).slice(7)));

    state = await post('/api/execute', { mode: 'replay' });
    assert.equal(state.last_response.status, 428);
    assert.equal(state.node.permits.length, 1, 'no permit is signed for a refused receipt');

    state = await post('/api/new-request');
    assert.equal(state.request_number, 2);
    assert.notEqual(state.action.occurrence_id, action.occurrence_id);
    await post('/api/keylime', { status: 'FAIL' });
    await post('/api/approve', { role: 'operator' });
    await post('/api/approve', { role: 'reviewer' });
    state = await post('/api/execute', { mode: 'approved' });
    assert.equal(state.last_response.status, 500);
    assert.equal(state.node.keylime_status, 'FAIL');
    assert.equal(state.node.permits.length, 2);
    assert.equal(state.node.ledger.length, 1, 'a Keylime FAIL never reaches the ledger');
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await demoNode.close();
    await rm(root, { recursive: true, force: true });
  }
});
}

// Real approver mode, driven the way people use it: each approver makes a key
// with tools/approver.mjs, the page hands out request.json, each person signs
// it with the same tool, and the page accepts the signoff files.
test('dashboard real approver mode: signoffs from tools/approver.mjs issue the receipt', async () => {
  const { execFile } = await import('node:child_process');
  const { promisify } = await import('node:util');
  const { mkdir } = await import('node:fs/promises');
  const { loadRoster } = await import('../src/controller/approver_signoff.mjs');
  const run = promisify(execFile);
  const tool = new URL('../tools/approver.mjs', import.meta.url).pathname;
  const root = await mkdtemp(path.join(SHORT_TEMP, 'ec528-dashboard-human-'));
  const rosterDirectory = path.join(root, 'roster');
  await mkdir(rosterDirectory);
  for (const role of ['operator', 'security', 'reviewer']) {
    const keys = path.join(root, `keys-${role}`);
    await run(process.execPath, [tool, 'keygen', '--role', role, '--name', `Test ${role}`, '--dir', keys]);
    await writeFile(path.join(rosterDirectory, `${role}.json`), await readFile(path.join(keys, 'approver.json')));
  }
  const artifact = await readFile(new URL('../infra/aws/workload/checksum.sh', import.meta.url));
  const input = Buffer.from('dashboard input\n', 'utf8');
  const artifactPath = path.join(root, 'checksum.sh');
  const inputPath = path.join(root, 'input.txt');
  await writeFile(artifactPath, artifact, { mode: 0o755 });
  await writeFile(inputPath, input, { mode: 0o644 });
  const manifest = JSON.parse(await readFile(
    new URL('../public/.well-known/agent-actions.json', import.meta.url),
    'utf8',
  ));
  const action = {
    action_type: 'workload.execute',
    operation: 'checksum.sha256',
    target: LOCAL_TARGET,
    artifact_sha256: digest(artifact),
    input_sha256: digest(input),
    occurrence_id: crypto.randomUUID(),
    policy_version: 'demo-2.1',
  };
  const roster = await loadRoster(rosterDirectory);
  const demoNode = await startDemoNode({ stateDirectory: root, artifactPath, inputPath, approverRecords: roster });
  const server = await startDemoServer({
    action,
    artifactPath,
    inputPath,
    manifest,
    stateDirectory: path.join(root, 'controller'),
    port: 0,
    demoNode,
    approverRoster: roster,
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = async (url, body = {}) => {
    const response = await fetch(`${base}${url}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    assert.equal(response.status, 200, url);
    return response.json();
  };
  try {
    let state = await (await fetch(`${base}/api/state`)).json();
    assert.deepEqual(state.approvers.map((person) => person.role).sort(), ['operator', 'reviewer', 'security']);
    const fixtureApprove = await fetch(`${base}/api/approve`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"role":"operator"}',
    });
    assert.equal(fixtureApprove.status, 400, 'page buttons cannot approve in real approver mode');

    const download = await fetch(`${base}/api/approval-request`);
    assert.match(download.headers.get('content-disposition'), /attachment/);
    const requestPath = path.join(root, 'request.json');
    await writeFile(requestPath, Buffer.from(await download.arrayBuffer()));

    const signoff = async (role) => {
      const out = path.join(root, `signoff-${role}.json`);
      await run(process.execPath, [tool, 'sign', requestPath, '--dir', path.join(root, `keys-${role}`), '--yes', '--out', out]);
      return JSON.parse(await readFile(out, 'utf8'));
    };
    const first = await signoff('operator');
    let outcome = await post('/api/signoff', first);
    assert.equal(outcome.accepted, true);
    assert.equal(outcome.state.receipt_ready, false, 'one person is not a quorum');
    outcome = await post('/api/signoff', first);
    assert.equal(outcome.accepted, false);
    assert.equal(outcome.reason, 'duplicate_approver');
    outcome = await post('/api/signoff', await signoff('reviewer'));
    assert.equal(outcome.accepted, true);
    assert.equal(outcome.state.receipt_ready, true);

    state = await post('/api/execute', { mode: 'approved' });
    assert.equal(state.last_response.status, 200);
    assert.deepEqual(state.node.ledger.map((entry) => entry.state), ['succeeded']);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await demoNode.close();
    await rm(root, { recursive: true, force: true });
  }
});

// The explainer is shown to the class, so every result file and source path
// it cites has to exist in this checkout, or be one of the files the team
// pushed on a branch that is not merged yet (the page labels those parts).
const TEAM_BRANCH_FILES = new Set([
  // final/benchmarks (Dec 6)
  'experiments/bench/README.md', 'experiments/bench/lib/ai_approver.mjs', 'experiments/bench/lib/attacker.mjs',
  'experiments/bench/run.mjs', 'infra/aws/verifier-link.sh', 'results/aws-verifier-placement.json',
  'results/bench/ai-approver-full-2026-12-06.json', 'results/demo3-trials-aws.json',
  'src/keylime_mcp/approval_check.mjs', 'tests-js/attacker.test.mjs', 'tools/approval_diff.mjs',
  // mitch/approver-console (Dec 6)
  'docs/approver-console.md', 'infra/aws/approvals-mailbox.yaml', 'src/approver/approver_console.mjs',
  'tools/approver-console.mjs',
]);
test('explainer cites only files that exist here or on a named team branch', async () => {
  const { access } = await import('node:fs/promises');
  const page = await readFile(new URL('../docs/explainer.html', import.meta.url), 'utf8');
  const cited = new Set(page.match(/(?:results|src|experiments|infra|tools|config|docs|tests-js)\/[\w./-]+\.(?:json|mjs|py|sh|yaml|txt|md)/g));
  assert.ok(cited.size > 20, 'expected the explainer to cite its sources');
  for (const file of cited) {
    if (TEAM_BRANCH_FILES.has(file)) continue;
    await assert.doesNotReject(access(new URL(`../${file}`, import.meta.url)), file);
  }
  for (const branch of ['final/benchmarks', 'mitch/approver-console']) {
    assert.match(page, new RegExp(branch.replace('/', '\\/')), `the page names ${branch}`);
  }
});
