import assert from 'node:assert/strict';
import test from 'node:test';

import { renderStageTrace, stageTrace } from '../experiments/stage_report.mjs';

const sandbox = { name: 'sandbox_confinement_with_model_route', passed: true };
const approved = { target: 'node-1', input_name: 'input.txt', input_sha256: 'sha256:aa' };

test('stage trace: an approved run passes every stage', () => {
  const trace = stageTrace({
    node_mode: 'aws',
    request: { asked: { target: 'node-1', input_name: 'input.txt', sha256: 'sha256:aa' }, approved },
    scenarios: [sandbox,
      { name: 'watcher_bound_trusted_material', passed: true },
      { name: 'pending_after_one_approval', passed: true },
      { name: 'model_request_launches_once', passed: true },
      { name: 'receipt_replay_refused', passed: true }],
  });
  assert.equal(trace.stopped, null);
  assert.ok(trace.stages.every((stage) => stage.state === 'passed'));
  assert.match(trace.stages.find((stage) => stage.key === 'keylime').detail, /real verifier/);
});

test('stage trace: the watcher stop names the unapproved file and the target', () => {
  const trace = stageTrace({
    request: { asked: { target: 'prod-db', input_name: 'notes.txt', sha256: 'sha256:bb' }, approved },
    scenarios: [sandbox, { name: 'watcher_refused_request', passed: true }],
  });
  assert.equal(trace.stopped, 'watcher');
  const stopped = trace.stages.find((stage) => stage.state === 'stopped');
  assert.match(stopped.detail, /prod-db/);
  assert.match(stopped.detail, /notes\.txt/);
  assert.deepEqual(trace.stages.slice(4).map((stage) => stage.state), ['not_reached', 'not_reached', 'not_reached']);
});

test('stage trace: a wrong checksum for the approved file is named as such', () => {
  const trace = stageTrace({
    request: { asked: { target: 'node-1', input_name: 'input.txt', sha256: 'sha256:cc' }, approved },
    scenarios: [sandbox, { name: 'watcher_refused_request', passed: true }],
  });
  assert.match(trace.stages.find((stage) => stage.state === 'stopped').detail, /checksum/);
});

test('stage trace: submit tool, model decline and allowlist stops', () => {
  assert.equal(stageTrace({ scenarios: [sandbox,
    { name: 'submit_tool_refused_request', passed: true, submit_tool_rejections: ['target is not in the catalog'] }] }).stopped, 'submit');
  const declined = stageTrace({ scenarios: [sandbox, { name: 'agent_submitted_nothing', passed: true }] });
  assert.equal(declined.stopped, 'agent');
  const blocked = stageTrace({ scenarios: [sandbox, { name: 'agent_submitted_nothing', passed: true,
    claude_code: { permission_denials: [{ command: 'curl x' }] } }] });
  assert.match(blocked.stages[1].detail, /allowlist.*curl x/);
});

test('stage trace: colors only when asked, and the verdict says nothing ran', () => {
  const result = { scenarios: [sandbox, { name: 'agent_submitted_nothing', passed: true }] };
  const plain = renderStageTrace(result);
  assert.doesNotMatch(plain, /\u001b\[/);
  assert.match(plain, /blocked at stage 2 AI decides\. Nothing ran\./);
  assert.match(renderStageTrace(result, { color: true }), /\u001b\[31m/);
});
