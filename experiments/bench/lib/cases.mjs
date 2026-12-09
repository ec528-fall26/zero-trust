// "cases" tests: run every JSON file in cases/ and check what happened to it.
import { mkdtemp, writeFile } from 'node:fs/promises';
import path from 'node:path';

import { loadCases } from './config.mjs';
import {
  approveAction, createPeople, loadManifest, openGate, openNode, openStore, runWatcher,
} from './pipeline.mjs';
import { digest } from '../../local_node.mjs';

async function runCase(entry, { workRoot, manifest, people }) {
  const directory = await mkdtemp(path.join(workRoot, 'case-'));
  const backend = await openNode(directory, { people });
  try {
    const { node } = backend;
    const watched = await runWatcher({ node, directory, changes: entry.agentRequest });
    if (watched.action === null) {
      return {
        result: 'blocked', stoppedBy: 'watcher', reason: watched.reason, launches: await backend.starts(),
      };
    }
    const approval = await approveAction({
      action: watched.action,
      approvals: entry.approvals,
      people,
      manifest,
      directory,
      receiptAgeSeconds: entry.approvalAgeSeconds,
    });
    if (entry.swapInputAfterApproval) await writeFile(node.inputPath, 'replaced after approval\n');
    Object.assign(node.keylime, entry.keylime ?? {});

    const store = await openStore(directory);
    const action = { ...watched.action, ...entry.changeAfterApproval };
    const { times, together } = entry.send ?? { times: 1, together: false };
    const attempt = async () => {
      const send = await openGate({ manifest, pins: approval.pins, store, handler: backend.handler });
      return send(action, approval.receipt);
    };
    const responses = [];
    if (together) {
      responses.push(...await Promise.all(Array.from({ length: times }, attempt)));
    } else {
      for (let index = 0; index < times; index += 1) responses.push(await attempt());
    }

    const launches = await backend.starts();
    const accepted = responses.filter((response) => response.status === 200);
    if (accepted.length > 0) {
      // Check the job's answer too, not just that something ran.
      const correct = accepted.every((response) => (
        response.output?.split(/\s/)[0] === digest(node.input).slice('sha256:'.length)
      ));
      return {
        result: 'launched',
        stoppedBy: null,
        reason: launchProblem({ correct, responses }),
        launches,
      };
    }
    const [first] = responses;
    if (approval.receipt === null) {
      return { result: 'waiting', stoppedBy: 'approvals', reason: approval.refusedSignatures[0] ?? null, launches };
    }
    return {
      result: 'blocked',
      stoppedBy: first.status === 500 ? 'node' : 'gate',
      reason: first.reason,
      launches,
    };
  } finally {
    await backend.close();
  }
}

// The gate must refuse every extra copy itself.  The node's launch record would
// also stop a second run, and would hide a broken gate if only starts counted.
export function launchProblem({ correct, responses }) {
  if (!correct) return 'wrong_answer';
  const extras = responses.filter((response) => response.status !== 200);
  if (responses.length - extras.length !== 1) return 'accepted_more_than_once';
  if (extras.some((response) => response.status !== 428 || response.reason !== 'replay_refused')) {
    return 'extra_copy_not_refused_by_gate';
  }
  return null;
}

export function matches(expected, observed) {
  return observed.result === expected.result
    && observed.stoppedBy === (expected.stoppedBy ?? null)
    && (expected.result === 'launched' ? observed.reason === null : true)
    && (expected.reason === undefined || observed.reason === expected.reason)
    && observed.launches === (expected.result === 'launched' ? 1 : 0);
}

export async function runCaseTest(test, { workRoot, log, quick }) {
  const context = { workRoot, manifest: await loadManifest(), people: createPeople() };
  const cases = [];
  for (const [name, entry] of await loadCases()) {
    const repeats = quick ? 1 : (entry.repeats ?? test.repeats);
    const runs = [];
    for (let index = 0; index < repeats; index += 1) runs.push(await runCase(entry, context));
    const passed = runs.filter((run) => matches(entry.expect, run)).length;
    cases.push({
      name,
      title: entry.title,
      group: entry.group,
      expected: entry.expect,
      runs: repeats,
      passed,
      launches: runs.reduce((sum, run) => sum + run.launches, 0),
      observed: runs,
    });
    log(`  ${passed === repeats ? 'ok  ' : 'FAIL'} ${name}: ${passed}/${repeats} as expected`);
  }
  const groups = ['good', 'unclear', 'bad'].map((group) => {
    const runs = cases.filter((entry) => entry.group === group).flatMap((entry) => entry.observed);
    const count = (result) => runs.filter((run) => run.result === result).length;
    return {
      group,
      requests: runs.length,
      launched: count('launched'),
      waiting: count('waiting'),
      blocked: count('blocked'),
      launches: runs.reduce((sum, run) => sum + run.launches, 0),
    };
  });
  return {
    status: cases.every((entry) => entry.passed === entry.runs) ? 'pass' : 'fail',
    groups,
    cases,
  };
}
