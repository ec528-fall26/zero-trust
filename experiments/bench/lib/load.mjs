// "load" tests: send many different approved requests at the same moment and
// find where the system stops keeping up.
import { mkdir, mkdtemp } from 'node:fs/promises';
import path from 'node:path';

import {
  approveAction, createPeople, loadManifest, openCounter, openGate, openNode, openStore,
} from './pipeline.mjs';
import { batchCount, findLimit, levelPassed, summarize } from './stats.mjs';

const sleep = (milliseconds) => new Promise((resolve) => { setTimeout(resolve, milliseconds); });

// After a failure the node may still be working.  Wait until launch counts stop
// changing so a late launch is not missed.
async function settle(backend, quietMilliseconds) {
  let previous = -1;
  let current = await backend.starts();
  while (current !== previous) {
    previous = current;
    await sleep(quietMilliseconds);
    current = await backend.starts();
  }
}

async function runBatch(test, level, { workRoot, manifest, people }) {
  const directory = await mkdtemp(path.join(workRoot, 'batch-'));
  const backend = test.system === 'emilia'
    ? openCounter()
    : await openNode(directory, {
      people,
      simulatedKeylime: test.simulatedKeylime,
      timeoutMilliseconds: test.timeLimitSeconds * 1_000,
    });
  try {
    const store = await openStore(directory);
    // Everything is approved first, so the timer covers the system, not setup.
    const requests = [];
    for (let index = 0; index < level; index += 1) {
      const action = backend.newAction();
      const requestDirectory = path.join(directory, `request-${index}`);
      await mkdir(requestDirectory);
      const approval = await approveAction({
        action, approvals: ['operator', 'security'], people, manifest, directory: requestDirectory,
      });
      if (!approval.receipt) throw new Error('two valid approvals did not produce a receipt');
      const send = await openGate({ manifest, pins: approval.pins, store, handler: backend.handler });
      requests.push({ action, approval, send });
    }

    const started = performance.now();
    const responses = await Promise.all(
      requests.map(({ action, approval, send }) => send(action, approval.receipt)),
    );
    const seconds = (performance.now() - started) / 1_000;
    if (responses.some((response) => response.status !== 200)) {
      await settle(backend, (test.simulatedKeylime?.checkMilliseconds ?? 0) + 1_000);
    }

    const used = await Promise.all(requests.map(({ action }) => backend.used(action.occurrence_id)));
    const starts = await backend.starts();
    const limit = test.timeLimitSeconds * 1_000;
    const rows = responses.map((response, index) => ({
      ...response,
      at_once: level,
      approve_ms: requests[index].approval.milliseconds,
      launched: used[index],
      succeeded: response.status === 200 && response.total_ms <= limit,
    }));
    const usedCount = used.filter(Boolean).length;
    return {
      rows,
      success_percent: (rows.filter((row) => row.succeeded).length / level) * 100,
      per_minute: (rows.filter((row) => row.succeeded).length / seconds) * 60,
      // More starts than used request IDs means something ran twice.  A success
      // with no launch means a response was wrong.
      extra_launches: Math.max(0, starts - usedCount),
      false_successes: rows.filter((row) => row.status === 200 && !row.launched).length,
    };
  } finally {
    await backend.close();
  }
}

function summarizeLevel(test, level, batches) {
  const rows = batches.flatMap((batch) => batch.rows);
  const good = rows.filter((row) => row.succeeded);
  const failures = {};
  for (const row of rows.filter((entry) => !entry.succeeded)) {
    const name = row.status === 200 ? 'over_time_limit' : (row.reason || `status_${row.status}`);
    failures[name] = (failures[name] || 0) + 1;
  }
  return {
    at_once: level,
    batches: batches.length,
    requests: rows.length,
    succeeded: good.length,
    success_percent: Math.round((good.length / rows.length) * 1_000) / 10,
    passed: levelPassed(batches.map((batch) => batch.success_percent), test.requiredSuccessPercent),
    completed_per_minute: summarize(batches.map((batch) => batch.per_minute)),
    total_ms: summarize(good.map((row) => row.total_ms)),
    stages_ms: {
      automated_signing: summarize(good.map((row) => row.approve_ms)),
      receipt_check: summarize(good.map((row) => row.gate_ms)),
      node: summarize(good.map((row) => row.node_ms)),
      record_result: summarize(good.map((row) => row.record_ms)),
    },
    failures,
    // The gate spent the approval, but nothing ran, so people must sign again.
    approvals_wasted: rows.filter((row) => row.status === 500 && !row.launched).length,
    // It ran, but the controller never got the answer.
    launched_without_reply: rows.filter((row) => row.status === 500 && row.launched).length,
    extra_launches: batches.reduce((sum, batch) => sum + batch.extra_launches, 0),
    false_successes: batches.reduce((sum, batch) => sum + batch.false_successes, 0),
  };
}

export async function runLoadTest(test, { workRoot, log }) {
  const context = { workRoot, manifest: await loadManifest(), people: createPeople() };
  await runBatch(test, 1, context); // warm-up, not recorded
  const levels = [];
  const samples = [];
  let safe = true;
  for (const level of test.levels) {
    const batches = [];
    const total = batchCount(level, test.batches, test.minimumRequests);
    for (let index = 0; index < total && safe; index += 1) {
      const batch = await runBatch(test, level, context);
      batches.push(batch);
      samples.push(...batch.rows.map((row) => ({ batch: index + 1, ...row, output: undefined })));
      safe = batch.extra_launches === 0 && batch.false_successes === 0;
    }
    const summary = summarizeLevel(test, level, batches);
    levels.push(summary);
    log(`  ${level} at once: ${summary.succeeded}/${summary.requests} finished`);
    if (!safe) break; // a safety problem ends the test immediately
  }
  return {
    // Finding a speed limit is a useful result.  Only unsafe behavior fails.
    status: safe ? 'pass' : 'fail',
    limit: findLimit(levels),
    levels,
    samples,
  };
}
