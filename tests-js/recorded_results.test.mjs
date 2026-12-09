import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { RECORDED_RESULTS, summarizeResults } from '../src/demo/recorded_results.mjs';

test('recorded results report only what the files say, and missing files as not run', async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'ec528-results-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(path.join(root, 'demo2-authorization.json'), JSON.stringify({
    status: 'pass',
    repository_revision: 'abcdef1234',
    repository_dirty: true,
    generated_at: '2026-11-15T00:00:00Z',
    scenarios: [{ passed: true }, { passed: true }, { passed: false }, { passed: null, observed: 'not_run' }],
  }));
  await writeFile(path.join(root, 'demo3-bridge.json'), '{ not json');
  const { rows, latency } = await summarizeResults(root);
  assert.equal(rows.length, RECORDED_RESULTS.length);
  const authorization = rows.find((row) => row.file === 'demo2-authorization.json');
  assert.equal(authorization.status, 'pass');
  assert.deepEqual(authorization.counts, { passed: 2, ran: 3, not_run: 1 });
  assert.equal(authorization.revision, 'abcdef1');
  assert.equal(authorization.dirty, true);
  for (const row of rows.filter((entry) => entry.file !== 'demo2-authorization.json')) {
    assert.equal(row.status, 'not run', row.file);
  }
  assert.equal(latency, null);
});

test('the committed results all load', async () => {
  const { rows } = await summarizeResults(new URL('../results/', import.meta.url).pathname);
  assert.ok(rows.every((row) => row.status !== 'unknown'));
});
