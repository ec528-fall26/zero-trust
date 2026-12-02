import assert from 'node:assert/strict';
import { test } from 'node:test';

import { launchProblem, matches } from '../experiments/bench/lib/cases.mjs';
import {
  loadCases, loadTests, quickVersion, validateCase, validateTest,
} from '../experiments/bench/lib/config.mjs';
import { compareResults, readResult, whyNotSavable } from '../experiments/bench/lib/output.mjs';
import {
  batchCount, findLimit, levelPassed, percentile, summarize,
} from '../experiments/bench/lib/stats.mjs';

const loadTest = {
  title: 'Example',
  question: 'Does it work?',
  type: 'load',
  system: 'pipeline',
  levels: [1, 5],
  batches: 5,
  minimumRequests: 50,
  timeLimitSeconds: 20,
  requiredSuccessPercent: 95,
};
const blockedCase = {
  title: 'Example',
  group: 'bad',
  why: 'Example',
  approvals: ['operator', 'security'],
  expect: { result: 'blocked', stoppedBy: 'gate', reason: 'action_hash_mismatch' },
};

test('every committed benchmark test and case is valid', async () => {
  assert.ok((await loadTests()).size >= 4);
  const groups = new Set([...(await loadCases()).values()].map((entry) => entry.group));
  assert.deepEqual([...groups].sort(), ['bad', 'good', 'unclear']);
});

test('benchmark files with typos or contradictions are refused', () => {
  assert.throws(() => validateTest('x', { ...loadTest, level: [1] }), /unknown field "level"/);
  assert.throws(() => validateTest('x', { ...loadTest, levels: [5, 1] }), /increasing/);
  assert.throws(() => validateTest('x', {
    ...loadTest, system: 'emilia', simulatedKeylime: { checkMilliseconds: 1, maximumChecksAtOnce: 1 },
  }), /needs "system": "pipeline"/);
  assert.throws(() => validateCase('x', { ...blockedCase, approvals: ['mallory'] }), /approvals/);
  assert.throws(() => validateCase('x', { ...blockedCase, changeAfterApproval: { targett: 'a' } }), /targett/);
  assert.throws(() => validateCase('x', { ...blockedCase, expect: { result: 'blocked' } }), /which stage/);
  assert.throws(() => validateCase('x', {
    ...blockedCase, expect: { result: 'launched', stoppedBy: 'gate' },
  }), /launched case/);
});

test('a case only matches when the result, stage, reason and launch count all agree', () => {
  const blocked = { result: 'blocked', stoppedBy: 'gate', reason: 'action_hash_mismatch', launches: 0 };
  assert.equal(matches(blockedCase.expect, blocked), true);
  assert.equal(matches(blockedCase.expect, { ...blocked, launches: 1 }), false);
  assert.equal(matches(blockedCase.expect, { ...blocked, stoppedBy: 'node' }), false);
  assert.equal(matches(blockedCase.expect, { ...blocked, reason: 'replay_refused' }), false);

  const launched = { result: 'launched', stoppedBy: null, reason: null, launches: 1 };
  assert.equal(matches({ result: 'launched' }, launched), true);
  assert.equal(matches({ result: 'launched' }, { ...launched, launches: 2 }), false);
  assert.equal(matches({ result: 'launched' }, { ...launched, reason: 'wrong_answer' }), false);
});

test('extra copies must be refused by the gate, not only by the node', () => {
  const ok = { status: 200, reason: null };
  const refused = { status: 428, reason: 'replay_refused' };
  const node = { status: 500, reason: 'effect_indeterminate' };
  assert.equal(launchProblem({ correct: true, responses: [ok] }), null);
  assert.equal(launchProblem({ correct: true, responses: [ok, refused] }), null);
  assert.equal(launchProblem({ correct: true, responses: [ok, node] }), 'extra_copy_not_refused_by_gate');
  assert.equal(launchProblem({ correct: true, responses: [ok, ok] }), 'accepted_more_than_once');
  assert.equal(launchProblem({ correct: false, responses: [ok] }), 'wrong_answer');
});

test('benchmark statistics', () => {
  assert.equal(percentile([], 0.5), null);
  assert.equal(percentile([4, 1, 3, 2], 0.5), 2);
  assert.equal(percentile(Array.from({ length: 100 }, (_, index) => index + 1), 0.95), 95);
  assert.deepEqual(summarize([2, 1, 3]), { samples: 3, median: 2, p95: 3, min: 1, max: 3 });
  assert.equal(batchCount(1, 5, 50), 50);
  assert.equal(batchCount(40, 5, 50), 5);
});

test('a load level fails when 3 of 5 batches miss the target', () => {
  assert.equal(levelPassed([100, 100, 100, 90, 90], 95), true);
  assert.equal(levelPassed([100, 100, 90, 90, 90], 95), false);
  assert.deepEqual(findLimit([
    { at_once: 1, passed: true }, { at_once: 5, passed: false }, { at_once: 10, passed: true },
  ]), { last_passing: 1, first_failing: 5 });
  assert.deepEqual(findLimit([{ at_once: 1, passed: false }]), { last_passing: null, first_failing: 1 });
  assert.deepEqual(findLimit([{ at_once: 1, passed: true }]), { last_passing: 1, first_failing: null });
});

test('only complete, passing results from committed code can be saved', () => {
  const good = { quick: false, status: 'pass', code: { revision: 'abc', uncommitted_changes: false } };
  assert.equal(whyNotSavable(good), null);
  assert.match(whyNotSavable({ ...good, quick: true }), /quick/);
  assert.match(whyNotSavable({ ...good, status: 'fail' }), /safety/);
  assert.match(whyNotSavable({ ...good, code: { revision: 'abc', uncommitted_changes: true } }), /committed/);
  assert.match(whyNotSavable({ ...good, code: { revision: null, uncommitted_changes: null } }), /committed/);
});

test('result names cannot point outside the result folders', async () => {
  await assert.rejects(readResult('../../package'), /only letters/);
});

test('comparisons warn when the results are not comparable', () => {
  const result = {
    test_name: 'x', test: loadTest, quick: false, status: 'pass', fingerprint: 'a', machine: { cpus: 2 },
    levels: [{
      at_once: 5, completed_per_minute: { median: 100 }, total_ms: { p95: 10 }, success_percent: 100, approvals_wasted: 0,
    }],
  };
  assert.doesNotMatch(compareResults(result, result), /WARNING/);
  assert.match(compareResults(result, { ...result, fingerprint: 'b' }), /test itself changed/);
  assert.match(compareResults(result, { ...result, machine: { cpus: 8 } }), /different machines/);
  assert.match(compareResults(result, { ...result, quick: true }), /quick check/);
  assert.throws(() => compareResults(result, { ...result, test_name: 'y' }), /different tests/);
});

test('quick mode shrinks a test without changing its type', () => {
  assert.deepEqual(quickVersion({ ...loadTest, levels: [1, 5, 10] }).levels, [1, 5]);
  assert.equal(quickVersion({ type: 'cases', repeats: 20 }).repeats, 1);
});
