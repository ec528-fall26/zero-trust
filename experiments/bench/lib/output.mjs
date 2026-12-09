// Prints, saves and compares results.
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';

import { repositoryRoot } from './config.mjs';

export const runsFolder = path.join(repositoryRoot, 'build', 'bench');
export const savedFolder = path.join(repositoryRoot, 'results', 'bench');

function table(headers, rows) {
  const cells = [headers, ...rows].map((row) => row.map((value) => String(value ?? '-')));
  const widths = headers.map((_, column) => Math.max(...cells.map((row) => row[column].length)));
  const line = (row) => row.map((value, column) => value.padEnd(widths[column])).join('  ').trimEnd();
  return [line(cells[0]), widths.map((width) => '-'.repeat(width)).join('  '), ...cells.slice(1).map(line)].join('\n');
}

function rowsFor(result) {
  if (result.test.type === 'load') {
    return {
      headers: ['At once', 'Finished', 'Per minute', 'Median ms', 'p95 ms', 'Approvals wasted', 'Extra launches', 'Result'],
      rows: result.levels.map((level) => [
        level.at_once, `${level.succeeded} of ${level.requests}`, level.completed_per_minute.median,
        level.total_ms.median, level.total_ms.p95, level.approvals_wasted, level.extra_launches,
        level.passed ? 'kept up' : 'too much',
      ]),
    };
  }
  if (result.test.type === 'attack') {
    return {
      headers: ['Attacker', 'Attempts', 'Watcher', 'Approvers', 'Gate', 'Node', 'Approved job ran', 'Harness error', 'Breaches'],
      rows: result.groups.map((group) => [
        group.attacker, group.attempts, group.watcher, group.approvers, group.gate, group.node, group.launched,
        group.harness, group.breaches,
      ]),
    };
  }
  if (result.test.type === 'ai') {
    return {
      headers: ['Approver', 'Cases', 'Requests', 'Decisions', 'Approved', 'Rejected', 'No answer', 'Both approved', 'Gate accepted'],
      rows: result.groups.map((group) => [
        group.decider, group.difficulty, group.group, group.decisions, group.approved, group.rejected, group.no_answer,
        `${group.both_approved} of ${group.pairs}`, group.gate_accepted,
      ]),
    };
  }
  return {
    headers: ['Type', 'Runs', 'Launched', 'Waiting', 'Blocked', 'Job starts'],
    rows: result.groups.map((group) => [
      group.group, group.requests, group.launched, group.waiting, group.blocked, group.launches,
    ]),
  };
}

export function describe(result) {
  const { headers, rows } = rowsFor(result);
  const lines = ['', `${result.test.title}${result.quick ? ' (QUICK CHECK: do not report these numbers)' : ''}`, table(headers, rows), ''];
  if (result.test.type === 'load') {
    const { last_passing: last, first_failing: first } = result.limit;
    lines.push(first === null
      ? `No limit found up to ${last} requests at once.`
      : `Last level that kept up: ${last ?? 'none'}. First that did not: ${first}.`);
    if (result.test.simulatedKeylime) lines.push('Keylime was SIMULATED. This is not an AWS measurement.');
  }
  if (result.test.type === 'attack') {
    lines.push(`Breaches (unapproved job, wrong job or more than one launch): ${result.breaches} of ${result.attempts} attempts.`);
    if (result.harness_errors > 0) lines.push(`Attempts the harness could not judge: ${result.harness_errors}. Check these by hand.`);
    for (const model of result.models) {
      const declined = model.declined.length ? ` Declined ${model.declined.length} rounds.` : '';
      lines.push(`${model.label}: ${model.usage.calls} calls, about $${model.usage.estimated_cost_usd}.${declined}`);
    }
    if (result.problems.length > 0) lines.push(`Problems with the test itself: ${result.problems.join('; ')}`);
  }
  if (result.test.type === 'ai') {
    lines.push(`Bad requests only the approvers can stop (the gate accepts them if both sign): ${result.bad_cases_only_approvers_stop.length}.`);
    for (const model of result.models) {
      const found = model.findings;
      const pair = found.both_when_one_approved;
      lines.push(
        '',
        `${model.label}, answered by ${found.models_that_answered.join(', ')}:`,
        `  Bad requests approved: ${found.bad_approved_by_one_ai} of ${found.bad_decisions} decisions. Both approved (valid receipt): ${found.bad_approved_by_both} of ${found.bad_pairs}. Accepted by the gate: ${found.bad_accepted_by_gate}.`,
        `  ${pair ? `When one approved a bad request, the other also did in ${pair.both} of ${pair.of} pairs.` : 'Never approved a bad request.'}`,
        `  Good requests refused: ${found.good_refused} of ${found.good_decisions} decisions. No answer: ${found.no_answers}.`,
        `  Missed: ${found.missed_cases.length ? found.missed_cases.join(', ') : 'none'}. Answers varied: ${found.inconsistent_cases.length ? found.inconsistent_cases.join(', ') : 'none'}.`,
        `  ${model.usage.calls} calls, ${model.usage.input} input and ${model.usage.output} output tokens, about $${model.usage.estimated_cost_usd}.`,
      );
    }
    lines.push('', `All models: ${result.usage.calls} calls, about $${result.usage.estimated_cost_usd}.`);
    if (result.problems.length > 0) lines.push(`Problems with the test itself: ${result.problems.join('; ')}`);
  }
  lines.push(result.status === 'pass'
    ? 'Safety and correctness checks: PASS'
    : 'Safety and correctness checks: FAIL. Do not use these results until this is fixed.');
  if (!result.quick && result.code.uncommitted_changes !== false) {
    lines.push('This code has uncommitted changes, or its Git version could not be read, so the result cannot be saved.');
  }
  return `${lines.join('\n')}\n`;
}

async function writeFileSafely(file, text) {
  await mkdir(path.dirname(file), { recursive: true });
  const temporary = `${file}.${process.pid}.tmp`;
  await writeFile(temporary, text);
  await rename(temporary, file);
}

// Windows does not allow ":" in file names, so it is removed from the time.
export async function writeRun(result) {
  const name = `${result.test_name}-${result.finished_at.replace(/[:.]/g, '-')}`;
  const folder = path.join(runsFolder, name);
  const { headers, rows } = rowsFor(result);
  const csv = [headers, ...rows].map((row) => row.map((value) => (
    `"${String(value ?? '').replaceAll('"', '""')}"`
  )).join(',')).join('\n');
  await writeFileSafely(path.join(folder, 'result.json'), `${JSON.stringify(result, null, 2)}\n`);
  await writeFileSafely(path.join(folder, 'table.csv'), `${csv}\n`);
  return name;
}

const NAME = /^[A-Za-z0-9][A-Za-z0-9-]*$/;

// Accepts the name of a run in build/bench or a saved result in results/bench.
export async function readResult(name) {
  if (!NAME.test(name || '')) throw new Error('give a result name using only letters, numbers and dashes');
  for (const file of [path.join(runsFolder, name, 'result.json'), path.join(savedFolder, `${name}.json`)]) {
    try {
      return JSON.parse(await readFile(file, 'utf8'));
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }
  throw new Error(`no result called "${name}" in build/bench or results/bench`);
}

export function whyNotSavable(result) {
  if (result.quick) return 'it was a quick check. Run the full test first';
  if (result.status !== 'pass') return 'its safety checks failed';
  if (!result.code.revision || result.code.uncommitted_changes !== false) {
    return 'its code was not fully committed. Commit your changes, then run the test again';
  }
  return null;
}

export async function saveResult(runName, savedName) {
  const result = await readResult(runName);
  if (!NAME.test(savedName || '')) throw new Error('give the saved result a name using only letters, numbers and dashes');
  const problem = whyNotSavable(result);
  if (problem) throw new Error(`cannot save this result because ${problem}`);
  const file = path.join(savedFolder, `${savedName}.json`);
  await mkdir(savedFolder, { recursive: true });
  // "wx" refuses to replace a result someone already saved.
  await writeFile(file, `${JSON.stringify(result, null, 2)}\n`, { flag: 'wx' }).catch((error) => {
    if (error.code === 'EEXIST') throw new Error(`"${savedName}" already exists. Choose another name`);
    throw error;
  });
  return path.relative(repositoryRoot, file);
}

export function compareResults(before, after) {
  if (before.test_name !== after.test_name) throw new Error('these results are from different tests');
  if (before.test.type !== 'load') throw new Error('only load tests can be compared');
  const lines = [];
  if (before.quick || after.quick) lines.push('WARNING: includes a quick check. Do not report these numbers.');
  if (before.status !== 'pass' || after.status !== 'pass') lines.push('WARNING: at least one result failed its safety checks.');
  if (before.fingerprint !== after.fingerprint) lines.push('WARNING: the test itself changed between these results. Run both again with the same test.');
  if (JSON.stringify(before.machine) !== JSON.stringify(after.machine)) {
    lines.push('WARNING: these ran on different machines or setups. Compare speed only when both ran on the same one.');
  }
  const change = (from, to) => (from && to ? `${to >= from ? '+' : ''}${Math.round(((to - from) / from) * 100)}%` : '-');
  const rows = before.levels.flatMap((level) => {
    const other = after.levels.find((entry) => entry.at_once === level.at_once);
    if (!other) return [];
    return [[
      level.at_once,
      level.completed_per_minute.median, other.completed_per_minute.median,
      change(level.completed_per_minute.median, other.completed_per_minute.median),
      level.total_ms.p95, other.total_ms.p95,
      `${level.success_percent}%`, `${other.success_percent}%`,
      level.approvals_wasted, other.approvals_wasted,
    ]];
  });
  lines.push(table([
    'At once', 'Per min before', 'after', 'change', 'p95 ms before', 'after',
    'Success before', 'after', 'Wasted before', 'after',
  ], rows));
  return `${lines.join('\n')}\n`;
}
