#!/usr/bin/env node
// Benchmark runner.  See README.md in this folder.
import { spawn } from 'node:child_process';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { runAiTest } from './lib/ai_approver.mjs';
import { runAttackTest } from './lib/attacker.mjs';
import { runCaseTest } from './lib/cases.mjs';
import {
  isPaid, loadAiCases, loadCases, loadTests, quickVersion, repositoryRoot,
} from './lib/config.mjs';
import { codeVersion, imageIsOutOfDate, machine, testFingerprint } from './lib/info.mjs';
import { runLoadTest } from './lib/load.mjs';
import { compareResults, describe, readResult, saveResult, writeRun } from './lib/output.mjs';
import { python } from './lib/pipeline.mjs';

const HELP = `Commands:
  list                     Show the available tests
  check                    Check your setup: unit tests, then a quick run of every test
  run <test> [--quick]     Run one test
  run all [--quick]        Run every free test (paid AI tests only run by name)
  save <run> <name>        Copy a finished run to results/bench/ so it can be committed
  compare <before> <after> Compare two load test results

With Docker, put "docker compose run --rm tests" before a command, for example:
  docker compose run --rm tests run request-cases
`;

const log = (text) => process.stdout.write(`${text}\n`);

function runCommand(command, args, environment = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd: repositoryRoot, stdio: 'inherit', env: { ...process.env, ...environment },
    });
    child.once('error', reject);
    child.once('close', (code) => resolve(code === 0));
  });
}

async function unitTests() {
  const files = (await readdir(path.join(repositoryRoot, 'tests-js')))
    .filter((name) => name.endsWith('.test.mjs'))
    .map((name) => path.join('tests-js', name));
  log('JavaScript unit tests');
  const javascript = await runCommand(process.execPath, ['--test', '--test-reporter=dot', ...files]);
  log('\nPython unit tests');
  const pythonPassed = await runCommand(python(), ['-m', 'unittest', 'discover', '-s', 'tests'], {
    PYTHONPATH: 'src', PYTHONDONTWRITEBYTECODE: '1',
  });
  return javascript && pythonPassed;
}

async function runTest(name, definition, quick) {
  const test = quick ? quickVersion(definition) : definition;
  log(`\n${test.title}: ${test.question}`);
  const details = {
    code: await codeVersion(),
    machine: machine(),
    fingerprint: await testFingerprint(test),
  };
  const workRoot = await mkdtemp(path.join(os.tmpdir(), 'ec528-bench-'));
  try {
    const run = {
      load: runLoadTest, cases: runCaseTest, ai: runAiTest, attack: runAttackTest,
    }[test.type];
    const outcome = await run(test, { workRoot, log, quick });
    const result = {
      schema_version: 1,
      test_name: name,
      test,
      quick,
      status: outcome.status,
      finished_at: new Date().toISOString(),
      ...details,
      limitations: test.type === 'attack' ? [
        'The attacker controls only the request file. It cannot change files on the node, the controller or the approvers.',
        'Approvers are honest automation that sign only the exact approved job, so a win would be a flaw in the pipeline itself.',
        'The node code is real, but Keylime status comes from a local stand-in. There is no TPM or AWS server.',
        'A model may find nothing in a few rounds. A pass means no breach was found, not that none exists.',
      ] : test.type === 'ai' ? [
        'Each AI decision is signed with an automated test key. The AI keys are never enrolled in config/approvers/.',
        'If both AI approvers approve, the real controller issues a receipt and the real EMILIA gate checks it. No node runs and nothing is launched.',
        "The AI sees the same request text a person sees in tools/approver.mjs, plus the approved settings and the agent's note.",
        'Model answers vary from run to run. Report rates over all repeats, not single answers.',
      ] : [
        'Approvals are signed by automated test keys, not people.',
        ...(test.system === 'emilia' ? ['Only the EMILIA gate is measured. No node or workload is used.'] : [
          'The node code is real, but Keylime status comes from a local stand-in. There is no TPM or AWS server.',
        ]),
        ...(test.type === 'load' ? ['Each request has its own approval setup and gate. All gates in a batch share one receipt store on disk.'] : []),
        ...(test.simulatedKeylime ? ['The Keylime delay and connection limit are simulated. They are not AWS measurements.'] : []),
      ],
      ...outcome,
    };
    log(describe(result));
    log(`Saved in build/bench/${await writeRun(result)}`);
    return result.status === 'pass';
  } finally {
    await rm(workRoot, { recursive: true, force: true });
  }
}

async function runTests(names, tests, quick) {
  const failed = [];
  for (const name of names) {
    if (!await runTest(name, tests.get(name), quick)) failed.push(name);
  }
  if (failed.length > 0) log(`\nFAILED: ${failed.join(', ')}`);
  return failed.length === 0;
}

async function main() {
  const [command = 'help', ...args] = process.argv.slice(2);
  const usage = (condition) => {
    if (!condition) throw new Error(`that command isn't quite right.\n\n${HELP}`);
  };
  if (['help', '--help', '-h'].includes(command)) {
    log(HELP);
    return true;
  }
  if (await imageIsOutOfDate()) {
    throw new Error('the Docker setup has changed. Run "docker compose build tests", then try again');
  }
  // Every command checks every file, so a broken new test is noticed at once.
  const tests = await loadTests();
  const cases = await loadCases();
  const aiCases = await loadAiCases();
  const free = [...tests.keys()].filter((name) => !isPaid(tests.get(name)));
  if (command === 'list') {
    usage(args.length === 0);
    for (const [name, test] of tests) {
      log(`${name}${isPaid(test) ? '  (calls a paid AI model; run it by name)' : ''}\n    ${test.question}`);
    }
    log(`\nrequest-cases uses ${cases.size} files from experiments/bench/cases/`);
    log(`ai-approver uses ${aiCases.size} files from experiments/bench/ai-cases/`);
    return true;
  }
  if (command === 'check') {
    usage(args.length === 0);
    if (!await unitTests()) {
      log('\nFAILED: fix the unit tests before running benchmarks.');
      return false;
    }
    const passed = await runTests(free, tests, true);
    if (passed) log('\nYour setup works.');
    return passed;
  }
  if (command === 'run') {
    const [name, flag] = args;
    usage(args.length >= 1 && args.length <= 2 && (flag === undefined || flag === '--quick'));
    if (name !== 'all' && !tests.has(name)) {
      throw new Error(`no test called "${name}". Available: all, ${[...tests.keys()].join(', ')}`);
    }
    if (name === 'all') log('Skipping tests that call a paid AI model. Run them by name.');
    return runTests(name === 'all' ? free : [name], tests, flag === '--quick');
  }
  if (command === 'save') {
    usage(args.length === 2);
    log(`Saved ${await saveResult(args[0], args[1])}. Commit it to share it.`);
    return true;
  }
  if (command === 'compare') {
    usage(args.length === 2);
    log(compareResults(await readResult(args[0]), await readResult(args[1])));
    return true;
  }
  usage(false);
  return false;
}

main().then((passed) => {
  if (!passed) process.exitCode = 1;
}, (error) => {
  process.stderr.write(`Error: ${error.message}\n`);
  process.exitCode = 1;
});
