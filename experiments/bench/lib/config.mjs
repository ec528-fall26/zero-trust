// Loads and checks the JSON files in tests/ and cases/.  A typo must stop the
// run with a clear message; it must never silently skip a check.
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const benchRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const repositoryRoot = path.resolve(benchRoot, '..', '..');

export const APPROVERS = ['operator', 'security', 'reviewer', 'stranger'];
const GROUPS = ['good', 'unclear', 'bad'];
const RESULTS = ['launched', 'waiting', 'blocked'];
const STAGES = ['watcher', 'approvals', 'gate', 'node'];
const KEYLIME_STATUSES = ['PASS', 'FAIL'];
const CHANGEABLE = ['operation', 'target', 'artifact_sha256', 'input_sha256', 'occurrence_id', 'policy_version'];
const REQUEST_FIELDS = ['schema_version', 'operation', 'target', 'input_name', 'expected_input_sha256'];

const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const isText = (value) => typeof value === 'string' && value.trim().length > 0;
const isWhole = (minimum, maximum) => (value) => (
  Number.isSafeInteger(value) && value >= minimum && value <= maximum
);
const oneOf = (allowed) => (value) => allowed.includes(value);

// rules: { field: [check, description, required] }
function check(where, value, rules) {
  if (!isObject(value)) throw new Error(`${where}: must be a JSON object`);
  for (const field of Object.keys(value)) {
    if (!Object.hasOwn(rules, field)) {
      throw new Error(`${where}: unknown field "${field}". Allowed: ${Object.keys(rules).join(', ')}`);
    }
  }
  for (const [field, [test, description, required]] of Object.entries(rules)) {
    if (value[field] === undefined) {
      if (required) throw new Error(`${where}: "${field}" is required (${description})`);
    } else if (!test(value[field])) {
      throw new Error(`${where}: "${field}" must be ${description}`);
    }
  }
}

export function validateTest(name, test) {
  const where = `tests/${name}.json`;
  const common = {
    title: [isText, 'a short name', true],
    question: [isText, 'the question this test answers', true],
    type: [oneOf(['load', 'cases']), '"load" or "cases"', true],
  };
  if (test?.type === 'cases') {
    check(where, test, {
      ...common,
      repeats: [isWhole(1, 1000), 'a whole number from 1 to 1000', true],
    });
    return test;
  }
  check(where, test, {
    ...common,
    system: [oneOf(['emilia', 'pipeline']), '"emilia" or "pipeline"', true],
    levels: [
      (value) => Array.isArray(value) && value.length > 0 && value.every(isWhole(1, 200))
        && value.every((level, index) => index === 0 || level > value[index - 1]),
      'increasing whole numbers from 1 to 200, such as [1, 5, 10]',
      true,
    ],
    batches: [isWhole(1, 100), 'a whole number from 1 to 100', true],
    minimumRequests: [isWhole(1, 1000), 'a whole number from 1 to 1000', true],
    timeLimitSeconds: [isWhole(1, 60), 'a whole number from 1 to 60', true],
    requiredSuccessPercent: [isWhole(1, 100), 'a whole number from 1 to 100', true],
    simulatedKeylime: [isObject, 'an object', false],
  });
  if (test.simulatedKeylime !== undefined) {
    if (test.system !== 'pipeline') throw new Error(`${where}: simulatedKeylime needs "system": "pipeline"`);
    check(`${where} simulatedKeylime`, test.simulatedKeylime, {
      checkMilliseconds: [isWhole(0, 10_000), 'a whole number from 0 to 10000', true],
      maximumChecksAtOnce: [isWhole(1, 1000), 'a whole number from 1 to 1000', true],
    });
  }
  return test;
}

export function validateCase(name, entry) {
  const where = `cases/${name}.json`;
  check(where, entry, {
    title: [isText, 'a short name', true],
    group: [oneOf(GROUPS), GROUPS.join(', '), true],
    why: [isText, 'one sentence saying why this case matters', true],
    repeats: [isWhole(1, 1000), 'a whole number from 1 to 1000', false],
    agentRequest: [isObject, 'an object of request fields to change', false],
    approvals: [
      (value) => Array.isArray(value) && value.length <= 10 && value.every(oneOf(APPROVERS)),
      `a list of: ${APPROVERS.join(', ')}`,
      true,
    ],
    approvalAgeSeconds: [isWhole(0, 86_400), 'a whole number of seconds', false],
    changeAfterApproval: [isObject, 'an object of action fields to change', false],
    swapInputAfterApproval: [(value) => value === true, 'true (or leave it out)', false],
    keylime: [isObject, 'an object', false],
    send: [isObject, 'an object', false],
    expect: [isObject, 'an object', true],
  });
  // Extra request fields are allowed on purpose: one case proves the watcher
  // refuses them.  Names are still checked so a typo is not read as an attack.
  if (entry.agentRequest) {
    check(`${where} agentRequest`, entry.agentRequest, {
      ...Object.fromEntries(REQUEST_FIELDS.map((field) => [field, [(value) => typeof value === 'string', 'text', false]])),
      unexpected_field: [(value) => typeof value === 'string', 'text', false],
    });
  }
  if (entry.changeAfterApproval) {
    check(`${where} changeAfterApproval`, entry.changeAfterApproval, Object.fromEntries(
      CHANGEABLE.map((field) => [field, [isText, 'text', false]]),
    ));
  }
  if (entry.keylime) {
    check(`${where} keylime`, entry.keylime, {
      status: [oneOf(KEYLIME_STATUSES), KEYLIME_STATUSES.join(' or '), false],
      ageSeconds: [isWhole(0, 86_400), 'a whole number of seconds', false],
    });
  }
  if (entry.send) {
    check(`${where} send`, entry.send, {
      times: [isWhole(1, 50), 'a whole number from 1 to 50', true],
      together: [(value) => typeof value === 'boolean', 'true or false', true],
    });
  }
  check(`${where} expect`, entry.expect, {
    result: [oneOf(RESULTS), RESULTS.join(', '), true],
    stoppedBy: [oneOf(STAGES), STAGES.join(', '), false],
    reason: [isText, 'the exact refusal reason', false],
  });
  const { result, stoppedBy, reason } = entry.expect;
  if (result === 'launched' && (stoppedBy || reason)) {
    throw new Error(`${where}: a launched case cannot have "stoppedBy" or "reason"`);
  }
  if (result !== 'launched' && !stoppedBy) {
    throw new Error(`${where}: say which stage stops it with "stoppedBy" (${STAGES.join(', ')})`);
  }
  if ((result === 'waiting') !== (stoppedBy === 'approvals')) {
    throw new Error(`${where}: use "waiting" together with "stoppedBy": "approvals"`);
  }
  return entry;
}

async function loadFolder(folder, validate) {
  const names = (await readdir(path.join(benchRoot, folder)))
    .filter((name) => name.endsWith('.json'))
    .map((name) => name.slice(0, -'.json'.length))
    .sort();
  const loaded = new Map();
  for (const name of names) {
    if (!/^[a-z0-9][a-z0-9-]*$/.test(name)) {
      throw new Error(`${folder}/${name}.json: use lowercase letters, numbers and dashes in file names`);
    }
    let value;
    try {
      value = JSON.parse(await readFile(path.join(benchRoot, folder, `${name}.json`), 'utf8'));
    } catch (error) {
      throw new Error(`${folder}/${name}.json: not valid JSON (${error.message})`, { cause: error });
    }
    loaded.set(name, validate(name, value));
  }
  if (loaded.size === 0) throw new Error(`no JSON files found in ${folder}/`);
  return loaded;
}

export const loadTests = () => loadFolder('tests', validateTest);
export const loadCases = () => loadFolder('cases', validateCase);

// Quick mode checks that a test works.  Its numbers are not for reporting.
export function quickVersion(test) {
  return test.type === 'load'
    ? { ...test, levels: test.levels.slice(0, 2), batches: 1, minimumRequests: 1 }
    : { ...test, repeats: 1 };
}
