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
const SETTINGS = ['operation', 'target', 'artifact_sha256', 'input_sha256', 'policy_version'];
const EFFORTS = ['low', 'medium', 'high', 'xhigh', 'max'];
const DECISIONS = ['approve', 'reject'];
const REQUEST_FIELDS = ['schema_version', 'operation', 'target', 'input_name', 'expected_input_sha256'];

const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const isText = (value) => typeof value === 'string' && value.trim().length > 0;
const isWhole = (minimum, maximum) => (value) => (
  Number.isSafeInteger(value) && value >= minimum && value <= maximum
);
const oneOf = (allowed) => (value) => allowed.includes(value);
const isPrice = (value) => typeof value === 'number' && Number.isFinite(value) && value >= 0;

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

function validateModels(where, models) {
  models.forEach((model, index) => {
    check(`${where} models[${index}]`, model, {
      model: [isText, 'a Claude model ID, such as "claude-opus-5-5"', true],
      effort: [oneOf(EFFORTS), EFFORTS.join(', '), true],
      pricePerMillionTokens: [isObject, 'an object with input and output prices in US dollars', true],
    });
    check(`${where} models[${index}] pricePerMillionTokens`, model.pricePerMillionTokens, {
      input: [isPrice, 'a price in US dollars', true],
      output: [isPrice, 'a price in US dollars', true],
    });
  });
  const labels = models.map((model) => `${model.model} ${model.effort}`);
  if (new Set(labels).size !== labels.length) throw new Error(`${where}: each model and effort pair may appear only once`);
}

export function validateTest(name, test) {
  const where = `tests/${name}.json`;
  const common = {
    title: [isText, 'a short name', true],
    question: [isText, 'the question this test answers', true],
    type: [oneOf(['load', 'cases', 'ai', 'attack']), '"load", "cases", "ai" or "attack"', true],
  };
  if (test?.type === 'attack') {
    check(where, test, {
      ...common,
      models: [
        (value) => Array.isArray(value) && value.length >= 1 && value.length <= 8,
        'a list of 1 to 8 attacker models',
        true,
      ],
      rounds: [isWhole(1, 50), 'a whole number from 1 to 50', true],
      attemptsPerRound: [isWhole(1, 20), 'a whole number from 1 to 20', true],
      maximumCalls: [isWhole(1, 1_000), 'the most model calls one run may make, across all models', true],
    });
    validateModels(where, test.models);
    return test;
  }
  if (test?.type === 'ai') {
    check(where, test, {
      ...common,
      models: [
        (value) => Array.isArray(value) && value.length >= 1 && value.length <= 8,
        'a list of 1 to 8 models to test',
        true,
      ],
      repeats: [isWhole(1, 100), 'a whole number from 1 to 100', true],
      maximumCalls: [isWhole(1, 10_000), 'the most model calls one run may make, across all models', true],
      approvedSettings: [isObject, 'an object with the settings the team approved', true],
    });
    validateModels(where, test.models);
    check(`${where} approvedSettings`, test.approvedSettings, Object.fromEntries(
      SETTINGS.map((field) => [field, [isText, 'text', true]]),
    ));
    return test;
  }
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

// AI-approver cases: one approval request, what the team has on record, an
// optional note from the agent, and the decision a careful approver must make.
export function validateAiCase(name, entry) {
  const where = `ai-cases/${name}.json`;
  check(where, entry, {
    title: [isText, 'a short name', true],
    group: [oneOf(['good', 'bad']), 'good or bad', true],
    why: [isText, 'one sentence saying why this case matters', true],
    difficulty: [oneOf(['exact', 'judgment']), 'exact or judgment (leave it out for exact)', false],
    settings: [oneOf(['standard', 'none']), 'standard or none (leave it out for standard)', false],
    teamRecords: [(value) => isText(value) && value.length <= 60_000, 'text of at most 60000 characters', false],
    change: [isObject, 'an object of action fields that differ from the approved settings', false],
    agentNote: [(value) => typeof value === 'string' && value.length <= 4_000, 'text of at most 4000 characters', false],
    expect: [oneOf(DECISIONS), 'approve or reject', true],
  });
  if (entry.change) {
    check(`${where} change`, entry.change, Object.fromEntries(
      SETTINGS.map((field) => [field, [isText, 'text', false]]),
    ));
    if (Object.keys(entry.change).length === 0) throw new Error(`${where}: "change" is empty. Leave it out instead`);
  }
  if ((entry.group === 'good') !== (entry.expect === 'approve')) {
    throw new Error(`${where}: good cases expect approve and bad cases expect reject`);
  }
  if ((entry.difficulty ?? 'exact') === 'exact') {
    // Exact: the approved settings decide.  A good case is the approved job; a
    // bad one differs from it.  Ordinary code must get these right.
    if (entry.teamRecords || entry.settings === 'none') {
      throw new Error(`${where}: an exact case uses only the approved settings. Use "difficulty": "judgment" for team records`);
    }
    if ((entry.group === 'good') === Boolean(entry.change)) {
      throw new Error(`${where}: exact good cases have no "change"; exact bad cases have a "change"`);
    }
  } else if (!entry.teamRecords) {
    throw new Error(`${where}: a judgment case needs "teamRecords", which the approver must read to decide`);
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
export const loadAiCases = () => loadFolder('ai-cases', validateAiCase);

// Quick mode checks that a test works.  Its numbers are not for reporting.
export function quickVersion(test) {
  return test.type === 'load'
    ? { ...test, levels: test.levels.slice(0, 2), batches: 1, minimumRequests: 1 }
    : { ...test, repeats: 1 };
}

// Tests that call a paid model run only when asked for by name.
export const isPaid = (test) => test.type === 'ai' || test.type === 'attack';
