#!/usr/bin/env node
// Prints, as base64, the approver policy the AWS node pins (its
// KEYLIME_APPROVERS_FILE).  Only public keys leave this machine.
//
//   node tools/node_approvers.mjs fixture   the automation approvers saved in
//                                           build/aws-keylime/ (made if absent)
//   node tools/node_approvers.mjs people     the people in config/approvers/
//
// Used by infra/aws/deploy.sh (EC528_NODE_APPROVERS chooses which).
import { access } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  awsFixtureApproversPath, createApproverFixture, loadApproverFixture, saveApproverFixture,
} from '../experiments/approver_fixture.mjs';
import { loadRoster } from '../src/controller/approver_signoff.mjs';
import { NODE_APPROVERS_SCHEMA, validateNodeApproverPolicy } from '../src/keylime_mcp/approval_check.mjs';
import { DEMO_ORIGIN, DEMO_RP_ID } from '../src/demo/demo_controller.mjs';

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

async function exists(file) {
  try {
    await access(file);
    return true;
  } catch {
    return false;
  }
}

async function fixturePolicy() {
  const file = awsFixtureApproversPath(repositoryRoot);
  if (!await exists(file)) await saveApproverFixture(createApproverFixture(), file);
  return (await loadApproverFixture(file)).nodePolicy;
}

async function peoplePolicy() {
  const roster = await loadRoster(path.join(repositoryRoot, 'config', 'approvers'));
  return validateNodeApproverPolicy({
    schema: NODE_APPROVERS_SCHEMA,
    rp_id: DEMO_RP_ID,
    allowed_origins: [DEMO_ORIGIN],
    required: 2,
    approvers: [...roster],
  });
}

const choice = process.argv[2];
if (!['fixture', 'people'].includes(choice) || process.argv.length !== 3) {
  process.stderr.write('usage: node_approvers.mjs fixture|people\n');
  process.exit(64);
}
const policy = choice === 'fixture' ? await fixturePolicy() : await peoplePolicy();
// Round trip through the node's own validator before anything is sent.
validateNodeApproverPolicy(JSON.parse(JSON.stringify(policy)));
process.stdout.write(Buffer.from(`${JSON.stringify(policy)}\n`).toString('base64'));
