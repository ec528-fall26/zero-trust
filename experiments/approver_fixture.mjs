// Approvers for automation: three P-256 keys made by code, not people.
//
// The node pins their public keys (the node approver policy), so receipts
// these keys sign pass the node's own signature check, exactly as receipts
// from real people would.  Used by local tests, the benchmarks and the AWS
// trials.  infra/aws/deploy.sh saves one set under build/aws-keylime/ so the
// controller and the node agree across runs.
import crypto from 'node:crypto';
import { readFile, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';

import {
  APPROVER_RECORD_SCHEMA,
  publicKeyFingerprint,
  validateRoster,
} from '../src/keylime_mcp/approver_roster.mjs';
import { NODE_APPROVERS_SCHEMA, validateNodeApproverPolicy } from '../src/keylime_mcp/approval_check.mjs';
import { DEMO_ORIGIN, DEMO_RP_ID, issueFixtureReceipt } from '../src/demo/demo_controller.mjs';

export const FIXTURE_ROLES = Object.freeze(['operator', 'security', 'reviewer']);

function newApprover(role) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const publicKeyText = publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
  return {
    record: {
      schema: APPROVER_RECORD_SCHEMA,
      role,
      name: `Fixture ${role} (automation)`,
      approver_id: `ep:approver:${role}`,
      key_id: `fixture-${role}-${publicKeyFingerprint(publicKeyText).slice(7, 15)}`,
      public_key: publicKeyText,
    },
    privateKey,
  };
}

// entries: [{ record, privateKey }], as createDemoController's fixtureApprovers.
export function approverFixture(entries) {
  validateRoster(entries.map((entry) => entry.record));
  const byRole = new Map(entries.map((entry) => [entry.record.role, entry]));
  const nodePolicy = validateNodeApproverPolicy({
    schema: NODE_APPROVERS_SCHEMA,
    rp_id: DEMO_RP_ID,
    allowed_origins: [DEMO_ORIGIN],
    required: 2,
    approvers: entries.map((entry) => entry.record),
  });
  return Object.freeze({
    entries,
    records: entries.map((entry) => entry.record),
    // What the node pins: JSON for KEYLIME_APPROVERS_FILE.
    nodePolicy: JSON.parse(JSON.stringify(nodePolicy)),
    // A real receipt for `action`, signed by the named approvers.
    receipt(action, { receiptId, signers = ['operator', 'security'] } = {}) {
      return issueFixtureReceipt({
        action,
        receiptId,
        approvers: signers.map((role) => {
          const entry = byRole.get(role);
          if (!entry) throw new TypeError(`unknown fixture approver: ${role}`);
          return { id: entry.record.approver_id, keyId: entry.record.key_id, privateKey: entry.privateKey };
        }),
      });
    },
  });
}

export function createApproverFixture(roles = FIXTURE_ROLES) {
  return approverFixture(roles.map(newApprover));
}

// Saved form: private keys as PKCS#8 PEM.  The file must be mode 0600.
export async function saveApproverFixture(fixture, filePath) {
  const document = {
    schema: 'ec528.fixture-approvers.v1',
    approvers: fixture.entries.map((entry) => ({
      record: entry.record,
      private_key_pem: (entry.privateKey instanceof crypto.KeyObject
        ? entry.privateKey
        : crypto.createPrivateKey(entry.privateKey)).export({ type: 'pkcs8', format: 'pem' }),
    })),
  };
  await writeFile(filePath, `${JSON.stringify(document, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
}

export async function loadApproverFixture(filePath) {
  const details = await stat(filePath);
  if (!details.isFile() || (details.mode & 0o077) !== 0) {
    throw new Error('the fixture approver file must be a file with mode 0600');
  }
  const document = JSON.parse(await readFile(filePath, 'utf8'));
  if (document?.schema !== 'ec528.fixture-approvers.v1' || !Array.isArray(document.approvers)) {
    throw new Error('the fixture approver file is not valid');
  }
  return approverFixture(document.approvers.map((entry) => ({
    record: entry.record,
    privateKey: crypto.createPrivateKey(entry.private_key_pem),
  })));
}

// For experiments against the AWS node: the approvers deploy.sh pinned there.
// The node pins either the saved fixture set (the default) or, when deployed
// with EC528_NODE_APPROVERS=people, the people in config/approvers/.  A
// controller using the other set is refused by the node, by design.
export function awsFixtureApproversPath(repositoryRoot, environment = process.env) {
  return path.resolve(environment.KEYLIME_FIXTURE_APPROVERS_FILE
    || path.join(repositoryRoot, 'build', 'aws-keylime', 'fixture-approvers.json'));
}

export async function awsFixtureApprovers(repositoryRoot, environment = process.env) {
  return loadApproverFixture(awsFixtureApproversPath(repositoryRoot, environment));
}
