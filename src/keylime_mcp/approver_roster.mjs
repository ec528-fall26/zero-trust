// Approver records: who may approve, with the public half of their key.
//
// Shared by the controller (config/approvers/) and the node (its pinned
// approver policy), so both sides read a roster the same way.  Pure: no I/O.
import crypto from 'node:crypto';

export const APPROVER_RECORD_SCHEMA = 'ec528.approver.v1';

const APPROVER_ID = /^ep:approver:[a-z0-9][a-z0-9-]{0,62}$/;
const KEY_ID = /^[a-z0-9][a-z0-9-]{0,62}$/;

function sha256Hex(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

export function publicKeyFromRecord(publicKey) {
  const key = crypto.createPublicKey({
    key: Buffer.from(publicKey, 'base64url'),
    format: 'der',
    type: 'spki',
  });
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
    throw new TypeError('approver keys must be P-256');
  }
  return key;
}

export function publicKeyFingerprint(publicKey) {
  return `sha256:${sha256Hex(publicKeyFromRecord(publicKey).export({ type: 'spki', format: 'der' }))}`;
}

export function validateApproverRecord(record) {
  const allowed = ['schema', 'role', 'name', 'approver_id', 'key_id', 'public_key'];
  if (record === null || typeof record !== 'object' || Array.isArray(record)
      || Object.keys(record).some((field) => !allowed.includes(field))) {
    throw new TypeError('approver record has unknown fields');
  }
  if (record.schema !== APPROVER_RECORD_SCHEMA) throw new TypeError('approver record schema is invalid');
  if (typeof record.role !== 'string' || !KEY_ID.test(record.role)) {
    throw new TypeError('approver role is invalid');
  }
  if (typeof record.name !== 'string' || record.name.length < 1 || record.name.length > 80) {
    throw new TypeError('approver name is invalid');
  }
  if (typeof record.approver_id !== 'string' || !APPROVER_ID.test(record.approver_id)) {
    throw new TypeError('approver_id is invalid');
  }
  if (typeof record.key_id !== 'string' || !KEY_ID.test(record.key_id)) {
    throw new TypeError('approver key_id is invalid');
  }
  publicKeyFromRecord(record.public_key);
  return Object.freeze({ ...record });
}

// A roster is the pinned list of humans who may approve.  Every approver must
// be a different person with a different key; a shared key would let one
// person satisfy a two-person rule.
export function validateRoster(records, { minimum = 3 } = {}) {
  if (!Array.isArray(records)) throw new TypeError('an approver roster must be a list');
  const roster = records.map(validateApproverRecord);
  if (roster.length < minimum) {
    throw new TypeError(`an approver roster needs at least ${minimum} people`);
  }
  for (const field of ['role', 'approver_id', 'key_id']) {
    if (new Set(roster.map((entry) => entry[field])).size !== roster.length) {
      throw new TypeError(`approver ${field} values must be distinct`);
    }
  }
  if (new Set(roster.map((entry) => publicKeyFingerprint(entry.public_key))).size !== roster.length) {
    throw new TypeError('each approver must have a distinct key');
  }
  return Object.freeze(roster);
}
