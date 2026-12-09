// The node's own check of the approvers' signatures.
//
// A permit proves that the controller decided to launch.  It does not prove
// that two people approved: a controller that is compromised, or simply wrong,
// could sign a permit for anything.  So the node also receives the EMILIA
// receipt and checks it against approver keys pinned on the node itself:
//
//   - at least `required` signoffs from different approvers on the pinned
//     roster, each a valid WebAuthn-format P-256 signature over the receipt's
//     claim (the same library check the controller's gate runs);
//   - the claim approves exactly the action the node was asked to run;
//   - the receipt is the one the permit names.
//
// What it does not check: the receipt issuer's signature and the receipt's age.
// The issuer is the controller itself, so its signature adds nothing here, and
// the approvers sign no timestamp, so the node cannot date an approval on its
// own.  An approved action can still run only once: the action carries an
// occurrence_id the approvers signed, and the launch ledger refuses a second
// launch of the same occurrence.
import crypto from 'node:crypto';

import { approvalActionHash, evaluateReceiptAssurance } from '@emilia-protocol/require-receipt';

import { validateRoster } from './approver_roster.mjs';
import { canonicalPolicyJson } from './policy_digest.mjs';
import { SECURITY_PARAMETERS } from '../security_parameters.mjs';

export const NODE_APPROVERS_SCHEMA = 'ec528.node-approvers.v1';
const RECEIPT_VERSION = 'EP-RECEIPT-v1';
const OUTCOME = 'allow_with_signoff';
const DIGEST_PATTERN = /^sha256:[a-f0-9]{64}$/;
const MAXIMUM_RECEIPT_BYTES = 64 * 1024;
const MAXIMUM_TEXT_LENGTH = 256;

// A refusal the operator can act on.  `reason` is a fixed code, safe to log.
export class ApprovalRefused extends Error {
  constructor(reason) {
    super(`approval refused: ${reason}`);
    this.name = 'ApprovalRefused';
    this.reason = reason;
  }
}

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function boundedText(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= MAXIMUM_TEXT_LENGTH;
}

function sha256Digest(text) {
  return `sha256:${crypto.createHash('sha256').update(text, 'utf8').digest('hex')}`;
}

// The file the node pins (KEYLIME_APPROVERS_FILE):
//   { schema, rp_id, allowed_origins: [...], required, approvers: [approver records] }
export function validateNodeApproverPolicy(document) {
  const fields = ['schema', 'rp_id', 'allowed_origins', 'required', 'approvers'];
  if (!isPlainObject(document) || Object.keys(document).sort().join() !== [...fields].sort().join()) {
    throw new TypeError('node approver policy has missing or unknown fields');
  }
  if (document.schema !== NODE_APPROVERS_SCHEMA) throw new TypeError('node approver policy schema is invalid');
  if (!boundedText(document.rp_id)) throw new TypeError('node approver policy rp_id is invalid');
  if (!Array.isArray(document.allowed_origins) || document.allowed_origins.length === 0
      || document.allowed_origins.length > 8 || !document.allowed_origins.every(boundedText)) {
    throw new TypeError('node approver policy allowed_origins is invalid');
  }
  const approvers = validateRoster(document.approvers);
  // Two is the floor: a policy that one person can satisfy is refused at startup.
  if (!Number.isSafeInteger(document.required) || document.required < 2
      || document.required > approvers.length) {
    throw new TypeError('node approver policy needs at least 2 required approvals, and no more than the roster');
  }
  return Object.freeze({
    schema: NODE_APPROVERS_SCHEMA,
    rp_id: document.rp_id,
    allowed_origins: Object.freeze([...document.allowed_origins]),
    required: document.required,
    approvers,
  });
}

export function createApprovalVerifier({ policy } = {}) {
  const pinned = validateNodeApproverPolicy(policy);
  const approverKeys = Object.fromEntries(pinned.approvers.map((record) => [
    record.key_id,
    { public_key: record.public_key, key_class: 'A', approver_id: record.approver_id },
  ]));
  const quorumPolicy = {
    mode: 'threshold',
    required: pinned.required,
    distinct_humans: true,
    window_sec: SECURITY_PARAMETERS.approval_window_sec,
    approvers: pinned.approvers.map((record) => ({ role: record.role, approver: record.approver_id })),
  };
  const assuranceOptions = Object.freeze({
    approverKeys,
    rpId: pinned.rp_id,
    allowedOrigins: [...pinned.allowed_origins],
    quorumPolicy,
  });

  return Object.freeze({
    required: pinned.required,
    // receipt: the EMILIA receipt the controller forwarded.  action: the exact
    // action the node is about to run, including action_type.  receiptSha256:
    // from the already-verified permit.
    verify(receipt, { action, receiptSha256 }) {
      if (receipt === undefined || receipt === null) throw new ApprovalRefused('approval_missing');
      if (!isPlainObject(receipt) || !DIGEST_PATTERN.test(receiptSha256 ?? '')) {
        throw new ApprovalRefused('approval_malformed');
      }
      let size;
      try {
        size = Buffer.byteLength(JSON.stringify(receipt), 'utf8');
      } catch {
        throw new ApprovalRefused('approval_malformed');
      }
      const payload = receipt.payload;
      const claim = payload?.claim;
      if (size > MAXIMUM_RECEIPT_BYTES || receipt['@version'] !== RECEIPT_VERSION
          || !isPlainObject(payload) || !isPlainObject(claim) || !boundedText(payload.receipt_id)) {
        throw new ApprovalRefused('approval_malformed');
      }
      // The receipt must be the one the controller's permit was issued for.
      if (sha256Digest(payload.receipt_id) !== receiptSha256) {
        throw new ApprovalRefused('approval_not_for_this_permit');
      }
      // Compared three ways: what the approvers saw, the hash they signed, and
      // what the node was asked to run.  Canonical JSON equality as well, so a
      // hash function that ignored a field could not hide a change.
      let sameAction;
      try {
        const observedHash = approvalActionHash(action);
        sameAction = claim.action_type === action?.action_type
          && claim.action_hash === observedHash
          && approvalActionHash(claim.canonical_action) === observedHash
          && canonicalPolicyJson(claim.canonical_action) === canonicalPolicyJson(action);
      } catch {
        sameAction = false;
      }
      if (!sameAction) throw new ApprovalRefused('approval_for_different_action');
      if (claim.outcome !== OUTCOME) throw new ApprovalRefused('approval_outcome_invalid');
      let assurance;
      try {
        assurance = evaluateReceiptAssurance(receipt, 'quorum', assuranceOptions);
      } catch {
        throw new ApprovalRefused('approval_malformed');
      }
      if (assurance?.ok !== true || assurance.have !== 'quorum'
          || !Array.isArray(assurance.approvers) || assurance.approvers.length < pinned.required) {
        throw new ApprovalRefused('approval_quorum_not_met');
      }
      return Object.freeze({
        receipt_id: payload.receipt_id,
        approvers: Object.freeze([...assurance.approvers].sort()),
      });
    },
  });
}
