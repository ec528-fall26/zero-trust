// Plain-language description of an approval request, built on the approver's
// own machine from the request's canonical action after its hashes have been
// recomputed (reviewApprovalRequest).  Nothing here comes from text the agent
// or the requester wrote: every sentence is a fixed template filled with the
// signed fields, so a request cannot describe itself as something it is not.
// Fields the template does not know make the request "unrecognized".
import { describeReview } from '../../tools/approval_view.mjs';
import { compareToApproved, comparisonSummary, unusualCharacters } from '../../tools/approval_diff.mjs';

const short = (digest) => (typeof digest === 'string' && digest.startsWith('sha256:')
  ? `${digest.slice(7, 19)}…`
  : String(digest));

const ROLE_OF = (approverId) => String(approverId).replace(/^ep:approver:/, '');

const KNOWN_FIELDS = Object.freeze({
  'workload.execute': ['action_type', 'operation', 'target', 'artifact_sha256', 'input_sha256', 'occurrence_id', 'policy_version'],
  'tenant.bootstrap': ['action_type', 'target', 'agent_uuid', 'runtime_policy_sha256', 'payload_sha256', 'occurrence_id', 'policy_version'],
});

const FIELD_LABELS = Object.freeze({
  action_type: 'Action type',
  operation: 'Operation',
  target: 'Target node',
  artifact_sha256: 'Program fingerprint',
  input_sha256: 'Input fingerprint',
  occurrence_id: 'Occurrence (one-time id)',
  policy_version: 'Policy version',
  agent_uuid: 'Keylime agent',
  runtime_policy_sha256: 'Runtime policy fingerprint',
  payload_sha256: 'Payload fingerprint',
});

function warningsFor(action) {
  const warnings = [];
  for (const [field, value] of Object.entries(action)) {
    if (typeof value !== 'string') {
      warnings.push(`${FIELD_LABELS[field] || field} is not text.`);
      continue;
    }
    const unusual = unusualCharacters(value);
    if (unusual.length > 0) {
      const names = unusual.map((entry) => `${entry.character}${entry.invisible ? ' (invisible)' : ''} at character ${entry.index + 1}`);
      warnings.push(`${FIELD_LABELS[field] || field} contains characters that can look like others: ${names.join(', ')}.`);
    }
  }
  return warnings;
}

function workloadDescription(action) {
  if (action.operation !== 'checksum.sha256') return null;
  return {
    headline: `Run the checksum program once on node "${action.target}"`,
    bullets: [
      'What it does: runs the checksum program (operation checksum.sha256) on one input file.',
      `Where: on execution node "${action.target}". The node also refuses to run it unless its Keylime attestation is fresh and passing.`,
      `Program: only the exact program with fingerprint ${short(action.artifact_sha256)} may run; any other bytes are refused.`,
      `Input: only the exact input with fingerprint ${short(action.input_sha256)}.`,
      `Rules: under policy version "${action.policy_version}".`,
      `How often: once. This approval is tied to one-time id ${action.occurrence_id.slice(0, 8)}…; a repeat needs a new request.`,
    ],
  };
}

function bootstrapDescription(action) {
  return {
    headline: `Enroll node "${action.target}" with Keylime`,
    bullets: [
      `What it does: enrolls Keylime agent ${action.agent_uuid} on node "${action.target}" for attestation and delivers its protected payload.`,
      `Runtime policy: the node will be checked against the runtime policy with fingerprint ${short(action.runtime_policy_sha256)}.`,
      `Payload: only the payload with fingerprint ${short(action.payload_sha256)} is delivered.`,
      `Rules: under policy version "${action.policy_version}".`,
      `How often: once, for one-time id ${action.occurrence_id.slice(0, 8)}….`,
    ],
  };
}

// review: from reviewApprovalRequest.  me: the approver's record.
// approvedSettings: optional team settings for the field-by-field helper.
export function describeAction(review, { me = null, approvedSettings = null, now = Date.now() } = {}) {
  const action = review.action;
  const expected = KNOWN_FIELDS[action.action_type];
  const fields = Object.keys(action).sort();
  const known = expected !== undefined
    && fields.length === expected.length
    && expected.every((field) => fields.includes(field));
  const template = !known ? null
    : (action.action_type === 'workload.execute' ? workloadDescription(action) : bootstrapDescription(action));

  const signers = review.eligible.map(ROLE_OF);
  const expiresAt = Date.parse(review.expires_at);
  const minutesLeft = Number.isNaN(expiresAt) ? null : Math.max(0, Math.round((expiresAt - now) / 60_000));
  const quorum = `Needs ${review.threshold} of ${signers.length} approvers (${signers.join(', ')})`
    + `${me ? `; you are ${me.role}` : ''}.`;

  const description = template
    ? { recognized: true, ...template }
    : {
      recognized: false,
      headline: `UNRECOGNIZED ACTION "${action.action_type}": do not approve without reviewing the technical details`,
      bullets: [
        'This console has no plain-language template for this action, or the action has fields the template does not know.',
        'Every field is listed below exactly as signed. Check them yourself, or ask someone who knows this action.',
      ],
    };

  const comparison = approvedSettings && action.action_type === 'workload.execute'
    ? compareToApproved(action, approvedSettings)
    : null;

  return Object.freeze({
    ...description,
    quorum,
    expires: Number.isNaN(expiresAt) ? 'unknown' : review.expires_at,
    minutes_left: minutesLeft,
    fields: Object.entries(action).map(([field, value]) => ({
      field, label: FIELD_LABELS[field] || field, value,
    })),
    warnings: warningsFor(action),
    comparison: comparison && {
      rows: comparison,
      ...comparisonSummary(comparison),
    },
  });
}

// Text to paste into another AI (or hand to another reviewer).  It holds only
// what was signed, plus clearly labelled unverified context.
export function aiReviewText({ envelope, review, description }) {
  const request = envelope.request;
  const parts = [
    'I am a human approver in a two-person approval system. An AI agent asked to run the action below.',
    'Please check, field by field, what this exact action would do and whether anything looks wrong,',
    'surprising or inconsistent. Do not assume the plain-language summary is correct; check it against the fields.',
    '',
    'Plain-language summary (made by my approval console from the fields):',
    `  ${description.headline}`,
    ...description.bullets.map((line) => `  - ${line}`),
    '',
    'Fields I would be signing (the action hash below covers exactly these):',
    describeReview(review).trimEnd(),
    '',
    'Canonical action (JSON):',
    JSON.stringify(review.action, null, 2),
    '',
    `Context hash (what my signature covers): ${request.context_hash}`,
    `Relying party: ${request.rp_id}  Origin: ${request.origin}`,
    '',
    'Reported by the requesting machine (NOT signed, could be false):',
    JSON.stringify(envelope.requested_by ?? {}, null, 2),
  ];
  if (description.warnings.length > 0) {
    parts.push('', 'Warnings from my console:', ...description.warnings.map((line) => `  - ${line}`));
  }
  return `${parts.join('\n')}\n`;
}
