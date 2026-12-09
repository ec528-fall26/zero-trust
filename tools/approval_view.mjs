// The text an approver sees for an approval request.  tools/approver.mjs shows
// it to people, and the AI-approver experiment shows the same text to the
// model, so both judge exactly the same information.
export function describeReview(review) {
  const action = review.action;
  const lines = [
    `Receipt id:     ${review.receipt_id}`,
    `Expires:        ${review.expires_at}`,
    `Action type:    ${action.action_type}`,
    `Operation:      ${action.operation}`,
    `Target node:    ${action.target}`,
    `Artifact:       ${action.artifact_sha256}`,
    `Input:          ${action.input_sha256}`,
    `Policy version: ${action.policy_version}`,
    `Occurrence:     ${action.occurrence_id}`,
    `Quorum:         ${review.threshold} of ${review.eligible.join(', ')}`,
    `Action hash:    ${review.action_hash}`,
  ];
  return `${lines.join('\n')}\n`;
}
