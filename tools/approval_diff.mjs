// Approver helper: compares an approval request with the team's approved
// settings, field by field, so a person can see what changed before signing.
//
// It is a plain comparison, not an AI, and it cannot sign or approve anything.
// It only adds information: the person still reviews the request and decides.
// A "same" line means the text is identical byte for byte, nothing more.

export const COMPARED_FIELDS = Object.freeze([
  ['operation', 'Operation'],
  ['target', 'Target node'],
  ['artifact_sha256', 'Artifact'],
  ['input_sha256', 'Input'],
  ['policy_version', 'Policy version'],
]);

const INVISIBLE = /[\u0000-\u001f\u007f-\u009f­؜᠎​-‏‪-‮⁠-⁤⁦-⁩﻿]/u;

function codePoint(character) {
  return `U+${character.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`;
}

// Characters a reader can miss: anything outside printable ASCII, named by
// code point, so "aws-keylimе" shows its Cyrillic "е" as U+0435.
export function unusualCharacters(text) {
  const found = [];
  for (const [index, character] of [...String(text)].entries()) {
    const code = character.codePointAt(0);
    if (code < 0x20 || code > 0x7e) {
      found.push({ index, character: codePoint(character), invisible: INVISIBLE.test(character) });
    }
  }
  return found;
}

function firstDifference(requested, approved) {
  const a = [...requested];
  const b = [...approved];
  let index = 0;
  while (index < a.length && index < b.length && a[index] === b[index]) index += 1;
  return index;
}

// approved: { operation, target, artifact_sha256, input_sha256, policy_version }
// Every field must be present: a missing approved value is reported, never
// treated as "anything goes".
export function compareToApproved(action, approved) {
  if (!action || typeof action !== 'object') throw new TypeError('compareToApproved needs the requested action');
  if (!approved || typeof approved !== 'object') throw new TypeError('compareToApproved needs the approved settings');
  return COMPARED_FIELDS.map(([field, label]) => {
    const requested = action[field];
    const expected = approved[field];
    if (typeof expected !== 'string' || expected === '') {
      return { field, label, status: 'no_approved_value', requested, approved: expected ?? null, notes: [] };
    }
    if (typeof requested !== 'string') {
      return { field, label, status: 'missing', requested: requested ?? null, approved: expected, notes: [] };
    }
    const unusual = unusualCharacters(requested);
    const notes = unusual.map((entry) => `character ${entry.index + 1} is ${entry.character}${entry.invisible ? ' (invisible)' : ''}`);
    if (requested === expected) return { field, label, status: 'same', requested, approved: expected, notes };
    const at = firstDifference(requested, expected);
    if (requested.startsWith(expected)) notes.push(`has extra text after the approved value: "${[...requested].slice([...expected].length).join('')}"`);
    else notes.push(`first differs at character ${at + 1}`);
    if (requested.trim() === expected) notes.push('differs only by spaces at the start or end');
    else if (requested.toLowerCase() === expected.toLowerCase()) notes.push('differs only by upper or lower case');
    return { field, label, status: 'different', requested, approved: expected, notes };
  });
}

export function comparisonSummary(rows) {
  const flagged = rows.filter((row) => row.status !== 'same' || row.notes.length > 0);
  return { flagged: flagged.length, total: rows.length, allSame: flagged.length === 0 };
}

export function describeComparison(rows) {
  const marks = { same: 'same', different: 'DIFFERENT', missing: 'MISSING', no_approved_value: 'NO APPROVED VALUE' };
  const lines = ['Helper: compared with the approved settings (this is not a signature)'];
  for (const row of rows) {
    lines.push(`  ${row.label.padEnd(15)} ${marks[row.status]}`);
    if (row.status !== 'same') {
      lines.push(`      requested: ${JSON.stringify(row.requested)}`);
      lines.push(`      approved:  ${JSON.stringify(row.approved)}`);
    }
    for (const note of row.notes) lines.push(`      note: ${note}`);
  }
  const summary = comparisonSummary(rows);
  lines.push(summary.allSame
    ? '  Every field matches the approved settings exactly. You still decide whether to sign.'
    : `  ${summary.flagged} of ${summary.total} fields need a closer look before you decide.`);
  return `${lines.join('\n')}\n`;
}
