#!/usr/bin/env node
// Approver tool: each person runs this on their own machine.
// For everyday approvals use the approver console (tools/approver-console.mjs),
// which reads requests from the approval mailbox and sends answers back.  This
// command-line tool stays as a fallback and for enrolling a key.
//
//   node tools/approver.mjs keygen --role security --name "Kim Wong"
//       Creates a P-256 key in ~/.ec528-approver (private key never leaves it)
//       and writes the public record to add to config/approvers/.
//   node tools/approver.mjs review request.json
//       Shows exactly what would be approved, after recomputing its hashes.
//   node tools/approver.mjs sign request.json [--out signoff.json] [--yes]
//       Signs the request after you confirm the action hash.
//   Add --approved settings.json to review or sign to also see a field-by-field
//   comparison with the team's approved settings (tools/approval_diff.mjs).
//   The comparison only informs you; it never signs or approves anything.
import crypto from 'node:crypto';
import { chmod, mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createInterface } from 'node:readline/promises';

import {
  APPROVER_RECORD_SCHEMA,
  createSignoff,
  publicKeyFingerprint,
  reviewApprovalRequest,
  validateApproverRecord,
} from '../src/controller/approver_signoff.mjs';
import { MAILBOX_REQUEST_SCHEMA } from '../src/controller/approval_mailbox.mjs';
import { compareToApproved, describeComparison } from './approval_diff.mjs';
import { describeReview as describe } from './approval_view.mjs';

const KEY_FILE = 'approver-key.pem';
const RECORD_FILE = 'approver.json';

function option(args, name, fallback = null) {
  const index = args.indexOf(name);
  return index >= 0 && index + 1 < args.length ? args[index + 1] : fallback;
}

function keyDirectory(args) {
  return path.resolve(option(args, '--dir', path.join(os.homedir(), '.ec528-approver')));
}

async function keygen(args) {
  const role = option(args, '--role');
  const name = option(args, '--name');
  if (!role || !name) throw new Error('usage: keygen --role <role> --name "<your name>" [--dir <dir>]');
  const directory = keyDirectory(args);
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const keyPath = path.join(directory, KEY_FILE);
  try {
    await stat(keyPath);
    throw new Error(`${keyPath} already exists; refusing to replace an enrolled key`);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  await writeFile(keyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600, flag: 'wx' });
  const publicKeyText = publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
  const record = validateApproverRecord({
    schema: APPROVER_RECORD_SCHEMA,
    role,
    name,
    approver_id: `ep:approver:${role}`,
    key_id: `${role}-${publicKeyFingerprint(publicKeyText).slice('sha256:'.length, 'sha256:'.length + 8)}`,
    public_key: publicKeyText,
  });
  const recordText = `${JSON.stringify(record, null, 2)}\n`;
  await writeFile(path.join(directory, RECORD_FILE), recordText, { mode: 0o644 });
  process.stdout.write(recordText);
  process.stderr.write(
    `\nPrivate key: ${keyPath} (mode 0600). Never share or commit it.\n`
    + `Public record: ${path.join(directory, RECORD_FILE)}\n`
    + `Enroll by committing that public record as config/approvers/${role}.json.\n`,
  );
}

async function readRequest(file) {
  if (!file) throw new Error('give the approval request file');
  const document = JSON.parse(await readFile(file, 'utf8'));
  // A file copied out of the approval mailbox wraps the request.
  return document?.schema === MAILBOX_REQUEST_SCHEMA ? document.request : document;
}

async function helperText(args, review) {
  const file = option(args, '--approved');
  if (!file) return '';
  const approved = JSON.parse(await readFile(file, 'utf8'));
  return `\n${describeComparison(compareToApproved(review.action, approved))}`;
}

async function reviewCommand(args) {
  const review = reviewApprovalRequest(await readRequest(args[0]));
  process.stdout.write(describe(review) + await helperText(args, review));
}

async function sign(args) {
  const request = await readRequest(args[0]);
  const review = reviewApprovalRequest(request);
  const directory = keyDirectory(args);
  const record = validateApproverRecord(JSON.parse(await readFile(path.join(directory, RECORD_FILE), 'utf8')));
  if (!review.eligible.includes(record.approver_id)) {
    throw new Error(`${record.approver_id} is not an eligible approver for this request`);
  }
  if (review.expires_at && Date.parse(review.expires_at) <= Date.now()) {
    throw new Error('this approval request has expired');
  }
  process.stdout.write(
    `You are approving as ${record.name} (${record.approver_id}).\n\n${describe(review)}${await helperText(args, review)}\n`,
  );
  if (!args.includes('--yes')) {
    const prompt = createInterface({ input: process.stdin, output: process.stdout });
    const typed = (await prompt.question('To approve, type the first 8 hex characters of the action hash: ')).trim();
    prompt.close();
    if (typed !== review.action_hash.replace(/^sha256:/, '').slice(0, 8)) {
      throw new Error('not approved: the characters did not match');
    }
  }
  const privateKey = crypto.createPrivateKey(await readFile(path.join(directory, KEY_FILE), 'utf8'));
  const signoff = createSignoff(request, { privateKey, keyId: record.key_id });
  const output = path.resolve(option(args, '--out', `signoff-${record.role}.json`));
  await writeFile(output, `${JSON.stringify(signoff, null, 2)}\n`, { mode: 0o644 });
  await chmod(output, 0o644);
  process.stdout.write(`\nSigned. Send ${output} back to the operator.\n`);
}

async function main() {
  const [command, ...args] = process.argv.slice(2);
  const commands = { keygen, review: reviewCommand, sign };
  if (!commands[command]) {
    throw new Error('usage: approver.mjs keygen|review|sign ... (see the header of this file)');
  }
  await commands[command](args);
}

main().catch((error) => {
  process.stderr.write(`approver: ${error.message}\n`);
  process.exitCode = 1;
});
