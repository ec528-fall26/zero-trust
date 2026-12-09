#!/usr/bin/env node
// Approver console: each approver runs this on their own machine.
//
//   node tools/approver-console.mjs --mailbox s3://<bucket> [--profile ec528-approver]
//       Opens the console in your browser.  It shows approval requests from the
//       mailbox, explains each in plain language, and signs your approval or
//       denial with your key in ~/.ec528-approver after you confirm.  The
//       mailbox, profile and region are remembered in console.json, so later
//       runs need no options.
//   node tools/approver-console.mjs clear-history
//       Deletes the console's history of past requests on this machine.
//
// Other options: --region <aws region> (default us-east-2), --dir <key dir>,
// --port <n> (default: any free port), --approved settings.json (adds the
// field-by-field comparison from tools/approval_diff.mjs), --roster <dir>
// (default config/approvers, to verify the other approvers' answers),
// --no-open (print the address instead of opening a browser).
//
// The page is served only on 127.0.0.1, and only to a browser holding the
// one-time token in the address this prints.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import { createServer } from 'node:http';
import { readFile, rm, writeFile, mkdir } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { openMailbox } from '../src/controller/approval_mailbox.mjs';
import { loadRoster, validateApproverRecord } from '../src/controller/approver_signoff.mjs';
import { ConsoleRefusal, createApproverConsole } from '../src/approver/approver_console.mjs';

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pageDirectory = path.join(repositoryRoot, 'public', 'approver-console');
const KEY_FILE = 'approver-key.pem';
const RECORD_FILE = 'approver.json';
const CONFIG_FILE = 'console.json';
const MAX_BODY_BYTES = 4096;
const POLL_MILLISECONDS = 5_000;

const PAGES = Object.freeze({
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/console.js': ['console.js', 'text/javascript; charset=utf-8'],
  '/console.css': ['console.css', 'text/css; charset=utf-8'],
});

function option(args, name, fallback = null) {
  const index = args.indexOf(name);
  return index >= 0 && index + 1 < args.length ? args[index + 1] : fallback;
}

async function readJsonFile(file) {
  try {
    return JSON.parse(await readFile(file, 'utf8'));
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

function sendJson(response, status, body) {
  const encoded = Buffer.from(JSON.stringify(body), 'utf8');
  response.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': encoded.length,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  response.end(encoded);
}

async function requestJson(request) {
  const chunks = [];
  let length = 0;
  for await (const chunk of request) {
    length += chunk.length;
    if (length > MAX_BODY_BYTES) throw new Error('request body too large');
    chunks.push(chunk);
  }
  return chunks.length === 0 ? {} : JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

function tokenMatches(header, token) {
  if (typeof header !== 'string') return false;
  const a = crypto.createHash('sha256').update(header).digest();
  const b = crypto.createHash('sha256').update(token).digest();
  return crypto.timingSafeEqual(a, b);
}

// The HTTP side.  Exported for tests.
export async function startConsoleServer({ approverConsole, port = 0, token = crypto.randomBytes(24).toString('base64url') }) {
  const pages = Object.fromEntries(await Promise.all(Object.entries(PAGES).map(async ([route, [file, type]]) => (
    [route, { body: await readFile(path.join(pageDirectory, file)), type }]
  ))));
  let actualPort = port;
  const allowedHosts = () => new Set([`127.0.0.1:${actualPort}`, `localhost:${actualPort}`]);

  const server = createServer(async (request, response) => {
    try {
      // A page on another site cannot reach this server under its own name
      // (DNS rebinding), and every API call needs the token.
      if (!allowedHosts().has(request.headers.host)) {
        sendJson(response, 421, { error: 'wrong_host' });
        return;
      }
      const url = new URL(request.url, `http://${request.headers.host}`);
      if (request.method === 'GET' && pages[url.pathname]) {
        const page = pages[url.pathname];
        response.writeHead(200, {
          'Content-Type': page.type,
          'Content-Length': page.body.length,
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'no-referrer',
          'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        });
        response.end(page.body);
        return;
      }
      if (!url.pathname.startsWith('/api/')) {
        sendJson(response, 404, { error: 'not_found' });
        return;
      }
      if (!tokenMatches(request.headers['x-console-token'], token)) {
        sendJson(response, 401, { error: 'token_required' });
        return;
      }
      if (request.method === 'GET' && url.pathname === '/api/state') {
        sendJson(response, 200, await approverConsole.state());
        return;
      }
      if (request.method !== 'POST') {
        sendJson(response, 405, { error: 'method_not_allowed' });
        return;
      }
      const origin = request.headers.origin;
      if (origin !== undefined && ![...allowedHosts()].some((host) => origin === `http://${host}`)) {
        sendJson(response, 403, { error: 'cross_origin_refused' });
        return;
      }
      if (!String(request.headers['content-type'] || '').startsWith('application/json')) {
        sendJson(response, 415, { error: 'application_json_required' });
        return;
      }
      const body = await requestJson(request);
      if (url.pathname === '/api/refresh') {
        await approverConsole.poll();
        sendJson(response, 200, await approverConsole.state());
        return;
      }
      if (url.pathname === '/api/decide') {
        const outcome = await approverConsole.decide(body.receipt_id, body.decision, { confirmed: body.confirmed });
        sendJson(response, 200, { outcome, state: await approverConsole.state() });
        return;
      }
      if (url.pathname === '/api/clear-history') {
        if (body.confirmed !== true) throw new ConsoleRefusal('not_confirmed', 'confirm clearing the history first');
        const outcome = await approverConsole.clearHistory();
        sendJson(response, 200, { outcome, state: await approverConsole.state() });
        return;
      }
      sendJson(response, 404, { error: 'not_found' });
    } catch (error) {
      if (error instanceof ConsoleRefusal) {
        sendJson(response, 409, { error: error.code, message: error.message });
        return;
      }
      sendJson(response, 500, { error: 'console_error', message: error.message });
    }
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });
  actualPort = server.address().port;
  return {
    port: actualPort,
    token,
    url: `http://127.0.0.1:${actualPort}/#token=${token}`,
    close: () => new Promise((resolve) => { server.close(() => resolve()); }),
  };
}

function openBrowser(url) {
  const [command, args] = process.platform === 'win32'
    ? ['cmd', ['/c', 'start', '""', url.replace(/&/g, '^&')]]
    : [process.platform === 'darwin' ? 'open' : 'xdg-open', [url]];
  try {
    spawn(command, args, { stdio: 'ignore', detached: true, windowsVerbatimArguments: process.platform === 'win32' }).unref();
    return true;
  } catch {
    return false;
  }
}

async function clearHistoryCommand(args, directory) {
  const historyDirectory = path.join(directory, 'history');
  await rm(historyDirectory, { recursive: true, force: true });
  process.stdout.write(`Cleared ${historyDirectory}\n`);
  if (args.includes('--all')) {
    await rm(path.join(directory, 'inbox'), { recursive: true, force: true });
    process.stdout.write(`Cleared ${path.join(directory, 'inbox')}\n`);
  }
}

async function main() {
  const args = process.argv.slice(2);
  const directory = path.resolve(option(args, '--dir', path.join(os.homedir(), '.ec528-approver')));
  if (args[0] === 'clear-history') {
    await clearHistoryCommand(args, directory);
    return;
  }

  const saved = (await readJsonFile(path.join(directory, CONFIG_FILE))) || {};
  const settings = {
    mailbox: option(args, '--mailbox', saved.mailbox || null),
    profile: option(args, '--profile', saved.profile || null),
    region: option(args, '--region', saved.region || 'us-east-2'),
  };
  if (!settings.mailbox) {
    throw new Error('give the approval mailbox once: --mailbox s3://<bucket> (or a folder)');
  }
  const record = validateApproverRecord(JSON.parse(await readFile(path.join(directory, RECORD_FILE), 'utf8')));
  const privateKey = crypto.createPrivateKey(await readFile(path.join(directory, KEY_FILE), 'utf8'));
  const rosterDirectory = path.resolve(option(args, '--roster', path.join(repositoryRoot, 'config', 'approvers')));
  let roster = null;
  try {
    roster = await loadRoster(rosterDirectory);
  } catch (error) {
    process.stderr.write(`Note: could not load the roster from ${rosterDirectory} (${error.message}); other approvers' answers will not be shown.\n`);
  }
  if (roster && !roster.some((entry) => entry.key_id === record.key_id)) {
    process.stderr.write(`Warning: your key ${record.key_id} is not in ${rosterDirectory}; the controller will refuse your signoffs.\n`);
  }
  const approvedFile = option(args, '--approved');
  const approvedSettings = approvedFile ? JSON.parse(await readFile(approvedFile, 'utf8')) : null;

  const mailbox = await openMailbox(settings.mailbox, {
    profile: settings.profile || undefined,
    region: settings.region || undefined,
  });
  const approverConsole = createApproverConsole({
    mailbox, record, privateKey, directory, roster, approvedSettings,
  });
  await approverConsole.poll();
  const first = await approverConsole.state();
  if (first.poll_error) {
    process.stderr.write(`Could not read the mailbox ${mailbox.describe()}: ${first.poll_error}\n`
      + (settings.mailbox.startsWith('s3://')
        ? `Check the AWS profile${settings.profile ? ` "${settings.profile}"` : ''} (aws sts get-caller-identity${settings.profile ? ` --profile ${settings.profile}` : ''}).\n`
        : ''));
  }
  await mkdir(directory, { recursive: true, mode: 0o700 });
  await writeFile(path.join(directory, CONFIG_FILE), `${JSON.stringify(settings, null, 2)}\n`, { mode: 0o600 });

  const server = await startConsoleServer({
    approverConsole,
    port: Number(option(args, '--port', '0')),
  });
  const timer = setInterval(() => { approverConsole.poll(); }, POLL_MILLISECONDS);
  const stop = async () => {
    clearInterval(timer);
    await server.close();
    process.exit(0);
  };
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);

  process.stdout.write([
    `Approver console for ${record.name} (${record.role})`,
    `Mailbox: ${mailbox.describe()}`,
    `Open:    ${server.url}`,
    'Keep this window open while you approve; press Ctrl+C to stop.',
    '',
  ].join('\n'));
  if (!args.includes('--no-open') && !openBrowser(server.url)) {
    process.stdout.write('Could not open a browser; open the address above yourself.\n');
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    process.stderr.write(`approver-console: ${error.message}\n`);
    process.exitCode = 1;
  });
}
