import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import crypto from 'node:crypto';

import { createDemoController } from './demo_controller.mjs';
import { startDemoNode } from './demo_node.mjs';
import { loadRoster } from '../controller/approver_signoff.mjs';
import { summarizeResults } from './recorded_results.mjs';
import { createKeylimeMcpHandler } from '../controller/keylime_mcp_client.mjs';
import { permitSignerFromEnvironment } from '../controller/permit_signer.mjs';

const MAX_BODY_BYTES = 4096;
// A signoff file from tools/approver.mjs is about 1.5 KB; allow headroom.
const MAX_SIGNOFF_BYTES = 16 * 1024;
// Recorded Jaeger exports the page may show. Fixed names only: no path from
// the request ever reaches the filesystem.
const RECORDED_TRACES = Object.freeze({
  'end-to-end': 'otel-demo2-end-to-end.trace.json',
  'ima-tamper': 'otel-ima-tamper.trace.json',
});
// Fixed list of static pages, never a path from a request.
const STATIC_PAGES = Object.freeze({
  // Kim's Demo 3 replay page (built by make demo3-replay from results/).
  '/replay': {
    file: ['docs', 'demo3-replay.html'],
    missing: 'replay_page_missing',
    csp: "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'",
  },
  // The 3D project explainer. It loads three.js and GSAP from public CDNs at
  // pinned versions, so it needs an internet connection.
  '/explainer': {
    file: ['docs', 'explainer.html'],
    missing: 'explainer_page_missing',
    csp: "default-src 'none'; script-src 'unsafe-inline' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src data: blob:; connect-src 'none'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'",
  },
});

const moduleDirectory = path.dirname(fileURLToPath(import.meta.url));
const repository = path.resolve(moduleDirectory, '../..');

function argumentValue(name) {
  const index = process.argv.indexOf(name);
  if (index < 0 || index + 1 >= process.argv.length) return null;
  return process.argv[index + 1];
}

async function readJsonFile(filePath, maximumBytes = 64 * 1024) {
  const details = await stat(filePath);
  if (!details.isFile() || details.size > maximumBytes) throw new Error('invalid JSON file');
  return JSON.parse(await readFile(filePath, 'utf8'));
}

async function requestJson(request, maximumBytes = MAX_BODY_BYTES) {
  const chunks = [];
  let length = 0;
  for await (const chunk of request) {
    length += chunk.length;
    if (length > maximumBytes) throw new Error('request body too large');
    chunks.push(chunk);
  }
  if (chunks.length === 0) return {};
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

function sendJson(response, status, body, extraHeaders = {}) {
  const encoded = Buffer.from(JSON.stringify(body, null, extraHeaders['Content-Disposition'] ? 2 : 0), 'utf8');
  response.writeHead(status, {
    ...extraHeaders,
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': encoded.length,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  });
  response.end(encoded);
}

// Only pages served by this loopback server may POST. Browsers treat
// localhost and 127.0.0.1 as different origins, so accept both spellings.
function sameOrigin(request, port) {
  const origin = request.headers.origin;
  return origin === undefined
    || origin === `http://127.0.0.1:${port}`
    || origin === `http://localhost:${port}`;
}

export async function startDemoServer(options) {
  const {
    action: initialAction,
    artifactPath,
    inputPath,
    keylimeHandler = null,
    manifest,
    stateDirectory,
    port,
    demoNode = null,
    // Public approver records (config/approvers/).  With a roster, people
    // sign on their own machines; without one, the page's buttons use
    // labelled fixture keys.
    approverRoster = null,
  } = options;
  // One controller per request.  "New request" keeps every check and only
  // asks the trusted side for a fresh occurrence ID, as the watcher would for
  // a second request file.
  let requestNumber = 0;
  const occurrences = [];
  let controller = null;
  async function newController() {
    requestNumber += 1;
    const action = requestNumber === 1
      ? initialAction
      : { ...initialAction, occurrence_id: crypto.randomUUID() };
    occurrences.push(action.occurrence_id);
    controller = await createDemoController({
      action,
      artifactPath,
      inputPath,
      keylimeHandler: keylimeHandler || demoNode?.handler || null,
      keylimeMode: keylimeHandler ? null : (demoNode ? 'local-node' : null),
      manifest,
      stateDirectory: path.join(stateDirectory, `request-${requestNumber}`),
      approverRoster,
      // With the local node, sign with the fixture keys that node pins.
      fixtureApprovers: approverRoster === null ? (demoNode?.fixtureApprovers ?? null) : null,
    });
  }
  await newController();
  async function state() {
    return {
      ...controller.snapshot(),
      request_number: requestNumber,
      node: demoNode ? await demoNode.describe(occurrences) : null,
      approvers: approverRoster
        ? approverRoster.map((record) => ({ role: record.role, name: record.name, key_id: record.key_id }))
        : null,
    };
  }
  const html = await readFile(path.join(repository, 'public', 'demo.html'));
  const viewModule = await readFile(path.join(moduleDirectory, 'demo_view.mjs'));
  const server = createServer(async (request, response) => {
    try {
      if (request.method === 'GET' && request.url === '/') {
        response.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': html.length,
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
          'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        });
        response.end(html);
        return;
      }
      if (request.method === 'GET' && request.url === '/demo-view.js') {
        response.writeHead(200, {
          'Content-Type': 'text/javascript; charset=utf-8',
          'Content-Length': viewModule.length,
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        });
        response.end(viewModule);
        return;
      }
      if (request.method === 'GET' && request.url.startsWith('/api/recorded-trace/')) {
        const file = RECORDED_TRACES[request.url.slice('/api/recorded-trace/'.length)];
        if (!file) {
          sendJson(response, 404, { error: 'not_found' });
          return;
        }
        try {
          sendJson(response, 200, await readJsonFile(path.join(repository, 'results', 'traces', file), 2 * 1024 * 1024));
        } catch {
          sendJson(response, 404, { error: 'recording_unavailable' });
        }
        return;
      }
      if (request.method === 'GET' && request.url === '/api/approval-request') {
        if (!approverRoster) {
          sendJson(response, 404, { error: 'no_approver_roster' });
          return;
        }
        // Creating the request starts its approval window.
        sendJson(response, 200, controller.approvalRequest(), {
          'Content-Disposition': `attachment; filename="request-${requestNumber}.json"`,
        });
        return;
      }
      // Pages served as-is for the dashboard's Replay and Explainer tabs.
      // Neither runs anything live. Each has its own CSP and may be framed
      // only by this dashboard.
      const staticPage = request.method === 'GET' ? STATIC_PAGES[request.url] : undefined;
      if (staticPage) {
        let page;
        try {
          page = await readFile(path.join(repository, ...staticPage.file));
        } catch {
          sendJson(response, 404, { error: staticPage.missing });
          return;
        }
        response.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': page.length,
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
          'Content-Security-Policy': staticPage.csp,
        });
        response.end(page);
        return;
      }
      if (request.method === 'GET' && request.url === '/api/results') {
        sendJson(response, 200, await summarizeResults(path.join(repository, 'results')));
        return;
      }
      if (request.method === 'GET' && request.url === '/api/state') {
        sendJson(response, 200, await state());
        return;
      }
      if (request.method !== 'POST' || !sameOrigin(request, port)) {
        sendJson(response, 404, { error: 'not_found' });
        return;
      }
      if (request.headers['content-type'] !== 'application/json') {
        sendJson(response, 415, { error: 'application_json_required' });
        return;
      }
      const body = await requestJson(
        request,
        request.url === '/api/signoff' ? MAX_SIGNOFF_BYTES : MAX_BODY_BYTES,
      );
      if (request.url === '/api/approve') {
        controller.approve(body.role);
        sendJson(response, 200, await state());
        return;
      }
      if (request.url === '/api/execute') {
        await controller.execute(body.mode);
        sendJson(response, 200, await state());
        return;
      }
      if (request.url === '/api/signoff' && approverRoster) {
        const outcome = controller.submitSignoff(body);
        sendJson(response, 200, { accepted: outcome.accepted, reason: outcome.reason, state: await state() });
        return;
      }
      if (request.url === '/api/new-request') {
        await newController();
        sendJson(response, 200, await state());
        return;
      }
      if (request.url === '/api/keylime' && demoNode) {
        demoNode.setKeylimeStatus(body.status);
        sendJson(response, 200, await state());
        return;
      }
      sendJson(response, 404, { error: 'not_found' });
    } catch (error) {
      const message = error instanceof Error ? error.message : 'request_failed';
      sendJson(response, 400, { error: message });
    }
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });
  return server;
}

async function keylimeHandlerFromEnvironment() {
  const endpoint = process.env.KEYLIME_MCP_URL;
  if (!endpoint) return null;
  return createKeylimeMcpHandler({
    permitSigner: await permitSignerFromEnvironment(repository),
    endpoint,
    token: process.env.KEYLIME_MCP_TOKEN,
    toolName: process.env.KEYLIME_MCP_TOOL || 'attest_and_deploy',
    timeoutMilliseconds: Number.parseInt(process.env.KEYLIME_MCP_TIMEOUT_MS || '30000', 10),
    maximumAttestationAgeSeconds: Number.parseInt(
      process.env.KEYLIME_MAX_ATTESTATION_AGE_SECONDS || '30',
      10,
    ),
    allowInsecureLoopback: process.env.KEYLIME_MCP_ALLOW_INSECURE_LOOPBACK === '1',
  });
}

async function main() {
  const actionPath = argumentValue('--action');
  const artifactPath = argumentValue('--artifact');
  const inputPath = argumentValue('--input');
  const stateDirectory = argumentValue('--state-dir');
  const portText = argumentValue('--port') || '8787';
  const port = Number.parseInt(portText, 10);
  if (!actionPath || !artifactPath || !inputPath || !stateDirectory
      || !Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new Error('required: --action --artifact --input --state-dir [--port 8787]');
  }
  const [action, manifest] = await Promise.all([
    readJsonFile(actionPath),
    readJsonFile(path.join(repository, 'public', '.well-known', 'agent-actions.json')),
  ]);
  // Default: the local node built from the AWS node's code.  A remote
  // KEYLIME_MCP_URL takes precedence; --node stand-in keeps the Demo 2 stand-in.
  const nodeMode = argumentValue('--node') || 'local';
  const approversDirectory = argumentValue('--approvers');
  const approverRoster = approversDirectory ? await loadRoster(path.resolve(approversDirectory)) : null;
  if (!['local', 'stand-in'].includes(nodeMode)) throw new Error('--node must be local or stand-in');
  const keylimeHandler = await keylimeHandlerFromEnvironment();
  const demoNode = keylimeHandler || nodeMode !== 'local'
    ? null
    : await startDemoNode({
      stateDirectory: path.resolve(stateDirectory),
      artifactPath: path.resolve(artifactPath),
      inputPath: path.resolve(inputPath),
      approverRecords: approverRoster,
    });
  const stop = async () => {
    await demoNode?.close();
    process.exit(0);
  };
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  await startDemoServer({
    demoNode,
    approverRoster,
    action,
    artifactPath: path.resolve(artifactPath),
    inputPath: path.resolve(inputPath),
    keylimeHandler,
    manifest,
    stateDirectory: path.resolve(stateDirectory),
    port,
  });
  process.stdout.write(`EC528 live demo: http://127.0.0.1:${port}\n`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    process.stderr.write(`demo-server: ${error.message}\n`);
    process.exitCode = 1;
  });
}
