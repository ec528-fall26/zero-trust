// A local execution node for the dashboard, built from the same code the AWS
// node runs: the Keylime MCP HTTP server, the bearer token, the
// attest_and_deploy handler, permit verification and the launch ledger.
//
// Stand-ins, and only these: Keylime's status is served from a local socket
// whose verdict the dashboard controls, and on macOS the workload is hashed
// in-process instead of executed from /proc/self/fd (descriptor-bound
// execution needs Linux).  The snapshot says which of these applies.
import crypto from 'node:crypto';
import { chmod, copyFile } from 'node:fs/promises';
import { readSync } from 'node:fs';
import path from 'node:path';

import { createKeylimeMcpHandler } from '../controller/keylime_mcp_client.mjs';
import { startLocalNode } from '../../experiments/local_node.mjs';

// macOS only: read the verified input descriptor the node handed over and
// return what sha256sum would print.  Nothing is executed.
async function hashDescriptorInProcess(_file, _args, options = {}) {
  const descriptor = options.stdio?.[4];
  if (!Number.isInteger(descriptor)) throw new Error('verified input descriptor missing');
  const hash = crypto.createHash('sha256');
  const buffer = Buffer.alloc(64 * 1024);
  let position = 0;
  for (;;) {
    const count = readSync(descriptor, buffer, 0, buffer.length, position);
    if (count === 0) break;
    hash.update(buffer.subarray(0, count));
    position += count;
  }
  return { stdout: `${hash.digest('hex')}  /proc/self/fd/4\n`, stderr: '' };
}

// inProcess defaults to true off Linux; tests set it to check the macOS path.
export async function startDemoNode({
  stateDirectory,
  artifactPath,
  inputPath,
  inProcess = process.platform !== 'linux',
  // Real people (config/approvers/): the node pins their public keys.  Without
  // a roster the node pins fixture keys and hands them to the controller.
  approverRecords = null,
}) {
  const node = await startLocalNode({ rootDirectory: stateDirectory, approverRecords });
  // Copy the watcher's material into the node's private folder with fixed
  // modes, so the node's owner and permission checks do not depend on the
  // checkout's umask.  The bytes, and so the approved digests, are unchanged.
  const nodeArtifact = path.join(node.root, 'approved-workload.sh');
  const nodeInput = path.join(node.root, path.basename(inputPath));
  await copyFile(artifactPath, nodeArtifact);
  await copyFile(inputPath, nodeInput);
  await chmod(nodeArtifact, 0o755);
  await chmod(nodeInput, 0o644);

  const linux = !inProcess;
  await node.restart({
    artifactPath: nodeArtifact,
    inputPath: nodeInput,
    ...(linux ? {} : { commandRunner: hashDescriptorInProcess }),
  });

  const permits = [];
  const signer = {
    sign(details) {
      const permit = node.permits.signer.sign(details);
      permits.push({
        at: new Date().toISOString(),
        occurrence_id: details.action?.occurrence_id ?? null,
        lifetime_ms: Number.isFinite(permit?.payload?.expires_at) && Number.isFinite(permit?.payload?.issued_at)
          ? permit.payload.expires_at - permit.payload.issued_at : null,
        enrollment_epoch: permit?.payload?.enrollment_epoch ?? null,
      });
      return permit;
    },
  };

  const handler = createKeylimeMcpHandler({
    endpoint: node.endpoint.href,
    token: node.token,
    allowInsecureLoopback: true,
    timeoutMilliseconds: 20_000,
    permitSigner: signer,
  });

  return Object.freeze({
    handler,
    execution: linux ? 'descriptor-bound' : 'in-process-hash',
    // The keys this node trusts, for a controller that signs for them.
    fixtureApprovers: approverRecords === null ? node.approvers.entries : null,
    target: node.target,
    agentId: node.agentId,
    setKeylimeStatus(status) {
      if (!['PASS', 'FAIL'].includes(status)) throw new TypeError('unknown Keylime status');
      node.keylime.status = status;
      node.keylime.ageSeconds = 0;
    },
    async describe(occurrenceIds = []) {
      const ledger = [];
      for (const id of occurrenceIds) {
        const entry = await node.ledger.read(id);
        if (entry) ledger.push({ occurrence_id: id, state: entry.state, at: entry.finished_at ?? entry.reserved_at ?? null });
      }
      return {
        keylime_status: node.keylime.status,
        execution: linux ? 'descriptor-bound' : 'in-process-hash',
        permits: permits.slice(-20),
        ledger,
      };
    },
    close: () => node.stop(),
  });
}
