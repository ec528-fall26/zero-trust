#!/usr/bin/env node
// Evidence that the Keylime verifier is not on the attested node.
//
// Asks AWS, not the node: the stack's two instance IDs and their private
// addresses, then over Systems Manager
//   - on the node: whether keylime_verifier/registrar are masked and inactive,
//     and which verifier address its tenant uses;
//   - on the verifier: the verifier's own record of the node's agent.
// Writes results/aws-verifier-placement.json.
import { execFile } from 'node:child_process';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const stack = process.env.EC528_STACK || 'ec528-zero-trust-demo';
const profile = process.env.AWS_PROFILE || 'ec528-deployer';
const region = process.env.AWS_REGION || 'us-east-2';
const AGENT_UUID = 'd432fbb3-d2f1-4a97-9ef7-75bd81c00000';

async function aws(args) {
  const environment = { ...process.env };
  if (process.platform === 'darwin') {
    try {
      const { stdout } = await execFileAsync('brew', ['--prefix', 'expat']);
      environment.DYLD_LIBRARY_PATH = `${stdout.trim()}/lib`;
    } catch { /* use the default libraries */ }
  }
  const { stdout } = await execFileAsync('aws', [...args, '--profile', profile, '--region', region, '--output', 'json'],
    { env: environment, maxBuffer: 4 * 1024 * 1024 });
  return JSON.parse(stdout);
}

async function runOn(instanceId, commands) {
  const sent = await aws(['ssm', 'send-command', '--instance-ids', instanceId, '--document-name', 'AWS-RunShellScript',
    '--parameters', JSON.stringify({ commands })]);
  const commandId = sent.Command.CommandId;
  for (let attempt = 0; attempt < 60; attempt += 1) {
    await new Promise((resolve) => { setTimeout(resolve, 3000); });
    let invocation;
    try {
      invocation = await aws(['ssm', 'get-command-invocation', '--command-id', commandId, '--instance-id', instanceId]);
    } catch {
      continue;
    }
    if (['Success', 'Failed', 'TimedOut', 'Cancelled'].includes(invocation.Status)) {
      return { status: invocation.Status, stdout: invocation.StandardOutputContent.trim() };
    }
  }
  return { status: 'Timeout', stdout: '' };
}

function lines(text) {
  return Object.fromEntries(text.split('\n').filter((line) => line.includes('=')).map((line) => {
    const index = line.indexOf('=');
    return [line.slice(0, index), line.slice(index + 1)];
  }));
}

const outputs = Object.fromEntries((await aws(['cloudformation', 'describe-stacks', '--stack-name', stack]))
  .Stacks[0].Outputs.map((entry) => [entry.OutputKey, entry.OutputValue]));
const instances = (await aws(['ec2', 'describe-instances', '--instance-ids', outputs.InstanceId, outputs.VerifierInstanceId]))
  .Reservations.flatMap((reservation) => reservation.Instances)
  .map((instance) => ({ id: instance.InstanceId, private_ip: instance.PrivateIpAddress, security_groups: instance.SecurityGroups.map((group) => group.GroupId) }));
const node = instances.find((instance) => instance.id === outputs.InstanceId);
const verifier = instances.find((instance) => instance.id === outputs.VerifierInstanceId);

const nodeView = await runOn(node.id, [
  'echo verifier_unit=$(systemctl is-enabled keylime_verifier.service 2>&1 | head -1)',
  'echo registrar_unit=$(systemctl is-enabled keylime_registrar.service 2>&1 | head -1)',
  'echo verifier_active=$(systemctl is-active keylime_verifier.service 2>&1 | head -1)',
  'echo agent_active=$(systemctl is-active keylime_agent.service 2>&1 | head -1)',
  'echo tenant_verifier_ip=$(sed -n "s/^verifier_ip = //p" /etc/keylime/tenant.conf.d/10-ec528-separate-verifier.conf)',
  'echo ca_key_on_node=$(test -e /var/lib/keylime/cv_ca/private.yml && echo yes || echo no)',
]);
const verifierView = await runOn(verifier.id, [
  'ip=$(curl -sf -H "X-aws-ec2-metadata-token: $(curl -sf -X PUT http://169.254.169.254/latest/api/token -H X-aws-ec2-metadata-token-ttl-seconds:60)" http://169.254.169.254/latest/meta-data/local-ipv4)',
  'echo verifier_active=$(systemctl is-active keylime_verifier.service)',
  'echo registrar_active=$(systemctl is-active keylime_registrar.service)',
  'echo ca_key_on_verifier=$(test -e /var/lib/keylime/cv_ca/private.yml && echo yes || echo no)',
  // The verifier's own record, read from its API with its own client certificate.
  'tls="--cacert /var/lib/keylime/cv_ca/cacert.crt --cert /var/lib/keylime/cv_ca/client-cert.crt --key /var/lib/keylime/cv_ca/client-private.pem"',
  'api=$(curl -sf $tls https://$ip:8881/version | python3 -I -c \'import json,sys; print(json.load(sys.stdin)["results"]["current_version"])\')',
  'echo api_version=$api',
  `echo agent_record=$(curl -sf $tls https://$ip:8881/v$api/agents/${AGENT_UUID} 2>/dev/null | python3 -I -c 'import json,sys; r=json.load(sys.stdin)["results"]; print(json.dumps({k: r.get(k) for k in ("operational_state","ip","port","attestation_count","last_successful_attestation")}, separators=(",",":")))' 2>/dev/null || echo null)`,
]);
const nodeFacts = lines(nodeView.stdout);
const verifierFacts = lines(verifierView.stdout);
let agentRecord = null;
try {
  agentRecord = JSON.parse(verifierFacts.agent_record);
} catch { /* left null */ }

const checks = {
  two_instances: node.id !== verifier.id,
  node_verifier_masked: nodeFacts.verifier_unit === 'masked' && nodeFacts.registrar_unit === 'masked',
  node_verifier_not_running: nodeFacts.verifier_active !== 'active',
  node_tenant_uses_verifier_instance: nodeFacts.tenant_verifier_ip === verifier.private_ip,
  ca_key_only_on_verifier: nodeFacts.ca_key_on_node === 'no' && verifierFacts.ca_key_on_verifier === 'yes',
  verifier_running: verifierFacts.verifier_active === 'active' && verifierFacts.registrar_active === 'active',
  verifier_attests_node_address: agentRecord?.ip === node.private_ip,
};
const result = {
  schema: 'ec528.aws-verifier-placement.v1',
  recorded_at: new Date().toISOString(),
  stack,
  status: Object.values(checks).every(Boolean) ? 'pass' : 'fail',
  checks,
  node: { ...node, view: nodeFacts },
  verifier: { ...verifier, view: { ...verifierFacts, agent_record: agentRecord } },
  limitations: [
    'The node holds a Keylime tenant client certificate, so a node with root could ask the verifier to re-enroll it with another policy.',
    'Both instances are in the same subnet and account; separation is by instance and security group, not by administrative domain.',
  ],
};
const output = path.join(repositoryRoot, 'results', 'aws-verifier-placement.json');
await mkdir(path.dirname(output), { recursive: true });
await writeFile(output, `${JSON.stringify(result, null, 2)}\n`);
process.stdout.write(`${output}\n${result.status}: ${JSON.stringify(checks)}\n`);
if (result.status !== 'pass') process.exitCode = 1;
