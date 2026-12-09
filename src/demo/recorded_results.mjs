// Summary of the recorded evidence in results/, for the dashboard's
// "Recorded results" tab.  Reads a fixed list of files (never a path from a
// request) and reports only what each file says: status, scenario counts,
// source commit, whether the tree was dirty, and when it ran.  A missing or
// unreadable file is shown as "not run", never as a pass.
import { readFile } from 'node:fs/promises';
import path from 'node:path';

export const RECORDED_RESULTS = Object.freeze([
  { group: 'Local, no cloud', label: '2 of 3 authorization', file: 'demo2-authorization.json', command: 'make demo2-authorization' },
  { group: 'Local, no cloud', label: 'Policy drift', file: 'drift-policy.json', command: 'make drift-policy' },
  { group: 'Local, no cloud', label: 'Time drift', file: 'drift-time.json', command: 'make drift-time' },
  { group: 'Local, no cloud', label: 'Revocation', file: 'drift-revocation.json', command: 'make drift-revocation' },
  { group: 'Local, no cloud', label: 'Bound handoff (bridge)', file: 'demo3-bridge.json', command: 'make demo3-bridge' },
  { group: 'Local, no cloud', label: 'Repeated trials and latency', file: 'demo3-trials.json', command: 'make demo3-trials' },
  { group: 'Local, no cloud', label: 'Two people approve', file: 'demo3-human-approval.json', command: 'make demo3-human-approval' },
  { group: 'Local, no cloud', label: 'Live model agent in nono', file: 'demo3-model-agent.json', command: 'make demo3-model-agent' },
  { group: 'AWS, software TPM', label: 'Quorum controlled bootstrap', file: 'demo2-bootstrap.json', command: 'make demo2-bootstrap' },
  { group: 'AWS, software TPM', label: 'Cloud attestation', file: 'demo2-attestation.json', command: 'make demo2-attestation' },
  { group: 'AWS, software TPM', label: 'End to end (Demo 2)', file: 'demo2-end-to-end.json', command: 'node experiments/demo2_end_to_end.mjs' },
  { group: 'AWS, software TPM', label: 'End to end, people and model agent', file: 'demo3-end-to-end-human.json', command: 'node experiments/demo2_end_to_end.mjs --model-agent --human-approvers' },
  { group: 'AWS, software TPM', label: 'Bound handoff on AWS', file: 'demo3-bridge-aws.json', command: 'make demo3-bridge-aws' },
  { group: 'AWS, software TPM', label: 'IMA tamper', file: 'ima-tamper.json', command: 'make ima-tamper' },
  { group: 'AWS, NitroTPM', label: 'Bootstrap', file: 'demo3-nitrotpm-bootstrap.json', command: 'infra/aws/enable-nitrotpm.sh, then make demo2-bootstrap' },
  { group: 'AWS, NitroTPM', label: 'Attestation', file: 'demo3-nitrotpm-attestation.json', command: 'KEYLIME_TPM_TYPE=nitrotpm make demo2-attestation' },
  { group: 'AWS, NitroTPM', label: 'End to end, model agent', file: 'demo3-nitrotpm-end-to-end.json', command: 'KEYLIME_TPM_TYPE=nitrotpm node experiments/demo2_end_to_end.mjs --model-agent' },
]);

const MAXIMUM_BYTES = 2 * 1024 * 1024;

function counts(result) {
  // Repeated-trial files count runs, not single scenarios; details() shows them.
  if (!Array.isArray(result?.scenarios) || result.totals?.scenario_runs) return null;
  const ran = result.scenarios.filter((entry) => entry?.passed !== null && entry?.observed !== 'not_run');
  return {
    passed: ran.filter((entry) => entry.passed === true).length,
    ran: ran.length,
    not_run: result.scenarios.length - ran.length,
  };
}

function details(result) {
  const notes = [];
  if (result.tpm_type) notes.push(`TPM ${result.tpm_type}`);
  if (result.approver_mode) notes.push(`approvers ${result.approver_mode}`);
  if (result.agent_mode) notes.push(`agent ${result.agent_mode}`);
  if (result.totals?.scenario_runs) {
    notes.push(`${result.totals.scenario_runs_passed}/${result.totals.scenario_runs} runs`);
    notes.push(`${result.totals.unauthorized_or_duplicate_launches} unauthorized or duplicate launches`);
  }
  return notes;
}

export async function summarizeResults(resultsDirectory) {
  const rows = [];
  for (const entry of RECORDED_RESULTS) {
    let result = null;
    try {
      const text = await readFile(path.join(resultsDirectory, entry.file), 'utf8');
      if (Buffer.byteLength(text, 'utf8') <= MAXIMUM_BYTES) result = JSON.parse(text);
    } catch {
      result = null;
    }
    if (!result || typeof result !== 'object') {
      rows.push({ ...entry, status: 'not run', counts: null, details: [] });
      continue;
    }
    rows.push({
      ...entry,
      status: typeof result.status === 'string' ? result.status : 'unknown',
      counts: counts(result),
      details: details(result),
      generated_at: result.generated_at ?? null,
      revision: typeof result.repository_revision === 'string' ? result.repository_revision.slice(0, 7) : null,
      dirty: result.repository_dirty === true,
    });
  }
  let latency = null;
  try {
    const trials = JSON.parse(await readFile(path.join(resultsDirectory, 'demo3-trials.json'), 'utf8'));
    if (trials?.latency) {
      latency = {
        gated_median_ms: trials.latency.gated?.median_ms ?? null,
        gated_p95_ms: trials.latency.gated?.p95_ms ?? null,
        overhead_median_ms: trials.latency.overhead_median_ms ?? null,
        sizes: (trials.workload_scaling?.sizes || []).map((size) => ({
          input: size.input,
          gated_median_ms: size.gated?.median_ms ?? null,
          baseline_median_ms: size.baseline?.median_ms ?? null,
        })),
      };
    }
  } catch {
    latency = null;
  }
  return { rows, latency };
}
