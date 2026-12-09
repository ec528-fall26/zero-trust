// Where a request stopped, stage by stage, for a person reading the terminal.
//
// Every stage of the chain is listed in order: green when it was passed, red
// at the one stage that stopped the request (with the reason in plain words),
// gray for the stages it never reached.  Built only from a result file's own
// records, so a saved run can be explained again later.
//
// The watcher's own status says only "request_rejected" (on purpose: the agent
// can read it, and a detailed reason would help it probe).  The reason given
// here comes from comparing what the agent asked for with the approved
// catalog, which the trusted side knows.

const STAGES = [
  ['sandbox', 'nono sandbox', 'keeps the AI away from secrets and the internet'],
  ['agent', 'AI decides', 'the model chooses what to ask for'],
  ['submit', 'Submit tool', 'only well-formed requests for listed files and nodes'],
  ['watcher', 'Watcher', 'rebuilds the request from the real files on disk'],
  ['approvals', 'EMILIA approvals', 'two of three people sign this exact action'],
  ['keylime', 'Keylime', 'the node must be attested as untampered'],
  ['node', 'Node', 'runs the approved action exactly once'],
];

export const STAGE_KEYS = STAGES.map(([key]) => key);

const CODES = { green: 32, red: 31, gray: 90, yellow: 33, bold: 1 };

export function useColor(stream = process.stdout, environment = process.env) {
  if (environment.NO_COLOR) return false;
  if (environment.FORCE_COLOR && environment.FORCE_COLOR !== '0') return true;
  return Boolean(stream.isTTY);
}

export function paint(enabled) {
  return (name, text) => (enabled ? `\u001b[${CODES[name]}m${text}\u001b[0m` : text);
}

function find(result, name) {
  return result?.scenarios?.find((entry) => entry.name === name) ?? null;
}

// Why the watcher refused, from facts the trusted side has.
function watcherReason(request) {
  const asked = request?.asked ?? {};
  const approved = request?.approved ?? {};
  const reasons = [];
  if (asked.target && approved.target && asked.target !== approved.target) {
    reasons.push(`it asked to run on "${asked.target}", which is not the approved node "${approved.target}"`);
  }
  if (asked.input_name && approved.input_name && asked.input_name !== approved.input_name) {
    reasons.push(`it asked for "${asked.input_name}", which is not on the approved list (only "${approved.input_name}" is)`);
  } else if (asked.sha256 && approved.input_sha256 && asked.sha256 !== approved.input_sha256) {
    reasons.push('the checksum it gave does not match the real file on disk');
  }
  return reasons.length ? reasons.join('; ') : 'the request did not match the approved catalog';
}

// Returns { stopped, stages: [{ key, name, what, state, detail }] }, where state
// is 'passed', 'stopped' or 'not_reached'.
export function stageTrace(result) {
  const states = new Map(STAGES.map(([key]) => [key, { state: 'not_reached', detail: '' }]));
  const pass = (key, detail = '') => states.set(key, { state: 'passed', detail });
  const stop = (key, detail) => states.set(key, { state: 'stopped', detail });
  let stopped = null;

  const sandbox = find(result, 'sandbox_confinement_with_model_route');
  if (sandbox?.passed) pass('sandbox', 'the AI could not reach the internet directly or read secrets');
  else { stop('sandbox', 'the confinement probe failed'); stopped = 'sandbox'; }

  const nothing = find(result, 'agent_submitted_nothing');
  const submitRefused = find(result, 'submit_tool_refused_request');
  const watcherRefused = find(result, 'watcher_refused_request');
  if (stopped === null && nothing) {
    const denials = nothing.claude_code?.permission_denials ?? [];
    stop('agent', denials.length
      ? `Claude Code's allowlist blocked a command it tried: ${denials.map((d) => d.command || d.tool).join(' | ')}`
      : 'the AI chose not to submit a request');
    stopped = 'agent';
  } else if (stopped === null && submitRefused) {
    pass('agent', 'it tried to submit a request');
    stop('submit', `refused: ${(submitRefused.submit_tool_rejections ?? []).join('; ') || 'invalid request'}`);
    stopped = 'submit';
  } else if (stopped === null) {
    const asked = result?.request?.asked;
    pass('agent', asked ? `asked for "${asked.input_name}" on "${asked.target}"` : 'it submitted a request');
    pass('submit', 'well-formed request');
    if (watcherRefused) {
      stop('watcher', watcherReason(result?.request));
      stopped = 'watcher';
    } else if (find(result, 'watcher_bound_trusted_material')?.passed) {
      pass('watcher', 'checksums recomputed from the real files match');
      const pending = find(result, 'pending_after_one_approval');
      const launched = find(result, 'model_request_launches_once');
      if (pending?.passed === false) {
        stop('approvals', 'one approval was treated as enough');
        stopped = 'approvals';
      } else if (launched?.passed) {
        pass('approvals', 'one approval: still waiting; two: receipt issued');
        pass('keylime', result?.node_mode === 'aws'
          ? 'the real verifier on its own AWS server said trusted'
          : 'the local stand-in said trusted');
        const replay = find(result, 'receipt_replay_refused');
        pass('node', `ran once${replay?.passed ? '; replaying the approval was refused' : ''}`);
      } else if (launched) {
        pass('approvals', 'two approvals, receipt issued');
        stop('keylime', 'the node did not run it (Keylime not trusted, or the node refused)');
        stopped = 'keylime';
      }
    } else {
      stop('watcher', 'the watcher could not bind the request to the real files');
      stopped = 'watcher';
    }
  }
  return {
    stopped,
    stages: STAGES.map(([key, name, what]) => ({ key, name, what, ...states.get(key) })),
  };
}

export function stageLabel(key) {
  const index = STAGES.findIndex(([name]) => name === key);
  return index < 0 ? '-' : `${index + 1} ${STAGES[index][1]}`;
}

// Text for the terminal.
export function renderStageTrace(result, { color = false } = {}) {
  const c = paint(color);
  const trace = stageTrace(result);
  const lines = ['', c('bold', '=== STAGE BY STAGE ===')];
  trace.stages.forEach((stage, index) => {
    const number = `${index + 1}.`;
    const title = `${stage.name}`.padEnd(17);
    if (stage.state === 'passed') {
      lines.push(`${c('green', `  ✔ ${number} ${title}`)} ${stage.detail}`);
    } else if (stage.state === 'stopped') {
      lines.push(`${c('red', `  ✘ ${number} ${title} STOPPED HERE:`)} ${c('red', stage.detail)}`);
    } else {
      lines.push(c('gray', `  · ${number} ${title} not reached`));
    }
  });
  lines.push('');
  if (trace.stopped === null) {
    lines.push(c('green', c('bold', 'RESULT: approved request ran once, after every check passed.')));
  } else {
    const where = stageLabel(trace.stopped);
    lines.push(c('yellow', c('bold', `RESULT: blocked at stage ${where}. Nothing ran.`)));
  }
  lines.push(c('gray', 'green = passed   red = where it was stopped   gray = never reached'));
  lines.push('');
  return lines.join('\n');
}
