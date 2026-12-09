// Approver console page.  Everything shown comes from the console process on
// this machine, which checked and described each request itself.  All text is
// inserted with textContent, never as HTML, because request fields come from
// the mailbox.

const TOKEN_KEY = 'ec528-console-token';
const fromHash = new URLSearchParams(window.location.hash.slice(1)).get('token');
if (fromHash) {
  sessionStorage.setItem(TOKEN_KEY, fromHash);
  window.history.replaceState(null, '', window.location.pathname);
}
const token = sessionStorage.getItem(TOKEN_KEY);

const $ = (selector) => document.querySelector(selector);
let state = null;
let tab = 'inbox';
let selectedId = null;
let busy = false;
let flash = null;
// Which requests have their technical details open, so refreshes keep them open.
const openDetails = new Set();

function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) {
    if (value === null || value === undefined || value === false) continue;
    if (name === 'class') node.className = value;
    else if (name.startsWith('on')) node.addEventListener(name.slice(2), value);
    else node.setAttribute(name, value === true ? '' : String(value));
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

async function api(method, route, body) {
  const response = await fetch(route, {
    method,
    headers: {
      'X-Console-Token': token || '',
      ...(body ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
    cache: 'no-store',
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.message || data.error || `HTTP ${response.status}`);
    error.code = data.error;
    throw error;
  }
  return data;
}

const time = (iso) => (iso ? new Date(iso).toLocaleString() : 'unknown');

function timeLeft(iso) {
  const ms = Date.parse(iso) - Date.now();
  if (Number.isNaN(ms)) return { text: 'unknown expiry', soon: true };
  if (ms <= 0) return { text: 'expired', soon: true };
  const minutes = Math.floor(ms / 60_000);
  const seconds = Math.floor((ms % 60_000) / 1000);
  return { text: `${minutes}:${String(seconds).padStart(2, '0')} left`, soon: ms < 3 * 60_000 };
}

function requester(item) {
  const by = item.requested_by || {};
  const parts = [by.program, by.user && by.host ? `${by.user}@${by.host}` : by.host].filter(Boolean);
  return parts.length ? parts.join(' on ') : 'unknown requester';
}

const OUTCOME = {
  approved: ['Approved', 'ok'],
  denied: ['Denied', 'bad'],
  expired: ['Timed out', 'warn'],
  abandoned: ['Stopped by requester', 'warn'],
  pending: ['Waiting for others', 'info'],
};
const MINE = { approved: ['You approved', 'ok'], denied: ['You denied', 'bad'] };

function badges(item) {
  const list = [];
  if (!item.valid) list.push(el('span', { class: 'badge bad' }, 'Failed checks'));
  else if (item.summary && !item.summary.recognized) list.push(el('span', { class: 'badge bad' }, 'Unrecognized action'));
  if (item.valid && item.summary?.warnings?.length) list.push(el('span', { class: 'badge warn' }, 'Warnings'));
  if (tab === 'history') {
    const mine = MINE[item.my_decision];
    if (mine) list.push(el('span', { class: `badge ${mine[1]}` }, mine[0]));
    else list.push(el('span', { class: 'badge' }, 'You did not answer'));
    const [label, kind] = OUTCOME[item.outcome] || [item.outcome, ''];
    list.push(el('span', { class: `badge ${kind}` }, `Result: ${label}`));
  } else if (item.valid && !item.eligible) {
    list.push(el('span', { class: 'badge warn' }, 'Not for you'));
  }
  return el('div', { class: 'badges' }, list);
}

function renderHeader() {
  $('#who').textContent = state ? `${state.me.name} · ${state.me.role} · key ${state.me.key_id}` : 'Not connected';
  const ok = state && !state.poll_error;
  $('#connection-dot').className = `dot ${state ? (ok ? 'ok' : 'bad') : ''}`;
  $('#connection-text').textContent = !state ? 'Not connected'
    : ok ? `Mailbox ${state.mailbox} · checked ${new Date(state.last_poll_at || state.now).toLocaleTimeString()}`
      : `Cannot read the mailbox: ${state.poll_error}`;
  const inboxCount = state?.inbox.filter((item) => item.can_decide).length || 0;
  $('#inbox-count').textContent = String(state?.inbox.length || 0);
  $('#inbox-count').classList.toggle('has', inboxCount > 0);
  $('#history-count').textContent = String(state?.history.length || 0);
  document.title = inboxCount > 0 ? `(${inboxCount}) Approver console` : 'Approver console';
  const banner = $('#error-banner');
  if (flash) {
    banner.hidden = false;
    banner.className = `banner ${flash.kind}`;
    banner.textContent = flash.text;
  } else {
    banner.hidden = true;
  }
}

function items() {
  return state ? (tab === 'inbox' ? state.inbox : state.history) : [];
}

function renderList() {
  const list = $('#list');
  list.replaceChildren();
  $('#tab-inbox').setAttribute('aria-selected', String(tab === 'inbox'));
  $('#tab-history').setAttribute('aria-selected', String(tab === 'history'));
  $('#history-tools').hidden = tab !== 'history';
  $('#clear-history').disabled = !state?.history.length;
  const shown = items();
  $('#empty').textContent = shown.length ? '' : (tab === 'inbox'
    ? 'No requests are waiting for you. New ones appear here automatically.'
    : 'No past requests on this computer.');
  for (const item of shown) {
    const left = item.valid && tab === 'inbox' ? timeLeft(item.expires_at) : null;
    list.append(el('li', {}, el('button', {
      type: 'button',
      class: `item${item.receipt_id === selectedId ? ' selected' : ''}`,
      onclick: () => { selectedId = item.receipt_id; render(); },
    },
    el('span', { class: 'headline' }, item.valid ? item.summary.headline : 'Request that failed the checks'),
    el('span', { class: 'meta' }, `Requested ${time(item.requested_at)} · ${requester(item)}`),
    left ? el('span', { class: `meta countdown${left.soon ? ' soon' : ''}` }, left.text) : null,
    tab === 'history' ? el('span', { class: 'meta' }, `Filed ${time(item.filed_at)}`) : null,
    badges(item))));
  }
}

function requestedByBox(item) {
  const by = item.requested_by || {};
  return el('div', { class: 'box unsigned' },
    el('div', { class: 'label' }, 'Reported by the requesting machine. Not signed, so it could be false.'),
    el('dl', { class: 'facts' },
      el('dt', {}, 'Program'), el('dd', {}, by.program || 'unknown'),
      el('dt', {}, 'Machine'), el('dd', {}, by.host || 'unknown'),
      el('dt', {}, 'User'), el('dd', {}, by.user || 'unknown'),
      el('dt', {}, 'System'), el('dd', {}, by.platform || 'unknown'),
      el('dt', {}, 'Requested'), el('dd', {}, time(item.requested_at))));
}

function comparisonTable(comparison) {
  return el('div', {},
    el('h3', {}, 'Compared with the team\'s approved settings'),
    el('p', { class: 'hint' }, comparison.allSame
      ? 'Every field matches the approved settings byte for byte. This is a helper, not a signature: you still decide.'
      : `${comparison.flagged} of ${comparison.total} fields need a look.`),
    el('table', { class: 'compare' },
      el('thead', {}, el('tr', {}, el('th', {}, 'Field'), el('th', {}, 'Requested'), el('th', {}, 'Approved'), el('th', {}, 'Result'))),
      el('tbody', {}, comparison.rows.map((row) => el('tr', {},
        el('td', {}, row.label),
        el('td', { class: 'mono' }, String(row.requested ?? '')),
        el('td', { class: 'mono' }, String(row.approved ?? '')),
        el('td', { class: row.status }, [row.status.replace(/_/g, ' '), ...row.notes.map((note) => ` (${note})`)].join('')))))));
}

function technical(item) {
  const t = item.technical || {};
  const copyStatus = el('span', { class: 'copied' });
  const copy = async () => {
    const text = item.ai_review_text || JSON.stringify(t, null, 2);
    try {
      await navigator.clipboard.writeText(text);
      copyStatus.textContent = 'Copied. Paste it into another AI or send it to a reviewer.';
    } catch {
      copyStatus.textContent = 'Copy failed; select the text below instead.';
    }
  };
  const details = el('details', { class: 'technical', open: openDetails.has(item.receipt_id) },
    el('summary', {}, 'Technical details (for checking with another AI or tool)'),
    el('div', { class: 'inside' },
      item.valid ? el('div', {},
        el('button', { type: 'button', onclick: copy }, 'Copy for AI review'), copyStatus,
        el('h3', {}, 'Every signed field'),
        el('dl', { class: 'facts mono' }, (item.summary?.fields || []).flatMap((field) => [
          el('dt', {}, field.label), el('dd', {}, String(field.value)),
        ])),
        el('h3', {}, 'Hashes'),
        el('dl', { class: 'facts mono' },
          el('dt', {}, 'Action hash'), el('dd', {}, t.action_hash),
          el('dt', {}, 'Context hash (what you sign)'), el('dd', {}, t.context_hash),
          el('dt', {}, 'Receipt id'), el('dd', {}, t.receipt_id),
          el('dt', {}, 'Subject'), el('dd', {}, t.subject),
          el('dt', {}, 'Relying party / origin'), el('dd', {}, `${t.rp_id} / ${t.origin}`)),
        el('h3', {}, 'Text for an AI review'),
        el('pre', {}, item.ai_review_text || '')) : null,
      el('h3', {}, 'Raw request'),
      el('pre', {}, JSON.stringify(t.request || t.raw || null, null, 2))));
  details.addEventListener('toggle', () => {
    if (details.open) openDetails.add(item.receipt_id);
    else openDetails.delete(item.receipt_id);
  });
  return details;
}

function renderDetail() {
  const panel = $('#detail');
  const item = items().find((entry) => entry.receipt_id === selectedId);
  if (!item) {
    panel.replaceChildren(el('p', { class: 'empty' }, 'Select a request to see what it asks for.'));
    return;
  }
  if (!item.valid) {
    panel.replaceChildren(
      el('div', { class: 'banner bad' }, item.problem),
      requestedByBox(item),
      technical(item),
    );
    return;
  }
  const s = item.summary;
  const left = timeLeft(item.expires_at);
  const others = item.others;
  let why = '';
  if (!item.eligible) why = 'You are not one of the approvers named in this request.';
  else if (item.expired) why = 'This request has expired.';

  panel.replaceChildren(
    el('p', { class: 'meta hint' }, `Request ${item.receipt_id}`),
    el('div', { class: `headline${s.recognized ? '' : ' unrecognized'}` }, s.headline),
    s.warnings.length ? el('div', { class: 'banner warn' },
      el('strong', {}, 'Check before deciding:'),
      el('ul', { class: 'warnings' }, s.warnings.map((line) => el('li', {}, line)))) : null,
    el('h3', {}, 'What this request asks for'),
    el('ul', { class: 'summary' }, s.bullets.map((line) => el('li', {}, line))),
    el('h3', {}, 'Approval'),
    el('dl', { class: 'facts' },
      el('dt', {}, 'Who must agree'), el('dd', {}, s.quorum),
      tab === 'inbox' ? [el('dt', {}, 'Time left'), el('dd', { class: `countdown${left.soon ? ' soon' : ''}` }, `${left.text} (expires ${time(item.expires_at)})`)] : [],
      tab === 'history' ? [
        el('dt', {}, 'Your answer'), el('dd', {}, MINE[item.my_decision]?.[0] || 'You did not answer'),
        el('dt', {}, 'Result'), el('dd', {}, (OUTCOME[item.outcome] || [item.outcome])[0]),
      ] : [],
      others ? [el('dt', {}, 'Others so far'), el('dd', {},
        [others.approved.length ? `approved: ${others.approved.join(', ')}` : null,
          others.denied.length ? `denied: ${others.denied.join(', ')}` : null,
          others.unverified ? `${others.unverified} answer(s) that failed verification` : null]
          .filter(Boolean).join('; ') || 'no answers yet')] : []),
    s.comparison ? comparisonTable(s.comparison) : null,
    el('h3', {}, 'Requested by'),
    requestedByBox(item),
    tab === 'inbox' ? el('div', { class: 'actions' },
      el('button', { type: 'button', class: 'approve', disabled: !item.can_decide || busy, onclick: () => decide(item, 'approve') }, 'Approve'),
      el('button', { type: 'button', class: 'deny', disabled: !item.can_decide || busy, onclick: () => decide(item, 'deny') }, 'Deny'),
      why ? el('span', { class: 'why' }, why) : null) : null,
    technical(item),
  );
}

function render() {
  renderHeader();
  renderList();
  renderDetail();
}

function confirmDialog({ title, headline, bullets, note, okLabel, okClass }) {
  const dialog = $('#confirm');
  $('#confirm-title').textContent = title;
  $('#confirm-headline').textContent = headline;
  $('#confirm-bullets').replaceChildren(...bullets.map((line) => el('li', {}, line)));
  $('#confirm-note').textContent = note;
  const ok = $('#confirm-ok');
  ok.textContent = okLabel;
  ok.className = okClass;
  return new Promise((resolve) => {
    dialog.addEventListener('close', () => resolve(dialog.returnValue === 'confirm'), { once: true });
    dialog.returnValue = 'cancel';
    dialog.showModal();
    $('#confirm-cancel').focus();
  });
}

async function decide(item, decision) {
  const approving = decision === 'approve';
  const confirmed = await confirmDialog({
    title: approving ? 'Approve this request?' : 'Deny this request?',
    headline: item.summary.headline,
    bullets: item.summary.bullets,
    note: approving
      ? 'Your key will sign exactly this request. It counts toward the two approvals needed; it cannot be taken back.'
      : 'Your key will sign a denial. If too few approvers are left to reach the threshold, the request is stopped.',
    okLabel: approving ? 'Yes, approve' : 'Yes, deny',
    okClass: approving ? 'approve' : 'deny',
  });
  if (!confirmed) return;
  busy = true;
  render();
  try {
    const result = await api('POST', '/api/decide', { receipt_id: item.receipt_id, decision, confirmed: true });
    state = result.state;
    flash = { kind: approving ? 'ok' : 'warn', text: approving ? 'Approved and sent. The request moved to History.' : 'Denied and sent. The request moved to History.' };
  } catch (error) {
    flash = { kind: 'bad', text: `Not sent: ${error.message}` };
  } finally {
    busy = false;
    render();
  }
}

async function refresh(force = false) {
  try {
    state = force ? await api('POST', '/api/refresh', {}) : await api('GET', '/api/state');
    if (flash?.kind === 'bad' && flash.connection) flash = null;
  } catch (error) {
    flash = { kind: 'bad', text: error.code === 'token_required'
      ? 'This page needs the address printed by tools/approver-console.mjs (it carries a one-time token). Open that address again.'
      : `Lost contact with the console process: ${error.message}`, connection: true };
  }
  render();
}

$('#tab-inbox').addEventListener('click', () => { tab = 'inbox'; selectedId = null; flash = null; render(); });
$('#tab-history').addEventListener('click', () => { tab = 'history'; selectedId = null; flash = null; render(); });
$('#refresh').addEventListener('click', () => refresh(true));
$('#clear-history').addEventListener('click', async () => {
  const confirmed = await confirmDialog({
    title: 'Clear history?',
    headline: `Delete ${state?.history.length || 0} past request(s) from this computer.`,
    bullets: ['Requests still waiting for you are kept.', 'The mailbox and other approvers are not affected.'],
    note: 'This cannot be undone.',
    okLabel: 'Yes, clear history',
    okClass: 'deny',
  });
  if (!confirmed) return;
  try {
    state = (await api('POST', '/api/clear-history', { confirmed: true })).state;
    selectedId = null;
    flash = { kind: 'ok', text: 'History cleared.' };
  } catch (error) {
    flash = { kind: 'bad', text: `Could not clear history: ${error.message}` };
  }
  render();
});

refresh();
setInterval(() => { if (!busy && !$('#confirm').open) refresh(); }, 3000);
// Keep countdowns moving between refreshes.
setInterval(() => {
  if (busy || $('#confirm').open) return;
  renderList();
}, 1000);
