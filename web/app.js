// Ledger content is untrusted, so it only ever reaches the page as text nodes.

const $ = (id) => document.getElementById(id);

function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) {
    if (name === 'onclick') node.addEventListener('click', value);
    else if (value !== null && value !== undefined) node.setAttribute(name, value);
  }
  node.append(...children.filter((child) => child !== null));
  return node;
}

const LABELS = {
  'ledger.genesis': 'Genesis',
  'plc.setpoint_override': 'Setpoint',
  'alarm.acknowledged': 'Alarm ack',
  'safety.ppe': 'PPE',
  'operator.login': 'Login',
  'ci.deployment': 'Deployment',
};
const MAX_GHOSTS = 40;

const state = { view: null, tamper: null, selected: null };

const range = (from, to) => (from === to ? `#${from}` : `#${from}–${to}`);
const time = (iso) => iso.slice(0, 19).replace('T', ' ') + ' UTC';

/** Put blocks for missing entries between the lines that are still there. */
function buildBlocks({ report, entries, anomalies }) {
  const suspicious = new Set(anomalies.flatMap((anomaly) => anomaly.indices));
  const blocks = entries.map((status) => {
    const damaged = status.issues.some((code) => code !== 'BROKEN_LINK' && code !== 'TIMESTAMP_REGRESSION');
    return {
      key: `line-${status.line}`,
      index: status.index,
      status,
      state: damaged ? 'bad' : suspicious.has(status.index) ? 'anomaly' : 'ok',
      broken: status.issues.includes('BROKEN_LINK') || status.issues.includes('CONTENT_TAMPERED'),
    };
  });

  for (const issue of report.issues) {
    if (issue.code !== 'ENTRY_DELETED' && issue.code !== 'LEDGER_TRUNCATED') continue;
    const last = Math.min(issue.endIndex, issue.index + MAX_GHOSTS - 1);
    const ghosts = [];
    for (let index = issue.index; index <= last; index++) {
      ghosts.push({ key: `gap-${index}`, index, status: null, state: 'missing', broken: true, issue });
    }
    let at = blocks.findIndex((block) => block.status && block.index !== null && block.index > issue.endIndex);
    if (at === -1) at = blocks.length;
    else blocks[at].broken = true;
    blocks.splice(at, 0, ...ghosts);
  }
  return blocks;
}

function renderVerdict({ report, tampered, file }) {
  const { ok, entryCount, tamperedIndices: bad, issues } = report;
  const listed = bad.slice(0, 6).map((index) => `#${index}`).join(', ');
  $('verdict').dataset.state = ok ? 'ok' : 'bad';
  $('headline').textContent = ok
    ? `Intact: ${entryCount} entries verified`
    : bad.length > 0
      ? `Tampered at ${listed}${bad.length > 6 ? ` and ${bad.length - 6} more` : ''}`
      : 'Verification failed';

  const warnings = issues.filter((issue) => issue.severity === 'warning').length;
  $('subline').textContent = tampered
    ? `This is a damaged copy in memory (${tampered.kind} at #${tampered.index}). The file on disk is unchanged.`
    : ok
      ? `Every hash, link and signature checks out.${warnings > 0 ? ` ${warnings} ${warnings === 1 ? 'warning' : 'warnings'} below.` : ''}`
      : 'The entries below no longer match what was signed.';

  $('file').textContent = file;
  const facts = [
    ['Site', report.site ?? 'unknown', ''],
    ['Signing key', `${report.keyId ?? 'none'} (${report.keySource === 'pinned' ? 'trusted' : 'from the ledger'})`, 'mono'],
    ['Head', report.headHash.slice(0, 24), 'mono'],
    ['Merkle root', report.merkleRoot.slice(0, 24), 'mono'],
  ];
  $('facts').replaceChildren(
    ...facts.map(([name, value, style]) => el('div', {}, el('dt', {}, name), el('dd', { class: style }, value))),
  );
}

function renderChain(view) {
  const marks = { ok: '✓', anomaly: '!', bad: '✕', missing: '?' };
  const words = { ok: 'verified', anomaly: 'verified, part of an anomaly', bad: 'tampered', missing: 'missing' };
  const items = state.blocks.map((block) => {
    const entry = block.status?.entry;
    const kind = entry ? (LABELS[entry.type] ?? entry.type) : block.status ? 'Unreadable' : 'Missing';
    const name = block.index === null ? '#?' : `#${block.index}`;
    const button = el(
      'button',
      {
        type: 'button',
        'aria-pressed': String(state.selected === block.key),
        'aria-label': `Entry ${name}, ${kind}, ${words[block.state]}`,
        onclick: () => select(block.key),
      },
      el('span', { class: 'index' }, name, el('span', { class: 'mark' }, marks[block.state])),
      el('span', { class: 'kind' }, kind),
      el('span', { class: 'hash' }, entry ? entry.hash.slice(0, 10) : '··········'),
    );
    return el('li', { class: 'block', 'data-state': block.state, 'data-link': block.broken ? 'broken' : null }, button);
  });
  $('chain').replaceChildren(...items);
  $('omitted').hidden = view.omitted === 0;
  $('omitted').textContent = `${view.omitted} earlier entries were verified too but are not drawn.`;
}

function rows(pairs) {
  return el('dl', {}, ...pairs.flatMap(([name, value, style]) => [el('dt', {}, name), el('dd', { class: style }, value)]));
}

function renderEntry() {
  const block = state.blocks.find((candidate) => candidate.key === state.selected);
  if (!block) return $('entry').replaceChildren(el('p', { class: 'note' }, 'Select a block to see what was recorded.'));
  if (!block.status) return $('entry').replaceChildren(el('p', { class: 'wrong' }, block.issue.message));

  const { entry, hashOk, signatureOk, line } = block.status;
  if (!entry) return $('entry').replaceChildren(el('p', { class: 'wrong' }, `Line ${line} cannot be read as an entry.`));

  const signature = signatureOk === null ? ['not checked', ''] : signatureOk ? ['valid for this hash', 'good'] : ['invalid', 'wrong'];
  $('entry').replaceChildren(
    rows([
      ['Entry', `#${block.index ?? '?'} on line ${line}`],
      ['Type', entry.type, 'mono'],
      ['Time', time(entry.timestamp)],
      ['Actor', entry.actor],
      ['Source', entry.source],
    ]),
    el('h3', {}, 'Payload'),
    rows(
      Object.entries(entry.payload).map(([name, value]) => [
        name,
        typeof value === 'object' ? JSON.stringify(value) : String(value),
        'mono',
      ]),
    ),
    el('h3', {}, 'Proof'),
    rows([
      ['Content', hashOk ? 'matches its hash' : 'does not match its hash', hashOk ? 'good' : 'wrong'],
      ['Signature', ...signature],
      ['Previous', entry.prevHash, 'mono'],
      ['Hash', entry.hash, 'mono'],
    ]),
  );
}

function finding(indices, label, state_, title, message) {
  const go = () => {
    const block = state.blocks.find((candidate) => indices.includes(candidate.index) && candidate.state !== 'ok')
      ?? state.blocks.find((candidate) => indices.includes(candidate.index));
    if (block) select(block.key, true);
  };
  return el(
    'li',
    { 'data-state': state_ },
    el(
      'button',
      { type: 'button', onclick: go },
      el('span', { class: 'where' }, label),
      el('span', { class: 'what' }, title),
      el('span', { class: 'why' }, message),
    ),
  );
}

const none = (text) => el('li', { class: 'none' }, text);

function renderFindings({ report, anomalies }) {
  const issues = report.issues.map((issue) =>
    finding(
      [issue.index],
      issue.index === null ? 'ledger' : range(issue.index, issue.endIndex),
      issue.severity === 'error' ? 'bad' : 'anomaly',
      issue.code,
      issue.message,
    ),
  );
  $('issues').replaceChildren(...(issues.length > 0 ? issues : [none('No tampering found.')]));

  const found = anomalies.map((anomaly) =>
    finding(
      anomaly.indices,
      range(anomaly.indices[0], anomaly.indices.at(-1)),
      'anomaly',
      `${anomaly.rule} ${anomaly.subject}`,
      `${anomaly.message}. By ${anomaly.actors.join(', ')}.`,
    ),
  );
  $('anomalies').replaceChildren(...(found.length > 0 ? found : [none('Nothing unusual in the verified entries.')]));
}

/** Bring a block into view inside the chain, without moving the page. */
function reveal(key) {
  const item = $('chain').children[state.blocks.findIndex((block) => block.key === key)];
  if (item) $('chain').scrollTop = item.offsetTop - ($('chain').clientHeight - item.offsetHeight) / 2;
}

function select(key, scroll = false) {
  state.selected = key;
  const block = state.blocks.find((candidate) => candidate.key === key);
  if (block?.index !== null && block?.index !== undefined && !state.tamper) $('target').value = block.index;
  [...$('chain').children].forEach((item, i) => {
    const active = state.blocks[i].key === key;
    item.firstElementChild.setAttribute('aria-pressed', String(active));
  });
  if (scroll) reveal(key);
  renderEntry();
}

function showError(message) {
  $('verdict').dataset.state = 'bad';
  $('headline').textContent = 'Could not check the ledger';
  $('subline').textContent = message;
}

async function load() {
  try {
    const response = await fetch(`/api/ledger${state.tamper ? `?tamper=${encodeURIComponent(state.tamper)}` : ''}`);
    const body = await response.json();
    if (!response.ok) return showError(body.error);

    state.view = body;
    state.blocks = buildBlocks(body);
    const firstBad = state.blocks.find((block) => block.state === 'bad' || block.state === 'missing');
    if (firstBad) state.selected = firstBad.key;
    else if (!state.blocks.some((block) => block.key === state.selected)) state.selected = state.blocks[0]?.key ?? null;

    $('restore').hidden = !state.tamper;
    if (body.tampered) {
      $('kind').value = body.tampered.kind;
      $('target').value = body.tampered.index;
    }
    renderVerdict(body);
    renderChain(body);
    renderEntry();
    renderFindings(body);
    if (firstBad) reveal(firstBad.key);
  } catch {
    showError('The tamperlog server is not answering. Is "tamperlog serve" still running?');
  }
}

$('lab').addEventListener('submit', (event) => {
  event.preventDefault();
  state.tamper = `${$('kind').value}@${$('target').value}`;
  load();
});
$('restore').addEventListener('click', () => {
  state.tamper = null;
  load();
});
$('refresh').addEventListener('click', load);

// A link such as /?tamper=edit@4 opens the page with the test already applied.
state.tamper = new URLSearchParams(location.search).get('tamper');
load();
