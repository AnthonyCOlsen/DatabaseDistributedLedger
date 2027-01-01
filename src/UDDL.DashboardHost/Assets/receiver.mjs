// Inert until a host supplies trusted subscription identities and schedules paints.
// Full snapshots only. No networking, durable state or browser bootstrap.
const uuid = s => typeof s === 'string' &&
  /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(s) && /[1-9a-f]/.test(s);
const field = s => typeof s === 'string' && s.length > 0 && s.length <= 128;
const number = s => typeof s === 'string' && /^(0|[1-9][0-9]{0,18})$/.test(s) &&
  BigInt(s) <= 9223372036854775807n;
// Canonical signed Int64 on the wire. Only convert within the smaller Date range.
const milliseconds = s => typeof s === 'string' && /^(0|-?[1-9][0-9]{0,18})$/.test(s) &&
  BigInt(s) >= -9223372036854775808n && BigInt(s) <= 9223372036854775807n;
const position = s => typeof s === 'string' && /^[1-9][0-9]{0,19}$/.test(s) &&
  BigInt(s) <= 18446744073709551615n;

// Utf8JsonWriter DateTimeOffset uses an explicit offset and trims trailing
// fractional zeros. Validate local calendar fields before converting to UTC.
function membershipTime(s) {
  if (typeof s !== 'string' || s.length > 33) return NaN;
  const match = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{0,6}[1-9]))?([+-])(\d\d):([0-5]\d)$/.exec(s);
  if (!match || s.startsWith('0000') || s.endsWith('-00:00')) return NaN;
  const [, date, digits = '', sign, hours, minutes] = match;
  const offset = Number(hours) * 60 + Number(minutes);
  if (offset > 840) return NaN;
  const local = date + '.' + digits.padEnd(3, '0').slice(0, 3) + 'Z';
  const ms = Date.parse(local);
  if (!Number.isFinite(ms) || new Date(ms).toISOString() !== local) return NaN;
  const utc = ms - (sign === '+' ? offset : -offset) * 60000;
  const year = new Date(utc).getUTCFullYear();
  return year >= 1 && year <= 9999 ? utc : NaN;
}

// All times and counts retain their full decimal representation. Activity is
// local fresh publication only. Neither a block reference nor a wall clock is a key.
const kindName = new Map([[1,'INSERT'],[2,'UPDATE'],[3,'DELETE'],[16,'Create table'],
  [17,'Drop table'],[18,'Rename table'],[19,'Add column'],[20,'Drop column'],[21,'Rename column'],
  [22,'Change column'],[32,'Grant authority'],[33,'Revoke authority']]);
const exact = (o,n) => o && typeof o === 'object' && !Array.isArray(o) && Object.keys(o).length === n;
function validActivity(a) {
  if (a === null) return true;
  if (!exact(a,6) || !number(a.worker) || a.worker === '0' || typeof a.gap !== 'boolean' ||
      !milliseconds(a.capturedUtcMs) || !number(a.evicted) ||
      !Array.isArray(a.seconds) || a.seconds.length > 60 || !a.seconds.every(number) ||
      !Array.isArray(a.recent) || a.recent.length > 16 ||
      (a.evicted !== '0' && a.recent.length !== 16)) return false;
  let previous = BigInt(a.evicted);
  const total = previous + BigInt(a.recent.length);
  if (total > 9223372036854775807n ||
      a.seconds.reduce((n, value) => n + BigInt(value), 0n) > total) return false;
  return a.recent.every(b => (b?.effect === undefined ? exact(b,7) :
    exact(b,8) && ['applied','omitted','pending'].includes(b.effect) && b.kind < 32) && number(b.position) && BigInt(b.position) === ++previous &&
    typeof b.reference === 'string' && /^[0-9a-f]{8}\.\.[0-9a-f]{8}$/.test(b.reference) &&
    kindName.has(b.kind) && Number.isInteger(b.bytes) && b.bytes > 227 && b.bytes <= 2147483647 &&
    milliseconds(b.signedUtcMs) && milliseconds(b.validatedUtcMs) && milliseconds(b.durableUtcMs));
}

// Both windows are validated, contiguous suffixes. Position and metadata
// within a registration and worker are immutable, even between paints.
function continues(prior, next) {
  if (!prior) return true;
  if (prior.worker !== next.worker) return next.gap && BigInt(next.worker) > BigInt(prior.worker);
  if (prior.gap && !next.gap) return false;
  const skip = BigInt(next.evicted) - BigInt(prior.evicted);
  if (skip < 0n || skip + BigInt(next.recent.length) < BigInt(prior.recent.length)) return false;
  if (skip >= BigInt(prior.recent.length)) return true;
  const offset = Number(skip); // bounded by the 16-entry window
  for (let i = offset; i < prior.recent.length; ++i) {
    const old = prior.recent[i], item = next.recent[i-offset];
    if (old.position !== item.position || old.reference !== item.reference ||
        old.kind !== item.kind || old.bytes !== item.bytes ||
        old.signedUtcMs !== item.signedUtcMs || old.validatedUtcMs !== item.validatedUtcMs ||
        old.durableUtcMs !== item.durableUtcMs) return false;
  }
  return true;
}

function utc(ms) {
  return BigInt(ms) >= -8640000000000000n && BigInt(ms) <= 8640000000000000n
    ? new Date(Number(ms)).toISOString() : ms + ' ms UTC';
}

function activityPanel(doc, text, inspect) {
  const get = id => doc.getElementById(id);
  const filter = get('blockFilter'), body = get('blocks');
  let current, visible, chosen, paused = false;
  let pendingDetail;
  const effectCells = new Map();
  function outcome(position) {
    const value = current?.recent.find(b => b.position === position)?.effect;
    return value ? value[0].toUpperCase() + value.slice(1) + ' (at sample)' : 'Unknown';
  }
  let updateDetail;
  function refreshEffects() {
    for (const [position, cell] of effectCells) cell.textContent = outcome(position);
    updateDetail?.();
  }
  function detail(b) {
    pendingDetail?.abort();
    pendingDetail = null;
    chosen = b?.position;
    let decoded = 'Unavailable';
    updateDetail = () => text('blockInfo', b ? [
      'Local · ' + kindName.get(b.kind) + ' · ' + b.bytes + ' signed bytes · ' + b.reference,
      'Event time ' + utc(b.signedUtcMs),
      'Signature and authority validated locally ' + utc(b.validatedUtcMs),
      'Durable publication observed ' + utc(b.durableUtcMs),
      'Projection ' + outcome(chosen).toLowerCase() + ' · Client acknowledgment unknown'
    ].join('\n') + '\n' + decoded : 'No selection.');
    updateDetail();
    get('blockDetails').open = !!b;
    if (b) {
      const ticket = pendingDetail = new AbortController();
      if (current?.recent.some(item => item.position === b.position)) {
        inspect(current.worker, b.position, ticket.signal).then(value => {
          if (!ticket.signal.aborted && value) {
            decoded = value;
            updateDetail();
          }
        }).catch(() => {}); // Missing or expired detail stays unavailable.
      }
    }
    for (const button of body.querySelectorAll('button'))
      button.setAttribute('aria-pressed', String(button.dataset.position === chosen));
  }
  function render() {
    const focus = body.contains(doc.activeElement) ? doc.activeElement.dataset.position : null;
    const rows = (visible?.recent ?? []).filter(b => filter.value === 'all' ||
      (b.kind < 16 ? 'rows' : b.kind < 32 ? 'schema' : 'authority') === filter.value);
    effectCells.clear();
    const items = [];
    let restore;
    for (const b of rows.slice().reverse()) {
      const tr = doc.createElement('tr');
      const cell = value => {
        const td = doc.createElement('td');
        td.textContent = value;
        tr.append(td);
        return td;
      };
      cell(utc(b.durableUtcMs));
      const button = doc.createElement('button');
      button.type = 'button';
      button.textContent = b.reference;
      button.dataset.position = b.position;
      button.setAttribute('aria-pressed', String(chosen === b.position));
      button.addEventListener('click', () => { if (body.contains(button)) detail(b); });
      if (focus === b.position) restore = button;
      cell('').append(button);
      cell('Local');
      cell(kindName.get(b.kind));
      cell('Durable');
      effectCells.set(b.position, cell(outcome(b.position)));
      items.push(tr);
    }
    if (!items.length) {
      const tr = doc.createElement('tr'), td = doc.createElement('td');
      td.colSpan = 6;
      td.textContent = visible ? 'No matching local observations in this window' : 'Block observations unavailable';
      tr.append(td);
      items.push(tr);
    }
    body.replaceChildren(...items);
    if (!rows.some(b => b.position === chosen)) detail(null);
    if (focus) (restore ?? get('pause')).focus({preventScroll:true});
  }
  function show(a) {
    const changed = a?.worker !== current?.worker;
    if (changed || !a) {
      chosen = undefined;
      visible = null;
      get('blockDetails').open = false;
    }
    current = a;
    if (changed || !a?.recent.some(b => b.position === chosen)) detail(null);
    filter.disabled = !a;
    if (!a) {
      text('created','Unavailable');
      text('trend','');
      text('window','No current block observation.');
      text('coverage','Coverage unknown');
      render();
      return;
    }
    const s = a.seconds.map(BigInt), total = s.reduce((n,v) => n + v, 0n);
    text('created', s.length === 60 ? String(total) : 'Warming up');
    const groups = [];
    for (let end = s.length; end >= 5; end -= 5)
      groups.unshift(s.slice(end-5,end).reduce((n,v) => n + v, 0n));
    const max = groups.reduce((m,v) => v > m ? v : m, 1n);
    text('trend', '· '.repeat(12-groups.length) +
      groups.map(n => n === 0n ? '–' : '▁▂▃▄▅▆▇█'[Number((n*8n-1n)/max)]).join(' '));
    text('window', (s.length ? total + ' local blocks in ' + s.length + ' complete seconds' : 'Waiting for first complete second') + ' · ' +
      '5 s groups, peak ' + (groups.length ? groups.reduce((m,v) => v > m ? v : m, 0n) : 'unknown') +
      ' blocks · Dots indicate missing groups · Sample ' + utc(a.capturedUtcMs));
    text('coverage', (a.gap ? 'Worker observation gap · ' : '') + a.evicted + ' evicted from recent window · ' +
      (paused ? 'Table paused' : a.recent.length + ' recent local publications'));
    refreshEffects();
    if (paused && visible) return;
    const redraw = !visible || visible.recent.at(-1)?.position !== a.recent.at(-1)?.position;
    visible = a;
    if (redraw) render();
  }
  filter.addEventListener('change',render);
  return {show, pause(value) { paused = value; show(current); }};
}

function valid(s) {
  if (!s || !position(s.sequence) || !number(s.membershipRevision) ||
      typeof s.historyGap !== 'boolean' || !Array.isArray(s.rows) || s.rows.length > 64 ||
      !Number.isFinite(membershipTime(s.membershipObservedAt))) return false;
  const keys = new Set();
  for (const r of s.rows) {
    if (!r || !validActivity(r.activity) || !field(r.key) || keys.has(r.key) || !field(r.label) ||
        !['unknown','historical','invalidated'].includes(r.freshness) ||
        !(r.sampleRevision === null || number(r.sampleRevision)) ||
        !(r.observedUtcMs === null || milliseconds(r.observedUtcMs)) ||
        !(r.historicalApplied === null || number(r.historicalApplied)) ||
        (r.freshness !== 'unknown' && (r.sampleRevision === null || r.observedUtcMs === null)) ||
        (r.freshness === 'unknown' && r.historicalApplied !== null)) return false;
    const p = r.projection;
    if (p != null && (r.freshness === 'unknown' || !field(p.state) || !field(p.availability) ||
        !(p.reason === null || field(p.reason)) ||
        ![p.age,p.authority,p.dependency].every(v => v === null || number(v)) ||
        !(r.historicalApplied === null ? p.generation === null && p.checkpoint === null :
          p.state === 'ready' && p.reason === null && uuid(p.generation) && uuid(p.checkpoint)))) return false;
    if (r.activity?.recent.some(b => b.effect !== undefined) &&
        (r.freshness !== 'historical' || !p?.generation || !p.checkpoint)) return false;
    keys.add(r.key);
  }
  return true;
}

export function receiver(doc, schedule, request, loadDetail = async () => null) {
  const get = id => doc.getElementById(id);
  const text = (id, s) => { get(id).textContent = s; };
  const list = get('database');
  let epoch, active, floor, last, pending, scheduled = false, incomplete = false;
  let shown = [], selected = null, paused = false;

  const activity = activityPanel(doc,text, async (worker, position, signal) => {
    const key = selected, origin = floor?.origin;
    const frame = await loadDetail(key, worker, position, signal);
    const s = frame?.snapshot;
    if (!s || frame.key !== key || [frame.activation,s.hostRun,s.feed].join(':') !== origin ||
        s.worker !== worker || s.position !== position || typeof s.detail !== 'string' ||
        s.detail.length > 2100) return null;
    return s.detail;
  });
  const displayedPath = get('registeredPath');
  let copyAttempt = 0, copyTimer;
  function clearCopyStatus() {
    ++copyAttempt;
    clearTimeout(copyTimer);
    text('copyStatus', '');
  }
  get('copyPath').addEventListener('click', async () => {
    const path = displayedPath.textContent;
    if (!path || get('databaseLocation').hidden) return;
    clearCopyStatus();
    const attempt = copyAttempt;
    let message;
    try {
      await doc.defaultView.navigator.clipboard.writeText(path);
      message = 'Copied';
    } catch {
      message = 'Copy failed';
    }
    if (attempt !== copyAttempt) return;
    text('copyStatus', message);
    copyTimer = setTimeout(clearCopyStatus, 2500);
  });

  function scope(row, path) {
    const location = row && typeof path === 'string' ? path : '';
    if (displayedPath.textContent !== location) {
      clearCopyStatus();
      displayedPath.textContent = location;
    }
    get('databaseLocation').hidden = !location;
    for (const id of ['panes','recent','reads','blocksLink','projectionLink','readsLink'])
      get(id).hidden = !row;
    activity.show(row?.activity ?? null);
    const p = row?.projection;
    const when = row?.freshness === 'invalidated' ? 'stale sample' : 'at sample';
    const unknown = 'Unavailable';
    text('pending', (p
      ? 'Pending (' + when + ') \u00b7 Age ' + (p.age ?? unknown) + ', authority ' +
        (p.authority ?? unknown) + ', dependency ' + (p.dependency ?? unknown)
      : 'Pending by age, authority and dependency unknown') + ' \u00b7 Categories may overlap');
    const gate = p?.state === 'ready' && p.reason === null ? 'open' :
      p?.reason ? 'blocked (' + p.reason + ')' : 'unknown';
    text('gate', p ? 'Read gate ' + when + ': ' + gate : 'Read gate unknown');
    text('progress', p
      ? 'Projection ' + when + ': ' + p.state + ' \u00b7 Projector ' + p.availability +
        ' \u00b7 Generation ' + (p.generation ?? unknown) + ' \u00b7 Checkpoint ' +
        (p.checkpoint ?? unknown) + ' \u00b7 Last apply time unavailable'
      : 'Generation, checkpoint and last apply time unavailable');
  }
  // A bounded historical report rides on this subscription only. The server
  // supplies both scopes independently. Never derive a registration's usage
  // from the machine total, or add cached input or turn totals twice.
  function reports(data, hasSelection = false) {
    const count = n => Number.isSafeInteger(n) && n >= 0 ? String(n) : 'Unknown';
    const time = n => Number.isSafeInteger(n) ? utc(n) : 'Unknown';
    const coverage = c => (c?.state ?? 'Unavailable') + (c?.partial ? ' · partial' : '') +
      ' · known drops ' + count(c?.known_drops);
    const calls = r => Object.entries(r?.query_outcomes ?? {});
    const total = entries => entries.length ? count(entries.reduce((sum,[,n]) => sum + n, 0)) : 'Unknown';
    function show(prefix, r) {
      const entries = calls(r);
      const ms = r?.query_duration_ms;
      const duration = Number.isFinite(ms) ? ms.toLocaleString('en-US') + ' ms total' : 'Duration unknown';
      text(prefix + 'Window', r ? time(r.from_utc_ms) + ' to ' + time(r.to_utc_ms) +
        ' · As of ' + time(r.as_of_utc_ms) : 'Unavailable');
      text(prefix + 'Queries', r ? [total(entries) + ' calls', duration,
        ...entries.map(([name,n]) => count(n) + ' ' + name.replaceAll('_',' ')),
        coverage(r.query)].join(' · ') : 'Unavailable');
      function usage(n, u) {
        if (!r) return 'Unavailable';
        return count(n) + ' · ' + count(u?.total) + ' tokens · ' + count(u?.input) +
          ' input (including ' + count(u?.cached_input) + ' cached) · ' + count(u?.output) +
          ' output · ' + count(u?.retries) + ' retries · ' + coverage(r.agent);
      }
      text(prefix + 'Responses', usage(r?.response_count, r?.response_usage));
      if (prefix === 'machine') text('machineTurns', usage(r?.turn_count, r?.turn_usage));
    }
    const machine = data?.machine;
    const entries = calls(machine);
    text('queryCount', entries.length ? total(entries) +
      (machine.query?.partial ? ' · partial' : '') +
      (machine.query?.state === 'stale' ? ' · stale' : '') : machine?.query?.state === 'available'
      ? 'Unknown' : (machine?.query?.state ?? 'Unavailable'));
    show('machine', machine);
    get('registrationReport').hidden = !hasSelection;
    show('selected', hasSelection ? data?.selected : null);
  }

  function invalidate(gap) {
    reports();
    scope(null);
    incomplete ||= gap;
    epoch = {};
    active = last = pending = null;
    text('status', gap ? 'Stale · Browser delivery gap · Fresh snapshot required' : 'Waiting for snapshot');
    text('freshness', gap ? 'Stale' : 'Unknown');
    get('freshness').dataset.stale = String(gap);
    text('observed','Unknown');
    text('applied','Unknown');
    text('count','Unknown');
    for (const id of ['revision','membershipRevision','sequence']) text(id,'Unknown');
    text('membership','Membership time unknown');
  }

  function begin(key = null, reconnect = false) {
    if (key !== null && !shown.some(r => r.key === key)) throw new Error('Unknown selection');
    invalidate(reconnect);
    selected = key;
    list.selectedIndex = shown.findIndex(r => r.key === key) + 1;
    const ticket = epoch;
    // A late subscription response cannot bind after a different selection.
    return ({activation,hostRun,feed,subscription}) => {
      if (ticket !== epoch || active) return null;
      if (![activation,hostRun,feed,subscription].every(uuid)) { clearChoices(); invalidate(true); return null; }
      const origin = [activation,hostRun,feed].join(':');
      if (floor && origin !== floor.origin) {
        incomplete = true;
        clearChoices();
        if (key !== null) { invalidate(true); return null; }
      }
      active = ticket;
      const gap = () => {
        if (active === ticket) { clearChoices(); invalidate(true); }
        return false;
      };
      // One prior window per current registration, scoped to this subscription.
      // An unavailable sample does not erase evidence for a subsequent overlap.
      let windows = new Map();
      function receive(raw) {
        if (active !== ticket) return false;
        if (typeof raw !== 'string' || raw.length > 524288) return gap();
        if (last?.raw === raw) return true;
        let frame;
        try { frame = JSON.parse(raw); } catch { return gap(); }
        const s = frame?.snapshot;
        if (!valid(s) || frame.subscription !== subscription || frame.key !== key ||
            frame.activation !== activation || s.activation !== activation ||
            s.hostRun !== hostRun || s.feed !== feed || frame.sequence !== s.sequence ||
            frame.baseline !== !last || typeof frame.historyGap !== 'boolean' ||
            (s.historyGap && !frame.historyGap) ||
            (last && (last.gap !== frame.historyGap || last.sourceGap !== s.historyGap)) ||
            (key !== null && !s.rows.some(r => r.key === key))) return gap();
        const seq = BigInt(s.sequence);
        if (last ? seq !== last.seq + 1n : floor?.origin === origin && seq <= floor.seq) return gap();
        const next = new Map();
        for (const row of s.rows) {
          const prior = windows.get(row.key);
          if (row.activity && !continues(prior, row.activity)) return gap();
          next.set(row.key, row.activity ?? prior);
        }
        windows = next;
        floor = {origin, seq};
        last = {raw, seq, gap:frame.historyGap, sourceGap:s.historyGap};
        incomplete ||= frame.historyGap;
        pending = {ticket,s,telemetry:frame.telemetry};
        if (!scheduled) {
          scheduled = true;
          schedule(() => {
            scheduled = false;
            const next = pending;
            pending = null;
            if (next && next.ticket === active) paint(next.s, next.telemetry);
          });
        }
        return true;
      }
      return {receive,gap};
    };
  }

  function choices(labels, index) {
    const focused = list === doc.activeElement;
    list.replaceChildren(...labels.map(label => {
      const opt = doc.createElement('option');
      opt.textContent = label;
      return opt;
    }));
    list.selectedIndex = index;
    list.disabled = !shown.length;
    if (focused && list.disabled) get('scope').focus({preventScroll:true});
  }
  function clearChoices() {
    shown = [];
    selected = null;
    choices(['Choose a registration'],0);
  }
  function paint(s, telemetry) {
    const changed = shown.length !== s.rows.length ||
      shown.some((r,i) => r.key !== s.rows[i].key || r.label !== s.rows[i].label);
    shown = s.rows;
    const index = shown.findIndex(r => r.key === selected);
    if (changed || !shown.length || list.selectedIndex !== index + 1) {
      const labels = shown.map(r => r.label);
      // Only the placeholder may change. Row text and selection keys stay intact.
      let prompt = 'Choose a registration';
      for (let n = 1; labels.includes(prompt); n++)
        prompt = 'Choose a registration (prompt ' + n + ')';
      choices([prompt,...labels],index + 1);
    }
    const row = shown[index];
    scope(row, s.registeredPath);
    const stale = row?.freshness === 'invalidated';
    reports(telemetry, !!row && !stale);
    text('count',String(shown.length));
    text('revision', row?.sampleRevision ?? 'Unknown');
    text('membershipRevision', s.membershipRevision);
    text('sequence', s.sequence);
    text('membership','Membership observed ' + new Date(membershipTime(s.membershipObservedAt)).toISOString());
    text('status',(shown.length ? 'Membership snapshot' : 'No registrations observed') +
      (incomplete ? ' · Browser delivery gap' : ''));
    text('freshness',stale ? 'Stale · historical' : row?.freshness === 'historical' ? 'Historical' : 'Unknown');
    get('freshness').dataset.stale = String(stale);
    text('applied',row?.historicalApplied ?? 'Unknown');
    const ms = row?.observedUtcMs;
    text('observed', ms != null && BigInt(ms) >= -8640000000000000n && BigInt(ms) <= 8640000000000000n
      ? new Date(Number(ms)).toISOString() : 'Unknown');
  }

  list.addEventListener('change', () => {
    const key = shown[list.selectedIndex - 1]?.key ?? null;
    request(key,begin(key));
  });
  // Keep accepting bounded snapshots while the table holds one immutable view.
  return {begin, pauseScrolling(value) {
    paused = value === true;
    activity.pause(paused);
  }, followsTail() { return !paused; }};
}
