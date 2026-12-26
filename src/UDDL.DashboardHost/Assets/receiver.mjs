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

function valid(s) {
  if (!s || !position(s.sequence) || !number(s.membershipRevision) ||
      typeof s.historyGap !== 'boolean' || !Array.isArray(s.rows) || s.rows.length > 512 ||
      !Number.isFinite(membershipTime(s.membershipObservedAt))) return false;
  const keys = new Set();
  for (const r of s.rows) {
    if (!r || !field(r.key) || keys.has(r.key) || !field(r.label) ||
        !['unknown','historical','invalidated'].includes(r.freshness) ||
        !(r.sampleRevision === null || number(r.sampleRevision)) ||
        !(r.observedUtcMs === null || milliseconds(r.observedUtcMs)) ||
        !(r.historicalApplied === null || number(r.historicalApplied)) ||
        (r.freshness !== 'unknown' && (r.sampleRevision === null || r.observedUtcMs === null)) ||
        (r.freshness === 'unknown' && r.historicalApplied !== null)) return false;
    keys.add(r.key);
  }
  return true;
}

export function receiver(doc, schedule, request) {
  const get = id => doc.getElementById(id);
  const text = (id, s) => { get(id).textContent = s; };
  const list = get('database');
  let epoch, active, floor, last, pending, scheduled = false, incomplete = false;
  let shown = [], selected = null, paused = false;

  function invalidate(gap) {
    incomplete ||= gap;
    epoch = {};
    active = last = pending = null;
    text('status', gap ? 'Stale · Gap · Fresh snapshot required' : 'Waiting for snapshot');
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
        floor = {origin, seq};
        last = {raw, seq, gap:frame.historyGap, sourceGap:s.historyGap};
        incomplete ||= frame.historyGap;
        pending = {ticket,s};
        if (!scheduled) {
          scheduled = true;
          schedule(() => {
            scheduled = false;
            const next = pending;
            pending = null;
            if (next && next.ticket === active) paint(next.s);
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
    choices(['Observation unavailable'],0);
  }
  function paint(s) {
    const changed = shown.length !== s.rows.length ||
      shown.some((r,i) => r.key !== s.rows[i].key || r.label !== s.rows[i].label);
    shown = s.rows;
    const index = shown.findIndex(r => r.key === selected);
    if (changed || !shown.length || list.selectedIndex !== index + 1)
      choices([shown.length ? 'Choose a registration' : 'No registrations observed',
        ...shown.map(r => r.label)],index + 1);
    const row = shown[index];
    const stale = row?.freshness === 'invalidated';
    text('count',String(shown.length));
    text('revision', row?.sampleRevision ?? 'Unknown');
    text('membershipRevision', s.membershipRevision);
    text('sequence', s.sequence);
    text('membership','Membership observed ' + new Date(membershipTime(s.membershipObservedAt)).toISOString());
    text('status',(shown.length ? 'Membership snapshot' : 'No registrations observed') +
      (incomplete ? ' · History incomplete' : ''));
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
  // Scrolling is independent of snapshot acceptance. Block feed remains unavailable.
  return {begin, pauseScrolling(value) { paused = value === true; }, followsTail() { return !paused; }};
}
