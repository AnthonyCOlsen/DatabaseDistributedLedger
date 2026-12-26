export function target(route, key) {
  if (route !== '/snapshot' && route !== '/events') throw new TypeError();
  if (key === null) return route;
  if (typeof key !== 'string' || !key.length || key.length > 128) throw new TypeError();
  const bytes = new TextEncoder().encode(key);
  if (bytes.length > 512 ||
      new TextDecoder('utf-8', {fatal:true, ignoreBOM:true}).decode(bytes) !== key)
    throw new TypeError();
  return route + '?key=' + Array.from(bytes, b => b.toString(16).padStart(2,'0')).join('').toUpperCase();
}

// Only the canonical single-data-line SSE emitted by DashboardRoutes.
// Caller supplies a channel already bound by the receiver to trusted metadata.
// One assembler per response. An invalid or ended stream can never resume.
export function assembler(channel) {
  const record = new Uint8Array(524288);
  const decode = new TextDecoder('utf-8', {fatal:true, ignoreBOM:true});
  const prefix = new TextEncoder().encode('data: {');
  let used = 0, active = true;
  function end() {
    if (active) { active = false; channel.gap(); }
    return false;
  }
  function push(bytes) {
    if (!active) return false;
    if (!(bytes instanceof Uint8Array)) return end();
    for (const byte of bytes) {
      if (used === record.length || byte === 13 ||
          (used < prefix.length && byte !== prefix[used])) return end();
      if (used > 0 && record[used-1] === 10 && byte !== 10) return end();
      record[used++] = byte;
      if (byte !== 10) continue;
      if (record[used-2] === 125) continue;
      if (record[used-2] !== 10 || record[used-3] !== 125) return end();
      try {
        const raw = decode.decode(record.subarray(6, used-2));
        used = 0;
        if (!channel.receive(raw)) return end();
      } catch { return end(); }
    }
    return true;
  }
  return {push, end};
}
