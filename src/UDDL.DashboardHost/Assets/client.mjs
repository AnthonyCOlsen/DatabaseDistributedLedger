import {receiver} from './receiver.mjs';
import {attempt} from './bootstrap.mjs';
import {target} from './wire.mjs';

// One stream per page. Its first record is already a full fresh snapshot.
// A selection change revokes the predecessor before opening its replacement.
export function mount(doc, env) {
  let current, retry, stopped = false, selected = null;
  const page = receiver(doc, paint => env.requestAnimationFrame(() => {
    // Timers can be throttled in background tabs. Check before painting too.
    current?.check();
    paint();
  }), connect, async (key, worker, position, signal) => {
    const path = target('/snapshot', key) + '&block=' + worker + '.' + position;
    const reply = await env.fetch(path, {
      method:'GET', mode:'same-origin', credentials:'omit', redirect:'error',
      cache:'no-store', referrerPolicy:'no-referrer', signal
    });
    if (!reply.ok || reply.headers.get('Cache-Control') !== 'no-store') return null;
    return reply.json();
  });

  function retire() {
    const previous = current;
    current = null;
    env.clearTimeout(retry);
    previous?.close();
  }

  function connect(key, bind) {
    retire();
    if (stopped) return;
    selected = key;
    const controller = new AbortController();
    let alarm, deadline;
    const ticket = current = {
      close() { env.clearTimeout(alarm); controller.abort(); },
      check() { channel.check(); }
    };
    function expired() { return env.performance.now() >= deadline; }
    function progress() {
      deadline = env.performance.now() + 10000;
      env.clearTimeout(alarm);
      alarm = env.setTimeout(() => {
        if (ticket === current) fail();
      }, 10000);
    }
    function fail() {
      if (current !== ticket) return;
      retire();
      // A lost selection might have been removed or reused on a new feed.
      selected = null;
      const fresh = page.begin(null, true);
      retry = env.setTimeout(() => connect(null, fresh), 3000);
    }
    const route = '/events';
    const channel = attempt({
      origin:env.location.origin, route, key, bind,
      current:() => current === ticket, expire:fail, expired, progress
    });
    progress();
    async function read() {
      const response = await env.fetch(target(route, key), {
        method:'GET', mode:'same-origin', credentials:'omit', redirect:'error',
        cache:'no-store', referrerPolicy:'no-referrer', signal:controller.signal
      });
      if (!channel.headers({
        status:response.status, redirected:response.redirected, url:response.url,
        headers:response.headers, type:response.headers.get('Content-Type'),
        cacheControl:response.headers.get('Cache-Control')
      })) return;
      const stream = response.body.getReader();
      try {
        while (current === ticket) {
          const chunk = await stream.read();
          if (chunk.done || !channel.bytes(chunk.value)) break;
        }
      } finally { stream.releaseLock(); }
    }
    read().then(fail, fail);
  }

  const refresh = doc.getElementById('refresh');
  refresh.disabled = false;
  refresh.addEventListener('click', () => connect(selected, page.begin(selected, true)));
  const pause = doc.getElementById('pause');
  pause.disabled = false;
  pause.addEventListener('click', () => {
    page.pauseScrolling(page.followsTail());
    pause.textContent = page.followsTail() ? 'Pause scrolling' : 'Resume scrolling';
    pause.setAttribute('aria-pressed', String(!page.followsTail()));
  });
  env.addEventListener('pagehide', () => {
    stopped = true;
    retire();
    selected = null;
    page.begin(null, true);
  });
  env.addEventListener('pageshow', () => {
    if (stopped) {
      stopped = false;
      connect(null, page.begin(null, true));
    }
  });
  connect(null, page.begin());
}

if (typeof window !== 'undefined') mount(document, window);
