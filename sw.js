// Opens a locked file piece by piece, on the reader's own machine.
const BOX = 'talmudic-ilanot', sets = new Map(), at = (name) => new URL('open/' + name, registration.scope).href;
addEventListener('install', () => skipWaiting());
addEventListener('activate', (e) => e.waitUntil(clients.claim()));
addEventListener('message', (e) => {
  const s = e.data; if (!s || !s.name) return;
  sets.set(s.name, s);
  e.waitUntil(caches.open(BOX).then((c) => c.put(at(s.name), new Response(JSON.stringify(s)))).catch(() => {}).then(() => e.ports[0] && e.ports[0].postMessage('ready')));
});
addEventListener('fetch', (e) => { if (e.request.url.startsWith(at(''))) e.respondWith(answer(e.request).catch(() => new Response('', { status: 503 }))); });
const raw = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
async function answer(req) {
  const name = new URL(req.url).pathname.split('/').pop();
  let s = sets.get(name);
  if (!s) { const r = await (await caches.open(BOX)).match(at(name)); s = r && await r.json(); if (s) sets.set(name, s); }
  if (!s) throw new Error('nothing is known of it');
  const { file, size, type } = s, iv = raw(s.iv), key = await crypto.subtle.importKey('raw', raw(s.key), 'AES-CTR', false, ['decrypt']);
  const m = /^bytes=(\d+)-(\d*)$/.exec(req.headers.get('range') || ''), from = m ? +m[1] : 0, to = Math.min(m && m[2] ? +m[2] : size - 1, size - 1);
  if (from > to) return new Response('', { status: 416, headers: { 'content-range': `bytes */${size}` } });
  const first = from - from % 16, r = await fetch(new URL(file, registration.scope), { headers: { range: `bytes=${first}-${to}` }, signal: req.signal });
  if (!r.ok) throw new Error(r.status);
  const reader = r.body.getReader();
  let pos = r.status === 206 ? first : 0, drop = from - pos, want = to - from + 1, left = new Uint8Array(0);
  const open = async (b) => { const counter = iv.slice(); new DataView(counter.buffer).setBigUint64(8, BigInt(pos / 16)); return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CTR', counter, length: 64 }, key, b)); };
  const body = new ReadableStream({
    async pull(c) {
      for (;;) {
        const { done, value } = await reader.read();
        let all = left;
        if (value) { all = new Uint8Array(left.length + value.length); all.set(left); all.set(value, left.length); }
        const n = done ? all.length : all.length - all.length % 16;
        left = all.slice(n);
        let sent = 0;
        if (n) {
          let p = await open(all.subarray(0, n)); pos += n;
          if (drop) { const d = Math.min(drop, p.length); p = p.subarray(d); drop -= d; }
          p = p.subarray(0, want); want -= p.length; sent = p.length;
          if (sent) c.enqueue(p);
        }
        if (done && want) { c.error(new Error('it ended too early')); return; }
        if (!want) { c.close(); if (!done) reader.cancel().catch(() => {}); return; }
        if (sent) return;
      }
    },
    cancel(why) { return reader.cancel(why); },
  });
  const headers = { 'content-type': type, 'accept-ranges': 'bytes', 'cache-control': 'no-store', 'content-length': String(to - from + 1) };
  if (m) headers['content-range'] = `bytes ${from}-${to}/${size}`;
  return new Response(body, { status: m ? 206 : 200, headers });
}
