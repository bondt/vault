/* VAULT service worker: makes the page installable and shows a notice when offline.
 *
 * Only fonts and icons are cached. The page itself, vault text and files never are:
 * every page load goes to the server, and nothing secret is ever stored on the device.
 * Bump VERSION when you change any file in ASSETS.
 */
const VERSION = 'vault-v5';
const ASSETS = [
  'fonts/SpaceGrotesk-Regular.woff',
  'fonts/SpaceGrotesk-Bold.woff',
  'fonts/JetBrainsMono-Regular.woff',
  'fonts/JetBrainsMono-Bold.woff',
  'icons/icon.svg',
  'icons/icon-192.png',
  'manifest.webmanifest',
];

const OFFLINE = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#0a0a0f"><title>VAULT · Offline</title>
<style>
html{-webkit-text-size-adjust:100%}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;box-sizing:border-box;background:#0a0a0f;color:#f2f2f7;font:18px/1.5 system-ui,sans-serif;text-align:center}
img{width:96px;height:96px}
h1{font-size:28px;margin:16px 0 8px}
p{color:#8a8aa3;margin:0 0 24px}
button{font:700 16px system-ui,sans-serif;border:0;border-radius:14px;padding:14px 22px;background:#c6ff3d;color:#000;cursor:pointer}
</style></head><body><main>
<img src="icons/icon.svg" alt="">
<h1>You're offline</h1>
<p>VAULT needs a connection to open or save a vault.<br>Nothing is stored on this device.</p>
<button onclick="location.reload()">Try again</button>
</main></body></html>`;

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(VERSION).then((c) => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== VERSION).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;                       // form posts go straight to the server
  const url = new URL(req.url);
  if (url.origin !== location.origin) return;

  if (req.mode === 'navigate') {
    if (url.searchParams.has('dl')) return;                // file downloads: hands off
    e.respondWith(fetch(req).catch(() => new Response(OFFLINE, {
      status: 503,
      headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
    })));
    return;
  }

  const path = url.pathname.slice(self.registration.scope.length - location.origin.length);
  if (ASSETS.includes(path)) {
    e.respondWith(caches.match(req).then((hit) => hit || fetch(req)));
  }
});
