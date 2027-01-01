// svrnty Service Worker — offline-first, local-first
//
// v2 (2026-08-11): fixes the "stuck on RESOLVING…" trap.
// The old v1 served the HTML document and build chunks CACHE-FIRST, so after a
// redeploy (new /_next chunk hashes) a returning browser kept serving the old
// cached shell, which then requested chunk hashes that no longer exist → the
// client bundle never loaded → React never hydrated → the page froze on the
// server-rendered "RESOLVING…" placeholder. Because sw.js itself never changed,
// the browser never saw a new worker, so the stale cache was frozen forever.
//
// Fix: the app shell (navigations) and versioned build assets are NETWORK-FIRST
// (always current when online; cached copy is only a last-known-good offline
// fallback). Truly-static assets (icons, manifest) stay cache-first. Bumping
// CACHE_NAME forces every existing browser to install this worker, and the
// activate handler then deletes the poisoned v1 cache.
const CACHE_NAME = 'svrnty-v6'; // v6: the store holds a closed list only (below); v5: nothing under /api/satellite/ is handled; v4: notificationclick (phase 1 mail notifications). Bump so browsers install this worker and activate purges the old cache
//
// v6: WHAT MAY BE STORED is a closed list: the three STATIC_ASSETS by exact path with no query, build files under /_next/static/, and the shell "/" fetched with no query. Nothing else is
// handled at all. Before v6 every ok /api/ GET was stored (the mailbox check with its mailbox id in the address, contact and signal answers) and, offline or with the relay gone, served back as a
// live 200; every page was stored under its full address, so /c/<code> and /u/<name> stayed readable on a locked device. Because nothing private is written, a lock has nothing to clear.

// Only genuinely-static, rarely-changing assets are pre-cached. The HTML
// document is deliberately NOT pre-cached — it must always come from the network
// so it references the current build's chunk hashes.
const STATIC_ASSETS = [
  '/manifest.json',
  '/icon-192.svg',
  '/icon-512.svg',
];

// Install: pre-cache the static shell and activate immediately.
self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(STATIC_ASSETS))
  );
  self.skipWaiting();
});

// Delete every cache that isn't the current version.
function purgeOtherCaches() {
  return caches
    .keys()
    .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))));
}

// Activate: purge the old caches (everything an earlier worker stored), then take control of open clients so the fix applies without a full close.
self.addEventListener('activate', (event) => {
  event.waitUntil(purgeOtherCaches().then(() => self.clients.claim()));
});

function store(key, response) {
  const clone = response.clone();
  return caches.open(CACHE_NAME).then((cache) => cache.put(key, clone));
}

function matchOwn(key) {
  return caches.open(CACHE_NAME).then((cache) => cache.match(key));
}

// App shell: network-first. Only "/" with no query is stored (the page is rendered per request and a query can end up in its bytes), and only an ok, unredirected answer. Every page falls back to
// the stored shell when the network fails.
function shell(request, url) {
  return fetch(request)
    .then((response) => {
      if (url.pathname === '/' && url.search === '' && response && response.ok && !response.redirected) store(request, response);
      return response;
    })
    .catch(() => matchOwn('/').then((cached) => cached || Response.error()));
}

// Build files: network-first so a redeploy can never strand a browser on dead chunk hashes; the stored copy is an offline fallback only.
function buildFile(request) {
  return fetch(request)
    .then((response) => {
      if (response && response.ok) store(request, response);
      return response;
    })
    .catch(() => matchOwn(request).then((cached) => cached || Response.error()));
}

// The fixed static files: cache-first with network fallback.
function staticAsset(request) {
  return matchOwn(request).then((cached) => {
    if (cached) return cached;
    return fetch(request).then((response) => {
      if (response && response.ok) store(request, response);
      return response;
    });
  });
}

self.addEventListener('fetch', (event) => {
  const { request } = event;

  // Only handle GETs; let the browser deal with everything else.
  if (request.method !== 'GET') return;

  const url = new URL(request.url);

  // Another origin: not handled.
  if (url.origin !== self.location.origin) return;

  // NOTHING under /api/ is handled, and this rule comes before the page rule. An /api/ answer is private (the mailbox check, contacts, signals, the satellite's allowed list and trust answers):
  // it must never sit in plaintext in Cache Storage, and an old copy served when the network fails would be read as a live answer. Let the browser fetch it plainly: a failure stays a failure.
  if (url.pathname === '/api' || url.pathname.startsWith('/api/')) return;

  const accept = request.headers.get('accept') || '';
  const isNavigation = request.mode === 'navigate' || accept.includes('text/html');

  // App shell (HTML documents): NEVER serve a stale shell. A page load also purges again: a write the old worker had in flight at takeover can recreate its cache after activate.
  if (isNavigation) {
    event.waitUntil(purgeOtherCaches());
    event.respondWith(shell(request, url));
    return;
  }

  if (url.pathname.startsWith('/_next/static/')) {
    event.respondWith(buildFile(request));
    return;
  }

  if (url.search === '' && STATIC_ASSETS.includes(url.pathname)) {
    event.respondWith(staticAsset(request));
    return;
  }

  // Everything else (?_rsc= page data, /_next/image, /_next/data, any other file) is not handled.
});

// Phase 1 mail notifications (opt-in): a tap on "New note" focuses an open svrnty tab, or opens one (the app shows the Notes tab dot).
// Same-origin only: the target URL is fixed here, never taken from the notification's data.
self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const target = new URL('/', self.location.origin).href;
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((wins) => {
      for (const w of wins) {
        if (new URL(w.url).origin === self.location.origin && 'focus' in w) return w.focus();
      }
      return self.clients.openWindow ? self.clients.openWindow(target) : undefined;
    })
  );
});
