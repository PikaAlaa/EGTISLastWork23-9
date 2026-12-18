/* ETIS service worker (docs/design/pwa-v1.md).
 * Caches only the console's own static files so the installed app opens quickly and shows
 * its shell offline. It never touches /api/ (scans always go to the live server and are
 * never cached), never caches other origins, and never stores what the user typed. */
const CACHE = 'etis-shell-v1';
const SHELL = ['/', '/scan', '/manifest.webmanifest', '/icon-192.png', '/icon-512.png', '/favicon.svg'];

self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', event => {
  event.waitUntil(caches.keys()
    .then(keys => Promise.all(keys.filter(key => key !== CACHE).map(key => caches.delete(key))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', event => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin || url.pathname.startsWith('/api/')) return;
  if (request.mode === 'navigate') {
    // Pages: live first (a shared ?text=… never enters the cache), cached shell when offline.
    event.respondWith(fetch(request).catch(() => caches.match('/scan').then(hit => hit || caches.match('/'))));
    return;
  }
  if (url.pathname.startsWith('/assets/')) {
    // Built files have content hashes in their names, so a cached copy is always correct.
    event.respondWith(caches.match(request).then(hit => hit || fetch(request).then(response => {
      if (response.ok) { const copy = response.clone(); caches.open(CACHE).then(cache => cache.put(request, copy)); }
      return response;
    })));
  }
});
