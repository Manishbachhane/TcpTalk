const CACHE_NAME = "wifi-chat-shell-v12";
const APP_SHELL = [
  "/",
  "/manifest.json",
  "/js/pin-security.js",
  "/js/offline-store.js",
  "/js/bluetooth-client.js",
  "/js/reactions-fx.js",
  "/vendor/emoji-picker/index.js",
  "/vendor/emoji-data/data.json",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(APP_SHELL)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // Never cache PIN or dynamic API endpoints
  if (url.pathname.startsWith("/api/pin/") || url.pathname.startsWith("/api/network")) {
    return;
  }

  // Network-first for HTML, /js/* & /api/gifs so updates apply immediately when online; cache-first for /vendor/*
  if (url.pathname === "/" || url.pathname === "/api/gifs" || url.pathname.startsWith("/js/")) {
    event.respondWith(
      fetch(req)
        .then((res) => {
          const clone = res.clone();
          caches.open(CACHE_NAME).then((c) => c.put(req, clone)).catch(() => {});
          return res;
        })
        .catch(() => caches.match(req))
    );
    return;
  }

  event.respondWith(
    caches.match(req).then((cached) => {
      if (cached) return cached;
      return fetch(req).then((res) => {
        if (res && res.ok) {
          const clone = res.clone();
          caches.open(CACHE_NAME).then((c) => c.put(req, clone)).catch(() => {});
        }
        return res;
      });
    })
  );
});
