// SPDX-License-Identifier: Apache-2.0
// Offline cache service worker for nknopen WebUSB PWA.

const CACHE_NAME = 'nknopen-webusb-v2';
const ASSETS = [
  './',
  './index.html',
  './style.css',
  './nkns.js',
  './app.js',
  './locales/en.json',
  './locales/zh-CN.json',
  './manifest.webmanifest',
  './icon.svg',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(ASSETS)).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return;
  event.respondWith(
    caches.match(event.request).then((cached) => cached || fetch(event.request))
  );
});
