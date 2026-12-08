/**
 * 鍵帳PWAのService Worker。静的ファイルをCACHEの名前でキャッシュする。
 * アプリ本体の更新時はCACHE名と各?v=を同時に上げること。
 */
const CACHE = 'kagicho-v22';
const ASSETS = ['./','./index.html','./styles.css?v=11','./app.js?v=22','./csv-import.js?v=16','./password-tools.js?v=21','./sync-plan.js?v=13','./auth.js?v=13','./config.js?v=12','./auth/microsoft-redirect.html','./auth/microsoft-redirect.js','./manifest.webmanifest','./icons/icon.svg'];
self.addEventListener('install', event => event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(ASSETS)).then(() => self.skipWaiting())));
self.addEventListener('activate', event => event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(key => key !== CACHE).map(key => caches.delete(key)))).then(() => self.clients.claim())));

/** アプリ本体(index.html)へのナビゲーションか。認証コールバックなど他のページはindex.htmlとして保存しない。 */
function isAppShell(url) {
  const scopePath = new URL(self.registration.scope).pathname;
  return url.pathname === scopePath || url.pathname === `${scopePath}index.html`;
}

self.addEventListener('fetch', event => {
  if (event.request.method !== 'GET') return;
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;
  if (event.request.mode === 'navigate') {
    const shell = isAppShell(url);
    event.respondWith(fetch(event.request).then(response => {
      if (shell && response.ok) {
        const copy = response.clone();
        caches.open(CACHE).then(cache => cache.put('./index.html', copy));
      }
      return response;
    }).catch(() => shell
      ? caches.match('./index.html')
      : caches.match(event.request, { ignoreSearch: true }).then(cached => cached || caches.match('./index.html'))));
    return;
  }
  event.respondWith(caches.match(event.request).then(cached => {
    const network = fetch(event.request).then(response => {
      // cloneはページが本文を読む前に取る。非同期処理の後だと "body already used" になる
      if (response.ok) {
        const copy = response.clone();
        caches.open(CACHE).then(cache => cache.put(event.request, copy));
      }
      return response;
    });
    return cached || network;
  }));
});
