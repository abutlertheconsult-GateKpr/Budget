const CACHE = 'clearpath-v15';
const ASSETS = [
  '/Budget/',
  '/Budget/index.html',
  '/Budget/manifest.json?v=15',
  '/Budget/favicon.ico?v=15',
  '/Budget/favicon.svg?v=15',
  '/Budget/favicon-16.png?v=15',
  '/Budget/favicon-32.png?v=15',
  '/Budget/favicon-48.png?v=15',
  '/Budget/apple-touch-icon.png?v=15',
  '/Budget/icon-192.png?v=15',
  '/Budget/icon-512.png?v=15',
  '/Budget/icon-maskable-512.png?v=15',
  '/Budget/clearpath-brand-lockup.svg?v=1',
  '/Budget/clearpath-mark.svg?v=1'
];

self.addEventListener('install', e => {
  e.waitUntil(
    caches.open(CACHE)
      .then(c => Promise.allSettled(
        ASSETS.map(url => c.add(url).catch(() => {}))
      ))
  );
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys()
      .then(keys => Promise.all(
        keys
          .filter(k => k.startsWith('clearpath-') && k !== CACHE)
          .map(k => caches.delete(k))
      ))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', e => {
  if(e.request.method !== 'GET') return;

  const url = new URL(e.request.url);
  if(url.pathname.endsWith('/version.json')){
    e.respondWith(
      fetch(e.request, { cache: 'no-store' }).catch(() =>
        new Response(
          JSON.stringify({ version: '1' }),
          { status: 503, headers: { 'Content-Type': 'application/json' } }
        )
      )
    );
    return;
  }

  if(e.request.url.includes('supabase.co')) return;
  if(e.request.url.includes('googleapis.com')) return;
  if(e.request.url.includes('jsdelivr.net')) return;

  e.respondWith(
    fetch(e.request)
      .then(resp => {
        if(resp && resp.status === 200 && resp.type === 'basic'){
          const clone = resp.clone();
          caches.open(CACHE).then(c => c.put(e.request, clone));
        }
        return resp;
      })
      .catch(() => caches.match(e.request))
  );
});

self.addEventListener('message', e => {
  if(
    e.data &&
    e.data.type === 'SKIP_WAITING'
  ){
    self.skipWaiting();
  }
});
