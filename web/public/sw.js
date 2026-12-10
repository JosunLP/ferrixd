// ferrix web client service worker: an offline app shell. Hashed build
// assets are cached on first use (they never change); the HTML shell is
// network-first with a cached fallback; everything else (the IRC socket,
// uploads, /config.json, the admin API) is never touched.
//
// It also shows Web Push notifications (draft/webpush): each push carries
// one IRC line (a direct message or a mention), already decrypted by the
// browser (RFC 8291).
const CACHE = 'ferrix-shell-v2';
const SHELL = ['/', '/manifest.webmanifest', '/icon.svg'];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/assets/')) {
    event.respondWith(
      caches.match(request).then(
        (hit) =>
          hit ||
          fetch(request).then((response) => {
            if (response.ok) {
              const copy = response.clone();
              caches.open(CACHE).then((c) => c.put(request, copy));
            }
            return response;
          }),
      ),
    );
    return;
  }
  // Opening an uploaded file in a tab is a navigation too: leave those alone.
  if (url.pathname.startsWith('/files/') || url.pathname === '/upload') return;
  if (request.mode === 'navigate') {
    event.respondWith(
      fetch(request)
        .then((response) => {
          // Only a successful HTML page may become the offline shell.
          if (response.ok && (response.headers.get('Content-Type') ?? '').startsWith('text/html')) {
            const copy = response.clone();
            caches.open(CACHE).then((c) => c.put('/', copy));
          }
          return response;
        })
        .catch(() => caches.match('/')),
    );
  }
});

// --- Web Push -------------------------------------------------------------

// IRC formatting codes (bold, colour, reset, ...) are dropped from previews.
const FORMATTING = /\x03(\d{1,2}(,\d{1,2})?)?|\x04[0-9a-fA-F]{0,6}(,[0-9a-fA-F]{6})?|[\x02\x0f\x11\x16\x1d\x1e\x1f]/g;

/** A notification ({title, body, tag, target}) for one pushed IRC line, or
 * null for anything that is not a PRIVMSG. */
function pushNotification(line) {
  let rest = String(line).replace(/[\r\n]+$/, '');
  if (rest.startsWith('@')) rest = rest.slice(rest.indexOf(' ') + 1).trimStart();
  let nick = '';
  if (rest.startsWith(':')) {
    const end = rest.indexOf(' ');
    if (end === -1) return null;
    nick = rest.slice(1, end).split('!')[0].split('@')[0];
    rest = rest.slice(end + 1).trimStart();
  }
  const space = rest.indexOf(' ');
  if (space === -1 || rest.slice(0, space).toUpperCase() !== 'PRIVMSG') return null;
  rest = rest.slice(space + 1).trimStart();
  const targetEnd = rest.indexOf(' ');
  if (targetEnd === -1) return null;
  const target = rest.slice(0, targetEnd);
  let text = rest.slice(targetEnd + 1).trimStart();
  if (text.startsWith(':')) text = text.slice(1);
  const channel = /^[#&+!]/.test(target);
  const action = /^\x01ACTION /.exec(text);
  text = action ? `* ${nick} ${text.slice(8).replace(/\x01$/, '')}` : text;
  text = text.replace(FORMATTING, '').trim();
  if (!nick || !text) return null;
  const buffer = channel ? target : nick;
  return {
    title: channel ? `${nick} \u00b7 ${target}` : nick,
    body: text.length > 200 ? `${text.slice(0, 199)}\u2026` : text,
    tag: buffer.toLowerCase(),
    target: buffer,
  };
}

/** Whether a window client shows the chat (not an uploaded file's viewer
 * or the admin dashboard). */
function isChat(client) {
  const url = new URL(client.url);
  return url.origin === self.location.origin && (url.pathname === '/' || url.pathname === '/index.html');
}

self.addEventListener('push', (event) => {
  const line = event.data ? event.data.text() : '';
  const note = pushNotification(line);
  if (!note) return;
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((windows) => {
      // The open app shows its own notification; don't double up.
      if (windows.some((w) => isChat(w) && w.visibilityState === 'visible' && w.focused)) return undefined;
      return self.registration.showNotification(note.title, {
        body: note.body,
        tag: note.tag,
        icon: '/icon.svg',
        badge: '/icon.svg',
        data: { target: note.target },
      });
    }),
  );
});

/** How long an open chat has to confirm it took a clicked target. */
const OPEN_ACK_MS = 1500;

/** Send `target` to an open chat; resolves whether the page confirmed it
 * (a page still loading, or of an older build, does not). */
function sendTarget(app, target) {
  return new Promise((resolve) => {
    const channel = new MessageChannel();
    const done = (ok) => {
      clearTimeout(timer);
      channel.port1.close();
      resolve(ok);
    };
    const timer = setTimeout(() => done(false), OPEN_ACK_MS);
    channel.port1.onmessage = () => done(true);
    try {
      app.postMessage({ type: 'ferrix-open', target }, [channel.port2]);
    } catch {
      done(false);
    }
  });
}

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const target = (event.notification.data && event.notification.data.target) || '';
  // A new tab (or a reloaded one) learns the conversation from its address.
  const url = target ? `/#open=${encodeURIComponent(target)}` : '/';
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(async (windows) => {
      const app = windows.find(isChat);
      if (!app) return self.clients.openWindow(url);
      const focused = app.focus().catch(() => undefined);
      if (!target || (await sendTarget(app, target))) return focused;
      // Unconfirmed: load the chat with the target in its address.
      if (typeof app.navigate === 'function') {
        const navigated = await app.navigate(url).catch(() => null);
        if (navigated) return navigated;
      }
      return self.clients.openWindow(url);
    }),
  );
});
