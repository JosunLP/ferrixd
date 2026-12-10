import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';

const origin = 'https://chat.example.org';
const source = readFileSync(resolve(__dirname, '../public/sw.js'), 'utf8');

function loadWorker(windows: Array<{ url: string; focused?: boolean; visibilityState?: string; postMessage?: unknown; focus?: unknown }>) {
  const listeners = new Map<string, (event: unknown) => void>();
  const showNotification = vi.fn(async () => undefined);
  const openWindow = vi.fn(async () => undefined);
  const worker = {
    location: { origin },
    addEventListener: (type: string, listener: (event: unknown) => void) => listeners.set(type, listener),
    clients: { matchAll: vi.fn(async () => windows), openWindow },
    registration: { showNotification },
  };
  new Function('self', source)(worker);

  return {
    showNotification,
    openWindow,
    async dispatch(type: string, event: object) {
      const pending: Promise<unknown>[] = [];
      listeners.get(type)!({ ...event, waitUntil: (work: Promise<unknown>) => pending.push(work) });
      await Promise.all(pending);
    },
  };
}

function windowClient(path: string, focused = true, acks = true) {
  return {
    url: new URL(path, origin).href,
    focused,
    visibilityState: 'visible',
    // A loaded chat confirms the target on the port it was sent.
    postMessage: vi.fn((_: unknown, ports?: MessagePort[]) => {
      if (acks) ports?.[0]?.postMessage('ok');
    }),
    focus: vi.fn(async () => undefined),
    navigate: vi.fn(async () => ({})),
  };
}

describe('service worker notification routing', () => {
  it.each([
    ['focused chat', '/', true, false],
    ['unfocused chat', '/index.html', false, true],
    ['focused viewer', '/files/id/encrypted', true, true],
    ['focused admin', '/admin.html', true, true],
  ] as const)('%s: shows a notification only when the chat cannot show it', async (_, path, focused, shows) => {
    const worker = loadWorker([windowClient(path, focused)]);

    await worker.dispatch('push', { data: { text: () => ':Bob!b@host PRIVMSG #Room :hello' } });

    if (shows) {
      expect(worker.showNotification).toHaveBeenCalledExactlyOnceWith('Bob · #Room', expect.objectContaining({
        body: 'hello',
        tag: '#room',
        data: { target: '#Room' },
      }));
    } else {
      expect(worker.showNotification).not.toHaveBeenCalled();
    }
  });

  it('focuses an existing chat and sends it the selected conversation', async () => {
    const viewer = windowClient('/files/id/encrypted');
    const chat = windowClient('/index.html', false);
    const worker = loadWorker([viewer, chat]);
    const close = vi.fn();

    await worker.dispatch('notificationclick', { notification: { close, data: { target: '#Room' } } });

    expect(close).toHaveBeenCalledTimes(1);
    expect(chat.postMessage).toHaveBeenCalledExactlyOnceWith({ type: 'ferrix-open', target: '#Room' }, [expect.anything()]);
    expect(chat.focus).toHaveBeenCalledTimes(1);
    expect(chat.navigate).not.toHaveBeenCalled();
    expect(viewer.postMessage).not.toHaveBeenCalled();
    expect(worker.openWindow).not.toHaveBeenCalled();
  });

  it('reloads the chat with the target when the page does not confirm it', async () => {
    const chat = windowClient('/', false, false);
    const worker = loadWorker([chat]);

    await worker.dispatch('notificationclick', { notification: { close: vi.fn(), data: { target: '#Room' } } });

    expect(chat.navigate).toHaveBeenCalledExactlyOnceWith('/#open=%23Room');
    expect(worker.openWindow).not.toHaveBeenCalled();
  });

  it.each([
    [{ target: '#Room&friends' }, '/#open=%23Room%26friends'],
    [undefined, '/'],
  ])('opens a new chat window when no chat is open (%j)', async (data, url) => {
    const worker = loadWorker([windowClient('/admin.html')]);

    await worker.dispatch('notificationclick', { notification: { close: vi.fn(), data } });

    expect(worker.openWindow).toHaveBeenCalledExactlyOnceWith(url);
  });
});

describe('service worker file navigation', () => {
  it.each(['/files/id/encrypted', '/upload'])('leaves %s out of the offline shell', async (path) => {
    const worker = loadWorker([]);
    const respondWith = vi.fn();
    const request = new Request(new URL(path, origin));
    Object.defineProperty(request, 'mode', { value: 'navigate' });

    await worker.dispatch('fetch', { request, respondWith });

    expect(respondWith).not.toHaveBeenCalled();
  });
});
