import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  ENCRYPTED_MIME,
  MAX_FETCH_BYTES,
  decryptFile,
  encryptFile,
  encryptedLink,
  kindOf,
  openEncrypted,
  padme,
  parseEncryptedLink,
  readLimited,
  safeType,
  sanitizeName,
} from '../src/filecrypt';
import { mediaKind, previews } from '../src/ui/format';
import { externalMedia, mayAutoload, setTrustedOrigins } from '../src/trust';
import { upload } from '../src/upload';

const bytes = (n: number, seed = 7) => Uint8Array.from({ length: n }, (_, i) => (i * 31 + seed) & 0xff);

describe('file encryption', () => {
  it('round-trips content, name and type', async () => {
    const content = bytes(5000);
    const { body, key } = await encryptFile(new Blob([content]), 'Urlaub.png', 'image/png');
    expect(body.type).toBe(ENCRYPTED_MIME);
    expect(key).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const sealed = new Uint8Array(await body.arrayBuffer());
    expect(new TextDecoder().decode(sealed.subarray(0, 4))).toBe('FXE1');

    const file = await decryptFile(sealed.buffer, key);
    expect(file.name).toBe('Urlaub.png');
    expect(file.type).toBe('image/png');
    expect(file.blob.type).toBe('image/png');
    expect(new Uint8Array(await file.blob.arrayBuffer())).toEqual(content);
  });

  it('hides the name, the type and the exact size from the server', async () => {
    const { body } = await encryptFile(new Blob([bytes(1000)]), 'secret-plans.pdf', 'application/pdf');
    const sealed = new Uint8Array(await body.arrayBuffer());
    const text = new TextDecoder('latin1').decode(sealed);
    expect(text).not.toContain('secret');
    expect(text).not.toContain('pdf');
    // Padded: two files of nearby sizes give the same ciphertext length.
    const a = await encryptFile(new Blob([bytes(1000)]), 'a', 'x/y');
    const b = await encryptFile(new Blob([bytes(1013)]), 'a', 'x/y');
    expect(a.body.size).toBe(b.body.size);
  });

  it('uses a fresh key and IV for every file', async () => {
    const blob = new Blob([bytes(64)]);
    const one = await encryptFile(blob, 'a', 'text/plain');
    const two = await encryptFile(blob, 'a', 'text/plain');
    expect(one.key).not.toBe(two.key);
    expect(new Uint8Array(await one.body.arrayBuffer())).not.toEqual(new Uint8Array(await two.body.arrayBuffer()));
  });

  it('rejects a wrong key and tampered data', async () => {
    const { body, key } = await encryptFile(new Blob([bytes(100)]), 'a', 'text/plain');
    const sealed = new Uint8Array(await body.arrayBuffer());
    const other = (await encryptFile(new Blob([bytes(1)]), 'b', 'text/plain')).key;
    await expect(decryptFile(sealed.slice().buffer, other)).rejects.toThrow();
    const flipped = sealed.slice();
    flipped[40] = (flipped[40] ?? 0) ^ 1;
    await expect(decryptFile(flipped.buffer, key)).rejects.toThrow();
    const magic = sealed.slice();
    magic[3] = 0x32; // "FXE2": the magic is authenticated too
    await expect(decryptFile(magic.buffer, key)).rejects.toThrow();
  });

  it('never gives a decrypted blob a type that could run script', async () => {
    for (const type of ['text/html', 'image/svg+xml', 'application/xhtml+xml', 'text/xml', 'application/javascript']) {
      expect(safeType(type)).toBe('application/octet-stream');
      const { body, key } = await encryptFile(new Blob(['<script>alert(1)</script>']), 'x', type);
      const file = await decryptFile(await body.arrayBuffer(), key);
      expect(file.blob.type).toBe('application/octet-stream');
    }
    expect(safeType('image/webp')).toBe('image/webp');
    expect(safeType('audio/webm;codecs=opus')).toBe('audio/webm;codecs=opus');
  });

  it('sanitises decrypted names', () => {
    expect(sanitizeName('../../etc/passwd')).toBe('passwd');
    expect(sanitizeName('a"<b>.txt')).toBe('ab.txt');
    expect(sanitizeName('...')).toBe('file');
  });

  it('pads with Padmé', () => {
    expect(padme(1)).toBe(1);
    expect(padme(9)).toBe(10);
    expect(padme(1000)).toBe(1024);
    for (const n of [100, 4097, 1_000_000, 25 * 1024 * 1024]) {
      expect(padme(n)).toBeGreaterThanOrEqual(n);
      expect(padme(n)).toBeLessThanOrEqual(n * 1.125);
    }
  });
});

describe('encrypted links', () => {
  const key = 'A'.repeat(42) + 'w';
  const url = 'https://chat.example.org/files/0123456789abcdef0123456789abcdef/encrypted';

  it('carry the key and kind only in the fragment', () => {
    const link = encryptedLink(url, 'image', key);
    expect(link).toBe(`${url}#fxe1.i.${key}`);
    expect(new URL(link).pathname).not.toContain(key);
    expect(parseEncryptedLink(link)).toEqual({ url, kind: 'image', key });
    expect(parseEncryptedLink(url)).toBeNull();
    expect(parseEncryptedLink(`${url}#fxe1.i.short`)).toBeNull();
    expect(parseEncryptedLink(`javascript:x#fxe1.i.${key}`)).toBeNull();
  });

  it('choose the preview from the kind', () => {
    expect(kindOf('image/jpeg')).toBe('image');
    expect(kindOf('image/svg+xml')).toBe('file');
    expect(kindOf('audio/ogg;codecs=opus')).toBe('audio');
    expect(kindOf('video/mp4')).toBe('video');
    expect(kindOf('application/pdf')).toBe('file');
    expect(mediaKind(encryptedLink(url, 'audio', key))).toBe('audio');
    expect(mediaKind(encryptedLink(url, 'file', key))).toBeNull();
  });

  it('render previews without fetching plaintext URLs', () => {
    setTrustedOrigins('https://chat.example.org/upload');
    const [voice] = previews(`listen ${encryptedLink(url, 'audio', key)}`);
    expect(voice?.classList.contains('voice-player')).toBe(true);
    expect(voice?.querySelector('audio')?.getAttribute('src')).toBeNull();
    const [file] = previews(encryptedLink(url, 'file', key));
    expect(file?.classList.contains('encrypted-file')).toBe(true);
  });

  it('load media from other sites only on request', () => {
    setTrustedOrigins('https://chat.example.org/upload');
    const [image] = previews('look https://tracker.example.net/pixel.png');
    expect(image?.classList.contains('external-media')).toBe(true);
    expect(image?.querySelector('img')).toBeNull();
    const container = document.createElement('div');
    container.append(image as HTMLElement);
    (container.firstElementChild as HTMLButtonElement).click();
    expect(container.querySelector('img')?.getAttribute('src')).toBe('https://tracker.example.net/pixel.png');
    const [own] = previews('https://chat.example.org/files/abc/cat.png');
    expect(own?.querySelector('img')?.getAttribute('src')).toBe('https://chat.example.org/files/abc/cat.png');
  });

  it('preview plain http links only on this page\'s own origin', () => {
    const own = `${location.origin}/files/abc/cat.png`;
    const lookalike = `${location.origin}@evil.test/cat.png`; // host evil.test
    expect(previews(own).length).toBe(1);
    expect(previews(lookalike)).toEqual([]);
  });

  it('load media and avatars from other sites at once when the reader allows it', () => {
    setTrustedOrigins('https://chat.example.org/upload');
    expect(mayAutoload('https://images.example.net/me.png')).toBe(false);
    externalMedia.value = true;
    try {
      expect(mayAutoload('https://images.example.net/me.png')).toBe(true);
      expect(mayAutoload('http://images.example.net/me.png')).toBe(false);
      const [image] = previews('look https://images.example.net/cat.png');
      expect(image?.querySelector('img')?.getAttribute('src')).toBe('https://images.example.net/cat.png');
    } finally {
      externalMedia.value = false;
    }
  });
});

describe('opening encrypted downloads', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('stops reading a body past the limit, whatever its length header says', async () => {
    let pulled = 0;
    let cancelled = false;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled += 1;
        controller.enqueue(new Uint8Array(64));
      },
      cancel() {
        cancelled = true;
      },
    });
    await expect(readLimited(new Response(stream), 200)).rejects.toThrow('file too large');
    expect(cancelled).toBe(true);
    expect(pulled).toBeLessThan(10);
    const declared = new Response('x', { headers: { 'content-length': '999999' } });
    await expect(readLimited(declared, 200)).rejects.toThrow('file too large');
    const small = await readLimited(new Response(new Uint8Array([1, 2, 3])), 200);
    expect([...new Uint8Array(small)]).toEqual([1, 2, 3]);
  });

  it('fetches once for concurrent opens and never sends the fragment or credentials', async () => {
    const url = 'https://chat.example.org/files/shared/encrypted?version=1';
    const { body, key } = await encryptFile(new Blob(['hello']), 'notes.txt', 'text/plain');
    const link = parseEncryptedLink(encryptedLink(url, 'file', key))!;
    const fetch = vi.fn(async () => new Response(body));
    vi.stubGlobal('fetch', fetch);

    const [first, second] = await Promise.all([openEncrypted(link), openEncrypted(link)]);

    expect(fetch).toHaveBeenCalledTimes(1);
    expect(fetch).toHaveBeenCalledWith(url, expect.objectContaining({
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
    }));
    expect(second.objectUrl).toBe(first.objectUrl);
    expect(first.name).toBe('notes.txt');
    expect(await first.blob.text()).toBe('hello');
  });

  it('revokes evicted object URLs only after a grace period and once nothing shows them', async () => {
    const revoke = vi.spyOn(URL, 'revokeObjectURL');
    vi.useFakeTimers();
    const { body, key } = await encryptFile(new Blob(['voice']), 'voice.ogg', 'audio/ogg');
    vi.stubGlobal('fetch', vi.fn(async () => new Response(body)));
    const playing = await openEncrypted({ url: 'https://chat.example.org/files/playing/encrypted', key, kind: 'audio' });
    const audio = document.createElement('audio');
    audio.src = playing.objectUrl;
    document.body.append(audio);
    const others = [];
    for (let i = 0; i < 60; i++) {
      others.push(await openEncrypted({ url: `https://chat.example.org/files/other${i}/encrypted`, key, kind: 'file' }));
    }
    try {
      // Within the grace period nothing is revoked (a consumer may still be
      // about to use an evicted URL).
      await vi.advanceTimersByTimeAsync(5_000);
      expect(revoke).not.toHaveBeenCalled();
      await vi.advanceTimersByTimeAsync(20_000);
      expect(revoke).toHaveBeenCalledWith(others[0]!.objectUrl);
      expect(revoke).not.toHaveBeenCalledWith(playing.objectUrl);
      // Once its element is gone, the preserved URL is released too.
      audio.remove();
      await vi.advanceTimersByTimeAsync(20_000);
      expect(revoke).toHaveBeenCalledWith(playing.objectUrl);
    } finally {
      vi.useRealTimers();
      revoke.mockRestore();
    }
  });

  it('allows retrying after an HTTP failure', async () => {
    const { body, key } = await encryptFile(new Blob(['recovered']), 'recovered.txt', 'text/plain');
    const link = { url: 'https://chat.example.org/files/retry/encrypted', key, kind: 'file' } as const;
    const fetch = vi.fn(async () => new Response(body))
      .mockResolvedValueOnce(new Response(null, { status: 503 }));
    vi.stubGlobal('fetch', fetch);

    await expect(openEncrypted(link)).rejects.toThrow('HTTP 503');
    const opened = await openEncrypted(link);
    expect(await opened.blob.text()).toBe('recovered');
    expect(fetch).toHaveBeenCalledTimes(2);
  });
});

describe('upload', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('refuses to send any data if Web Crypto is unavailable', async () => {
    const fetch = vi.fn();
    vi.stubGlobal('fetch', fetch);
    vi.stubGlobal('crypto', undefined);

    await expect(upload('https://chat.example.org/upload', { token: 'test-token' }, new Blob(['private']), 'notes.txt'))
      .rejects.toMatchObject({ status: 0 });
    expect(fetch).not.toHaveBeenCalled();
  });

  it('refuses a file larger than clients will download', async () => {
    const fetch = vi.fn();
    vi.stubGlobal('fetch', fetch);
    const huge = { size: MAX_FETCH_BYTES + 1, type: 'video/mp4' } as Blob;

    await expect(upload('https://chat.example.org/upload', { token: 'test-token' }, huge, 'big.mp4'))
      .rejects.toMatchObject({ status: 413 });
    expect(fetch).not.toHaveBeenCalled();
  });

  it('sends only ciphertext and keeps the key out of the request', async () => {
    const requests: { url: string; init: RequestInit }[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init: RequestInit) => {
        requests.push({ url, init });
        return new Response('', { status: 201, headers: { Location: '/files/0123456789abcdef0123456789abcdef/encrypted' } });
      }),
    );
    const link = await upload('https://chat.example.org/upload', { account: 'alice', password: 'pw' }, new Blob(['hello'], { type: 'text/plain' }), 'notes.txt');
    const parsed = parseEncryptedLink(link);
    expect(parsed?.url).toBe('https://chat.example.org/files/0123456789abcdef0123456789abcdef/encrypted');
    expect(parsed?.kind).toBe('file');

    const [req] = requests;
    const headers = req?.init.headers as Record<string, string>;
    expect(headers['Content-Type']).toBe(ENCRYPTED_MIME);
    expect(Object.keys(headers)).not.toContain('Content-Disposition');
    const sent = new Uint8Array(await (req?.init.body as Blob).arrayBuffer());
    const wire = `${req?.url} ${JSON.stringify(headers)} ${new TextDecoder('latin1').decode(sent)}`;
    expect(wire).not.toContain(parsed?.key);
    expect(wire).not.toContain('notes');
    expect(wire).not.toContain('hello');

    const file = await decryptFile(sent.buffer, parsed?.key ?? '');
    expect(file.name).toBe('notes.txt');
    expect(await file.blob.text()).toBe('hello');
  });
});
