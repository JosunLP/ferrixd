import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { encryptFile, encryptedLink } from '../src/filecrypt';
import { t } from '../src/i18n';

const path = '/files/view-test/encrypted';

async function loadViewer() {
  document.body.innerHTML = '<main id="viewer"></main>';
  await import('../src/view');
  return document.querySelector('#viewer')!;
}

describe('encrypted file viewer', () => {
  const originalUrl = location.href;
  const originalTitle = document.title;

  beforeEach(() => {
    vi.resetModules();
    sessionStorage.clear();
    history.replaceState(null, '', path);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    sessionStorage.clear();
    history.replaceState(null, '', originalUrl);
    document.title = originalTitle;
    document.body.replaceChildren();
  });

  it('removes the fragment from the address and still opens the file after a reload', async () => {
    const url = location.href;
    const { body, key } = await encryptFile(new Blob(['image bytes']), 'photo.png', 'image/png');
    history.replaceState(null, '', encryptedLink(url, 'image', key));
    const fetch = vi.fn(async () => new Response(body));
    vi.stubGlobal('fetch', fetch);

    const first = await loadViewer();
    await vi.waitFor(() => expect(first.querySelector('img')?.getAttribute('src')).toMatch(/^blob:/));
    expect(first.querySelector('img')?.alt).toBe('photo.png');
    expect(location.href).toBe(url);
    expect(fetch).toHaveBeenCalledExactlyOnceWith(url, expect.anything());

    vi.resetModules();
    const reloaded = await loadViewer();
    await vi.waitFor(() => expect(reloaded.querySelector('img')?.alt).toBe('photo.png'));
    expect(location.href).toBe(url);
  });

  it('offers a download when the actual type cannot be rendered, even with an image hint', async () => {
    const { body, key } = await encryptFile(new Blob(['document contents']), 'page.html', 'text/html');
    history.replaceState(null, '', encryptedLink(location.href, 'image', key));
    vi.stubGlobal('fetch', vi.fn(async () => new Response(body)));

    const viewer = await loadViewer();
    await vi.waitFor(() => expect(viewer.querySelector('button')?.textContent).toBe(t('viewer.save')));
    expect(viewer.querySelector('h1')?.textContent).toBe('page.html');
    expect(viewer.querySelector('img, audio, video, iframe')).toBeNull();
  });

  it('shows the missing-key message without requesting a file', async () => {
    const fetch = vi.fn();
    vi.stubGlobal('fetch', fetch);

    const viewer = await loadViewer();

    expect(viewer.textContent).toContain(t('viewer.noKey'));
    expect(fetch).not.toHaveBeenCalled();
  });
});
