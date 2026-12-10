/**
 * The viewer for end-to-end encrypted uploads. The server answers a browser
 * tab opening `/files/<id>/encrypted#fxe1.…` with this page: it reads the
 * key from the fragment (which the server never sees), fetches the
 * ciphertext, decrypts it here and shows or saves it.
 */

import './view.css';
import { type OpenedFile, openEncrypted, parseEncryptedLink, saveFile } from './filecrypt';
import { i18n, t } from './i18n';

const root = document.getElementById('viewer') as HTMLElement;

function el<K extends keyof HTMLElementTagNameMap>(tag: K, props: Partial<HTMLElementTagNameMap[K]> = {}, ...children: (Node | string)[]): HTMLElementTagNameMap[K] {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

function show(...children: (Node | string)[]): void {
  root.replaceChildren(el('div', { className: 'card' }, ...children));
}

function present(file: OpenedFile): void {
  const kind = file.blob.type.split('/')[0];
  const media =
    kind === 'image'
      ? el('img', { src: file.objectUrl, alt: file.name })
      : kind === 'audio'
        ? el('audio', { src: file.objectUrl, controls: true })
        : kind === 'video'
          ? el('video', { src: file.objectUrl, controls: true })
          : null;
  const save = el('button', { type: 'button', className: 'primary' }, t('viewer.save'));
  save.addEventListener('click', () => saveFile(file));
  document.title = file.name;
  show(
    el('h1', {}, file.name),
    el('p', { className: 'badge' }, t('viewer.encrypted')),
    ...(media ? [media] : []),
    save,
  );
}

async function main(): Promise<void> {
  document.documentElement.lang = i18n.$locale.value;
  // The key leaves the address bar (and history) below; this tab keeps it
  // in session storage so a reload still works. Closing the tab drops it.
  const storeKey = `ferrix.view:${location.pathname}`;
  let link = parseEncryptedLink(location.href);
  try {
    if (link) sessionStorage.setItem(storeKey, location.hash);
    else {
      const hash = sessionStorage.getItem(storeKey);
      if (hash) link = parseEncryptedLink(`${location.origin}${location.pathname}${hash}`);
    }
  } catch {
    // Storage unavailable: a reload needs the original link.
  }
  if (!link) {
    show(el('h1', {}, t('viewer.title')), el('p', {}, t('viewer.noKey')));
    return;
  }
  // The key is in memory now; keep it out of the address bar and history.
  history.replaceState(null, '', location.pathname);
  show(el('h1', {}, t('viewer.title')), el('p', { className: 'muted' }, t('viewer.decrypting')));
  try {
    present(await openEncrypted(link));
  } catch {
    show(el('h1', {}, t('viewer.title')), el('p', {}, t('viewer.failed')));
  }
}

void main();
