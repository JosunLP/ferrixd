/**
 * Admin dashboard widgets: toasts, the activity log, modal dialogs (instead
 * of `window.prompt`/`confirm`), searchable sortable tables with bulk
 * actions and CSV export, stat cards and the live chart.
 */

import { persistedSignal, signal } from '@bquery/bquery/reactive';

import { h, icon } from '../ui/dom';
import { errorText, sessionGeneration } from './api';
import { type Level, POLL_MS, type Rate, type Sortable, csvField, fmtRate, generatePassword, linePath, matchesQuery, sortRows, toCsv } from './util';

// ----- toasts and activity -----------------------------------------------------

export interface Toast {
  id: number;
  text: string;
  kind: 'ok' | 'error' | 'info';
}

export const toasts = signal<Toast[]>([]);
let toastId = 0;

export function notify(text: string, kind: Toast['kind'] = 'ok'): void {
  const id = ++toastId;
  toasts.value = [...toasts.peek(), { id, text, kind }].slice(-4);
  setTimeout(() => dismissToast(id), kind === 'error' ? 9000 : 5000);
}

export function dismissToast(id: number): void {
  toasts.value = toasts.peek().filter((t) => t.id !== id);
}

export interface Activity {
  time: number;
  action: string;
  ok: boolean;
  detail: string;
}

/** What this browser did through the dashboard (newest first, capped). */
export const activity = persistedSignal<Activity[]>('ferrix.admin.activity', []);

export function record(action: string, ok: boolean, detail: string): void {
  activity.value = [{ time: Date.now(), action, ok, detail }, ...activity.peek()].slice(0, 300);
}

/**
 * Run an operation with feedback: a toast, an activity entry and, on
 * success, `after` (usually a refresh). Resolves to whether it worked.
 */
export async function act<T>(action: string, fn: () => Promise<T>, after?: (result: T) => void, describe?: (result: T) => string): Promise<boolean> {
  // Feedback belongs to the session that started the operation: once it has
  // ended (the login screen is the notice), nothing is shown to the next one.
  const session = sessionGeneration();
  try {
    const result = await fn();
    if (session !== sessionGeneration()) return true;
    const detail = describe?.(result) ?? 'done';
    record(action, true, detail);
    notify(`${action}: ${detail}`);
    after?.(result);
    return true;
  } catch (err) {
    if (session !== sessionGeneration()) return false;
    record(action, false, errorText(err));
    notify(`${action}: ${errorText(err)}`, 'error');
    return false;
  }
}

// ----- dialogs -----------------------------------------------------------------

export interface Field {
  name: string;
  label: string;
  type?: 'text' | 'password' | 'email' | 'select' | 'textarea' | 'checkbox';
  value?: string;
  placeholder?: string;
  required?: boolean;
  options?: [string, string][];
  hint?: string;
  autocomplete?: string;
  /** Offer a "Generate" button (password fields). */
  generate?: boolean;
  maxlength?: number;
}

export interface DialogOptions {
  title: string;
  description?: string | Node | undefined;
  fields?: Field[];
  confirmLabel?: string;
  danger?: boolean;
  /** The user must type this text before confirming (irreversible actions). */
  typeToConfirm?: string;
  /** A live line under the fields (e.g. how many users a ban would hit). */
  preview?: (values: Record<string, string>) => string;
  /** An error message, or null when the values are acceptable. */
  validate?: (values: Record<string, string>) => string | null;
  /** React to edits, e.g. to rewrite one field when another changes. */
  onInput?: (values: Record<string, string>, set: (name: string, value: string) => void, changed: string) => void;
  wide?: boolean;
}

function fieldValues(form: HTMLFormElement, fields: Field[]): Record<string, string> {
  const values: Record<string, string> = {};
  for (const field of fields) {
    const el = form.elements.namedItem(field.name) as HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement | null;
    if (!el) continue;
    values[field.name] = field.type === 'checkbox' ? ((el as HTMLInputElement).checked ? 'on' : '') : el.value;
  }
  return values;
}

function fieldControl(field: Field, id: string): HTMLElement {
  const common = { id, name: field.name, required: field.required, placeholder: field.placeholder, autocomplete: field.autocomplete ?? 'off', maxlength: field.maxlength };
  switch (field.type) {
    case 'select':
      return h('select', { id, name: field.name }, ...(field.options ?? []).map(([value, label]) => h('option', { value, selected: value === field.value }, label)));
    case 'textarea': {
      const area = h('textarea', { ...common, rows: 4 });
      area.value = field.value ?? '';
      return area;
    }
    case 'checkbox':
      return h('input', { id, name: field.name, type: 'checkbox', checked: field.value === 'on' });
    default: {
      const input = h('input', { ...common, type: field.type ?? 'text', spellcheck: 'false' });
      input.value = field.value ?? '';
      if (field.type !== 'password') return input;
      const reveal = h('button', { type: 'button', class: 'ghost', 'aria-pressed': 'false', title: 'Show password' }, 'Show');
      // One place sets the field, the label and `aria-pressed` together.
      const setShown = (shown: boolean) => {
        input.type = shown ? 'text' : 'password';
        reveal.textContent = shown ? 'Hide' : 'Show';
        reveal.setAttribute('aria-pressed', String(shown));
      };
      reveal.addEventListener('click', () => setShown(input.type !== 'text'));
      const generate = field.generate
        ? h('button', {
            type: 'button',
            class: 'ghost',
            onclick: () => {
              input.value = generatePassword();
              setShown(true);
              input.dispatchEvent(new Event('input', { bubbles: true }));
              input.select();
            },
          }, 'Generate')
        : null;
      return h('div', { class: 'row password-row' }, input, reveal, generate);
    }
  }
}

let dialogSeq = 0;

/** A modal form; resolves to the entered values, or null when cancelled. */
export function formDialog(options: DialogOptions): Promise<Record<string, string> | null> {
  const fields = options.fields ?? [];
  const seq = ++dialogSeq;
  return new Promise((resolve) => {
    let settled = false;
    const error = h('p', { class: 'field-error', role: 'alert', hidden: true });
    const preview = h('p', { class: 'dialog-preview muted small', 'aria-live': 'polite', hidden: !options.preview });
    const confirmInput = options.typeToConfirm
      ? h('input', { id: `dlg${seq}-confirm`, autocomplete: 'off', spellcheck: 'false', 'aria-describedby': `dlg${seq}-confirm-hint` })
      : null;
    const submit = h('button', { type: 'submit', class: options.danger ? 'danger primary-danger' : 'primary' }, options.confirmLabel ?? 'OK');
    const cancel = h('button', { type: 'button', class: 'ghost' }, 'Cancel');
    const form = h(
      'form',
      { class: 'dialog-form', novalidate: true },
      h('h2', { id: `dlg${seq}-title` }, options.title),
      options.description ? h('div', { class: 'dialog-description muted' }, options.description) : null,
      ...fields.map((field, i) => {
        const id = `dlg${seq}-f${i}`;
        const control = fieldControl(field, id);
        if (field.type === 'checkbox') {
          return h('div', { class: 'field inline' }, control, h('label', { for: id }, field.label), field.hint ? h('span', { class: 'muted small' }, field.hint) : null);
        }
        return h('div', { class: 'field' }, h('label', { for: id }, field.label), control, field.hint ? h('p', { class: 'muted small hint-text' }, field.hint) : null);
      }),
      confirmInput
        ? h('div', { class: 'field' }, h('label', { for: `dlg${seq}-confirm`, id: `dlg${seq}-confirm-hint` }, `Type ${options.typeToConfirm} to confirm`), confirmInput)
        : null,
      preview,
      error,
      h('div', { class: 'row end' }, cancel, submit),
    );
    const dialog = h('dialog', { class: `admin-dialog${options.wide ? ' wide' : ''}`, 'aria-labelledby': `dlg${seq}-title` }, form);

    const set = (name: string, value: string) => {
      const el = form.elements.namedItem(name) as HTMLInputElement | null;
      if (el) el.value = value;
    };
    const update = (e?: Event) => {
      const changed = (e?.target as HTMLInputElement | undefined)?.name ?? '';
      if (e && options.onInput) options.onInput(fieldValues(form, fields), set, changed);
      const values = fieldValues(form, fields);
      if (options.preview) preview.textContent = options.preview(values);
      if (confirmInput) submit.disabled = confirmInput.value.trim() !== options.typeToConfirm;
    };
    form.addEventListener('input', update);
    form.addEventListener('change', update);

    const finish = (result: Record<string, string> | null) => {
      if (settled) return;
      settled = true;
      if (dialog.open) dialog.close();
      dialog.remove();
      resolve(result);
    };
    cancel.addEventListener('click', () => finish(null));
    dialog.addEventListener('cancel', (e) => {
      e.preventDefault();
      finish(null);
    });
    dialog.addEventListener('close', () => finish(null));
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const values = fieldValues(form, fields);
      const missing = fields.find((f) => f.required && !values[f.name]?.trim());
      const problem = missing ? `${missing.label} is required.` : (options.validate?.(values) ?? null);
      if (confirmInput && confirmInput.value.trim() !== options.typeToConfirm) return;
      if (problem) {
        error.textContent = problem;
        error.hidden = false;
        return;
      }
      finish(values);
    });

    document.body.append(dialog);
    if (typeof dialog.showModal === 'function') dialog.showModal();
    else dialog.setAttribute('open', '');
    update();
    const first = form.querySelector<HTMLElement>('input, select, textarea');
    (first ?? submit).focus();
  });
}

/** A yes/no question; resolves to true when confirmed. */
export async function confirmDialog(title: string, description: string, options: { confirmLabel?: string; danger?: boolean; typeToConfirm?: string } = {}): Promise<boolean> {
  return (await formDialog({ title, description, ...options })) !== null;
}

/** Close every dashboard dialog (the session ended): a form dialog counts
 * as cancelled, so no old action carries on. */
export function closeAllDialogs(): void {
  for (const dialog of document.querySelectorAll<HTMLDialogElement>('dialog.admin-dialog')) {
    // close() fires `close`, which resolves the dialog's promise.
    if (dialog.open && typeof dialog.close === 'function') dialog.close();
    else dialog.dispatchEvent(new Event('close'));
    dialog.remove();
  }
}

/** Show read-only content (details, JSON) in a dialog. */
export function infoDialog(title: string, ...content: Node[]): Promise<void> {
  const seq = ++dialogSeq;
  return new Promise((resolve) => {
    const close = h('button', { type: 'button', class: 'primary' }, 'Close');
    const dialog = h('dialog', { class: 'admin-dialog wide', 'aria-labelledby': `dlg${seq}-title` }, h('div', { class: 'dialog-form' }, h('h2', { id: `dlg${seq}-title` }, title), ...content, h('div', { class: 'row end' }, close)));
    const finish = () => {
      if (dialog.open) dialog.close();
      dialog.remove();
      resolve();
    };
    close.addEventListener('click', finish);
    dialog.addEventListener('close', finish);
    document.body.append(dialog);
    if (typeof dialog.showModal === 'function') dialog.showModal();
    else dialog.setAttribute('open', '');
    close.focus();
  });
}

/** A definition list of label/value pairs. */
export function details(pairs: [string, string | Node][]): HTMLElement {
  const dl = h('dl', { class: 'details' });
  for (const [k, v] of pairs) dl.append(h('dt', {}, k), h('dd', {}, v));
  return dl;
}

// ----- tables ------------------------------------------------------------------

export interface Column<T> {
  key: string;
  label: string;
  value: (row: T) => Sortable;
  cell?: (row: T) => Node | string;
  numeric?: boolean;
  sortable?: boolean;
  /** Leave out of CSV exports (e.g. action-only columns). */
  noExport?: boolean;
}

export interface Filter<T> {
  label: string;
  options: [string, string, (row: T) => boolean][];
}

export interface BulkAction<T> {
  label: string;
  danger?: boolean;
  run: (rows: T[]) => void | Promise<void>;
}

export interface TableOptions<T> {
  /** Remembers sort, search and filter across refreshes. */
  id: string;
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  /** Drop the selection when fresh rows arrive: for rows whose key may pass
   * to another object between loads (a nick taken by another connection). */
  freshSelection?: boolean;
  empty?: string;
  query?: string;
  onQuery?: (query: string) => void;
  filter?: Filter<T>;
  actions?: (row: T) => (Node | null | false)[];
  bulk?: BulkAction<T>[];
  exportName?: string;
  rowClass?: (row: T) => string;
  defaultSort?: { key: string; desc?: boolean };
  toolbar?: Node[];
  /** More text the search should find that no column shows. */
  searchExtra?: (row: T) => Sortable[];
}

interface TableState {
  sort?: { key: string; desc: boolean };
  query: string;
  filter: string;
  /** Ticked rows, kept across re-renders (auto-refresh). */
  selected: Set<string>;
}

const tableStates = new Map<string, TableState>();

/** Set a table's remembered search (navigation from another section). */
export function setTableQuery(id: string, query: string): void {
  const state = tableStates.get(id);
  if (state) state.query = query;
}

/** Forget remembered table state (tests, logout). */
export function resetTableState(): void {
  tableStates.clear();
}

export function download(filename: string, text: string, type = 'text/csv'): void {
  const url = URL.createObjectURL(new Blob([text], { type: `${type};charset=utf-8` }));
  const a = h('a', { href: url, download: filename, hidden: true });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** A searchable, sortable table with optional filter, row actions, bulk actions and CSV export. */
export function dataTable<T>(options: TableOptions<T>): HTMLElement {
  const state = tableStates.get(options.id) ?? {
    query: '',
    filter: options.filter?.options[0]?.[0] ?? '',
    selected: new Set<string>(),
    ...(options.defaultSort ? { sort: { key: options.defaultSort.key, desc: options.defaultSort.desc ?? false } } : {}),
  };
  if (options.query !== undefined && options.query !== '') state.query = options.query;
  tableStates.set(options.id, state);
  // A refresh keeps the selection, minus rows that are gone (or all of it,
  // where a key may now name another row).
  if (options.freshSelection) state.selected.clear();
  const selected = state.selected;
  const present = new Set(options.rows.map(options.rowKey));
  for (const key of [...selected]) if (!present.has(key)) selected.delete(key);

  const search = h('input', { type: 'search', class: 'table-search', placeholder: 'Search…', 'aria-label': 'Search table', 'data-admin-search': '', spellcheck: 'false' });
  search.value = state.query;
  const count = h('span', { class: 'muted small table-count', 'aria-live': 'polite' });
  const filterSelect = options.filter
    ? h('select', { 'aria-label': options.filter.label, class: 'table-filter' }, ...options.filter.options.map(([value, label]) => h('option', { value, selected: value === state.filter }, label)))
    : null;
  const bulkBar = h('div', { class: 'bulk-bar', hidden: true });
  const headRow = h('tr', {});
  const body = h('tbody', {});
  const hasBulk = !!options.bulk?.length;
  const selectAll = hasBulk ? h('input', { type: 'checkbox', 'aria-label': 'Select all visible rows' }) : null;
  // On phones the header row is hidden (rows become cards): the toolbar
  // carries the sort order and select-all there instead.
  const selectAllMobile = hasBulk ? h('input', { type: 'checkbox' }) : null;
  const sortable = options.columns.filter((c) => c.sortable !== false);
  const sortSelect = sortable.length
    ? h(
        'select',
        { class: 'table-sort mobile-only', 'aria-label': 'Sort by' },
        // Without a default sort the rows come in the server's order: the
        // control says so instead of naming a sort that did not happen.
        ...(options.defaultSort ? [] : [h('option', { value: '' }, 'Server order')]),
        ...sortable.flatMap((c) => [
          h('option', { value: `${c.key}:asc` }, `${c.label} ↑`),
          h('option', { value: `${c.key}:desc` }, `${c.label} ↓`),
        ]),
      )
    : null;
  const syncSortSelect = () => {
    if (sortSelect) sortSelect.value = state.sort ? `${state.sort.key}:${state.sort.desc ? 'desc' : 'asc'}` : '';
  };

  const visible = (): T[] => {
    const filterFn = options.filter?.options.find(([value]) => value === state.filter)?.[2];
    // Search values are only gathered for a query (some cost a scan).
    const query = state.query.trim();
    let rows = options.rows.filter((row) => (!filterFn || filterFn(row)) && (!query || matchesQuery([...options.columns.map((c) => c.value(row)), ...(options.searchExtra?.(row) ?? [])], state.query)));
    const sortCol = state.sort && options.columns.find((c) => c.key === state.sort?.key);
    if (sortCol && state.sort) rows = sortRows(rows, sortCol.value, state.sort.desc);
    return rows;
  };

  const renderBulk = () => {
    if (!hasBulk) return;
    const chosen = options.rows.filter((row) => selected.has(options.rowKey(row)));
    bulkBar.hidden = chosen.length === 0;
    bulkBar.replaceChildren(
      h('strong', {}, `${chosen.length} selected`),
      ...(options.bulk ?? []).map((action) => h('button', { type: 'button', class: action.danger ? 'danger' : '', onclick: () => void Promise.resolve(action.run(chosen)) }, action.label)),
      // The bar (and this button) hides: focus goes to the search field
      // rather than being lost.
      h('button', { type: 'button', class: 'link', onclick: () => { selected.clear(); render(); search.focus(); } }, 'Clear selection'),
    );
  };

  const renderHead = () => {
    syncSortSelect();
    headRow.replaceChildren();
    if (selectAll) headRow.append(h('th', { class: 'select' }, selectAll));
    for (const col of options.columns) {
      const sorted = state.sort?.key === col.key;
      const th = h('th', { scope: 'col', class: col.numeric ? 'num' : '', 'aria-sort': sorted ? (state.sort?.desc ? 'descending' : 'ascending') : col.sortable === false ? undefined : 'none' });
      if (col.sortable === false) th.append(col.label);
      else {
        th.append(
          h('button', {
            type: 'button',
            class: 'sort',
            'data-key': col.key,
            onclick: () => {
              state.sort = state.sort?.key === col.key ? { key: col.key, desc: !state.sort.desc } : { key: col.key, desc: !!col.numeric };
              renderHead();
              render();
              // The header was rebuilt: keep focus on this column's button,
              // so Space reverses the order again.
              [...headRow.querySelectorAll<HTMLButtonElement>('button.sort')].find((b) => b.dataset.key === col.key)?.focus();
            },
          }, col.label, h('span', { class: 'sort-mark', 'aria-hidden': 'true' }, sorted ? (state.sort?.desc ? '▼' : '▲') : '↕')),
        );
      }
      headRow.append(th);
    }
    if (options.actions) headRow.append(h('th', { scope: 'col', class: 'col-actions' }, h('span', { class: 'sr-only' }, 'Actions')));
  };

  const render = () => {
    const rows = visible();
    count.textContent = rows.length === options.rows.length ? `${options.rows.length} total` : `${rows.length} of ${options.rows.length}`;
    if (!rows.length) {
      const span = options.columns.length + (options.actions ? 1 : 0) + (hasBulk ? 1 : 0);
      body.replaceChildren(h('tr', { class: 'empty' }, h('td', { colspan: span }, options.rows.length ? 'No rows match the search.' : (options.empty ?? 'Nothing here.'))));
    } else {
      body.replaceChildren(
        ...rows.map((row) => {
          const key = options.rowKey(row);
          const tr = h('tr', { class: options.rowClass?.(row) ?? '' });
          if (hasBulk) {
            const box = h('input', { type: 'checkbox', 'aria-label': `Select ${key}`, checked: selected.has(key) });
            box.addEventListener('change', () => {
              if (box.checked) selected.add(key);
              else selected.delete(key);
              renderBulk();
              syncSelectAll(rows);
            });
            tr.append(h('td', { class: 'select' }, box));
          }
          for (const col of options.columns) {
            const content = col.cell ? col.cell(row) : (() => { const v = col.value(row); return v === null || v === undefined || v === '' ? '—' : String(v); })();
            tr.append(h('td', { class: col.numeric ? 'num' : '', 'data-label': col.label }, content));
          }
          if (options.actions) tr.append(h('td', { class: 'col-actions' }, h('div', { class: 'row-actions' }, ...options.actions(row).filter((n): n is Node => !!n))));
          return tr;
        }),
      );
    }
    syncSelectAll(rows);
    renderBulk();
  };

  const syncSelectAll = (rows: T[]) => {
    const keys = rows.map(options.rowKey);
    const chosen = keys.filter((k) => selected.has(k)).length;
    for (const box of [selectAll, selectAllMobile]) {
      if (!box) continue;
      box.checked = keys.length > 0 && chosen === keys.length;
      box.indeterminate = chosen > 0 && chosen < keys.length;
    }
  };

  for (const box of [selectAll, selectAllMobile]) {
    box?.addEventListener('change', () => {
      for (const row of visible()) {
        const key = options.rowKey(row);
        if (box.checked) selected.add(key);
        else selected.delete(key);
      }
      render();
    });
  }
  sortSelect?.addEventListener('change', () => {
    const [key, dir] = sortSelect.value.split(':');
    if (key) state.sort = { key, desc: dir === 'desc' };
    else delete state.sort;
    renderHead();
    render();
  });
  search.addEventListener('input', () => {
    state.query = search.value;
    options.onQuery?.(search.value.trim());
    render();
  });
  search.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && search.value) {
      e.stopPropagation();
      search.value = '';
      search.dispatchEvent(new Event('input'));
    }
  });
  filterSelect?.addEventListener('change', () => {
    state.filter = filterSelect.value;
    render();
  });

  const exportButton = options.exportName
    ? h('button', {
        type: 'button',
        class: 'ghost',
        title: 'Download the visible rows as CSV',
        onclick: () => {
          const cols = options.columns.filter((c) => !c.noExport);
          download(`${options.exportName}-${new Date().toISOString().slice(0, 10)}.csv`, toCsv(cols.map((c) => c.label), visible().map((row) => cols.map((c) => c.value(row)))));
        },
      }, icon('download'), 'CSV')
    : null;

  renderHead();
  render();
  const mobileSelect = selectAllMobile ? h('label', { class: 'mobile-only table-select-all' }, selectAllMobile, 'Select all') : null;
  return h(
    'div',
    { class: 'data-table' },
    h('div', { class: 'table-toolbar' }, h('div', { class: 'search-box' }, icon('search'), search), filterSelect, sortSelect, mobileSelect, count, h('span', { class: 'spacer' }), ...(options.toolbar ?? []), exportButton),
    bulkBar,
    h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, headRow), body)),
  );
}

// ----- small pieces --------------------------------------------------------------

export function badge(text: string, kind: 'ok' | 'warn' | 'danger' | 'info' | 'neutral' = 'neutral', title?: string): HTMLElement {
  return h('span', { class: `pill ${kind}`, title }, text);
}

export function stat(label: string, value: string, options: { hint?: string | undefined; level?: Level | undefined; onClick?: () => void; iconName?: string } = {}): HTMLElement {
  const inner = [
    h('span', { class: 'stat-label muted' }, options.iconName ? icon(options.iconName) : null, label),
    h('strong', {}, value),
    options.hint ? h('small', { class: 'muted' }, options.hint) : null,
  ];
  const cls = `stat card${options.level ? ` level-${options.level}` : ''}${options.onClick ? ' clickable' : ''}`;
  return options.onClick ? h('button', { type: 'button', class: cls, onclick: options.onClick }, ...inner) : h('div', { class: cls }, ...inner);
}

export function section(title: string, ...children: (Node | null | false)[]): HTMLElement {
  return h('section', { class: 'admin-section' }, h('h2', {}, title), ...children.filter((c): c is Node => !!c));
}

export interface Series {
  key: 'messages' | 'commands' | 'connections';
  label: string;
  unit: string;
}

/** A multi-series line chart of recent rates with current, average and peak values. */
export function rateChart(rates: readonly Rate[], series: readonly Series[], slots: number): HTMLElement {
  const ns = 'http://www.w3.org/2000/svg';
  const width = 600;
  const height = 110;
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
  svg.setAttribute('preserveAspectRatio', 'none');
  svg.setAttribute('class', 'spark');
  svg.setAttribute('role', 'img');
  const legend = h('ul', { class: 'legend' });
  const labels: string[] = [];
  // Only samples inside the drawn window count: the scale, average, peak
  // and sample count match what the lines show.
  const newest = rates.at(-1)?.time ?? 0;
  const span = Math.max(1, slots - 1) * POLL_MS;
  const shown = rates.filter((r) => newest - r.time <= span);
  series.forEach((s, i) => {
    const values = shown.map((r) => r[s.key]);
    const max = Math.max(0, ...values);
    const avg = values.length ? values.reduce((a, b) => a + b, 0) / values.length : 0;
    const now = values.at(-1) ?? 0;
    const path = document.createElementNS(ns, 'path');
    path.setAttribute('d', linePath(values, width, height, max, slots, shown.map((r) => r.time)));
    path.setAttribute('class', `series s${i}`);
    svg.append(path);
    labels.push(`${s.label} now ${fmtRate(now)}, peak ${fmtRate(max)}`);
    legend.append(h('li', { class: `s${i}` }, h('span', { class: 'swatch', 'aria-hidden': 'true' }), h('strong', {}, s.label), h('span', { class: 'muted' }, ` ${fmtRate(now)} ${s.unit} · avg ${fmtRate(avg)} · peak ${fmtRate(max)}`)));
  });
  svg.setAttribute('aria-label', `${labels.join('; ')} (each line scaled to its own peak)`);
  return h('figure', { class: 'card chart' }, h('figcaption', { class: 'chart-head' }, h('span', {}, 'Live traffic'), h('span', { class: 'muted small' }, `last ${shown.length} samples · each line scaled to its own peak`)), svg, legend);
}

/** A `<pre>` with pretty-printed JSON. */
export function jsonBlock(value: unknown): HTMLElement {
  return h('pre', { class: 'json' }, JSON.stringify(value, null, 2));
}

/** Escape-safe CSV of one value (re-exported for the activity export). */
export const csv = csvField;
