import { describe, expect, it } from 'vitest';

import { renderText } from '../src/ui/format';
import { parseInline, parseMarkdown, safeHref } from '../src/ui/markdown';

/** Render with Markdown into a fresh element. */
function md(text: string): HTMLElement {
  const el = document.createElement('div');
  el.append(...renderText(text, true));
  return el;
}

describe('Markdown parsing', () => {
  it('parses emphasis, strong, strikethrough and code', () => {
    expect(parseInline('a **b** *c* _d_ ~~e~~ `f`')).toEqual([
      { t: 'text', v: 'a ' },
      { t: 'strong', c: [{ t: 'text', v: 'b' }] },
      { t: 'text', v: ' ' },
      { t: 'em', c: [{ t: 'text', v: 'c' }] },
      { t: 'text', v: ' ' },
      { t: 'em', c: [{ t: 'text', v: 'd' }] },
      { t: 'text', v: ' ' },
      { t: 'del', c: [{ t: 'text', v: 'e' }] },
      { t: 'text', v: ' ' },
      { t: 'code', v: 'f' },
    ]);
  });

  it('keeps a bracket inside a code span out of the link label', () => {
    expect(parseInline('[`]`](https://example.org)')).toEqual([
      { t: 'link', href: 'https://example.org', c: [{ t: 'code', v: ']' }] },
    ]);
  });

  it('does not close emphasis inside a link destination', () => {
    expect(parseInline('*[x](https://example.org/a*b)*')).toEqual([
      { t: 'em', c: [{ t: 'link', href: 'https://example.org/a*b', c: [{ t: 'text', v: 'x' }] }] },
    ]);
  });

  it('nests and handles triple delimiters', () => {
    expect(parseInline('***x***')).toEqual([{ t: 'strong', c: [{ t: 'em', c: [{ t: 'text', v: 'x' }] }] }]);
    expect(parseInline('*a **b** c*')).toEqual([{ t: 'em', c: [{ t: 'text', v: 'a ' }, { t: 'strong', c: [{ t: 'text', v: 'b' }] }, { t: 'text', v: ' c' }] }]);
  });

  it('leaves snake_case, lone stars and math alone', () => {
    expect(parseInline('some_snake_case_name')).toEqual([{ t: 'text', v: 'some_snake_case_name' }]);
    expect(parseInline('a * b * c')).toEqual([{ t: 'text', v: 'a * b * c' }]);
    expect(parseInline('**unclosed')).toEqual([{ t: 'text', v: '**unclosed' }]);
  });

  it('honours backslash escapes and keeps code spans literal', () => {
    expect(parseInline('\\*not em\\*')).toEqual([{ t: 'text', v: '*not em*' }]);
    expect(parseInline('`**x**`')).toEqual([{ t: 'code', v: '**x**' }]);
    expect(parseInline('*a `*` b*')).toEqual([{ t: 'em', c: [{ t: 'text', v: 'a ' }, { t: 'code', v: '*' }, { t: 'text', v: ' b' }] }]);
  });

  it('does not break bare URLs that contain delimiters', () => {
    expect(parseInline('see https://example.org/a_b_c/*x*')).toEqual([{ t: 'text', v: 'see ' }, { t: 'url', href: 'https://example.org/a_b_c/*x*' }]);
    expect(parseInline('https://example.org/build_')).toEqual([{ t: 'url', href: 'https://example.org/build_' }]);
    expect(parseInline('_https://example.org/x_')).toEqual([{ t: 'em', c: [{ t: 'url', href: 'https://example.org/x' }] }]);
    expect(parseInline('<https://example.org/x>')).toEqual([{ t: 'url', href: 'https://example.org/x' }]);
  });

  it('parses blocks', () => {
    const blocks = parseMarkdown('# Title\nintro\n> quoted\n> more\n- one\n- two\n3. three\n```\ncode **x**\n```\nend');
    expect(blocks.map((b) => b.t)).toEqual(['heading', 'para', 'quote', 'list', 'list', 'code', 'para']);
    expect(blocks[5]).toEqual({ t: 'code', v: 'code **x**' });
    expect(blocks[4]).toMatchObject({ ordered: true, start: 3 });
  });

  it('closes a fence followed by spaces or tabs', () => {
    expect(parseMarkdown('```\nx\n```\t\nafter').map((b) => b.t)).toEqual(['code', 'para']);
    expect(parseMarkdown('```\nx\n``` \t \nafter').map((b) => b.t)).toEqual(['code', 'para']);
  });

  it('parses headings with closing hashes in linear time', () => {
    expect(parseMarkdown('## Title ##')).toEqual([{ t: 'heading', level: 2, c: [{ t: 'text', v: 'Title' }] }]);
    expect(parseMarkdown('# a#')).toEqual([{ t: 'heading', level: 1, c: [{ t: 'text', v: 'a#' }] }]);
    const long = '# a' + ' '.repeat(3990) + 'x';
    const start = performance.now();
    for (let i = 0; i < 50; i++) parseMarkdown(long);
    expect(performance.now() - start).toBeLessThan(500);
  });

  it('treats #channel and inline triple backticks as text', () => {
    expect(parseMarkdown('#rust is nice')).toEqual([{ t: 'para', c: [{ t: 'text', v: '#rust is nice' }] }]);
    expect(parseMarkdown('```x``` y')).toEqual([{ t: 'para', c: [{ t: 'code', v: 'x' }, { t: 'text', v: ' y' }] }]);
  });
});

describe('Markdown safety', () => {
  it('only accepts http(s) link targets', () => {
    expect(safeHref('https://example.org/x')).toBe('https://example.org/x');
    expect(safeHref('http://example.org')).toBe('http://example.org');
    for (const bad of ['javascript:alert(1)', 'JaVaScRiPt:alert(1)', 'data:text/html,<b>x</b>', 'vbscript:x', '//evil.example', '/relative', 'https://exa mple.org', 'https://x/"onmouseover="a']) {
      expect(safeHref(bad)).toBeNull();
    }
  });

  it('never creates HTML from message text', () => {
    const payloads = [
      '<img src=x onerror=alert(1)>',
      '<script>alert(1)</script>',
      '**<svg onload=alert(1)>**',
      '[click](javascript:alert(1))',
      '[x](https://a.example/" onclick="alert(1))',
      '![x](javascript:alert(1))',
      '<javascript:alert(1)>',
      '```\n</pre><script>alert(1)</script>\n```',
      '> <iframe src="https://evil.example"></iframe>',
      '&lt;b&gt;entity&lt;/b&gt;',
    ];
    for (const payload of payloads) {
      const el = md(payload);
      expect(el.querySelector('script, img, svg:not(.icon), iframe, b, [onerror], [onload], [onclick]')).toBeNull();
      for (const a of el.querySelectorAll('a')) expect(a.getAttribute('href')).toMatch(/^https?:\/\//);
    }
    // Entities stay as typed: no decoding into markup.
    expect(md('&lt;b&gt;').textContent).toBe('&lt;b&gt;');
    expect(md('[click](javascript:alert(1))').querySelector('a')).toBeNull();
  });

  it('names the real host beside a labelled link', () => {
    const el = md('[your bank](https://evil.example/login)');
    const a = el.querySelector('a');
    expect(a?.getAttribute('href')).toBe('https://evil.example/login');
    expect(a?.getAttribute('rel')).toBe('noopener noreferrer nofollow');
    expect(a?.getAttribute('target')).toBe('_blank');
    expect(el.querySelector('.md-host')?.textContent).toBe(' (evil.example)');
  });

  it('shows images as links and fetches nothing', () => {
    const el = md('![cat](https://tracker.example.net/cat.png)');
    expect(el.querySelector('img')).toBeNull();
    expect(el.querySelector('a.md-image')?.getAttribute('href')).toBe('https://tracker.example.net/cat.png');
  });

  it('stays fast on hostile input', () => {
    const start = performance.now();
    md('*a '.repeat(3000));
    md('['.repeat(5000) + '](');
    md('['.repeat(4090));
    md('`'.repeat(5000));
    md('> '.repeat(2000) + 'x');
    // Unclosed stars, each rescanning later backtick runs of distinct lengths.
    md('x ' + '*a '.repeat(500) + Array.from({ length: 70 }, (_, n) => '`'.repeat(n + 1)).join('b'));
    // Unclosed link URLs, each rescanning the rest of the text.
    md('[x]('.repeat(1024));
    expect(performance.now() - start).toBeLessThan(2000);
  });
});

describe('Markdown rendering', () => {
  it('renders inline formatting without wrapping one paragraph', () => {
    const el = md('hi **there** `x`');
    expect(el.firstChild?.nodeType).toBe(Node.TEXT_NODE);
    expect(el.querySelector('strong')?.textContent).toBe('there');
    expect(el.querySelector('code.md-code')?.textContent).toBe('x');
  });

  it('renders blocks', () => {
    const el = md('> quote\n- a\n- b\n```\nfn main() {}\n```');
    expect(el.querySelector('blockquote.md-quote')?.textContent).toBe('quote');
    expect([...el.querySelectorAll('ul li')].map((li) => li.textContent)).toEqual(['a', 'b']);
    expect(el.querySelector('pre.md-pre code')?.textContent).toBe('fn main() {}');
  });

  it('keeps mIRC formatting working, also across Markdown', () => {
    const el = md('\x02bold **md** still\x02 plain \x034red');
    const bold = [...el.querySelectorAll('span.b')].map((s) => s.textContent);
    expect(bold).toEqual(['bold ', 'md', ' still']);
    expect(el.querySelector('strong span.b')?.textContent).toBe('md');
    expect(el.querySelector('span.fg4')?.textContent).toBe('red');
    expect(el.textContent).not.toMatch(/[\x02\x03]/);
  });

  it('runs image alt text through the mIRC state', () => {
    const el = md('![\x02alt](https://example.org/x.png) tail **x**');
    expect(el.textContent).not.toMatch(/\x02/);
    const bold = [...el.querySelectorAll('span.b')].map((s) => s.textContent);
    expect(bold).toContain('alt');
    expect(bold.join('')).toContain(' tail ');
    expect(el.querySelector('img')).toBeNull();
  });

  it('does not swallow a mIRC code into a link', () => {
    const el = md('\x02https://example.org/x\x02 **y**');
    expect(el.querySelector('a')?.getAttribute('href')).toBe('https://example.org/x');
  });

  it('leaves plain text as before when Markdown is off', () => {
    const el = document.createElement('div');
    el.append(...renderText('**not bold** https://example.org', false));
    expect(el.querySelector('strong')).toBeNull();
    expect(el.textContent).toBe('**not bold** https://example.org');
    expect(el.querySelector('a')?.getAttribute('href')).toBe('https://example.org');
  });
});
