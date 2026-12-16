import { describe, expect, it } from 'vitest';

import { previewText, renderText } from '../src/ui/format';
import { blocksText, findLinks, parseInline, parseMarkdown, safeHref } from '../src/ui/markdown';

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

describe('Markdown lists, rules and tables', () => {
  it('keeps continuation lines and nested lists in their item', () => {
    const el = md('- a\n  more\n- b\n  - nested\n    - deeper\n- c');
    const top = el.querySelector(':scope > ul');
    expect(top?.children).toHaveLength(3);
    expect(top?.children[0]?.textContent).toBe('a\nmore');
    expect(el.querySelector('ul ul li')?.firstChild?.textContent).toBe('nested');
    expect(el.querySelector('ul ul ul li')?.textContent).toBe('deeper');
    expect(el.querySelectorAll(':scope > p')).toHaveLength(0);
  });

  it('keeps one list across blank lines and code in items', () => {
    const blocks = parseMarkdown('1. one\n2. two\n\n3. three\n   ```\n   x\n   ```');
    expect(blocks).toHaveLength(1);
    expect(blocks[0]).toMatchObject({ t: 'list', ordered: true, start: 1 });
    const list = blocks[0];
    if (list?.t !== 'list') throw new Error('not a list');
    expect(list.items).toHaveLength(3);
    expect(list.items[2]?.c.map((b) => b.t)).toEqual(['para', 'code']);
  });

  it('starts a new list for another marker kind', () => {
    expect(parseMarkdown('1) a\n2) b\n- c').map((b) => b.t)).toEqual(['list', 'list']);
    expect(parseMarkdown('1. a\n2) b').map((b) => b.t)).toEqual(['list', 'list']);
  });

  it('does not let a year interrupt a paragraph', () => {
    expect(parseMarkdown('I was born in\n1999. Then')).toEqual([{ t: 'para', c: [{ t: 'text', v: 'I was born in\n1999. Then' }] }]);
    expect(parseMarkdown('Steps:\n1. one').map((b) => b.t)).toEqual(['para', 'list']);
  });

  it('renders task items as read-only checkboxes', () => {
    const el = md('- [ ] todo\n- [x] done');
    const boxes = [...el.querySelectorAll('li.md-task input[type=checkbox]')] as HTMLInputElement[];
    expect(boxes.map((b) => [b.checked, b.disabled])).toEqual([[false, true], [true, true]]);
    expect([...el.querySelectorAll('li')].map((li) => li.textContent)).toEqual(['todo', 'done']);
  });

  it('parses rules and headings up to six levels', () => {
    expect(parseMarkdown('a\n---\nb\n* * *').map((b) => b.t)).toEqual(['para', 'hr', 'para', 'hr']);
    expect(parseMarkdown('###### six')).toEqual([{ t: 'heading', level: 6, c: [{ t: 'text', v: 'six' }] }]);
    expect(parseMarkdown('####### seven').map((b) => b.t)).toEqual(['para']);
    expect(md('---').querySelector('hr.md-hr')).not.toBeNull();
  });

  it('renders tables with alignment, escaped pipes and code spans', () => {
    const el = md('| `a|b` | n \\| m | x |\n| :-: | --: | --- |\n| 1 | 2 | 3 | 4 |\n| only |');
    expect([...el.querySelectorAll('th')].map((th) => th.textContent)).toEqual(['a|b', 'n | m', 'x']);
    expect(el.querySelector('th')?.className).toBe('md-center');
    const rows = [...el.querySelectorAll('tbody tr')].map((tr) => [...tr.children].map((td) => td.textContent));
    // Extra cells are dropped, missing ones are empty.
    expect(rows).toEqual([['1', '2', '3'], ['only', '', '']]);
    expect(el.querySelector('td:nth-child(2)')?.className).toBe('md-right');
  });

  it('leaves a lone pipe or a bare delimiter row as text', () => {
    expect(parseMarkdown('a | b').map((b) => b.t)).toEqual(['para']);
    expect(parseMarkdown('a | b\nnot a delimiter').map((b) => b.t)).toEqual(['para']);
  });

  it('stays fast on hostile lists and tables', () => {
    const start = performance.now();
    md('- a' + '\n'.repeat(8000) + '  x');
    md('- x\n'.repeat(3000));
    md(Array.from({ length: 6 }, (_, n) => '  '.repeat(n) + '- x').join('\n').repeat(200));
    md('| a |\n| - |\n' + '| `'.repeat(3000));
    md('|'.repeat(5000) + '\n' + '|-'.repeat(2000));
    expect(performance.now() - start).toBeLessThan(2000);
  });
});

describe('Message previews', () => {
  it('strips Markdown and mIRC codes into one line', () => {
    expect(previewText('**bold** and `code`\n- item', true)).toBe('bold and code item');
    expect(previewText('\x02bold\x02 \x034red', false)).toBe('bold red');
    expect(previewText('**raw**', false)).toBe('**raw**');
    expect(previewText('x'.repeat(200), false, 10)).toBe('xxxxxxxxx…');
    expect(blocksText(parseMarkdown('| a | b |\n|---|---|\n| 1 | 2 |'))).toBe('a · b\n1 · 2');
  });
});

describe('Markdown link titles', () => {
  it('accepts "title", \'title\' and (title) after the URL', () => {
    for (const src of ['[x](https://example.org "A title")', "[x](https://example.org 'A title')", '[x](https://example.org (A title))', '[x]( <https://example.org>  "A title" )']) {
      expect(parseInline(src)).toEqual([{ t: 'link', href: 'https://example.org', title: 'A title', c: [{ t: 'text', v: 'x' }] }]);
    }
    expect(parseInline('[x](https://example.org "say \\"hi\\"")')).toEqual([{ t: 'link', href: 'https://example.org', title: 'say "hi"', c: [{ t: 'text', v: 'x' }] }]);
    expect(parseInline('![cat](https://example.org/c.png "Cat")')).toEqual([{ t: 'image', href: 'https://example.org/c.png', alt: 'cat', title: 'Cat' }]);
  });

  it('shows the title together with the real address', () => {
    const a = md('[bank](https://evil.example/x "Your bank")').querySelector('a');
    expect(a?.getAttribute('title')).toBe('Your bank\nhttps://evil.example/x');
    expect(a?.getAttribute('href')).toBe('https://evil.example/x');
  });

  it('leaves malformed titles and spaces in URLs as text', () => {
    for (const src of ['[x](https://example.org "open)', '[x](https://example.org a b)', '[x](https://ex ample.org)', '[x](https://example.org"t")', '[x](https://example.org "a\nb")']) {
      expect(parseInline(src).some((n) => n.t === 'link')).toBe(false);
    }
  });
});

describe('Link detection', () => {
  const links = (text: string, markdown: boolean) => {
    const el = document.createElement('div');
    el.append(...renderText(text, markdown));
    return [...el.querySelectorAll('a')].map((a) => [a.getAttribute('href'), a.textContent]);
  };

  it('finds the same bare links with Markdown on and off', () => {
    const samples = [
      'see https://example.org/a_b, then http://example.org/x.',
      'www.example.org/pfad?q=1). und WWW.Example.de',
      'mail me@www.example.org or foo.www.example.org or xhttps://example.org',
      'https://exa mple.org https://[bad https://example.org/(paren)',
      '\x02https://example.org/x\x02 tail',
    ];
    for (const text of samples) expect(links(text, true)).toEqual(links(text, false));
  });

  it('links www. addresses over https and keeps their text', () => {
    expect(links('go to www.example.org/a.', false)).toEqual([['https://www.example.org/a', 'www.example.org/a']]);
    expect(links('foo.www.example.org me@www.example.org', false)).toEqual([]);
  });
});

describe('review regressions', () => {
  it('keeps same-indented items as siblings', () => {
    const [list] = parseMarkdown('  - a\n  - b\n    - c');
    expect(list?.t).toBe('list');
    if (list?.t !== 'list') return;
    expect(list.items).toHaveLength(2);
    expect(list.items[1]?.c.some((b) => b.t === 'list')).toBe(true);
  });

  it('checks a hostile table delimiter row in linear time', () => {
    const rows = ['a|b\n|-' + ' '.repeat(40_000) + 'x', 'a|b\n-' + ' '.repeat(40_000) + '|x'];
    const start = performance.now();
    for (const text of rows) expect(parseMarkdown(text).some((b) => b.t === 'table')).toBe(false);
    expect(performance.now() - start).toBeLessThan(200);
  });
});

describe('second review regressions', () => {
  it('keeps path marks in www links but cuts wrapping emphasis', () => {
    expect(findLinks('see www.example.org/path_ now')[0]?.href).toBe('https://www.example.org/path_');
    expect(findLinks('www.example.org/a~')[0]?.href).toBe('https://www.example.org/a~');
    const strong = parseInline('**www.example.org**');
    expect(JSON.stringify(strong)).toContain('"href":"https://www.example.org"');
  });

  it('keeps a trailing ~ after a lone ~, which is no delimiter, in both modes', () => {
    expect(findLinks('~www.example.org/a~')[0]?.href).toBe('https://www.example.org/a~');
    expect(md('~www.example.org/a~').querySelector('a')?.getAttribute('href')).toBe('https://www.example.org/a~');
    // Strikethrough (two tildes) still wraps the link.
    expect(md('~~www.example.org~~').querySelector('del a')?.getAttribute('href')).toBe('https://www.example.org');
    expect(md('**www.example.org**.').querySelector('strong a')?.getAttribute('href')).toBe('https://www.example.org');
  });

  it('links www after an mIRC colour code as plain text does', () => {
    const el = md('\x0304www.example.org **ok**');
    expect(el.querySelector('a')?.getAttribute('href')).toBe('https://www.example.org');
  });

  it('links after a hex colour code as plain text does, previews included', () => {
    const el = md('\x04FF0000https://example.org/a **ok**');
    expect(el.querySelector('a')?.getAttribute('href')).toBe('https://example.org/a');
    expect(findLinks('\x04FF0000,00FF00www.example.org').map((l) => l.href)).toEqual(['https://www.example.org']);
  });

  it('does not open a code span at an escaped backtick in a table cell', () => {
    const [table] = parseMarkdown('| a | b |\n|---|---|\n| x\\` | y\\` |');
    expect(table?.t).toBe('table');
    if (table?.t !== 'table') return;
    expect(blocksText([{ t: 'para', c: table.rows[0]?.[1] ?? [] }])).toBe('y`');
  });

  it('opens a code span at a backtick after an escaped backslash in a table cell', () => {
    const [table] = parseMarkdown('| a | b |\n|---|---|\n| \\\\`a | b` | c |');
    expect(table?.t).toBe('table');
    if (table?.t !== 'table') return;
    expect(table.rows[0]?.length).toBe(2);
    expect(blocksText([{ t: 'para', c: table.rows[0]?.[0] ?? [] }])).toBe('\\a | b');
    expect(blocksText([{ t: 'para', c: table.rows[0]?.[1] ?? [] }])).toBe('c');
  });

  it('keeps an escaped backslash before the closing pipe of a table row', () => {
    const [table] = parseMarkdown('| a | b |\n|---|---|\n| x | y\\\\|');
    if (table?.t !== 'table') throw new Error('no table');
    expect(blocksText([{ t: 'para', c: table.rows[0]?.[1] ?? [] }])).toBe('y\\');
  });

  it('starts an ordered list at any number after a blank line, but not directly after a paragraph', () => {
    const blocks = parseMarkdown('para\n\n3. three\n4. four');
    expect(blocks.map((b) => b.t)).toEqual(['para', 'list']);
    const list = blocks[1];
    if (list?.t !== 'list') throw new Error('no list');
    expect(list.ordered).toBe(true);
    expect(list.start).toBe(3);
    expect(list.items).toHaveLength(2);
    // A paragraph line that merely starts with a number stays text.
    expect(parseMarkdown('in\n2024. was a year').map((b) => b.t)).toEqual(['para']);
    // A blank line inside a paragraph still keeps it one block.
    expect(parseMarkdown('a\n\nb').map((b) => b.t)).toEqual(['para']);
  });

  it('ends a table at a heading or list item', () => {
    const blocks = parseMarkdown('| a | b |\n|---|---|\n| 1 | 2 |\n# head | x\n- item | y');
    expect(blocks.map((b) => b.t)).toEqual(['table', 'heading', 'list']);
  });

  it('parses the whole message before cutting a preview', () => {
    const text = `[label](https://example.org "${'a'.repeat(390)}") tail`;
    expect(previewText(text, true, 80)).toBe('label tail');
  });
});

describe('extended syntax (markdownlang.com/extended)', () => {
  it('renders highlight, subscript and superscript', () => {
    const el = md('I need to highlight these ==very important words==. H~2~O and X^2^');
    expect(el.querySelector('mark')?.textContent).toBe('very important words');
    expect(el.querySelector('sub')?.textContent).toBe('2');
    expect(el.querySelector('sup')?.textContent).toBe('2');
  });

  it('leaves lone tildes, carets and equals signs alone', () => {
    expect(parseInline('about ~5 to ~10 min, 2^10 = 1024, a == b')).toEqual([{ t: 'text', v: 'about ~5 to ~10 min, 2^10 = 1024, a == b' }]);
    expect(parseInline('~/a ~/b')).toEqual([{ t: 'text', v: '~/a ~/b' }]);
    expect(parseInline('~~gone~~')).toEqual([{ t: 'del', c: [{ t: 'text', v: 'gone' }] }]);
  });

  it('drops a custom heading ID', () => {
    expect(parseMarkdown('### My Great Heading {#custom-id}')).toEqual([{ t: 'heading', level: 3, c: [{ t: 'text', v: 'My Great Heading' }] }]);
  });

  it('renders definition lists', () => {
    const el = md('First Term\n: This is the definition of the first term.\n\nSecond Term\n: This is one definition of the second term.\n: This is another definition of the second term.');
    expect(Array.from(el.querySelectorAll('dl dt'), (d) => d.textContent)).toEqual(['First Term', 'Second Term']);
    expect(el.querySelectorAll('dl dd')).toHaveLength(3);
    expect(el.querySelectorAll('dl')).toHaveLength(1);
  });

  it('keeps a paragraph before a definition list apart', () => {
    expect(parseMarkdown('Intro\nTerm\n: def').map((b) => b.t)).toEqual(['para', 'deflist']);
  });

  it('renders footnotes in the order they are referenced', () => {
    const blocks = parseMarkdown("Here's a simple footnote,[^1] and here's a longer one.[^bignote]\n\n[^1]: This is the first footnote.\n\n[^bignote]: Here's one with multiple paragraphs.\n    Indent to include it.");
    expect(blocks.at(-1)).toMatchObject({ t: 'footnotes', items: [{ n: 1 }, { n: 2 }] });
    const el = md("Text[^a]\n\n[^a]: Note **one**.");
    expect(el.querySelector('sup.md-fnref')?.textContent).toBe('[1]');
    expect(el.querySelector('.md-footnotes li strong')?.textContent).toBe('one');
  });

  it('leaves unknown footnote references and definitions in code alone', () => {
    expect(md('see [^x]').textContent).toBe('see [^x]');
    const blocks = parseMarkdown('```\n[^1]: not a note\n```\nx[^1]');
    expect(blocks.map((b) => b.t)).toEqual(['code', 'para']);
  });

  it('renders the extended table and fenced code examples', () => {
    const el = md('| Syntax | Description |\n| ----------- | ----------- |\n| Header | Title |\n| Paragraph | Text |\n\n```json\n{\n  "firstName": "John",\n  "age": 25\n}\n```');
    expect(el.querySelectorAll('table tbody tr')).toHaveLength(2);
    expect(el.querySelector('pre code')?.textContent).toBe('{\n  "firstName": "John",\n  "age": 25\n}');
  });
});

describe('heading IDs', () => {
  it('drops a heading ID in linear time and keeps a bare one', () => {
    expect(parseMarkdown('# Title  {#a-b_c}')).toEqual([{ t: 'heading', level: 1, c: [{ t: 'text', v: 'Title' }] }]);
    expect(parseMarkdown('# {#only}')).toEqual([{ t: 'heading', level: 1, c: [{ t: 'text', v: '{#only}' }] }]);
    expect(parseMarkdown('# a{#x}')).toEqual([{ t: 'heading', level: 1, c: [{ t: 'text', v: 'a{#x}' }] }]);
    const long = '# a' + ' '.repeat(40_000) + '{#x y}';
    const start = performance.now();
    for (let i = 0; i < 20; i++) parseMarkdown(long);
    expect(performance.now() - start).toBeLessThan(500);
  });
});

describe('footnote review regressions', () => {
  it('keeps footnote-like lines inside a nested, deeper indented code block', () => {
    const blocks = parseMarkdown('- a\n  - b\n      ```\n   [^1]: y\n      ```\nref[^1]');
    expect(blocks.some((b) => b.t === 'footnotes')).toBe(false);
    expect(JSON.stringify(blocks)).toContain('[^1]: y');
  });

  it('keeps footnote-like lines in a fence that follows a list marker', () => {
    const blocks = parseMarkdown('- ```\n  [^a]: literal\n  ```\nref[^a]');
    expect(blocks.some((b) => b.t === 'footnotes')).toBe(false);
    expect(JSON.stringify(blocks)).toContain('[^a]: literal');
  });

  it('closes a fence on an item continuation line within its item', () => {
    const blocks = parseMarkdown('- item\n  ```\n     ```\n[^a]: note\nref[^a]');
    expect(blocks.at(-1)).toMatchObject({ t: 'footnotes', items: [{ n: 1 }] });
    expect(JSON.stringify(blocks)).not.toContain('[^a]: note');
  });

  it('does not close a fence at a fence indented four spaces', () => {
    const blocks = parseMarkdown('```\n    ```\n[^a]: literal\n```\nref[^a]');
    expect(blocks.some((b) => b.t === 'footnotes')).toBe(false);
    expect(blocks[0]).toMatchObject({ t: 'code', v: '    ```\n[^a]: literal' });
  });

  it('keeps the relative indent of code in a definition', () => {
    const blocks = parseMarkdown('Term\n: code\n    ```\n      a\n        b\n    ```');
    expect(JSON.stringify(blocks)).toContain(JSON.stringify({ t: 'code', v: '  a\n    b' }));
  });

  it('reads indented sibling definitions as two', () => {
    const [list] = parseMarkdown('Term\n  : first\n  : second');
    expect(list).toMatchObject({ t: 'deflist', items: [{ defs: [[{ t: 'para' }], [{ t: 'para' }]] }] });
    expect(blocksText([list!])).toContain('second');
  });

  it('scans many footnote openers in linear time', () => {
    const text = 'a[^x]\n\n[^x]: n\n\n' + '[^'.repeat(50_000) + ']';
    const start = performance.now();
    parseMarkdown(text);
    expect(performance.now() - start).toBeLessThan(500);
  });
});

describe('fence container review regressions', () => {
  it('keeps a definition-like line in a fenced code block of a definition', () => {
    const el = md('Term\n: code\n  ```\n  : literal\n  ```');
    expect(el.querySelectorAll('dd')).toHaveLength(1);
    expect(el.querySelector('dd pre code')?.textContent).toBe(': literal');
  });

  it('reads a fence of a definition without the indent its lines share', () => {
    const el = md('Term\n: code\n    ```\n  : literal\n    ```');
    expect(el.querySelectorAll('dd')).toHaveLength(1);
    expect(el.querySelector('dd pre code')?.textContent).toBe(': literal');
  });

  it('reads a fence opened on the definition line itself', () => {
    const el = md('Term\n: ```\n  : literal\n  ```');
    expect(el.querySelectorAll('dd')).toHaveLength(1);
    expect(el.querySelector('dd pre code')?.textContent).toBe(': literal');
  });

  it('ends a fence of a list item in a definition with the item', () => {
    const el = md('Term\n: code\n  - ```\n    content\n  : second');
    expect(el.querySelector('dl')?.querySelectorAll(':scope > dd')).toHaveLength(2);
    expect(el.querySelector('dd li pre code')?.textContent).toBe('content');
  });

  it('reads a definition again when a later line shares less indent', () => {
    const el = md('Term\n: code\n      ```\n  prose\n  : second');
    expect(el.querySelector('dl')?.querySelectorAll(':scope > dd')).toHaveLength(2);
    expect(el.querySelectorAll('dl')).toHaveLength(1);
  });

  it('ends an unclosed fence of a list item with the item', () => {
    const blocks = parseMarkdown('- ```\n  code\n\nref[^a]\n[^a]: note');
    expect(blocks.at(-1)).toMatchObject({ t: 'footnotes', items: [{ n: 1 }] });
  });

  it('keeps a fence of a wide list item open on its two-space lines', () => {
    const blocks = parseMarkdown('-   ```\n  [^a]: code\n\nref[^a]\n[^a]: note');
    expect(blocks.at(-1)).toMatchObject({ t: 'footnotes', items: [{ n: 1 }] });
    expect(JSON.stringify(blocks)).toContain('[^a]: code');
    expect(JSON.stringify(blocks.at(-1))).toContain('note');
  });

  it('ends an unclosed fence of a nested item at its sibling', () => {
    const blocks = parseMarkdown('- outer\n  - ```\n    code\n  - ref[^a]\n  [^a]: note');
    expect(blocks.at(-1)).toMatchObject({ t: 'footnotes', items: [{ n: 1 }] });
  });

  it('ends an unclosed fence of a list item at the next sibling item', () => {
    const blocks = parseMarkdown('- ```\n  code\n- ref[^a]\n\n[^a]: note');
    expect(blocks.at(-1)).toMatchObject({ t: 'footnotes', items: [{ n: 1 }] });
  });

  it('opens no fence four spaces in outside a list', () => {
    const blocks = parseMarkdown('    ```\n[^a]: note\nref[^a]');
    expect(blocks.at(-1)).toMatchObject({ t: 'footnotes', items: [{ n: 1 }] });
  });

  it('takes no tab-separated marker as a list item in front of a fence', () => {
    const blocks = parseMarkdown('-\t```\n[^a]: note\nref[^a]');
    expect(blocks.at(-1)).toMatchObject({ t: 'footnotes', items: [{ n: 1 }] });
  });
});
