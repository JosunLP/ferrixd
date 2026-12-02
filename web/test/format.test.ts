import { describe, expect, it } from 'vitest';

import { styleRuns } from '../src/ui/format';

describe('styleRuns', () => {
  it('applies the 16 base colours', () => {
    const [run] = styleRuns('\x034,1red');
    expect(run?.text).toBe('red');
    expect(run?.style.fg).toBe(4);
    expect(run?.style.bg).toBe(1);
  });

  it('shows 99 (default) and the extended palette as the default colour', () => {
    expect(styleRuns('\x0399,01x')[0]?.style.fg).toBeNull();
    expect(styleRuns('\x0399,01x')[0]?.style.bg).toBe(1);
    expect(styleRuns('\x0352x')[0]?.style.fg).toBeNull();
  });

  it('toggles bold and resets with \\x0f', () => {
    const runs = styleRuns('a\x02b\x0fc');
    expect(runs.map((r) => [r.text, r.style.bold])).toEqual([
      ['a', false],
      ['b', true],
      ['c', false],
    ]);
  });
});
