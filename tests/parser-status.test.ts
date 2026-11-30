import { describe, expect, it } from 'vitest';
import { inspectParserCoverage } from '../src/scanners/code/parser-status.js';

describe('parser coverage reporting', () => {
  it('does not report valid TypeScript or JavaScript as incomplete', () => {
    expect(
      inspectParserCoverage([
        { path: 'src/app.ts', text: 'const value: string = "ok";\n' },
        { path: 'src/app.jsx', text: 'const view = <div />;\n' },
      ]),
    ).toEqual([]);
  });

  it('reports malformed source without exposing source text', () => {
    const notes = inspectParserCoverage([
      { path: 'src/broken.ts', text: 'const value: = SECRET_VALUE;\n' },
    ]);
    expect(notes).toHaveLength(1);
    expect(notes[0]).toContain('src/broken.ts');
    expect(notes[0]).toContain('coverage incomplete');
    expect(notes[0]).not.toContain('SECRET_VALUE');
  });
});
