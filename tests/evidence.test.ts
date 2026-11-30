import { describe, expect, it } from 'vitest';
import { evidenceLevelOf, EVIDENCE_LEVEL_LABELS } from '../src/core/evidence.js';

describe('finding evidence levels', () => {
  it('distinguishes pattern matches from heuristic and AST data-flow traces', () => {
    expect(evidenceLevelOf({ verified: false, analysisPath: 'Line-based rule match.' })).toBe(
      'pattern',
    );
    expect(
      evidenceLevelOf({
        verified: false,
        analysisPath:
          'Single-file variable taint trace; text-based and without control-flow analysis.',
      }),
    ).toBe('heuristic-flow');
    expect(
      evidenceLevelOf({
        verified: false,
        analysisPath: 'TypeScript AST taint trace; interprocedural and cross-file, but heuristic.',
      }),
    ).toBe('ast-flow');
  });

  it('reserves direct observation for facts the scanner actually observed', () => {
    expect(
      evidenceLevelOf({ verified: true, analysisPath: 'HTTP response header inspection.' }),
    ).toBe('direct-observation');
  });

  it('uses plain labels that do not imply exploitability', () => {
    expect(EVIDENCE_LEVEL_LABELS['pattern']).toBe('Pattern detected');
    expect(EVIDENCE_LEVEL_LABELS['ast-flow']).toBe('AST data-flow trace');
    expect(EVIDENCE_LEVEL_LABELS['direct-observation']).toBe('Directly observed fact');
  });
});
