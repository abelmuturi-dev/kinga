import { describe, expect, it } from 'vitest';
import { evaluateHeldOutBenchmark, type HeldOutCase } from '../src/benchmark/independent.js';

const revision = 'a'.repeat(40);
const record = (overrides: Partial<HeldOutCase> = {}): HeldOutCase => ({
  id: 'case-1',
  expectedRules: ['CODE-INJ-002'],
  actualRules: ['CODE-INJ-002'],
  tags: ['sql-injection'],
  split: 'held-out',
  sourceProject: 'independent-fixture-app',
  sourceRevision: revision,
  language: 'typescript',
  framework: 'express',
  frameworkVersion: '5.0.0',
  reviewerId: 'reviewer-01',
  adjudicatedAt: '2026-11-30T12:00:00.000Z',
  blindAdjudication: true,
  disposition: 'included',
  ...overrides,
});

describe('independently adjudicated held-out benchmark', () => {
  it('reports per-language and per-framework metrics with provenance', () => {
    const report = evaluateHeldOutBenchmark(
      [
        record(),
        record({
          id: 'case-2',
          expectedRules: [],
          actualRules: ['CODE-INJ-002'],
          language: 'typescript',
          framework: 'express',
        }),
        record({
          id: 'case-3',
          expectedRules: [],
          actualRules: [],
          language: 'python',
          framework: 'flask',
          frameworkVersion: '3.1.0',
        }),
      ],
      ['CODE-INJ-002'],
    );
    expect(report.evaluatedCases).toBe(3);
    expect(report.overall.falsePositives).toBe(1);
    expect(report.byLanguage['typescript']?.falsePositives).toBe(1);
    expect(report.byFramework['express@5.0.0']?.evaluatedCases).toBe(2);
    expect(report.provenance.projects).toEqual(['independent-fixture-app']);
  });

  it('keeps unresolved and out-of-scope cases excluded, not true negatives', () => {
    const report = evaluateHeldOutBenchmark(
      [
        record(),
        record({
          id: 'unresolved',
          disposition: 'unresolved',
          blindAdjudication: false,
          expectedRules: [],
          actualRules: [],
        }),
      ],
      ['CODE-INJ-002'],
    );
    expect(report.evaluatedCases).toBe(1);
    expect(report.excludedCases).toBe(1);
    expect(report.overall.trueNegatives).toBe(0);
  });

  it('rejects records without independent blind adjudication or source provenance', () => {
    expect(() =>
      evaluateHeldOutBenchmark([record({ blindAdjudication: false })], ['CODE-INJ-002']),
    ).toThrow(/blindly adjudicated/);
    expect(() =>
      evaluateHeldOutBenchmark([record({ sourceRevision: 'main' })], ['CODE-INJ-002']),
    ).toThrow(/provenance/);
  });
});
