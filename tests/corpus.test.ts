import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { evaluateCorpus, juiceShopUnits, type CorpusUnit } from '../src/benchmark/corpus.js';

const roots: string[] = [];

afterEach(async () => {
  await Promise.all(roots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

describe('pinned corpus evaluation', () => {
  it('uses finding categories when a pattern rule does not carry a CWE', () => {
    const unit: CorpusUnit = {
      id: 'dvwa:cryptography:medium',
      app: 'dvwa',
      file: 'vulnerabilities/cryptography/source/medium.php',
      label: 'vulnerable',
      accepts: ['crypto'],
      family: 'crypto',
      provenance: 'DVWA labelled vulnerable source',
    };
    const result = evaluateCorpus(
      [unit],
      [
        {
          rule: 'CODE-CRY-002',
          target: unit.file,
          line: 4,
          cwe: [],
          category: 'cryptography',
        },
      ],
    );
    expect(result.report.overall.truePositives).toBe(1);
    expect(result.outcomes[0]?.evidence).toEqual([
      { rule: 'CODE-CRY-002', line: 4, category: 'cryptography', cwe: [] },
    ]);
  });

  it('scores AST taint findings by taint class when category is generic', () => {
    const unit: CorpusUnit = {
      id: 'juice-shop:nosql-filter',
      app: 'juice-shop',
      file: 'routes/updateProductReviews.ts',
      line: 18,
      label: 'vulnerable',
      accepts: ['injection'],
      family: 'injection',
      provenance: 'Request-derived MongoDB filter',
    };
    const result = evaluateCorpus(
      [unit],
      [
        {
          rule: 'CODE-TAINT-007',
          target: unit.file,
          line: 18,
          cwe: [],
          category: 'taint-analysis',
          taintClass: 'nosql',
        },
      ],
    );
    expect(result.report.overall.truePositives).toBe(1);
  });

  it('keeps prompt injection unevaluated and manually reviewed safe variants out of the vulnerable set', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'kinga-corpus-'));
    roots.push(root);
    const fixes = path.join(root, 'data', 'static', 'codefixes');
    await mkdir(fixes, { recursive: true });
    await writeFile(
      path.join(root, 'data', 'static', 'challenges.yml'),
      [
        '-',
        "  category: 'Injection'",
        '  key: chatbotGreedyInjectionChallenge',
        '-',
        "  category: 'Injection'",
        '  key: loginAdminChallenge',
        '-',
        "  category: 'Unvalidated Redirects'",
        '  key: redirectChallenge',
        '-',
        "  category: 'Unvalidated Redirects'",
        '  key: redirectCryptoCurrencyChallenge',
      ].join('\n'),
    );
    await Promise.all(
      [
        'chatbotGreedyInjectionChallenge_1.ts',
        'loginAdminChallenge_3.ts',
        'redirectChallenge_2.ts',
        'redirectCryptoCurrencyChallenge_3_correct.ts',
        'restfulXssChallenge_2.ts',
      ].map((name) => writeFile(path.join(fixes, name), 'export const fixture = true;')),
    );

    const result = await juiceShopUnits(root);
    expect(result.unevaluated).toBe(2);
    expect(
      result.units
        .map((unit) => [unit.id, unit.label])
        .sort((a, b) => (a[0] ?? '').localeCompare(b[0] ?? '')),
    ).toEqual([
      ['juice-shop:fix:loginAdminChallenge_3', 'safe'],
      ['juice-shop:fix:redirectChallenge_2', 'safe'],
      ['juice-shop:fix:redirectCryptoCurrencyChallenge_3_correct', 'vulnerable'],
    ]);
  });
});
