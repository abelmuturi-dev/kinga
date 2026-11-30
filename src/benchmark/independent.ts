import { evaluateBenchmark, type BenchmarkMetrics } from './metrics.js';
import type { BenchmarkCase } from './metrics.js';

export interface HeldOutCase extends BenchmarkCase {
  split: 'held-out';
  sourceProject: string;
  sourceRevision: string;
  language: string;
  framework: string;
  frameworkVersion: string;
  reviewerId: string;
  adjudicatedAt: string;
  blindAdjudication: boolean;
  disposition: 'included' | 'out-of-scope' | 'unresolved';
}

export interface HeldOutBenchmarkReport {
  benchmark: 'kinga-held-out';
  type: 'independently-adjudicated-held-out';
  evaluatedCases: number;
  excludedCases: number;
  overall: BenchmarkMetrics;
  byLanguage: Record<string, BenchmarkMetrics>;
  byFramework: Record<string, BenchmarkMetrics>;
  provenance: {
    projects: string[];
    revisions: string[];
    reviewers: string[];
  };
}

/**
 * Score only independently selected, fully adjudicated held-out cases.
 * Unresolved/out-of-scope records remain visible as exclusions and are never
 * converted into true negatives.
 */
export function evaluateHeldOutBenchmark(
  cases: readonly HeldOutCase[],
  ruleUniverse: readonly string[],
): HeldOutBenchmarkReport {
  const ids = new Set<string>();
  for (const item of cases) {
    if (
      !item ||
      typeof item !== 'object' ||
      typeof item.id !== 'string' ||
      !item.id ||
      ids.has(item.id)
    ) {
      throw new Error('Held-out benchmark contains an invalid or duplicate case ID.');
    }
    ids.add(item.id);
    if (
      item.split !== 'held-out' ||
      typeof item.sourceProject !== 'string' ||
      !item.sourceProject.trim() ||
      typeof item.sourceRevision !== 'string' ||
      !/^[a-f0-9]{40,64}$/i.test(item.sourceRevision) ||
      typeof item.language !== 'string' ||
      !item.language.trim() ||
      typeof item.framework !== 'string' ||
      !item.framework.trim() ||
      typeof item.frameworkVersion !== 'string' ||
      !item.frameworkVersion.trim() ||
      typeof item.reviewerId !== 'string' ||
      !item.reviewerId.trim() ||
      typeof item.adjudicatedAt !== 'string' ||
      !Number.isFinite(Date.parse(item.adjudicatedAt)) ||
      typeof item.blindAdjudication !== 'boolean' ||
      !['included', 'out-of-scope', 'unresolved'].includes(item.disposition) ||
      !Array.isArray(item.expectedRules) ||
      !item.expectedRules.every((rule) => typeof rule === 'string') ||
      !Array.isArray(item.actualRules) ||
      !item.actualRules.every((rule) => typeof rule === 'string')
    ) {
      throw new Error(
        `Held-out case ${item.id} has incomplete provenance, labels or adjudication metadata.`,
      );
    }
    if (item.disposition === 'included' && !item.blindAdjudication) {
      throw new Error(`Held-out case ${item.id} must be blindly adjudicated before scoring.`);
    }
  }
  const included = cases.filter((item) => item.disposition === 'included');
  const group = (key: (item: HeldOutCase) => string): Record<string, BenchmarkMetrics> => {
    const groups = new Map<string, HeldOutCase[]>();
    for (const item of included) {
      groups.set(key(item), [...(groups.get(key(item)) ?? []), item]);
    }
    return Object.fromEntries(
      [...groups].sort(([a], [b]) => a.localeCompare(b)).map(([name, items]) => [
        name,
        evaluateBenchmark(items, ruleUniverse),
      ]),
    );
  };
  return {
    benchmark: 'kinga-held-out',
    type: 'independently-adjudicated-held-out',
    evaluatedCases: included.length,
    excludedCases: cases.length - included.length,
    overall: evaluateBenchmark(included, ruleUniverse),
    byLanguage: group((item) => item.language.toLowerCase()),
    byFramework: group(
      (item) => `${item.framework.toLowerCase()}@${item.frameworkVersion}`,
    ),
    provenance: {
      projects: [...new Set(included.map((item) => item.sourceProject))].sort(),
      revisions: [...new Set(included.map((item) => item.sourceRevision))].sort(),
      reviewers: [...new Set(included.map((item) => item.reviewerId))].sort(),
    },
  };
}
