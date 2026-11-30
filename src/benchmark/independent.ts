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
    if (!item.id || ids.has(item.id)) {
      throw new Error(`Duplicate held-out case ID: ${item.id}`);
    }
    ids.add(item.id);
    if (
      item.split !== 'held-out' ||
      !item.sourceProject.trim() ||
      !/^[a-f0-9]{40,64}$/i.test(item.sourceRevision) ||
      !item.language.trim() ||
      !item.framework.trim() ||
      !item.frameworkVersion.trim() ||
      !item.reviewerId.trim() ||
      !Number.isFinite(Date.parse(item.adjudicatedAt))
    ) {
      throw new Error(
        `Held-out case ${item.id} has incomplete provenance or adjudication metadata.`,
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
