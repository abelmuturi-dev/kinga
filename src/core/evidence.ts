import type { EvidenceLevel, RawFinding } from './types.js';

/**
 * Classify what the scanner actually established, not how confident a rule feels.
 * Runtime-observed means a fact was observed on the tested target; it is not a
 * claim that a vulnerability was exploited.
 */
export function evidenceLevelOf(
  finding: Pick<RawFinding, 'verified' | 'analysisPath'>,
): EvidenceLevel {
  if (finding.verified) return 'direct-observation';
  const path = finding.analysisPath ?? '';
  if (/TypeScript AST taint trace/i.test(path)) return 'ast-flow';
  if (/taint trace|variable taint/i.test(path)) return 'heuristic-flow';
  return 'pattern';
}

export const EVIDENCE_LEVEL_LABELS: Record<EvidenceLevel, string> = {
  pattern: 'Pattern detected',
  'heuristic-flow': 'Heuristic data flow',
  'ast-flow': 'AST data-flow trace',
  'direct-observation': 'Directly observed fact',
};
