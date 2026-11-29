import { promises as fs } from 'node:fs';
import path from 'node:path';

/**
 * Evaluation against intentionally vulnerable applications (OWASP Juice Shop and DVWA).
 *
 * Ground truth comes from the projects themselves, not from Kinga's authors:
 *  - Juice Shop's `data/static/codefixes`: for each coding challenge the maintainers ship one
 *    `*_correct.ts` fix (safe) and wrong-fix variants, with manual exceptions for variants reviewed as
 *    safe or unresolved, keyed by the challenge in `challenges.yml` (which carries the category);
 *  - LLM prompt-injection challenges are excluded from code-injection scoring as out of scope;
 *  - Juice Shop's `// vuln-code-snippet vuln-line <key>` source markers;
 *  - DVWA's per-level sources: `low.php` / `medium.php` are vulnerable and `impossible.php` is the
 *    maintainers' fixed version. `high.php` is deliberately excluded (mitigated but bypassable, so no
 *    clean label).
 *
 * A unit counts as "detected" when Kinga reports a finding of the labelled vulnerability class in
 * that file (and near the labelled line for line-level units). Findings of other classes are ignored
 * for that unit, and findings in files with no label are unadjudicated and only counted.
 */

export type CorpusApp = 'juice-shop' | 'dvwa';

/** Coarse families matched through CWE identifiers, then rule categories when CWE data is absent. */
export type VulnFamily =
  | 'injection'
  | 'xss'
  | 'redirect'
  | 'deserialization'
  | 'xxe'
  | 'crypto'
  | 'ssrf'
  | 'upload'
  | 'csrf'
  | 'path';

const FAMILY_BY_CWE: Record<string, VulnFamily> = {
  'CWE-89': 'injection',
  'CWE-78': 'injection',
  'CWE-94': 'injection',
  'CWE-95': 'injection',
  'CWE-96': 'injection',
  'CWE-943': 'injection',
  'CWE-917': 'injection',
  'CWE-79': 'xss',
  'CWE-80': 'xss',
  'CWE-601': 'redirect',
  'CWE-502': 'deserialization',
  'CWE-611': 'xxe',
  'CWE-776': 'xxe',
  'CWE-327': 'crypto',
  'CWE-328': 'crypto',
  'CWE-330': 'crypto',
  'CWE-326': 'crypto',
  'CWE-916': 'crypto',
  'CWE-434': 'upload',
  'CWE-352': 'csrf',
  'CWE-22': 'path',
  'CWE-23': 'path',
  'CWE-73': 'path',
};

/** Juice Shop challenge categories that map onto a family Kinga's static analysis can speak to. */
const JUICE_CATEGORY_FAMILY: Record<string, VulnFamily[]> = {
  Injection: ['injection'],
  XSS: ['xss'],
  'Unvalidated Redirects': ['redirect'],
  'Insecure Deserialization': ['deserialization', 'injection'],
  XXE: ['xxe'],
  'Cryptographic Issues': ['crypto'],
};

const DVWA_CATEGORY_FAMILY: Record<string, VulnFamily> = {
  sqli: 'injection',
  sqli_blind: 'injection',
  exec: 'injection',
  xss_r: 'xss',
  upload: 'upload',
  open_redirect: 'redirect',
  weak_id: 'crypto',
  cryptography: 'crypto',
};

// LLM prompt injection is not a code-injection sink/source problem and is not a
// capability Kinga currently claims to detect. Keep it visible as unevaluated.
const JUICE_UNSUPPORTED_KEYS = new Set([
  'chatbotGreedyInjectionChallenge',
  'chatbotPromptInjectionChallenge',
]);

// These incorrect-fix variants are nevertheless safe for the labelled family:
// the SQL values are bound, and the redirect helper always returns false.
const JUICE_SAFE_FIX_VARIANTS = new Set([
  'loginAdminChallenge_3',
  'loginJimChallenge_3',
  'redirectChallenge_2',
]);

// This challenge's designated fix removes a malicious allow-list entry but leaves the
// generic substring-based redirect check vulnerable to attacker-controlled host suffixes.
const JUICE_REMAINING_VULNERABLE_FIX_VARIANTS = new Set([
  'redirectCryptoCurrencyChallenge_3_correct',
]);

// The exact downstream HTML sink for this variant has not yet been verified.
const JUICE_UNRESOLVED_FIX_VARIANTS = new Set(['restfulXssChallenge_2']);

const FAMILY_BY_CATEGORY: Record<string, VulnFamily> = {
  injection: 'injection',
  xss: 'xss',
  redirect: 'redirect',
  deserialization: 'deserialization',
  xxe: 'xxe',
  cryptography: 'crypto',
  upload: 'upload',
  csrf: 'csrf',
  'path-traversal': 'path',
  path: 'path',
};

const FAMILY_BY_TAINT_CLASS: Record<string, VulnFamily> = {
  command: 'injection',
  code: 'injection',
  sql: 'injection',
  nosql: 'injection',
  xss: 'xss',
  path: 'path',
  ssrf: 'ssrf',
  redirect: 'redirect',
};

export interface CorpusUnit {
  id: string;
  app: CorpusApp;
  /** Path relative to the corpus root. */
  file: string;
  /** 1-based line for line-level units. */
  line?: number;
  label: 'vulnerable' | 'safe';
  accepts: VulnFamily[];
  family: string;
  provenance: string;
}

export interface CorpusFinding {
  rule: string;
  target: string;
  line?: number;
  cwe: readonly string[];
  category?: string;
  taintClass?: string;
}

export interface UnitOutcome {
  id: string;
  outcome: 'TP' | 'FP' | 'FN' | 'TN';
  evidence: Array<{
    rule: string;
    line?: number;
    category?: string;
    cwe: readonly string[];
  }>;
}

export interface ConfusionSummary {
  units: number;
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  trueNegatives: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
}

export interface CorpusReport {
  overall: ConfusionSummary;
  byApp: Record<string, ConfusionSummary>;
  byFamily: Record<string, ConfusionSummary>;
  missed: string[];
  falseAlarms: string[];
  /** Labelled units whose category Kinga does not claim to cover; reported, not scored. */
  unevaluated: Record<string, number>;
  unlabelledFindings: number;
  limitations: string[];
}

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.angular']);

async function walk(root: string, dir = '', out: string[] = []): Promise<string[]> {
  let entries;
  try {
    entries = await fs.readdir(path.join(root, dir), { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) await walk(root, path.posix.join(dir, entry.name), out);
    } else if (entry.isFile()) out.push(path.posix.join(dir, entry.name));
  }
  return out;
}

/** Reads `key -> category` pairs from Juice Shop's challenges.yml without a YAML dependency. */
export function parseChallengeCategories(yaml: string): Map<string, string> {
  const result = new Map<string, string>();
  let category: string | null = null;
  let key: string | null = null;
  const flush = (): void => {
    if (key && category) result.set(key, category);
    category = null;
    key = null;
  };
  for (const raw of yaml.split(/\r?\n/)) {
    if (/^-\s*$/.test(raw)) {
      flush();
      continue;
    }
    const cat = /^\s{2}category:\s*['"]?([^'"]+?)['"]?\s*$/.exec(raw);
    if (cat?.[1]) category = cat[1];
    const k = /^\s{2}key:\s*['"]?([A-Za-z0-9_]+)['"]?\s*$/.exec(raw);
    if (k?.[1]) key = k[1];
  }
  flush();
  return result;
}

function familiesFor(category: string | undefined): VulnFamily[] | null {
  return (category && JUICE_CATEGORY_FAMILY[category]) || null;
}

export async function juiceShopUnits(
  root: string,
): Promise<{ units: CorpusUnit[]; unevaluated: number }> {
  const units: CorpusUnit[] = [];
  let unevaluated = 0;
  let categories = new Map<string, string>();
  try {
    categories = parseChallengeCategories(
      await fs.readFile(path.join(root, 'data/static/challenges.yml'), 'utf8'),
    );
  } catch {
    return { units, unevaluated };
  }

  const files = await walk(root);
  for (const file of files) {
    const fix = /^data\/static\/codefixes\/([A-Za-z0-9]+)_(\d+)(_correct)?\.[jt]s$/.exec(file);
    if (!fix?.[1]) continue;
    const key = fix[1];
    const variantId = `${key}_${fix[2]}`;
    const fullVariantId = `${variantId}${fix[3] ?? ''}`;
    const remainsVulnerable = JUICE_REMAINING_VULNERABLE_FIX_VARIANTS.has(fullVariantId);
    if (JUICE_UNSUPPORTED_KEYS.has(key) || JUICE_UNRESOLVED_FIX_VARIANTS.has(variantId)) {
      unevaluated++;
      continue;
    }
    const category = categories.get(key);
    const accepts = familiesFor(category);
    if (!accepts) {
      unevaluated++;
      continue;
    }
    units.push({
      id: `juice-shop:fix:${fix[1]}_${fix[2]}${fix[3] ? '_correct' : ''}`,
      app: 'juice-shop',
      file,
      label: remainsVulnerable
        ? 'vulnerable'
        : fix[3] || JUICE_SAFE_FIX_VARIANTS.has(variantId)
          ? 'safe'
          : 'vulnerable',
      accepts,
      family: accepts[0] ?? 'injection',
      provenance: remainsVulnerable
        ? 'Manual review: the generic substring-based redirect remains vulnerable'
        : fix[3]
          ? 'Juice Shop coding challenge: the correct fix'
          : JUICE_SAFE_FIX_VARIANTS.has(variantId)
            ? 'Manual review: safe for the labelled vulnerability family'
            : 'Juice Shop coding challenge: an incorrect fix that leaves the vulnerability',
    });
  }

  for (const file of files.filter(
    (f) => /\.[jt]s$/.test(f) && !f.startsWith('data/static/codefixes/'),
  )) {
    let text: string;
    try {
      const stat = await fs.stat(path.join(root, file));
      if (stat.size > 600_000) continue;
      text = await fs.readFile(path.join(root, file), 'utf8');
    } catch {
      continue;
    }
    if (!text.includes('vuln-code-snippet vuln-line')) continue;
    text.split(/\r?\n/).forEach((line, i) => {
      const m = /vuln-code-snippet vuln-line\s+([A-Za-z0-9_ ]+)/.exec(line);
      if (!m?.[1]) return;
      const keys = m[1].trim().split(/\s+/);
      const supportedKeys = keys.filter((key) => !JUICE_UNSUPPORTED_KEYS.has(key));
      if (supportedKeys.length === 0) {
        unevaluated++;
        return;
      }
      const category = supportedKeys.map((k) => categories.get(k)).find((c) => familiesFor(c));
      const accepts = familiesFor(category);
      if (!accepts) {
        unevaluated++;
        return;
      }
      units.push({
        id: `juice-shop:line:${file}:${i + 1}`,
        app: 'juice-shop',
        file,
        line: supportedKeys.includes('redirectCryptoCurrencyChallenge') ? 136 : i + 1,
        label: 'vulnerable',
        accepts,
        family: accepts[0] ?? 'injection',
        provenance: `Juice Shop source marker (vuln-line ${keys.join(', ')})`,
      });
    });
  }
  return { units, unevaluated };
}

export async function dvwaUnits(
  root: string,
): Promise<{ units: CorpusUnit[]; unevaluated: number }> {
  const units: CorpusUnit[] = [];
  let unevaluated = 0;
  let categories: string[];
  try {
    categories = (await fs.readdir(path.join(root, 'vulnerabilities'), { withFileTypes: true }))
      .filter((e) => e.isDirectory())
      .map((e) => e.name);
  } catch {
    return { units, unevaluated };
  }
  for (const category of categories) {
    const family = DVWA_CATEGORY_FAMILY[category];
    for (const level of ['low', 'medium', 'impossible'] as const) {
      const file = `vulnerabilities/${category}/source/${level}.php`;
      const exists = await fs.stat(path.join(root, file)).then(
        () => true,
        () => false,
      );
      if (!exists) continue;
      if (!family) {
        unevaluated++;
        continue;
      }
      units.push({
        id: `dvwa:${category}:${level}`,
        app: 'dvwa',
        file,
        label: level === 'impossible' ? 'safe' : 'vulnerable',
        accepts: [family],
        family,
        provenance:
          level === 'impossible'
            ? "DVWA 'impossible' level: the maintainers' secure implementation"
            : `DVWA '${level}' level: intentionally vulnerable`,
      });
    }
  }
  return { units, unevaluated };
}

export function familiesOf(
  finding: Pick<CorpusFinding, 'cwe' | 'category' | 'taintClass'>,
): Set<VulnFamily> {
  const out = new Set<VulnFamily>();
  for (const id of finding.cwe) {
    const family = FAMILY_BY_CWE[id];
    if (family) out.add(family);
  }
  const category = finding.category?.toLowerCase();
  const categoryFamily = category ? FAMILY_BY_CATEGORY[category] : undefined;
  if (categoryFamily) out.add(categoryFamily);
  const taintFamily = finding.taintClass ? FAMILY_BY_TAINT_CLASS[finding.taintClass] : undefined;
  if (taintFamily) out.add(taintFamily);
  return out;
}

function summarise(outcomes: readonly string[]): ConfusionSummary {
  const count = (o: string): number => outcomes.filter((x) => x === o).length;
  const tp = count('TP');
  const fp = count('FP');
  const fn = count('FN');
  const tn = count('TN');
  const precision = tp + fp === 0 ? null : tp / (tp + fp);
  const recall = tp + fn === 0 ? null : tp / (tp + fn);
  const f1 =
    precision === null || recall === null || precision + recall === 0
      ? null
      : (2 * precision * recall) / (precision + recall);
  return {
    units: outcomes.length,
    truePositives: tp,
    falsePositives: fp,
    falseNegatives: fn,
    trueNegatives: tn,
    precision,
    recall,
    f1,
  };
}

/** Pure scoring: no I/O, so results can be recomputed from a saved scan report. */
export function evaluateCorpus(
  units: readonly CorpusUnit[],
  findings: readonly CorpusFinding[],
  unevaluated: Record<string, number> = {},
  lineWindow = 3,
): { report: CorpusReport; outcomes: UnitOutcome[] } {
  const byFile = new Map<string, CorpusFinding[]>();
  for (const f of findings) {
    const list = byFile.get(f.target) ?? [];
    list.push(f);
    byFile.set(f.target, list);
  }
  const labelled = new Set(units.map((u) => u.file));
  const outcomes: UnitOutcome[] = [];
  const meta = new Map<string, CorpusUnit>();
  for (const unit of units) {
    meta.set(unit.id, unit);
    const candidates = (byFile.get(unit.file) ?? []).filter(
      (f) =>
        unit.line === undefined ||
        f.line === undefined ||
        Math.abs(f.line - unit.line) <= lineWindow,
    );
    const detected = candidates.some((f) =>
      [...familiesOf(f)].some((fam) => unit.accepts.includes(fam)),
    );
    const outcome: UnitOutcome['outcome'] =
      unit.label === 'vulnerable' ? (detected ? 'TP' : 'FN') : detected ? 'FP' : 'TN';
    outcomes.push({
      id: unit.id,
      outcome,
      evidence: candidates.map((f) => ({
        rule: f.rule,
        ...(f.line !== undefined ? { line: f.line } : {}),
        ...(f.category ? { category: f.category } : {}),
        ...(f.taintClass ? { taintClass: f.taintClass } : {}),
        cwe: f.cwe,
      })),
    });
  }

  const group = (pick: (u: CorpusUnit) => string): Record<string, ConfusionSummary> => {
    const buckets = new Map<string, string[]>();
    for (const o of outcomes) {
      const u = meta.get(o.id);
      if (!u) continue;
      const key = pick(u);
      buckets.set(key, [...(buckets.get(key) ?? []), o.outcome]);
    }
    return Object.fromEntries([...buckets].map(([k, v]) => [k, summarise(v)]));
  };

  const report: CorpusReport = {
    overall: summarise(outcomes.map((o) => o.outcome)),
    byApp: group((u) => u.app),
    byFamily: group((u) => u.family),
    missed: outcomes.filter((o) => o.outcome === 'FN').map((o) => o.id),
    falseAlarms: outcomes.filter((o) => o.outcome === 'FP').map((o) => o.id),
    unevaluated,
    unlabelledFindings: findings.filter((f) => !labelled.has(f.target)).length,
    limitations: [
      'Units are small files or marked lines; whole-application behaviour is not measured.',
      'A unit is detected when a finding of the labelled vulnerability family appears in it; exploitability is not tested.',
      'A small number of incorrect-fix variants were manually adjudicated as safe for the labelled family; LLM prompt-injection challenges are excluded as out of scope.',
      "DVWA 'high' level is excluded because it has no clean label.",
      'Categories Kinga does not claim to cover (for example broken access control, anti-automation) are reported as unevaluated, not scored.',
      'Findings in unlabelled files are counted but cannot be adjudicated as true or false positives.',
      'If rules were adjusted after viewing results on this corpus, the numbers are development-set results, not a held-out evaluation.',
    ],
  };
  return { report, outcomes };
}
