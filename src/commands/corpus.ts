import { execFileSync } from 'node:child_process';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import {
  dvwaUnits,
  evaluateCorpus,
  juiceShopUnits,
  type CorpusFinding,
  type CorpusReport,
} from '../benchmark/corpus.js';
import type { Context } from '../context.js';
import { UsageError, UserError } from '../errors.js';
import { EMPTY_CONFIG, scan } from '../framework.js';
import { isRecord } from '../util/json.js';
import { parseFlags, str } from './flags.js';

const PINS: Record<string, string> = {
  'juice-shop': 'c9f99228d9d56afb5f5ca7925376292f7fa44b13',
  dvwa: '502ac150ce37c20ca6e04cab7c5ca959f315f2d0',
};

function commitOf(dir: string): string | null {
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], {
      cwd: dir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    return null;
  }
}

async function findingsFor(
  ctx: Context,
  dir: string,
  reportFile: string | undefined,
): Promise<CorpusFinding[]> {
  if (reportFile) {
    const parsed: unknown = JSON.parse(
      await fs.readFile(path.resolve(ctx.cwd, reportFile), 'utf8'),
    );
    const list = isRecord(parsed) && Array.isArray(parsed['findings']) ? parsed['findings'] : null;
    if (!list) throw new UserError(`${reportFile} is not a Kinga JSON report.`);
    return list.filter(isRecord).map((f) => ({
      rule: String(f['rule']),
      target: String(f['target']),
      ...(typeof f['line'] === 'number' ? { line: f['line'] } : {}),
      cwe: Array.isArray(f['cwe']) ? f['cwe'].map(String) : [],
      ...(typeof f['category'] === 'string' ? { category: f['category'] } : {}),
      ...(typeof f['facts'] === 'object' &&
      f['facts'] !== null &&
      typeof (f['facts'] as Record<string, unknown>)['taintClass'] === 'string'
        ? { taintClass: (f['facts'] as Record<string, unknown>)['taintClass'] as string }
        : {}),
    }));
  }
  const result = await scan({
    webTargets: [],
    projectPaths: [dir],
    web: {},
    config: EMPTY_CONFIG,
    version: ctx.version,
    run: ctx.run,
    env: ctx.env,
    sleep: ctx.sleep,
    noBaseline: true,
  });
  return result.findings.map((f) => ({
    rule: f.rule,
    target: f.target,
    ...(f.line !== undefined ? { line: f.line } : {}),
    cwe: f.cwe,
    category: f.category,
    ...(typeof f.facts?.taintClass === 'string' ? { taintClass: f.facts.taintClass } : {}),
  }));
}

const pct = (n: number | null): string => (n === null ? 'n/a' : `${(n * 100).toFixed(1)}%`);

function renderText(report: CorpusReport, meta: Record<string, unknown>): string {
  const row = (name: string, s: CorpusReport['overall']): string =>
    `  ${name.padEnd(16)} units ${String(s.units).padStart(4)}  TP ${String(s.truePositives).padStart(3)}  FP ${String(s.falsePositives).padStart(3)}  FN ${String(s.falseNegatives).padStart(3)}  TN ${String(s.trueNegatives).padStart(3)}  precision ${pct(s.precision).padStart(6)}  recall ${pct(s.recall).padStart(6)}`;
  return [
    'Kinga corpus evaluation (OWASP Juice Shop + DVWA)',
    JSON.stringify(meta),
    '',
    row('overall', report.overall),
    ...Object.entries(report.byApp).map(([k, v]) => row(k, v)),
    '',
    'By vulnerability family:',
    ...Object.entries(report.byFamily).map(([k, v]) => row(k, v)),
    '',
    `Findings in unlabelled files (not adjudicated): ${report.unlabelledFindings}`,
    `Unevaluated labelled units (category not covered): ${JSON.stringify(report.unevaluated)}`,
    '',
    'Limitations:',
    ...report.limitations.map((l) => `  - ${l}`),
  ].join('\n');
}

/** `kinga assurance corpus --juice-shop <dir> --dvwa <dir>` */
export async function corpusCommand(args: string[], ctx: Context): Promise<number> {
  const { values } = parseFlags(
    args,
    {
      'juice-shop': { type: 'string' },
      dvwa: { type: 'string' },
      'juice-shop-report': { type: 'string' },
      'dvwa-report': { type: 'string' },
      text: { type: 'boolean' },
      detail: { type: 'boolean' },
    },
    false,
  );
  const juice = str(values, 'juice-shop');
  const dvwa = str(values, 'dvwa');
  if (!juice && !dvwa)
    throw new UsageError(
      'Usage: kinga assurance corpus [--juice-shop <dir>] [--dvwa <dir>] [--text] [--detail]\nFetch pinned snapshots with: node scripts/fetch-corpus.mjs',
    );

  const units = [];
  const findings: CorpusFinding[] = [];
  const unevaluated: Record<string, number> = {};
  const meta: Record<string, unknown> = {};
  for (const [name, dir, reportFlag, build] of [
    ['juice-shop', juice, 'juice-shop-report', juiceShopUnits],
    ['dvwa', dvwa, 'dvwa-report', dvwaUnits],
  ] as const) {
    if (!dir) continue;
    const resolved = path.resolve(ctx.cwd, dir);
    if (!(await fs.stat(resolved).catch(() => null))?.isDirectory())
      throw new UserError(`Not a directory: ${resolved}`);
    const built = await build(resolved);
    if (built.units.length === 0)
      throw new UserError(`No labelled units found in ${resolved}; is it a ${name} checkout?`);
    units.push(...built.units);
    unevaluated[name] = built.unevaluated;
    const commit = commitOf(resolved);
    meta[name] = { commit, pinned: commit === PINS[name] };
    findings.push(...(await findingsFor(ctx, resolved, str(values, reportFlag))));
  }
  const { report, outcomes } = evaluateCorpus(units, findings, unevaluated);
  const out = {
    benchmark: 'kinga-corpus',
    kingaVersion: ctx.version,
    corpus: meta,
    ...report,
    ...(values['detail'] === true ? { outcomes } : {}),
  };
  ctx.print(values['text'] === true ? renderText(report, meta) : JSON.stringify(out, null, 2));
  return 0;
}
