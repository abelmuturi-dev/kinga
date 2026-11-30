import { promises as fs } from 'node:fs';
import path from 'node:path';
import type { Context } from '../context.js';
import { UsageError, UserError } from '../errors.js';
import { readFileSafe, writeFileAtomic } from '../platform/safefs.js';
import { parseFlags, str } from './flags.js';

const SPEC = {
  status: { type: 'string' },
  reason: { type: 'string' },
  line: { type: 'string' },
  project: { type: 'string' },
} as const;

type Status = 'confirmed' | 'not-exploitable' | 'fixed';

interface Entry {
  rule: string;
  target: string;
  line?: number;
  status: Status;
  reason: string;
  updatedAt: string;
}

export async function feedbackCommand(args: string[], ctx: Context): Promise<number> {
  const { values, positionals } = parseFlags(args, SPEC);
  if (positionals.length !== 2)
    throw new UsageError(
      'Usage: kinga feedback <RULE-ID> <project-relative-file> --status <confirmed|not-exploitable|fixed> --reason "<why>" [--line N] [--project dir]',
    );
  const [rule, target] = positionals;
  if (!/^[A-Z][A-Z0-9-]{2,}$/.test(rule ?? ''))
    throw new UsageError('RULE-ID must be a Kinga rule id, for example CODE-XSS-001.');
  if (
    !target ||
    path.isAbsolute(target) ||
    /^[A-Za-z]:/.test(target) ||
    target.startsWith(String.fromCharCode(92)) ||
    target.split(/[\\/]/).includes('..') ||
    target.trim() === ''
  )
    throw new UsageError('The target must be a safe project-relative file path.');
  const status = str(values, 'status');
  if (!['confirmed', 'not-exploitable', 'fixed'].includes(status ?? ''))
    throw new UsageError('--status must be confirmed, not-exploitable or fixed.');
  const reason = str(values, 'reason');
  if (!reason || reason.trim().length < 8)
    throw new UsageError('--reason must explain the review outcome (at least 8 characters).');
  const lineRaw = str(values, 'line');
  const line = lineRaw === undefined ? undefined : Number(lineRaw);
  if (line !== undefined && (!Number.isInteger(line) || line < 1))
    throw new UsageError('--line must be a positive integer.');

  const project = path.resolve(ctx.cwd, str(values, 'project') ?? '.');
  const stat = await fs.stat(project).catch(() => null);
  if (!stat?.isDirectory()) throw new UserError('The feedback project directory does not exist.');
  const feedbackPath = path.join(project, '.kinga', 'feedback.json');
  const relativeFeedbackPath = '.kinga/feedback.json';
  let entries: Entry[] = [];
  try {
    const existingText = await readFileSafe(project, relativeFeedbackPath, 200_000);
    if (existingText === null) throw Object.assign(new Error('missing'), { code: 'ENOENT' });
    const existing = JSON.parse(existingText) as { entries?: unknown };
    if (!existing || !Array.isArray(existing.entries))
      throw new UserError('The existing .kinga/feedback.json file has an invalid format.');
    entries = existing.entries.filter(
      (item): item is Entry =>
        typeof item === 'object' &&
        item !== null &&
        typeof (item as Entry).rule === 'string' &&
        typeof (item as Entry).target === 'string' &&
        ['confirmed', 'not-exploitable', 'fixed'].includes((item as Entry).status) &&
        typeof (item as Entry).reason === 'string' &&
        typeof (item as Entry).updatedAt === 'string',
    );
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT' && !(error instanceof UserError))
      throw new UserError('Could not read .kinga/feedback.json safely.');
    if (error instanceof UserError) throw error;
  }

  const next: Entry = {
    rule: rule!,
    target,
    ...(line !== undefined ? { line } : {}),
    status: status as Status,
    reason: reason.trim(),
    updatedAt: new Date().toISOString(),
  };
  const existingIndex = entries.findIndex(
    (entry) => entry.rule === next.rule && entry.target === next.target && entry.line === next.line,
  );
  if (existingIndex >= 0) entries[existingIndex] = next;
  else entries.push(next);
  await writeFileAtomic(feedbackPath, JSON.stringify({ version: 1, entries }, null, 2) + '\n');
  ctx.print(
    `Recorded ${next.status} review for ${next.rule} at ${next.target}${line ? ':' + line : ''}.`,
  );
  ctx.print(
    'This records reviewer feedback; it does not claim the scanner independently verified the result.',
  );
  return 0;
}
