import { execFileSync } from 'node:child_process';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { writeFileAtomic } from '../platform/safefs.js';
import { loadConfig } from '../core/config.js';
import type { Finding } from '../core/types.js';
import { UsageError, UserError } from '../errors.js';
import { scan } from '../framework.js';
import {
  applyEdits,
  fixableRules,
  proposeEdit,
  unifiedDiff,
  type LineEdit,
} from '../assurance/remediation.js';
import type { Context } from '../context.js';
import { flag, parseFlags, str, strs } from './flags.js';

interface Planned {
  file: string;
  finding: Finding;
  edit: LineEdit;
}

export const FIX_FILE_OPS = {
  writeFile: (file: string, data: string, options: { mode: number; flag: 'wx' }) =>
    fs.writeFile(file, data, options),
  rename: (oldPath: string, newPath: string) => fs.rename(oldPath, newPath),
};

function isInside(root: string, file: string): boolean {
  const rel = path.relative(root, file);
  return rel !== '' && rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}

function git(dir: string, ...args: string[]): string | null {
  try {
    return execFileSync('git', ['-C', dir, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch {
    return null;
  }
}

/** The file an edit for this finding belongs in (dependency findings point at lockfiles). */
function editTarget(finding: Finding): string {
  if (finding.rule === 'DEP-VUL-001' && finding.facts?.['ecosystem'] === 'npm')
    return path.posix.join(path.posix.dirname(finding.target), 'package.json');
  return finding.target;
}

async function scanProject(ctx: Context, dir: string, configPath: string | undefined) {
  const config = await loadConfig(configPath, [ctx.cwd, dir]);
  return scan({
    webTargets: [],
    projectPaths: [dir],
    web: {},
    config,
    version: ctx.version,
    run: ctx.run,
    env: ctx.env,
    sleep: ctx.sleep,
    noBaseline: true,
  });
}

/**
 * `kinga fix [dir]`: proposes safe, mechanical fixes as a patch. Nothing is written unless `--apply`
 * is given; applying refuses files with uncommitted changes (unless `--allow-dirty`) and re-scans
 * afterwards to show which findings actually went away.
 */
export async function fixCommand(args: string[], ctx: Context): Promise<number> {
  const { values, positionals } = parseFlags(args, {
    apply: { type: 'boolean' },
    'allow-dirty': { type: 'boolean' },
    rule: { type: 'string', multiple: true },
    output: { type: 'string', short: 'o' },
    config: { type: 'string', short: 'c' },
    list: { type: 'boolean' },
  });
  if (flag(values, 'list')) {
    ctx.print('Rules with an automatic, review-first fix:');
    for (const rule of fixableRules()) ctx.print(`  ${rule}`);
    return 0;
  }
  if (positionals.length > 1)
    throw new UsageError('Usage: kinga fix [directory] [--apply] [--rule ID] [-o patch]');
  const root = path.resolve(ctx.cwd, positionals[0] ?? '.');
  if (!(await fs.stat(root).catch(() => null))?.isDirectory())
    throw new UserError(`Not a directory: ${root}`);
  const rootReal = await fs.realpath(root);
  const onlyRules = new Set(strs(values, 'rule'));
  for (const r of onlyRules)
    if (!fixableRules().includes(r))
      throw new UsageError(`${r} has no automatic fix; see \`kinga fix --list\`.`);

  const first = await scanProject(ctx, root, str(values, 'config'));
  // A package can have several advisories; bump to the highest fixed version so none stay open.
  const highestFix = new Map<string, string>();
  const newer = (a: string, b: string): boolean => {
    const x = a.split('.').map((n) => Number(n) || 0);
    const y = b.split('.').map((n) => Number(n) || 0);
    for (let i = 0; i < Math.max(x.length, y.length); i++)
      if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) > (y[i] ?? 0);
    return false;
  };
  for (const f of first.findings) {
    const pkg = f.facts?.['package'];
    const fixed = f.facts?.['fixedIn'];
    if (f.rule !== 'DEP-VUL-001' || typeof pkg !== 'string' || typeof fixed !== 'string') continue;
    const key = `${editTarget(f)}|${pkg}`;
    const current = highestFix.get(key);
    if (current === undefined || newer(fixed, current)) highestFix.set(key, fixed);
  }
  const withHighestFix = (f: Finding): Finding['facts'] => {
    const pkg = f.facts?.['package'];
    const best = typeof pkg === 'string' ? highestFix.get(`${editTarget(f)}|${pkg}`) : undefined;
    return best && f.facts ? { ...f.facts, fixedIn: best } : f.facts;
  };
  const texts = new Map<string, string>();
  const planned: Planned[] = [];
  let manual = 0;
  let unmatched = 0;
  for (const finding of first.findings) {
    if (finding.domain === 'web') continue;
    if (
      !fixableRules().includes(finding.rule) ||
      (onlyRules.size > 0 && !onlyRules.has(finding.rule))
    ) {
      manual++;
      continue;
    }
    const rel = editTarget(finding);
    const abs = path.resolve(root, rel);
    if (!isInside(root, abs)) {
      unmatched++;
      continue;
    }
    const stat = await fs.lstat(abs).catch(() => null);
    const resolved = await fs.realpath(abs).catch(() => null);
    // lstat rejects a symlink at the leaf; realpath also catches symlinked parent
    // directories that would otherwise escape the scanned project root.
    if (
      !stat?.isFile() ||
      stat.isSymbolicLink() ||
      stat.size > 2_000_000 ||
      !resolved ||
      !isInside(rootReal, resolved)
    ) {
      unmatched++;
      continue;
    }
    let text = texts.get(rel);
    if (text === undefined) {
      text = await fs.readFile(abs, 'utf8');
      texts.set(rel, text);
    }
    const edit = proposeEdit({
      rule: finding.rule,
      file: rel,
      text,
      ...(finding.line ? { line: finding.line } : {}),
      facts: withHighestFix(finding),
    });
    if (!edit) {
      unmatched++;
      continue;
    }
    if (!planned.some((p) => p.file === rel && p.edit.line === edit.line))
      planned.push({ file: rel, finding, edit });
  }

  if (planned.length === 0) {
    ctx.print('No automatic fixes are available for the current findings.');
    if (manual + unmatched > 0)
      ctx.print(
        ctx.style.dim(
          `${manual + unmatched} finding(s) need a manual fix; run \`kinga code\` for guidance.`,
        ),
      );
    return 0;
  }

  const byFile = new Map<string, Planned[]>();
  for (const p of planned) byFile.set(p.file, [...(byFile.get(p.file) ?? []), p]);
  const patch = [...byFile]
    .map(([file, items]) =>
      unifiedDiff(
        file,
        texts.get(file) ?? '',
        items.map((i) => i.edit),
      ),
    )
    .join('\n');

  const outFlag = str(values, 'output');
  if (outFlag) {
    const out = path.resolve(ctx.cwd, outFlag);
    if (out === root || isInside(root, out))
      throw new UserError('Choose a patch location outside the scanned project.');
    await writeFileAtomic(out, `${patch}\n`, { mode: 0o600, mustExist: false });
    ctx.print(`Patch written to ${out} (apply with: git apply ${out})`);
  } else if (!flag(values, 'apply')) ctx.print(patch);

  ctx.print('');
  ctx.print(
    `${planned.length} automatic fix(es) in ${byFile.size} file(s). ${manual + unmatched} other finding(s) need a manual fix.`,
  );
  for (const p of planned) {
    ctx.print(ctx.style.dim(`  ${p.file}:${p.edit.line}  ${p.edit.rule}  ${p.edit.explanation}`));
    for (const assumption of p.edit.assumptions ?? [])
      ctx.print(ctx.style.dim(`    Check: ${assumption}`));
  }
  const followUps = [
    ...new Set(planned.map((p) => p.edit.followUp).filter((x): x is string => Boolean(x))),
  ];
  for (const f of followUps) ctx.print(`Next: ${f}`);

  if (!flag(values, 'apply')) {
    ctx.print(
      ctx.style.dim(
        'Preview only: no files were changed. Re-run with --apply to write these edits.',
      ),
    );
    return 0;
  }

  // ---- apply
  const inRepo = git(root, 'rev-parse', '--is-inside-work-tree')?.trim() === 'true';
  if (inRepo && !flag(values, 'allow-dirty')) {
    const dirty = [...byFile.keys()].filter(
      (f) => (git(root, 'status', '--porcelain', '--', f) ?? '').trim() !== '',
    );
    if (dirty.length > 0)
      throw new UserError(
        `These files have uncommitted changes, so Kinga will not edit them: ${dirty.join(', ')}.\nCommit or stash first (so the edit can be undone), or pass --allow-dirty.`,
      );
  }
  // In a non-Git directory, make every backup before changing any source file. Never
  // silently continue when a previous backup exists: it may be the only copy of earlier work.
  if (!inRepo) {
    for (const file of byFile.keys()) {
      const backup = `${path.resolve(root, file)}.kinga-orig`;
      if (
        await fs.lstat(backup).then(
          () => true,
          () => false,
        )
      ) {
        throw new UserError(
          `Refusing to overwrite existing backup ${backup}. Move it aside before applying fixes.`,
        );
      }
    }
    for (const file of byFile.keys()) {
      const abs = path.resolve(root, file);
      await writeFileAtomic(`${abs}.kinga-orig`, texts.get(file) ?? '', {
        mode: 0o600,
        mustExist: false,
      });
    }
  }

  const staged: Array<{
    file: string;
    abs: string;
    tmp: string;
    original: string;
    mode: number;
    result: ReturnType<typeof applyEdits>;
  }> = [];
  try {
    // Stage every edit before replacing any source file. A failure to create one temporary
    // file (including an existing symlink) must not leave a half-applied multi-file fix.
    for (const [file, items] of byFile) {
      const abs = path.resolve(root, file);
      const resolved = await fs.realpath(abs).catch(() => null);
      if (!resolved || !isInside(rootReal, resolved)) {
        throw new UserError(
          `Refusing to apply a fix through a symlink outside the project: ${file}`,
        );
      }
      const original = texts.get(file) ?? '';
      const result = applyEdits(
        original,
        items.map((i) => i.edit),
      );
      if (result.applied.length === 0) continue;
      const mode = (await fs.stat(abs)).mode;
      const tmp = `${abs}.kinga-tmp-${process.pid}`;
      await FIX_FILE_OPS.writeFile(tmp, result.text, { mode, flag: 'wx' });
      staged.push({ file, abs, tmp, original, mode, result });
    }
  } catch (error) {
    await Promise.all(
      staged.map((item) => fs.rm(item.tmp, { force: true }).catch(() => undefined)),
    );
    throw error;
  }

  const renamed: typeof staged = [];
  try {
    for (const item of staged) {
      await FIX_FILE_OPS.rename(item.tmp, item.abs);
      renamed.push(item);
    }
  } catch (error) {
    // Restore from the exact original bytes. If restoration fails, keep the recovery
    // file: deleting it would destroy the only copy that can undo a partial apply.
    const rollbackFailures: string[] = [];
    for (const item of [...renamed].reverse()) {
      const rollback = `${item.abs}.kinga-rollback-${process.pid}`;
      try {
        await FIX_FILE_OPS.writeFile(rollback, item.original, { mode: item.mode, flag: 'wx' });
        await FIX_FILE_OPS.rename(rollback, item.abs);
      } catch (rollbackError) {
        const stat = await fs.lstat(rollback).catch(() => null);
        const contents =
          stat?.isFile() && !stat.isSymbolicLink()
            ? await fs.readFile(rollback, 'utf8').catch(() => null)
            : null;
        const detail =
          contents === item.original
            ? `original preserved at ${rollback}`
            : stat
              ? `recovery file may be incomplete at ${rollback}`
              : 'could not create a recovery copy';
        rollbackFailures.push(`${item.file}: ${detail} (${String(rollbackError)})`);
      }
    }
    const renamedSet = new Set(renamed.map((item) => item.tmp));
    await Promise.all(
      staged
        .filter((item) => !renamedSet.has(item.tmp))
        .map((item) => fs.rm(item.tmp, { force: true }).catch(() => undefined)),
    );
    if (rollbackFailures.length > 0) {
      throw new UserError(
        `Applying fixes failed and automatic rollback was incomplete. Do not delete the recovery files; inspect and restore them before retrying.\n${rollbackFailures.join('\n')}`,
      );
    }
    throw error;
  }

  let applied = 0;
  for (const item of staged) {
    applied += item.result.applied.length;
    for (const skipped of item.result.skipped)
      ctx.printErr(`Skipped ${item.file}:${skipped.line}: the line changed since the scan.`);
  }
  ctx.print(
    `Applied ${applied} edit(s).${inRepo ? ' Review with `git diff`; undo with `git checkout -- <file>`.' : ' Originals saved next to each file as *.kinga-orig.'}`,
  );

  const after = await scanProject(ctx, root, str(values, 'config'));
  const remaining = new Map<string, number>();
  for (const f of after.findings)
    remaining.set(`${f.rule}|${f.target}`, (remaining.get(`${f.rule}|${f.target}`) ?? 0) + 1);
  const before = new Map<string, number>();
  for (const p of planned)
    before.set(
      `${p.finding.rule}|${p.finding.target}`,
      (before.get(`${p.finding.rule}|${p.finding.target}`) ?? 0) + 1,
    );
  let gone = 0;
  let total = 0;
  for (const [key, n] of before) {
    total += n;
    gone += Math.max(0, n - (remaining.get(key) ?? 0));
  }
  ctx.print(
    `Verification re-scan: ${gone} of ${total} targeted finding(s) are no longer reported.`,
  );
  return 0;
}
