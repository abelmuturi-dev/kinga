/**
 * Safe, mechanical remediation.
 *
 * Every fixer here changes exactly one line, only when that line matches a narrow, well-understood
 * shape, and only toward the more secure setting the finding already recommends. Anything that
 * needs judgement (hash migrations, bind addresses, framework debug flags, allow-lists) is
 * deliberately NOT automated. This module never writes to disk: callers get edits and diffs, and
 * decide whether to apply them.
 */

export interface RemediationPreview {
  rule: string;
  path: string;
  line: number;
  safe: true;
  explanation: string;
  assumptions?: string[];
  patch: string;
}

export interface LineEdit {
  rule: string;
  /** 1-based line number in the file being edited. */
  line: number;
  before: string;
  after: string;
  explanation: string;
  /** Preconditions a reviewer must check before accepting the proposed patch. */
  assumptions?: string[];
  /** What a human should still do after the edit (for example re-run the installer). */
  followUp?: string;
}

export interface FixContext {
  rule: string;
  file: string;
  /** Full text of the file the edit applies to. */
  text: string;
  line?: number;
  facts?: Record<string, string | number | boolean> | undefined;
}

type Fixer = (ctx: FixContext, lines: string[]) => LineEdit | null;

const MAX_LINE = 4000;

const bare = (s: string): string => s.replace(/\r$/, '');
const eolOf = (s: string): string => (s.endsWith('\r') ? '\r' : '');

function replaceOnLine(
  ctx: FixContext,
  lines: string[],
  pattern: RegExp,
  replacement: string | ((match: RegExpExecArray) => string),
  explanation: string,
): LineEdit | null {
  if (!ctx.line || !Number.isInteger(ctx.line) || ctx.line < 1) return null;
  const raw = lines[ctx.line - 1];
  if (raw === undefined) return null;
  const original = bare(raw);
  if (original.length > MAX_LINE) return null;
  const match = pattern.exec(original);
  if (!match) return null;
  const text = typeof replacement === 'function' ? replacement(match) : replacement;
  const updated = original.replace(match[0], text);
  if (updated === original) return null;
  return {
    rule: ctx.rule,
    line: ctx.line,
    before: original + eolOf(raw),
    after: updated + eolOf(raw),
    explanation,
    assumptions: [
      'The matched line is part of the active configuration or execution path.',
      'The replacement preserves the intended application behavior and is covered by project tests.',
    ],
  };
}

// ---------------------------------------------------------------------------- fixers

const noopener: Fixer = (ctx, lines) => {
  if (!ctx.line) return null;
  const raw = lines[ctx.line - 1];
  if (raw === undefined || bare(raw).length > MAX_LINE) return null;
  const original = bare(raw);
  const match = /<a\b[^>]*\btarget\s*=\s*(["'])_blank\1[^>]*>/i.exec(original);
  if (!match || /\brel\s*=\s*(["'])[^"']*\bnoopener\b[^"']*\1/i.test(match[0])) return null;
  const tag = match[0];
  const rel = /\brel\s*=\s*(["'])(.*?)\1/i.exec(tag);
  let replacement: string;
  if (rel) {
    const updated = [
      ...new Set((rel[2] ?? '').split(/\s+/).filter(Boolean).concat('noopener')),
    ].join(' ');
    replacement = tag.replace(rel[0], `rel=${rel[1]}${updated}${rel[1]}`);
  } else {
    replacement = tag.endsWith('/>')
      ? tag.replace(/\s*\/>$/, ' rel="noopener noreferrer"/>')
      : tag.replace(/>$/, ' rel="noopener noreferrer">');
  }
  const updatedLine = original.replace(tag, replacement);
  if (updatedLine === original) return null;
  return {
    rule: ctx.rule,
    line: ctx.line,
    before: original + eolOf(raw),
    after: updatedLine + eolOf(raw),
    explanation:
      'Adds the noopener relationship to a target=_blank link so the opened page cannot control the opener window.',
    assumptions: [
      'The link is intended to open a separate browsing context.',
      'The existing link behavior does not depend on window.opener.',
    ],
  };
};

const tlsVerification: Fixer = (ctx, lines) => {
  const why =
    'Turns certificate verification back on. If a test environment uses a self-signed certificate, trust that certificate explicitly instead of disabling verification.';
  return (
    replaceOnLine(ctx, lines, /\bverify\s*=\s*False\b/, 'verify=True', why) ??
    replaceOnLine(
      ctx,
      lines,
      /\brejectUnauthorized\s*:\s*false\b/,
      'rejectUnauthorized: true',
      why,
    ) ??
    replaceOnLine(
      ctx,
      lines,
      /\bInsecureSkipVerify\s*:\s*true\b/,
      'InsecureSkipVerify: false',
      why,
    ) ??
    replaceOnLine(
      ctx,
      lines,
      /(\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*)(['"])0\2/,
      (m) => `${m[1] ?? ''}${m[2] ?? "'"}1${m[2] ?? "'"}`,
      why,
    ) ??
    replaceOnLine(
      ctx,
      lines,
      /(CURLOPT_SSL_VERIFYPEER\s*,\s*)(?:false|0)\b/,
      (m) => `${m[1] ?? ''}true`,
      why,
    )
  );
};

const yamlLoad: Fixer = (ctx, lines) =>
  replaceOnLine(
    ctx,
    lines,
    /\byaml\.load\(((?:[^(),]|\([^()]*\))+)\)/,
    (m) => `yaml.safe_load(${m[1] ?? ''})`,
    'yaml.load can construct arbitrary Python objects; safe_load only builds plain data. Only the single-argument form is rewritten.',
  );

const cookieFlags: Fixer = (ctx, lines) => {
  const why =
    'Sets the cookie security flag to its protective value. Confirm the site is served over HTTPS before enabling Secure.';
  return (
    replaceOnLine(ctx, lines, /\bhttpOnly\s*:\s*false\b/, 'httpOnly: true', why) ??
    replaceOnLine(ctx, lines, /\bsecure\s*:\s*false\b/, 'secure: true', why) ??
    replaceOnLine(
      ctx,
      lines,
      /\b(SESSION_COOKIE_(?:SECURE|HTTPONLY)|CSRF_COOKIE_(?:SECURE|HTTPONLY))\s*=\s*False\b/,
      (m) => `${m[1] ?? ''} = True`,
      why,
    )
  );
};

/** Bumps a directly declared dependency to the first fixed version. */
const dependencyBump: Fixer = (ctx, lines) => {
  const pkg = ctx.facts?.['package'];
  const fixed = ctx.facts?.['fixedIn'];
  const ecosystem = ctx.facts?.['ecosystem'];
  if (typeof pkg !== 'string' || typeof fixed !== 'string' || !/^\d+(?:\.\d+)*$/.test(fixed))
    return null;
  const escaped = pkg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i] ?? '';
    const line = bare(raw);
    if (line.length > MAX_LINE) continue;
    if (ecosystem === 'npm' && /(^|\/)package\.json$/.test(ctx.file)) {
      const m = new RegExp(
        `^(\\s*"${escaped}"\\s*:\\s*")([\\^~]?)(\\d+(?:\\.\\d+)*)("\\s*,?\\s*)$`,
      ).exec(line);
      if (!m) continue;
      if (compare(m[3] ?? '', fixed) >= 0) return null;
      return {
        rule: ctx.rule,
        line: i + 1,
        before: raw,
        after: `${m[1] ?? ''}${m[2] ?? ''}${fixed}${m[4] ?? ''}${eolOf(raw)}`,
        explanation: `Raises ${pkg} from ${m[3] ?? ''} to ${fixed}, the first release without the reported vulnerability.`,
        assumptions: [
          'The advisory applies to the resolved package and this is the intended direct dependency declaration.',
          'The selected fixed version is compatible with the application.',
        ],
        followUp:
          'Run your package manager (for example `npm install`) to refresh the lockfile, then run the tests.',
      };
    }
    if (ecosystem === 'pypi' && /requirements[\w.-]*\.txt$/.test(ctx.file)) {
      const m = new RegExp(
        `^(\\s*${escaped.replace(/[-_.]/g, '[-_.]')}(?:\\[[^\\]]*\\])?\\s*==\\s*)(\\d+(?:\\.\\d+)*)(.*)$`,
        'i',
      ).exec(line);
      if (!m) continue;
      if (compare(m[2] ?? '', fixed) >= 0) return null;
      return {
        rule: ctx.rule,
        line: i + 1,
        before: raw,
        after: `${m[1] ?? ''}${fixed}${m[3] ?? ''}${eolOf(raw)}`,
        explanation: `Raises ${pkg} from ${m[2] ?? ''} to ${fixed}, the first release without the reported vulnerability.`,
        assumptions: [
          'The advisory applies to the resolved package and this is the active requirements file.',
          'The selected fixed version is compatible with the application.',
        ],
        followUp:
          'Reinstall the requirements and run the tests; check the changelog for breaking changes.',
      };
    }
  }
  return null;
};

function compare(a: string, b: string): number {
  const x = a.split('.').map(Number);
  const y = b.split('.').map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

const FIXERS: Record<string, Fixer> = {
  'CODE-WEB-002': noopener,
  'CODE-CRY-004': tlsVerification,
  'CODE-DES-001': yamlLoad,
  'CODE-AUT-001': cookieFlags,
  'DEP-VUL-001': dependencyBump,
};

/** Rule ids that have an automatic fixer. */
export function fixableRules(): string[] {
  return Object.keys(FIXERS);
}

export function proposeEdit(ctx: FixContext): LineEdit | null {
  const fixer = FIXERS[ctx.rule];
  if (!fixer) return null;
  return fixer(ctx, ctx.text.split('\n'));
}

// ---------------------------------------------------------------------------- diff and apply

/** A unified diff for single-line replacements (3 lines of context), accepted by `git apply` and `patch`. */
export function unifiedDiff(file: string, text: string, edits: readonly LineEdit[]): string {
  const lines = text.split('\n');
  const sorted = [...new Map(edits.map((e) => [e.line, e])).values()].sort(
    (a, b) => a.line - b.line,
  );
  if (sorted.length === 0) return '';
  const CONTEXT = 3;
  const groups: LineEdit[][] = [];
  for (const edit of sorted) {
    const last = groups[groups.length - 1];
    const prev = last?.[last.length - 1];
    if (last && prev && edit.line - prev.line <= CONTEXT * 2 + 1) last.push(edit);
    else groups.push([edit]);
  }
  const out = [`--- a/${file}`, `+++ b/${file}`];
  for (const group of groups) {
    const first = group[0];
    const last = group[group.length - 1];
    if (!first || !last) continue;
    const start = Math.max(1, first.line - CONTEXT);
    const end = Math.min(lines.length, last.line + CONTEXT);
    const body: string[] = [];
    for (let n = start; n <= end; n++) {
      const edit = group.find((e) => e.line === n);
      if (edit) body.push(`-${edit.before}`, `+${edit.after}`);
      else body.push(` ${lines[n - 1] ?? ''}`);
    }
    const count = end - start + 1;
    out.push(`@@ -${start},${count} +${start},${count} @@`, ...body);
  }
  return out.join('\n');
}

/** Applies edits whose "before" text still matches; others are reported as skipped. */
export function applyEdits(
  text: string,
  edits: readonly LineEdit[],
): { text: string; applied: LineEdit[]; skipped: LineEdit[] } {
  const lines = text.split('\n');
  const applied: LineEdit[] = [];
  const skipped: LineEdit[] = [];
  for (const edit of edits) {
    if (lines[edit.line - 1] === edit.before) {
      lines[edit.line - 1] = edit.after;
      applied.push(edit);
    } else skipped.push(edit);
  }
  return { text: lines.join('\n'), applied, skipped };
}

/**
 * Review-only patch for one finding location (kept for `kinga assurance fix-preview`).
 * Returns null when no safe automatic fix exists for the rule or the line.
 */
export function previewSafeRemediation(
  rule: string,
  filePath: string,
  source: string,
  lineNumber: number,
  facts?: FixContext['facts'],
): RemediationPreview | null {
  if (!Number.isInteger(lineNumber) || lineNumber < 1) return null;
  const edit = proposeEdit({ rule, file: filePath, text: source, line: lineNumber, facts });
  if (!edit) return null;
  return {
    rule,
    path: filePath,
    line: edit.line,
    safe: true,
    explanation: `${edit.explanation} Review the diff before applying.`,
    ...(edit.assumptions ? { assumptions: edit.assumptions } : {}),
    patch: unifiedDiff(filePath, source, [edit]),
  };
}
