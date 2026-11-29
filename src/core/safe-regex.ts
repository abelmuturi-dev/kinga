import { RE2JS } from 're2js';

/** Minimal RegExp-compatible surface used by custom code rules. */
export interface SafePattern {
  readonly source: string;
  readonly flags: string;
  exec(input: string): RegExpExecArray | null;
  test(input: string): boolean;
}

const MAX_PATTERN_LENGTH = 256;

/**
 * Compile configuration-supplied expressions with RE2JS. It deliberately does not
 * fall back to the native backtracking RegExp engine when a pattern uses unsupported
 * constructs such as look-ahead assertions or backreferences.
 */
export function compileSafePattern(source: string, flags = ''): SafePattern {
  if (source.length === 0 || source.length > MAX_PATTERN_LENGTH) {
    throw new Error('pattern must contain between 1 and ' + MAX_PATTERN_LENGTH + ' characters.');
  }
  if ([...flags].some((flag) => !'imsu'.includes(flag)) || new Set(flags).size !== flags.length) {
    throw new Error('pattern flags may contain only i, m, s or u, without duplicates.');
  }

  let engineFlags = 0;
  if (flags.includes('i')) engineFlags |= RE2JS.CASE_INSENSITIVE;
  if (flags.includes('m')) engineFlags |= RE2JS.MULTILINE;
  if (flags.includes('s')) engineFlags |= RE2JS.DOTALL;
  if (source.indexOf('(?<=') >= 0 || source.indexOf('(?<!') >= 0) {
    engineFlags |= RE2JS.LOOKBEHINDS;
  }

  const compiled = RE2JS.compile(source, engineFlags);
  return {
    source,
    flags,
    exec(input: string): RegExpExecArray | null {
      return compiled.exec(input) as RegExpExecArray | null;
    },
    test(input: string): boolean {
      return compiled.test(input);
    },
  };
}
