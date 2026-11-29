import type { Styler } from './ansi.js';

/** Compact, colour-aware terminal identity. Sent to stderr so machine-readable stdout stays clean. */
export function renderBanner(style: Styler, version: string): string {
  const logo = [
    '██╗  ██╗██╗███╗   ██╗ ██████╗  █████╗',
    '██║ ██╔╝██║████╗  ██║██╔════╝ ██╔══██╗',
    '█████╔╝ ██║██╔██╗ ██║██║  ███╗███████║',
    '██╔═██╗ ██║██║╚██╗██║██║   ██║██╔══██║',
    '██║  ██╗██║██║ ╚████║╚██████╔╝██║  ██║',
    '╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝  ╚═╝',
  ];
  return [
    ...logo.map((line) => style.cyan(style.bold(line))),
    style.green(style.bold('  DEFENSIVE SECURITY WORKBENCH')) +
      style.dim(`  v${version}`),
    style.dim('  Scan. Understand. Harden.'),
    '',
  ].join('\n');
}
