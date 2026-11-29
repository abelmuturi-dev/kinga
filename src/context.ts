import { runCommand, type Runner } from './platform/exec.js';
import { redact } from './security/redact.js';
import { createStyler, shouldUseColor, type Styler } from './ui/ansi.js';
import { getVersion } from './version.js';

/** Everything a command needs from its environment. Tests substitute fakes for any field. */
export interface Context {
  version: string;
  cwd: string;
  env: NodeJS.ProcessEnv;
  stdoutIsTTY: boolean;
  style: Styler;
  run: Runner;
  sleep: (ms: number) => Promise<void>;
  /** Writes a line to stdout (secret redaction applied). */
  print(line?: string): void;
  /** Writes a line to stderr. */
  printErr(line: string): void;
  /** Asks the person a question on an interactive terminal; absent when input is not a TTY. */
  prompt?: (question: string) => Promise<string>;
}

export function createDefaultContext(): Context {
  const stdoutIsTTY = Boolean(process.stdout.isTTY);
  return {
    version: getVersion(),
    cwd: process.cwd(),
    env: process.env,
    stdoutIsTTY,
    style: createStyler(shouldUseColor(process.env, stdoutIsTTY)),
    run: runCommand,
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    print: (line = '') => {
      process.stdout.write(`${redact(line)}\n`);
    },
    printErr: (line) => {
      process.stderr.write(`${redact(line)}\n`);
    },
    ...(process.stdin.isTTY
      ? {
          prompt: (question: string): Promise<string> =>
            new Promise((resolve) => {
              process.stderr.write(question);
              process.stdin.setEncoding('utf8');
              process.stdin.once('data', (chunk) => {
                process.stdin.pause();
                resolve(String(chunk).replace(/\r?\n$/, ''));
              });
            }),
        }
      : {}),
  };
}
