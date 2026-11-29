#!/usr/bin/env node
/* global process, console, URL */
// Downloads the pinned OWASP Juice Shop and DVWA snapshots used by `kinga assurance corpus`.
// The applications are intentionally vulnerable: they are fetched only to be read, never run.
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const pins = JSON.parse(readFileSync(path.join(root, 'benchmark', 'corpus.pins.json'), 'utf8'));
const target = path.resolve(process.argv[2] ?? path.join(root, '.corpus'));

const git = (cwd, ...args) => execFileSync('git', args, { cwd, stdio: 'inherit' });
for (const [name, pin] of Object.entries(pins)) {
  const dir = path.join(target, name);
  if (!existsSync(dir)) {
    execFileSync('git', ['init', '-q', dir], { stdio: 'inherit' });
    git(dir, 'remote', 'add', 'origin', pin.repository);
  }
  git(dir, 'fetch', '--depth', '1', 'origin', pin.commit);
  git(dir, 'checkout', '-q', '--detach', 'FETCH_HEAD');
  console.log(`${name} @ ${pin.commit} -> ${dir}`);
}
console.log(
  `\nRun:  kinga assurance corpus --juice-shop ${path.join(target, 'juice-shop')} --dvwa ${path.join(target, 'dvwa')}`,
);
