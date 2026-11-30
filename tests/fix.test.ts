import { execFileSync } from 'node:child_process';
import * as fsPromises from 'node:fs/promises';
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { run } from '../src/cli.js';
import { FIX_FILE_OPS } from '../src/commands/fix.js';
import {
  applyEdits,
  fixableRules,
  proposeEdit,
  previewSafeRemediation,
  unifiedDiff,
} from '../src/assurance/remediation.js';
import { fakeContext } from './helpers/ctx.js';

const edit = (rule: string, text: string, line: number, facts?: Record<string, string>) =>
  proposeEdit({ rule, file: 'f', text, line, facts });

describe('fixers', () => {
  it('carries reviewer assumptions into single-finding patch previews', () => {
    const preview = previewSafeRemediation(
      'CODE-CRY-004',
      'src/client.py',
      'requests.get(url, verify=False)\\n',
      1,
    );
    expect(preview?.assumptions).toContain(
      'The matched line is part of the active configuration or execution path.',
    );
  });

  it('re-enables TLS verification in several languages', () => {
    expect(edit('CODE-CRY-004', 'r = requests.get(u, verify=False)', 1)?.after).toBe(
      'r = requests.get(u, verify=True)',
    );
    expect(
      edit('CODE-CRY-004', 'https.request({ rejectUnauthorized: false })', 1)?.after,
    ).toContain('rejectUnauthorized: true');
    expect(
      edit('CODE-CRY-004', 'cfg := &tls.Config{InsecureSkipVerify: true}', 1)?.after,
    ).toContain('InsecureSkipVerify: false');
    expect(edit('CODE-CRY-004', "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'", 1)?.after).toBe(
      "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1'",
    );
    expect(
      edit('CODE-CRY-004', 'curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);', 1)?.after,
    ).toContain('CURLOPT_SSL_VERIFYPEER, true');
  });

  it('rewrites only the single-argument yaml.load form', () => {
    expect(edit('CODE-DES-001', 'cfg = yaml.load(open(p))', 1)?.after).toBe(
      'cfg = yaml.safe_load(open(p))',
    );
    expect(edit('CODE-DES-001', 'cfg = yaml.load(s, Loader=yaml.Loader)', 1)).toBeNull();
    expect(edit('CODE-DES-001', 'x = pickle.loads(s)', 1)).toBeNull();
  });

  it('turns protective cookie flags on', () => {
    expect(edit('CODE-AUT-001', 'cookie: { httpOnly: false, secure: true }', 1)?.after).toContain(
      'httpOnly: true',
    );
    expect(edit('CODE-AUT-001', 'SESSION_COOKIE_SECURE = False', 1)?.after).toBe(
      'SESSION_COOKIE_SECURE = True',
    );
    expect(edit('CODE-AUT-001', 'cookie: { httpOnly: true }', 1)).toBeNull();
  });

  it('preserves CRLF line endings', () => {
    const e = edit('CODE-CRY-004', 'a\r\nr = requests.get(u, verify=False)\r\nb\r\n', 2);
    expect(e?.after.endsWith('\r')).toBe(true);
  });

  it('bumps npm and pip dependencies only forward and only for direct declarations', () => {
    const pkg =
      '{\n  "dependencies": {\n    "lodash": "^4.17.4",\n    "left-pad": "1.0.0"\n  }\n}\n';
    const facts = { package: 'lodash', fixedIn: '4.17.21', ecosystem: 'npm' };
    const e = proposeEdit({ rule: 'DEP-VUL-001', file: 'package.json', text: pkg, facts });
    expect(e?.line).toBe(3);
    expect(e?.assumptions).toContain(
      'The selected fixed version is compatible with the application.',
    );
    expect(e?.after).toBe('    "lodash": "^4.17.21",');
    expect(e?.followUp).toContain('lockfile');
    expect(
      proposeEdit({
        rule: 'DEP-VUL-001',
        file: 'package.json',
        text: pkg,
        facts: { ...facts, package: 'express' },
      }),
    ).toBeNull();
    expect(
      proposeEdit({
        rule: 'DEP-VUL-001',
        file: 'package.json',
        text: pkg.replace('^4.17.4', '^4.17.21'),
        facts,
      }),
    ).toBeNull();
    const req = 'Django==3.2.1  # web\nrequests==2.31.0\n';
    const p = proposeEdit({
      rule: 'DEP-VUL-001',
      file: 'requirements.txt',
      text: req,
      facts: { package: 'django', fixedIn: '3.2.25', ecosystem: 'pypi' },
    });
    expect(p?.after).toBe('Django==3.2.25  # web');
  });

  it('refuses a malformed fixed version', () => {
    const pkg = '{\n "dependencies": {\n  "lodash": "4.17.4"\n }\n}\n';
    expect(
      proposeEdit({
        rule: 'DEP-VUL-001',
        file: 'package.json',
        text: pkg,
        facts: { package: 'lodash', fixedIn: '4.17.21"; evil', ecosystem: 'npm' },
      }),
    ).toBeNull();
  });

  it('only advertises rules it can fix', () => {
    expect(fixableRules().sort()).toEqual([
      'CODE-AUT-001',
      'CODE-CRY-004',
      'CODE-DES-001',
      'CODE-WEB-002',
      'DEP-VUL-001',
    ]);
    expect(proposeEdit({ rule: 'CODE-INJ-002', file: 'f', text: 'x', line: 1 })).toBeNull();
  });
});

describe('diffs', () => {
  it('produce patches that real `git apply` accepts and that match applyEdits', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'kinga-diff-'));
    try {
      const lines = Array.from({ length: 30 }, (_, i) => `line ${i + 1}`);
      lines[4] = 'a = requests.get(u, verify=False)';
      lines[6] = 'b = requests.get(v, verify=False)';
      lines[25] = 'c = requests.get(w, verify=False)';
      const text = `${lines.join('\n')}\n`;
      const edits = [5, 7, 26].map((n) => edit('CODE-CRY-004', text, n)!);
      const patch = unifiedDiff('f.py', text, edits);
      await writeFile(path.join(dir, 'f.py'), text);
      await writeFile(path.join(dir, 'p.patch'), `${patch}\n`);
      try {
        execFileSync('git', ['apply', '--check', 'p.patch'], { cwd: dir, stdio: 'pipe' });
        execFileSync('git', ['apply', 'p.patch'], { cwd: dir, stdio: 'pipe' });
        expect(await readFile(path.join(dir, 'f.py'), 'utf8')).toBe(applyEdits(text, edits).text);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') return; // git not installed
        throw error;
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('skips an edit whose line changed', () => {
    const e = edit('CODE-CRY-004', 'r = get(verify=False)', 1)!;
    const result = applyEdits('r = get(verify=False)  # edited', [e]);
    expect(result.applied).toHaveLength(0);
    expect(result.skipped).toHaveLength(1);
  });
});

describe('kinga fix', () => {
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(path.join(os.tmpdir(), 'kinga-fix-'));
    await mkdir(path.join(dir, 'src'));
    await writeFile(
      path.join(dir, 'src', 'client.py'),
      'import requests\n\ndef get(u):\n    return requests.get(u, verify=False)\n',
    );
    await writeFile(
      path.join(dir, 'src', 'cfg.py'),
      'import yaml\n\ndef load(p):\n    return yaml.load(open(p))\n',
    );
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it('previews without changing any file', async () => {
    const { ctx, out } = fakeContext(dir);
    expect(await run(['fix', dir], ctx)).toBe(0);
    const text = out.join('\n');
    expect(text).toContain('+    return requests.get(u, verify=True)');
    expect(text).toContain('Preview only');
    expect(await readFile(path.join(dir, 'src', 'client.py'), 'utf8')).toContain('verify=False');
  });

  it('applies edits, keeps a backup outside git, and verifies with a re-scan', async () => {
    const { ctx, out } = fakeContext(dir);
    expect(await run(['fix', dir, '--apply'], ctx)).toBe(0);
    expect(await readFile(path.join(dir, 'src', 'client.py'), 'utf8')).toContain('verify=True');
    expect(await readFile(path.join(dir, 'src', 'cfg.py'), 'utf8')).toContain('yaml.safe_load');
    expect(await readFile(path.join(dir, 'src', 'client.py.kinga-orig'), 'utf8')).toContain(
      'verify=False',
    );
    expect(out.join('\n')).toMatch(/Verification re-scan: 2 of 2/);
  });

  it('refuses to apply when a non-Git backup already exists', async () => {
    const source = path.join(dir, 'src', 'client.py');
    const backup = `${source}.kinga-orig`;
    await writeFile(backup, 'previous backup');
    const { ctx } = fakeContext(dir);
    expect(await run(['fix', dir, '--apply'], ctx)).toBe(1);
    expect(await readFile(source, 'utf8')).toContain('verify=False');
    expect(await readFile(backup, 'utf8')).toBe('previous backup');
  });

  it('does not follow a symlinked non-Git recovery backup during apply', async () => {
    const source = path.join(dir, 'src', 'client.py');
    const outside = path.join(os.tmpdir(), `kinga-backup-target-${process.pid}-${Date.now()}`);
    const backup = `${source}.kinga-orig`;
    await writeFile(outside, 'must remain unchanged');
    await symlink(outside, backup);
    const { ctx } = fakeContext(dir);
    expect(await run(['fix', dir, '--apply'], ctx)).toBe(1);
    expect(await readFile(outside, 'utf8')).toBe('must remain unchanged');
    expect(await readFile(source, 'utf8')).toContain('verify=False');
    await rm(outside, { force: true });
  });

  it('does not follow a pre-existing temporary-file symlink during apply', async () => {
    const source = path.join(dir, 'src', 'client.py');
    const outside = path.join(os.tmpdir(), `kinga-outside-${process.pid}-${Date.now()}`);
    const temporary = `${source}.kinga-tmp-${process.pid}`;
    await writeFile(outside, 'must remain unchanged');
    await symlink(outside, temporary);
    const { ctx } = fakeContext(dir);
    expect(await run(['fix', dir, '--apply'], ctx)).toBe(1);
    expect(await readFile(outside, 'utf8')).toBe('must remain unchanged');
    expect(await readFile(source, 'utf8')).toContain('verify=False');
    expect(await readFile(path.join(dir, 'src', 'cfg.py'), 'utf8')).toContain('yaml.load');
    await rm(outside, { force: true });
  });

  it('cleans staged files and leaves sources unchanged when a staging write is interrupted', async () => {
    const originalWrite = FIX_FILE_OPS.writeFile.bind(FIX_FILE_OPS);
    let stagedWrites = 0;
    const spy = vi
      .spyOn(FIX_FILE_OPS, 'writeFile')
      .mockImplementation(async (file, data, options) => {
        if (String(file).includes('.kinga-tmp-') && ++stagedWrites === 2) {
          throw new Error('simulated interrupted staging write');
        }
        return originalWrite(file, data, options);
      });
    try {
      const { ctx } = fakeContext(dir);
      expect(await run(['fix', dir, '--apply'], ctx)).toBe(1);
      expect(await readFile(path.join(dir, 'src', 'client.py'), 'utf8')).toContain('verify=False');
      expect(await readFile(path.join(dir, 'src', 'cfg.py'), 'utf8')).toContain('yaml.load');
      const entries = await fsPromises.readdir(path.join(dir, 'src'));
      expect(entries.some((name) => name.includes('.kinga-tmp-'))).toBe(false);
    } finally {
      spy.mockRestore();
    }
  });

  it('preserves a recovery copy when a multi-file rollback itself fails', async () => {
    const originalRename = FIX_FILE_OPS.rename.bind(FIX_FILE_OPS);
    let stagedRenames = 0;
    const spy = vi.spyOn(FIX_FILE_OPS, 'rename').mockImplementation(async (oldPath, newPath) => {
      if (String(oldPath).includes('.kinga-tmp-') && ++stagedRenames === 2) {
        throw new Error('simulated second-file rename failure');
      }
      if (String(oldPath).includes('.kinga-rollback-')) {
        throw new Error('simulated rollback rename failure');
      }
      return originalRename(oldPath, newPath);
    });
    try {
      const { ctx, err } = fakeContext(dir);
      expect(await run(['fix', dir, '--apply'], ctx)).toBe(1);
      expect(err.join(' ')).toContain('automatic rollback was incomplete');
      const entries = await fsPromises.readdir(path.join(dir, 'src'));
      const recovery = entries.filter((name) => name.includes('.kinga-rollback-'));
      expect(recovery).toHaveLength(1);
      const saved = await readFile(path.join(dir, 'src', recovery[0]!), 'utf8');
      expect(saved.includes('verify=False') || saved.includes('yaml.load')).toBe(true);
    } finally {
      spy.mockRestore();
    }
  });

  it('refuses to edit files with uncommitted changes in a git repository', async () => {
    try {
      execFileSync('git', ['init', '-q'], { cwd: dir });
    } catch {
      return; // git not installed
    }
    const { ctx } = fakeContext(dir);
    await expect(run(['fix', dir, '--apply'], ctx)).resolves.toBe(1);
    expect(await readFile(path.join(dir, 'src', 'client.py'), 'utf8')).toContain('verify=False');
  });

  it('writes a patch file only outside the project', async () => {
    const outside = path.join(os.tmpdir(), `kinga-${process.pid}-${Date.now()}.patch`);
    const a = fakeContext(dir);
    expect(await run(['fix', dir, '-o', path.join(dir, 'x.patch')], a.ctx)).toBe(1);
    const b = fakeContext(dir);
    expect(await run(['fix', dir, '-o', outside], b.ctx)).toBe(0);
    expect(await readFile(outside, 'utf8')).toContain('--- a/src/client.py');
    await rm(outside, { force: true });
  });

  it('lists fixable rules and rejects unknown ones', async () => {
    const a = fakeContext(dir);
    expect(await run(['fix', '--list'], a.ctx)).toBe(0);
    expect(a.out.join('\n')).toContain('CODE-CRY-004');
    const b = fakeContext(dir);
    expect(await run(['fix', dir, '--rule', 'CODE-INJ-002'], b.ctx)).toBe(2);
  });
});

describe('kinga fix: dependencies', () => {
  it('bumps through a lockfile finding to the highest fixed version', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'kinga-dep-'));
    try {
      await writeFile(
        path.join(dir, 'package.json'),
        '{\n  "dependencies": {\n    "lodash": "^4.17.4"\n  }\n}\n',
      );
      await writeFile(
        path.join(dir, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: { '': {}, 'node_modules/lodash': { version: '4.17.4' } },
        }),
      );
      const { ctx, out } = fakeContext(dir);
      expect(await run(['fix', dir], ctx)).toBe(0);
      const text = out.join('\n');
      const m = /\+ {4}"lodash": "\^(\d+\.\d+\.\d+)",?/.exec(text);
      expect(m).not.toBeNull();
      expect(text).toContain('refresh the lockfile');
      // lodash has two advisories (<4.17.19 and <4.17.21): the bump must clear both
      expect(m?.[1]).toBe('4.17.21');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
