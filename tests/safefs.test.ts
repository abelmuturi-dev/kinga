import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { UnsafePathError, writeFileAtomic } from '../src/platform/safefs.js';

describe('atomic safe output writes', () => {
  let root = '';
  afterEach(async () => {
    if (root) await rm(root, { recursive: true, force: true });
    root = '';
  });

  it('atomically replaces a regular output file', async () => {
    root = await mkdtemp(path.join(os.tmpdir(), 'kinga-safe-write-'));
    const file = path.join(root, 'report.json');
    await writeFile(file, 'old');
    await writeFileAtomic(file, '{"ok":true}\n');
    expect(await readFile(file, 'utf8')).toBe('{"ok":true}\n');
  });

  it('refuses a symlink at the final output component without touching its target', async () => {
    root = await mkdtemp(path.join(os.tmpdir(), 'kinga-safe-write-'));
    const outside = path.join(root, 'outside.txt');
    const output = path.join(root, 'report.txt');
    await writeFile(outside, 'keep');
    await symlink(outside, output);
    await expect(writeFileAtomic(output, 'overwrite')).rejects.toBeInstanceOf(UnsafePathError);
    expect(await readFile(outside, 'utf8')).toBe('keep');
  });

  it('refuses a symlink in a parent directory', async () => {
    root = await mkdtemp(path.join(os.tmpdir(), 'kinga-safe-write-'));
    const outside = path.join(root, 'outside');
    const linked = path.join(root, 'linked');
    await mkdir(outside);
    await symlink(outside, linked, 'dir');
    await expect(writeFileAtomic(path.join(linked, 'report.txt'), 'data')).rejects.toBeInstanceOf(
      UnsafePathError,
    );
    await expect(readFile(path.join(outside, 'report.txt'), 'utf8')).rejects.toMatchObject({
      code: 'ENOENT',
    });
  });

  it('uses exclusive publication when creating a new file', async () => {
    root = await mkdtemp(path.join(os.tmpdir(), 'kinga-safe-write-'));
    const file = path.join(root, 'new.json');
    await writeFileAtomic(file, 'first', { mustExist: false });
    await expect(writeFileAtomic(file, 'second', { mustExist: false })).rejects.toMatchObject({
      code: 'EEXIST',
    });
    expect(await readFile(file, 'utf8')).toBe('first');
  });

  it('allows only one concurrent create-only writer to publish', async () => {
    root = await mkdtemp(path.join(os.tmpdir(), 'kinga-safe-write-'));
    const file = path.join(root, 'race.json');
    const results = await Promise.allSettled([
      writeFileAtomic(file, 'one', { mustExist: false }),
      writeFileAtomic(file, 'two', { mustExist: false }),
    ]);
    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1);
    expect(results.filter((result) => result.status === 'rejected')).toHaveLength(1);
    expect(['one', 'two']).toContain(await readFile(file, 'utf8'));
  });
});
ÛMº×]½O]9×vï¹ã