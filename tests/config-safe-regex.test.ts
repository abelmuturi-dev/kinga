import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { loadConfig } from '../src/core/config.js';

let dir: string;

beforeEach(async () => {
  dir = await mkdtemp(path.join(os.tmpdir(), 'kinga-config-regex-'));
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

async function loadRule(pattern: string, files?: string) {
  const file = path.join(dir, 'kinga.config.json');
  await writeFile(
    file,
    JSON.stringify({
      customRules: [
        {
          id: 'CUSTOM-001',
          title: 'Custom test rule',
          pattern,
          ...(files === undefined ? {} : { files }),
          severity: 'low',
        },
      ],
    }),
  );
  const config = await loadConfig(file, []);
  return config.customRules[0]!;
}

async function loadSuppression(suppression: unknown) {
  const file = path.join(dir, 'kinga.config.json');
  await writeFile(file, JSON.stringify({ suppressions: [suppression] }));
  return loadConfig(file, []);
}

describe('custom rule configuration regex safety', () => {
  it('accepts a reasoned suppression with an exact relative path and expiry', async () => {
    const config = await loadSuppression({
      rule: 'CODE-XSS-001',
      target: 'src/templates/profile.js',
      line: 42,
      reason: 'Output is escaped by a verified template helper',
      expires: '2027-03-31',
    });
    expect(config.suppressions).toHaveLength(1);
    expect(config.suppressions[0]?.line).toBe(42);
  });

  it('rejects expired-date syntax that is not a real calendar date', async () => {
    await expect(
      loadSuppression({
        rule: 'CODE-XSS-001',
        target: 'src/profile.js',
        reason: 'Reviewed and accepted false positive',
        expires: '2027-02-31',
      }),
    ).rejects.toThrow(/valid YYYY-MM-DD/);
  });

  it('rejects traversal paths and missing suppression reasons', async () => {
    await expect(
      loadSuppression({
        rule: 'CODE-XSS-001',
        target: '../outside.js',
        reason: 'Reviewed false positive',
        expires: '2027-03-31',
      }),
    ).rejects.toThrow(/safe project-relative path/);
    await expect(
      loadSuppression({
        rule: 'CODE-XSS-001',
        target: 'src/profile.js',
        reason: 'No',
        expires: '2027-03-31',
      }),
    ).rejects.toThrow(/at least 8 characters/);
  });

  it('compiles both the finding pattern and file selector with the safe engine', async () => {
    const rule = await loadRule('^(a+)+$', '\\.(?:js|ts)$');
    expect(rule.pattern.test('aaaa')).toBe(true);
    expect(rule.pattern.test('a'.repeat(2_000) + '!')).toBe(false);
    expect(rule.appliesTo('src/app.ts')).toBe(true);
    expect(rule.appliesTo('src/app.py')).toBe(false);
  });

  it('rejects look-ahead in user-supplied finding patterns', async () => {
    await expect(loadRule('^(?!admin$).+')).rejects.toThrow(/customRules\[0\]\.pattern/);
  });

  it('rejects backreferences in user-supplied file selectors', async () => {
    await expect(loadRule('CUSTOM', '^(a+)\\1$')).rejects.toThrow(/customRules\[0\]\.files/);
  });

  it('rejects overlong custom expressions before compilation', async () => {
    await expect(loadRule('a'.repeat(257))).rejects.toThrow(/256/);
  });
});
