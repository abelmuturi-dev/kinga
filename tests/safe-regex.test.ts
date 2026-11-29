import { describe, expect, it } from 'vitest';
import { compileSafePattern } from '../src/core/safe-regex.js';

describe('safe custom regular expressions', () => {
  it('matches ordinary expressions and supported flags', () => {
    const pattern = compileSafePattern('^admin-[a-z]+$', 'i');
    expect(pattern.test('ADMIN-root')).toBe(true);
    expect(pattern.test('user-root')).toBe(false);
  });

  it('handles nested-quantifier ReDoS patterns without backtracking', () => {
    const pattern = compileSafePattern('^(a+)+$');
    expect(pattern.test('a'.repeat(2_000) + '!')).toBe(false);
  });

  it('rejects look-ahead assertions instead of falling back to native RegExp', () => {
    expect(() => compileSafePattern('^(?!admin$).+')).toThrow();
  });

  it('rejects backreferences instead of falling back to native RegExp', () => {
    expect(() => compileSafePattern('^(a+)\\\\1$')).toThrow();
  });

  it('supports linear-time look-behind syntax', () => {
    const pattern = compileSafePattern('(?<=user=)[a-z]+');
    expect(pattern.exec('id=4&user=abel')?.[0]).toBe('abel');
  });

  it('rejects stateful flags and oversized patterns', () => {
    expect(() => compileSafePattern('a+', 'g')).toThrow(/flags/);
    expect(() => compileSafePattern('a'.repeat(257))).toThrow(/256/);
  });

  it('uses the safe engine for file selectors too', () => {
    const selector = compileSafePattern('\\\\.(?:js|ts)$');
    expect(selector.test('src/app.ts')).toBe(true);
    expect(() => compileSafePattern('(?=\\\\.js$)')).toThrow();
  });
});
