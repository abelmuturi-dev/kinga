import { describe, expect, it } from 'vitest';
import { runAuthorizedRecon } from '../src/assurance/recon.js';

describe('authorised network reconnaissance', () => {
  it('requires explicit authorisation before resolving a target', async () => {
    await expect(
      runAuthorizedRecon('example.com', { authorized: false }),
    ).rejects.toThrow(/requires --authorized/);
  });

  it('accepts only a fully-qualified DNS name, not a URL or IP address', async () => {
    await expect(
      runAuthorizedRecon('https://example.com', { authorized: true }),
    ).rejects.toThrow(/fully-qualified DNS domain/);
    await expect(runAuthorizedRecon('192.0.2.10', { authorized: true })).rejects.toThrow(
      /fully-qualified DNS domain/,
    );
  });
});
