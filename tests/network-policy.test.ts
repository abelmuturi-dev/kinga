import { describe, expect, it } from 'vitest';
import { resolvePinnedAddress } from '../src/scanners/web/network-policy.js';

describe('web destination policy', () => {
  it('allows explicitly named loopback for local development', async () => {
    await expect(resolvePinnedAddress('127.0.0.1')).resolves.toMatchObject({
      address: '127.0.0.1',
      family: 4,
    });
    await expect(resolvePinnedAddress('::1')).resolves.toMatchObject({
      address: '::1',
      family: 6,
    });
  });

  it('rejects private and link-local destinations without explicit authorisation', async () => {
    for (const address of [
      '10.0.0.8',
      '172.16.0.1',
      '192.168.1.10',
      '169.254.1.2',
      'fd00::10',
      'fe80::1',
    ]) {
      await expect(resolvePinnedAddress(address)).rejects.toThrow(/private|link-local/i);
    }
  });

  it('permits authorised private and link-local assessment targets', async () => {
    await expect(resolvePinnedAddress('192.168.1.10', true)).resolves.toMatchObject({ family: 4 });
    await expect(resolvePinnedAddress('fd00::10', true)).resolves.toMatchObject({ family: 6 });
    await expect(resolvePinnedAddress('fe80::1', true)).resolves.toMatchObject({ family: 6 });
  });

  it('blocks cloud metadata endpoints even when internal scanning is authorised', async () => {
    await expect(resolvePinnedAddress('169.254.169.254', true)).rejects.toThrow(/metadata/i);
    await expect(resolvePinnedAddress('169.254.170.2', true)).rejects.toThrow(/metadata/i);
    await expect(resolvePinnedAddress('fd00:ec2::254', true)).rejects.toThrow(/metadata/i);
    await expect(resolvePinnedAddress('metadata.google.internal', true)).rejects.toThrow(
      /metadata/i,
    );
  });

  it('rejects reserved, multicast and IPv4-mapped IPv6 destinations', async () => {
    for (const address of [
      '0.0.0.0',
      '192.0.2.10',
      '198.51.100.4',
      '224.0.0.1',
      '::ffff:127.0.0.1',
      'ff02::1',
      '64:ff9b::a00:1',
    ]) {
      await expect(resolvePinnedAddress(address, true)).rejects.toThrow();
    }
  });

  it('rejects DNS changes from a public answer to loopback or private space', async () => {
    let calls = 0;
    const rebindingLookup = async () => {
      calls++;
      return calls === 1
        ? [{ address: '93.184.216.34', family: 4 }]
        : [{ address: '127.0.0.1', family: 4 }];
    };
    await expect(
      resolvePinnedAddress('rebind.example.test', false, rebindingLookup),
    ).resolves.toMatchObject({ address: '93.184.216.34', family: 4 });
    await expect(
      resolvePinnedAddress('rebind.example.test', false, rebindingLookup),
    ).rejects.toThrow(/private|link-local/i);

    const privateLookup = async () => [{ address: '10.20.30.40', family: 4 }];
    await expect(
      resolvePinnedAddress('internal.example.test', false, privateLookup),
    ).rejects.toThrow(/private|link-local/i);
  });

  it('rejects mixed public/private DNS answers instead of selecting the public one', async () => {
    const mixedLookup = async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '10.0.0.7', family: 4 },
    ];
    await expect(resolvePinnedAddress('mixed.example.test', false, mixedLookup)).rejects.toThrow(
      /private|link-local/i,
    );
  });

  it('rejects a public A record paired with a private AAAA record', async () => {
    const mixedLookup = async () => [
      { address: '93.184.216.34', family: 4 },
      { address: 'fd00::10', family: 6 },
    ];
    await expect(
      resolvePinnedAddress('dual-stack.example.test', false, mixedLookup),
    ).rejects.toThrow(/private|link-local/i);
  });

  it('pins the selected public answer from a vetted DNS set', async () => {
    const lookup = async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '2606:2800:220:1:248:1893:25c8:1946', family: 6 },
    ];
    await expect(resolvePinnedAddress('public.example.test', false, lookup)).resolves.toEqual({
      address: '93.184.216.34',
      family: 4,
    });
  });
});
