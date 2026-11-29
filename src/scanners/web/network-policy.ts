import { lookup as dnsLookup } from 'node:dns/promises';
import { BlockList, isIP, type LookupFunction } from 'node:net';

export interface PinnedAddress {
  address: string;
  family: 4 | 6;
}

const blockedV4 = new BlockList();
const blockedV6 = new BlockList();
const add = (range: string, prefix: number, family: 'ipv4' | 'ipv6'): void =>
  (family === 'ipv4' ? blockedV4 : blockedV6).addSubnet(range, prefix, family);

// Non-routable, special-purpose and documentation ranges. Private/link-local ranges
// are handled separately so an explicitly authorised internal assessment can use them.
for (const [range, prefix] of [
  ['0.0.0.0', 8],
  ['100.64.0.0', 10],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
] as const) {
  add(range, prefix, 'ipv4');
}
for (const [range, prefix] of [
  ['::', 128],
  ['::ffff:0:0', 96],
  ['64:ff9b::', 96],
  ['64:ff9b:1::', 48],
  ['100::', 64],
  ['2001::', 23],
  ['2001:db8::', 32],
  ['2002::', 16],
  ['3fff::', 20],
  ['ff00::', 8],
] as const) {
  add(range, prefix, 'ipv6');
}

const globalIpv6 = new BlockList();
globalIpv6.addSubnet('2000::', 3, 'ipv6');

const privateV4 = new BlockList();
const privateV6 = new BlockList();
for (const [range, prefix] of [
  ['10.0.0.0', 8],
  ['172.16.0.0', 12],
  ['192.168.0.0', 16],
  ['169.254.0.0', 16],
  ['127.0.0.0', 8],
] as const) {
  privateV4.addSubnet(range, prefix, 'ipv4');
}
for (const [range, prefix] of [
  ['::1', 128],
  ['fc00::', 7],
  ['fe80::', 10],
] as const) {
  privateV6.addSubnet(range, prefix, 'ipv6');
}

const METADATA_HOSTS = new Set([
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  'instance-data.ec2.internal',
]);
const METADATA_IPS = new Set(['169.254.169.254', '169.254.170.2', 'fd00:ec2::254']);

function cleanHost(host: string): string {
  return host
    .replace(/^\[|\]$/g, '')
    .replace(/%25[0-9a-z_.~-]+$/i, '')
    .toLowerCase();
}

function isPrivateOrLoopback(address: string, family: 4 | 6): boolean {
  return family === 4
    ? privateV4.check(address, 'ipv4')
    : privateV6.check(address, 'ipv6');
}

function isBlocked(address: string, family: 4 | 6): boolean {
  const type = family === 4 ? 'ipv4' : 'ipv6';
  if ((family === 4 ? blockedV4 : blockedV6).check(address, type)) return true;
  if (family === 6 && !globalIpv6.check(address, 'ipv6')) {
    // Let the explicit private-network policy below decide ULA, loopback and link-local.
    return !privateV6.check(address, 'ipv6');
  }
  return false;
}

type LookupAll = (hostname: string) => Promise<Array<{ address: string; family: number }>>;

/**
 * Resolve all answers, reject unsafe mixed DNS sets, and return one address to pin to the socket.
 */
export async function resolvePinnedAddress(
  hostname: string,
  allowPrivateNetwork = false,
  lookupHost: LookupAll = (host) => dnsLookup(host, { all: true, verbatim: true }),
): Promise<PinnedAddress> {
  const host = cleanHost(hostname);
  if (METADATA_HOSTS.has(host) || host.endsWith('.metadata.google.internal')) {
    throw new Error(`Cloud metadata hostname is blocked: ${host}`);
  }

  const literalFamily = isIP(host);
  const answers = literalFamily
    ? [{ address: host, family: literalFamily }]
    : await lookupHost(host);
  if (answers.length === 0) throw new Error(`DNS returned no addresses for ${host}`);

  const explicitlyLoopbackHost =
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    (literalFamily === 4 && host.startsWith('127.')) ||
    (literalFamily === 6 && host === '::1');

  for (const answer of answers) {
    const family = answer.family as 4 | 6;
    const address = answer.address.toLowerCase();
    if (METADATA_IPS.has(address)) throw new Error('Cloud metadata IP addresses are blocked.');
    if (isBlocked(address, family)) {
      throw new Error(`Destination resolves to a non-routable or reserved address: ${address}`);
    }
    if (isPrivateOrLoopback(address, family) && !allowPrivateNetwork) {
      // Loopback is intentionally retained for local development; private LAN and link-local
      // destinations require the explicit --authorized acknowledgement.
      const loopback =
        explicitlyLoopbackHost &&
        (family === 4 ? address.startsWith('127.') : address === '::1');
      if (!loopback) {
        throw new Error(`Private target ${address} requires --authorized --allow-private-network.`);
      }
    }
  }

  const first = answers[0];
  if (!first) throw new Error(`DNS returned no usable addresses for ${host}`);
  return { address: first.address, family: first.family as 4 | 6 };
}

/** A lookup callback that never performs a second DNS query after policy validation. */
export function createPinnedLookup(pin: PinnedAddress): LookupFunction {
  return ((...args: Parameters<LookupFunction>) => {
    const callback = args[2] as (...values: unknown[]) => void;
    const options = args[1];
    if (typeof options === 'object' && options !== null && 'all' in options && options.all) {
      callback(null, [{ address: pin.address, family: pin.family }]);
    } else {
      callback(null, pin.address, pin.family);
    }
  }) as LookupFunction;
}
