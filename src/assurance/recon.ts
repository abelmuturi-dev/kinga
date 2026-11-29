import { createConnection } from 'node:net';
import { resolvePinnedAddress } from '../scanners/web/network-policy.js';

const SUBDOMAIN_LABELS = [
  'www',
  'api',
  'app',
  'admin',
  'mail',
  'dev',
  'staging',
  'test',
  'portal',
  'cdn',
  'status',
  'vpn',
] as const;

const COMMON_PORTS = [
  21, 22, 25, 53, 80, 110, 143, 443, 445, 3306, 5432, 6379, 8080, 8443, 9200,
] as const;

export interface ReconOptions {
  authorized: boolean;
  allowPrivateNetwork?: boolean;
  timeoutMs?: number;
}

export interface ReconReport {
  domain: string;
  resolvedAddress: string;
  subdomains: Array<{ host: string; address: string }>;
  ports: Array<{
    port: number;
    state: 'open' | 'closed' | 'filtered';
    banner?: string;
  }>;
  notes: string[];
}

function validateDomain(input: string): string {
  const domain = input.trim().toLowerCase().replace(/\.$/, '');
  if (
    domain.length > 253 ||
    !/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(
      domain,
    )
  ) {
    throw new Error('Recon requires a fully-qualified DNS domain name, not a URL or IP address.');
  }
  return domain;
}

function scanPort(
  address: string,
  family: 4 | 6,
  port: number,
  timeoutMs: number,
): Promise<ReconReport['ports'][number]> {
  return new Promise((resolve) => {
    const socket = createConnection({ host: address, family, port });
    let settled = false;
    let banner = '';
    const finish = (state: 'open' | 'closed' | 'filtered'): void => {
      if (settled) return;
      settled = true;
      socket.destroy();
      const clean = banner.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '').trim();
      resolve({
        port,
        state,
        ...(state === 'open' && clean ? { banner: clean.slice(0, 160) } : {}),
      });
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => {
      // Read-only banner collection: Kinga sends no protocol payloads.
      setTimeout(() => finish('open'), 250);
    });
    socket.on('data', (chunk: Buffer) => {
      if (banner.length < 512) banner += chunk.toString('utf8').slice(0, 512 - banner.length);
      if (banner.length >= 160) finish('open');
    });
    socket.once('timeout', () => finish('filtered'));
    socket.once('error', (error: NodeJS.ErrnoException) =>
      finish(error.code === 'ECONNREFUSED' ? 'closed' : 'filtered'),
    );
  });
}

/**
 * Bounded DNS and TCP reconnaissance. Requires explicit ownership/permission.
 * Only a fixed small label list and common TCP ports are queried; no payloads are sent.
 */
export async function runAuthorizedRecon(
  input: string,
  options: ReconOptions,
): Promise<ReconReport> {
  if (!options.authorized) {
    throw new Error('Network reconnaissance requires --authorized confirmation of ownership or written permission.');
  }
  if (options.allowPrivateNetwork && !options.authorized) {
    throw new Error('--allow-private-network requires --authorized.');
  }
  const domain = validateDomain(input);
  const allowPrivate = options.allowPrivateNetwork ?? false;
  const timeoutMs = Math.max(250, Math.min(options.timeoutMs ?? 900, 3000));
  const root = await resolvePinnedAddress(domain, allowPrivate);
  const subdomains: ReconReport['subdomains'] = [];
  const notes: string[] = [];

  for (const label of SUBDOMAIN_LABELS) {
    const host = `${label}.${domain}`;
    try {
      const pin = await resolvePinnedAddress(host, allowPrivate);
      subdomains.push({ host, address: pin.address });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (/Private target|non-routable|reserved address|metadata/i.test(message)) {
        notes.push(`Skipped ${host}: ${message}`);
      }
    }
  }

  const ports: ReconReport['ports'] = [];
  for (const port of COMMON_PORTS) {
    ports.push(await scanPort(root.address, root.family, port, timeoutMs));
  }
  return {
    domain,
    resolvedAddress: root.address,
    subdomains,
    ports,
    notes: [
      ...notes,
      'Subdomain results cover a small built-in wordlist, not exhaustive enumeration.',
      'Port checks use TCP connect only; no exploit payloads or service authentication are attempted.',
      'Banners are optional and may be absent even when a port is open.',
    ],
  };
}
