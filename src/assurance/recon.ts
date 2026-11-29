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
    !/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(domain)
  ) {
    throw new Error('Use a fully-qualified DNS name, not a URL or IP address.');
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
    let connectTimer: NodeJS.Timeout | undefined;
    let bannerTimer: NodeJS.Timeout | undefined;
    const finish = (state: 'open' | 'closed' | 'filtered'): void => {
      if (settled) return;
      settled = true;
      if (connectTimer) clearTimeout(connectTimer);
      if (bannerTimer) clearTimeout(bannerTimer);
      socket.destroy();
      const clean = [...banner]
        .filter((character) => {
          const code = character.charCodeAt(0);
          return code >= 32 && code !== 127;
        })
        .join('')
        .trim();
      resolve({
        port,
        state,
        ...(state === 'open' && clean ? { banner: clean.slice(0, 160) } : {}),
      });
    };
    connectTimer = setTimeout(() => finish('filtered'), timeoutMs);
    socket.once('connect', () => {
      if (connectTimer) clearTimeout(connectTimer);
      // Read-only banner collection: Kinga sends no protocol payloads.
      bannerTimer = setTimeout(() => finish('open'), 250);
    });
    socket.on('data', (chunk: Buffer) => {
      if (banner.length < 512) banner += chunk.toString('utf8').slice(0, 512 - banner.length);
      if (banner.length >= 160) finish('open');
    });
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
    throw new Error('Recon requires --authorized ownership or written permission.');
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
      'TCP connect only; no exploit payloads or service authentication.',
      'Banners are optional and may be absent even when a port is open.',
    ],
  };
}
