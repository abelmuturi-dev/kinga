import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { run } from '../src/cli.js';
import { parseAuthConfig, type AuthConfig } from '../src/scanners/web/auth-config.js';
import { SessionJar } from '../src/scanners/web/jar.js';
import { DEFAULT_WEB_OPTIONS, runWebScan } from '../src/scanners/web/scan.js';
import { base32Decode, totp } from '../src/scanners/web/totp.js';
import { fakeContext } from './helpers/ctx.js';

const NOW = new Date('2026-03-01T12:00:10Z');
const SECRET = 'JBSWY3DPEHPK3PXP';
const PASSWORD = 'Correct-Horse-9';

interface AppOptions {
  rotate: boolean;
  mfa: boolean;
  /** Clock the server uses to check codes (default: fixed test time). */
  now?: () => Date;
}

function startApp(options: AppOptions) {
  const sessions = new Set<string>();
  const stats = {
    loginAttempts: 0,
    logoutHits: 0,
    anonymousAccountHits: 0,
    otherOriginHeaders: [] as string[],
  };
  const cookies = (req: IncomingMessage): Record<string, string> =>
    Object.fromEntries(
      (req.headers.cookie ?? '')
        .split(';')
        .map((c) => c.trim().split('='))
        .filter((p) => p.length === 2) as Array<[string, string]>,
    );
  const body = (req: IncomingMessage): Promise<URLSearchParams> =>
    new Promise((resolve) => {
      let data = '';
      req.on('data', (c) => (data += String(c)));
      req.on('end', () => resolve(new URLSearchParams(data)));
    });
  const html = (
    res: ServerResponse,
    text: string,
    headers: Record<string, string | string[]> = {},
  ): void => {
    res.writeHead(200, { 'content-type': 'text/html', ...headers });
    res.end(text);
  };
  const login = (req: IncomingMessage, res: ServerResponse): void => {
    const pre = cookies(req)['sid'] ?? 'preauth-123';
    const sid = options.rotate
      ? `user-${sessions.size + 1}-${Math.random().toString(36).slice(2)}`
      : pre;
    sessions.add(sid);
    res.writeHead(302, { location: '/account', 'set-cookie': `sid=${sid}; HttpOnly; Path=/` });
    res.end();
  };

  const other = createServer((req, res) => {
    stats.otherOriginHeaders.push(
      String(req.headers.cookie ?? '') + String(req.headers.authorization ?? ''),
    );
    res.end('other');
  });

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://x');
    if (url.pathname === '/login' && req.method === 'GET') {
      return html(
        res,
        '<form method="post" action="/login"><input name="email"><input type="password" name="password"><input type="hidden" name="csrf_token" value="tok-1"></form>',
        cookies(req)['sid'] ? {} : { 'set-cookie': 'sid=preauth-123; HttpOnly; Path=/' },
      );
    }
    if (url.pathname === '/login' && req.method === 'POST') {
      stats.loginAttempts++;
      const form = await body(req);
      if (
        form.get('csrf_token') !== 'tok-1' ||
        form.get('email') !== 'qa@example.test' ||
        form.get('password') !== PASSWORD
      ) {
        return html(res, 'Invalid credentials');
      }
      if (options.mfa)
        return html(
          res,
          '<form method="post" action="/verify"><input name="code"><input type="hidden" name="csrf_token" value="tok-1"></form>',
          {
            'set-cookie': 'pending=1; HttpOnly; Path=/',
          },
        );
      return login(req, res);
    }
    if (url.pathname === '/verify' && req.method === 'POST') {
      const form = await body(req);
      if (
        cookies(req)['pending'] !== '1' ||
        ![0, -30_000].some(
          (d) =>
            form.get('code') === totp(SECRET, new Date((options.now?.() ?? NOW).getTime() + d)),
        )
      )
        return html(res, 'Bad code');
      return login(req, res);
    }
    if (url.pathname === '/logout') {
      stats.logoutHits++;
      return html(res, 'bye');
    }
    if (['/account', '/settings'].includes(url.pathname)) {
      if (!sessions.has(cookies(req)['sid'] ?? '')) {
        stats.anonymousAccountHits++;
        res.writeHead(302, { location: '/login' });
        return res.end();
      }
      const addr = other.address() as AddressInfo;
      return html(
        res,
        `<h1>Welcome qa</h1><a href="/settings">Settings</a> <a href="/logout">Log out</a> <a href="/exit">Exit</a><a href="http://127.0.0.1:${addr.port}/x">partner</a>`,
      );
    }
    if (url.pathname === '/exit') {
      const addr = other.address() as AddressInfo;
      res.writeHead(302, { location: `http://127.0.0.1:${addr.port}/landing` });
      return res.end();
    }
    return html(res, '<a href="/account">Account</a>');
  });

  return {
    stats,
    async start(): Promise<string> {
      await new Promise<void>((r) => other.listen(0, '127.0.0.1', r));
      await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
      return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    },
    async stop(): Promise<void> {
      await new Promise<void>((r) => server.close(() => r()));
      await new Promise<void>((r) => other.close(() => r()));
    },
  };
}

function config(origin: string, mfa: boolean): AuthConfig {
  return parseAuthConfig({
    origin,
    accountLabel: 'the QA account',
    login: {
      url: '/login',
      usernameField: 'email',
      passwordField: 'password',
      usernameEnv: 'APP_USER',
      passwordEnv: 'APP_PASS',
      ...(mfa
        ? { mfa: { url: '/verify', field: 'code', source: 'totp', totpSecretEnv: 'APP_TOTP' } }
        : {}),
    },
    success: { finalUrlNotContains: '/login' },
    avoidPaths: ['/logout'],
  });
}

const env = {
  APP_USER: 'qa@example.test',
  APP_PASS: PASSWORD,
  APP_TOTP: SECRET,
} as NodeJS.ProcessEnv;
const scanOptions = (cfg: AuthConfig, extra: Record<string, unknown> = {}) => ({
  ...DEFAULT_WEB_OPTIONS,
  level: 'active' as const,
  authorized: true,
  delayMs: 0,
  version: 'test',
  sleep: async () => undefined,
  now: NOW,
  session: { config: cfg, env, now: () => NOW, sleep: async () => undefined },
  ...extra,
});

describe('TOTP', () => {
  it('matches the RFC 6238 test vector', () => {
    const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'; // ASCII "12345678901234567890"
    expect(base32Decode(secret).toString()).toBe('12345678901234567890');
    expect(totp(secret, new Date(59_000), { digits: 8 })).toBe('94287082');
    expect(totp(secret, new Date(1111111109_000), { digits: 8 })).toBe('07081804');
    expect(totp(secret, new Date(59_000))).toBe('287082');
  });
  it('rejects invalid secrets', () => {
    expect(() => totp('not base32!', NOW)).toThrow();
    expect(() => totp('ABCD', NOW)).toThrow(/short/);
  });
});

describe('auth config', () => {
  const ok = {
    origin: 'https://a.test',
    login: { url: '/login', usernameEnv: 'U', passwordEnv: 'P' },
  };
  it('accepts a minimal config and never needs secrets in the file', () => {
    expect(parseAuthConfig(ok).login.usernameField).toBe('username');
  });
  it.each([
    [{ ...ok, origin: 'https://a.test/path' }, /origin/],
    [{ ...ok, login: { ...ok.login, usernameEnv: 'hunter2 value' } }, /environment variable/],
    [{ ...ok, login: { ...ok.login, url: '//evil.test/login' } }, /single "\/"/],
    [{ ...ok, login: { ...ok.login, mfa: { source: 'totp' } } }, /totpSecretEnv/],
    [{ ...ok, avoidPaths: ['logout'] }, /avoidPaths/],
  ])('rejects unsafe or malformed config %#', (raw, message) => {
    expect(() => parseAuthConfig(raw)).toThrow(message);
  });
});

describe('session jar', () => {
  it('only applies to its own origin and honours deletions', () => {
    const jar = new SessionJar('https://a.test');
    jar.ingest(['sid=1; Path=/', 'x=2']);
    expect(jar.cookieHeader()).toBe('sid=1; x=2');
    jar.ingest(['x=; Max-Age=0']);
    expect(jar.names()).toEqual(['sid']);
    expect(jar.appliesTo(new URL('https://a.test/p'))).toBe(true);
    expect(jar.appliesTo(new URL('https://a.test:8443/p'))).toBe(false);
    expect(jar.appliesTo(new URL('http://a.test/p'))).toBe(false);
  });

  it('gives Max-Age precedence over Expires when both are present', () => {
    const jar = new SessionJar('https://a.test');
    jar.ingest([
      'sid=live; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT',
      'old=gone; Max-Age=0; Expires=Thu, 01 Jan 2099 00:00:00 GMT',
    ]);
    expect(jar.names()).toEqual(['sid']);
  });

  it('honours cookie Path and Secure attributes', () => {
    const jar = new SessionJar('https://a.test');
    jar.ingest(['admin=1; Path=/admin; Secure'], new URL('https://a.test/login'));
    expect(jar.cookieHeader(new URL('https://a.test/admin/users'))).toBe('admin=1');
    expect(jar.cookieHeader(new URL('https://a.test/public'))).toBeNull();
    expect(jar.cookieHeader(new URL('http://a.test/admin'))).toBeNull();
  });
});

describe('authenticated scan', () => {
  let app: ReturnType<typeof startApp>;
  afterEach(async () => app.stop());

  it('signs in with a CSRF-protected form and a TOTP code, then scans pages behind the login', async () => {
    app = startApp({ rotate: true, mfa: true });
    const base = await app.start();
    const out = await runWebScan(base, scanOptions(config(base, true)));
    expect(out.summary.pagesAnalysed).toBeGreaterThanOrEqual(2);
    expect(out.summary.notes.join(' ')).toMatch(
      /Signed in as the QA account with a verification code/,
    );
    expect(app.stats.loginAttempts).toBe(1);
    expect(app.stats.logoutHits).toBe(0);
    expect(app.stats.otherOriginHeaders.every((h) => h === '')).toBe(true);
    const rules = out.findings.map((f) => f.rule);
    expect(rules).toContain('WEB-SES-002');
    expect(rules).not.toContain('WEB-SES-001');
    const dump = JSON.stringify(out.findings) + JSON.stringify(out.summary);
    for (const secret of [PASSWORD, SECRET, 'user-1']) expect(dump).not.toContain(secret);
  });

  it('reports a session identifier that is not rotated at login', async () => {
    app = startApp({ rotate: false, mfa: false });
    const base = await app.start();
    const out = await runWebScan(base, scanOptions(config(base, false)));
    const finding = out.findings.find((f) => f.rule === 'WEB-SES-001');
    expect(finding?.severity).toBe('high');
    expect(finding?.evidence).toContain('"sid"');
    expect(JSON.stringify(finding)).not.toContain('preauth-123');
  });

  it('tries to sign in exactly once and stops when the credentials are wrong', async () => {
    app = startApp({ rotate: true, mfa: false });
    const base = await app.start();
    const wrong = { ...env, APP_PASS: 'nope' } as NodeJS.ProcessEnv;
    const opts = scanOptions(config(base, false));
    await expect(
      runWebScan(base, { ...opts, session: { ...opts.session, env: wrong } }),
    ).rejects.toThrow(/did not succeed/);
    expect(app.stats.loginAttempts).toBe(1);
    expect(app.stats.anonymousAccountHits).toBe(0);
  });

  it('uses a code from --auth-code or a prompt, and asks for one when none is available', async () => {
    app = startApp({ rotate: true, mfa: true });
    const base = await app.start();
    const cfg = parseAuthConfig({
      ...JSON.parse(JSON.stringify(config(base, false))),
      login: {
        ...config(base, false).login,
        mfa: { url: '/verify', field: 'code', source: 'prompt' },
      },
    });
    const code = totp(SECRET, NOW);
    const withCode = await runWebScan(
      base,
      scanOptions(cfg, { session: { config: cfg, env, code, sleep: async () => undefined } }),
    );
    expect(withCode.summary.pagesAnalysed).toBeGreaterThanOrEqual(2);
    const asked: string[] = [];
    const prompted = await runWebScan(
      base,
      scanOptions(cfg, {
        session: {
          config: cfg,
          env,
          prompt: async (q: string) => (asked.push(q), `${code.slice(0, 3)} ${code.slice(3)}`),
          sleep: async () => undefined,
        },
      }),
    );
    expect(asked[0]).toContain('the QA account');
    expect(prompted.summary.pagesAnalysed).toBeGreaterThanOrEqual(2);
    await expect(
      runWebScan(
        base,
        scanOptions(cfg, { session: { config: cfg, env, sleep: async () => undefined } }),
      ),
    ).rejects.toThrow(/--auth-code/);
  });

  it('refuses unsafe setups before sending anything', async () => {
    app = startApp({ rotate: true, mfa: false });
    const base = await app.start();
    const cfg = config(base, false);
    await expect(runWebScan(base, scanOptions(cfg, { authorized: false }))).rejects.toThrow(
      /--authorized/,
    );
    await expect(runWebScan(base, scanOptions(cfg, { insecure: true }))).rejects.toThrow(
      /--insecure/,
    );
    await expect(
      runWebScan(base, scanOptions({ ...cfg, origin: 'http://127.0.0.1:1' })),
    ).rejects.toThrow(/configured origin/);
    await expect(
      runWebScan(
        base,
        scanOptions(cfg, {
          auth: { origin: base, headerName: 'authorization', headerValue: 'Bearer x' },
        }),
      ),
    ).rejects.toThrow(/not both/);
    expect(app.stats.loginAttempts).toBe(0);
  });

  it('refuses credentials over cleartext HTTP to a remote host', async () => {
    const cfg = parseAuthConfig({
      origin: 'http://app.example.test',
      login: { url: '/login', usernameEnv: 'APP_USER', passwordEnv: 'APP_PASS' },
    });
    await expect(runWebScan('http://app.example.test', scanOptions(cfg))).rejects.toThrow(/HTTPS/);
  });
});

describe('kinga web --auth-config', () => {
  let dir: string;
  let app: ReturnType<typeof startApp>;
  beforeEach(async () => {
    dir = await mkdtemp(path.join(os.tmpdir(), 'kinga-auth-'));
  });
  afterEach(async () => {
    await app.stop();
    await rm(dir, { recursive: true, force: true });
  });

  it('signs in from the command line and keeps secrets out of the report', async () => {
    app = startApp({ rotate: true, mfa: true, now: () => new Date() });
    const base = await app.start();
    const file = path.join(dir, 'kinga.auth.json');
    await writeFile(
      file,
      JSON.stringify({
        origin: base,
        accountLabel: 'QA',
        login: {
          url: '/login',
          usernameField: 'email',
          usernameEnv: 'APP_USER',
          passwordEnv: 'APP_PASS',
          mfa: { url: '/verify', field: 'code', source: 'prompt' },
        },
        success: { finalUrlNotContains: '/login' },
        avoidPaths: ['/logout'],
      }),
    );
    const { ctx, out } = fakeContext(dir);
    Object.assign(ctx.env, env);
    const args = [
      'web',
      base,
      '--level',
      'active',
      '--authorized',
      '--auth-config',
      file,
      '-f',
      'json',
    ];
    expect(await run([...args, '--auth-code', totp(SECRET, new Date())], ctx)).toBe(0);
    const text = out.join('\n');
    const report = JSON.parse(text) as {
      targets: Array<{ notes?: string[]; pagesAnalysed?: number }>;
    };
    expect(report.targets[0]?.notes?.join(' ')).toContain(
      'Signed in as QA with a verification code',
    );
    expect(report.targets[0]?.pagesAnalysed).toBeGreaterThanOrEqual(2);
    expect(app.stats.loginAttempts).toBe(1);
    expect(text).not.toContain(PASSWORD);
    expect(text).not.toContain(SECRET);

    // without a code and without a terminal the command stops instead of guessing
    const noCode = fakeContext(dir);
    Object.assign(noCode.ctx.env, env);
    expect(await run(args, noCode.ctx)).toBe(1);
    expect(noCode.err.join('\n')).toContain('--auth-code');
    expect(app.stats.loginAttempts).toBe(1);
  });

  it('rejects --auth-code without --auth-config and multi-target authenticated scans', async () => {
    app = startApp({ rotate: true, mfa: false });
    const a = fakeContext(dir);
    expect(await run(['web', 'http://127.0.0.1:9', '--auth-code', '123456'], a.ctx)).toBe(2);
    const b = fakeContext(dir);
    await writeFile(
      path.join(dir, 'a.json'),
      JSON.stringify({
        origin: 'http://127.0.0.1:9',
        login: { url: '/l', usernameEnv: 'U', passwordEnv: 'P' },
      }),
    );
    expect(
      await run(
        [
          'web',
          'http://127.0.0.1:9',
          'http://127.0.0.1:10',
          '--auth-config',
          path.join(dir, 'a.json'),
          '--authorized',
        ],
        b.ctx,
      ),
    ).toBe(2);
  });
});
