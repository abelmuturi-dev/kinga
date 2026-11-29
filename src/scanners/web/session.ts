import { UserError } from '../../errors.js';
import { isRecord } from '../../util/json.js';
import type { AuthConfig } from './auth-config.js';
import { findForms } from './html.js';
import { HttpClient, isFailure, type Snapshot } from './http.js';
import { isSessionCookie } from './checks/cookies.js';
import type { SessionJar } from './jar.js';
import { totp, totpSecondsLeft } from './totp.js';

export interface SessionOptions {
  config: AuthConfig;
  env: NodeJS.ProcessEnv;
  /** A one-time code supplied by the user (the --auth-code flag). */
  code?: string | undefined;
  /** Asks the user for a code interactively when no other source exists. */
  prompt?: ((question: string) => Promise<string>) | undefined;
  now?: () => Date;
  sleep: (ms: number) => Promise<void>;
}

export interface SessionInfo {
  origin: string;
  accountLabel: string;
  /** Cookies already present before login (for the fixation check), name -> value. */
  preLoginCookies: Map<string, string>;
  /** Cookie names present after login. */
  cookieNames: string[];
  usedMfa: boolean;
  /** Session-like cookies whose value did not change when the user signed in (session fixation). */
  unrotatedCookies: string[];
  bearer: boolean;
  /** Raw responses from the login flow, for cookie-attribute checks. Values stay in memory only. */
  responses: Snapshot[];
  avoid: RegExp[];
}

function need(env: NodeJS.ProcessEnv, name: string, what: string): string {
  const v = env[name];
  if (v === undefined || v === '')
    throw new UserError(`Environment variable ${name} (${what}) is not set.`);
  if (/[\r\n]/.test(v) || v.length > 1024)
    throw new UserError(`Environment variable ${name} (${what}) has an invalid value.`);
  return v;
}

function encodeBody(
  format: 'form' | 'json',
  data: Record<string, string>,
): { body: string; contentType: string } {
  return format === 'json'
    ? { body: JSON.stringify(data), contentType: 'application/json' }
    : {
        body: new URLSearchParams(data).toString(),
        contentType: 'application/x-www-form-urlencoded',
      };
}

function dig(value: unknown, dotPath: string): string | null {
  let current: unknown = value;
  for (const key of dotPath.split('.')) {
    if (!isRecord(current)) return null;
    current = current[key];
  }
  return typeof current === 'string' && current !== '' && current.length < 8192 ? current : null;
}

/** Hidden fields (CSRF tokens) from the login form on the page the user would see. */
function hiddenFields(html: string, passwordField: string): Record<string, string> {
  const forms = findForms(html);
  const form =
    forms.find((f) => f.inputs.some((i) => (i.attrs['name'] ?? '') === passwordField)) ??
    forms.find((f) => f.inputs.some((i) => (i.attrs['type'] ?? '').toLowerCase() === 'password'));
  const out: Record<string, string> = {};
  for (const input of form?.inputs ?? []) {
    const name = input.attrs['name'];
    if (name && (input.attrs['type'] ?? '').toLowerCase() === 'hidden')
      out[name] = input.attrs['value'] ?? '';
  }
  return out;
}

function successful(
  config: AuthConfig,
  response: Snapshot,
  jar: SessionJar,
  preLogin: ReadonlyMap<string, string>,
): boolean {
  const s = config.success;
  const conditions: boolean[] = [];
  if (s.cookie !== undefined) conditions.push(jar.cookies.has(s.cookie));
  if (s.token) conditions.push(jar.headers.has('authorization'));
  if (s.statusIn) conditions.push(s.statusIn.includes(response.status));
  if (s.bodyContains !== undefined) conditions.push(response.body.includes(s.bodyContains));
  if (s.bodyNotContains !== undefined) conditions.push(!response.body.includes(s.bodyNotContains));
  if (s.finalUrlNotContains !== undefined)
    conditions.push(!response.finalUrl.includes(s.finalUrlNotContains));
  if (conditions.length > 0) return conditions.every(Boolean);
  // No explicit criteria: a new session cookie or token, a non-error status, and not bounced back to a login URL.
  const gained =
    [...jar.cookies].some(([k, v]) => preLogin.get(k) !== v) || jar.headers.has('authorization');
  return (
    gained &&
    response.status < 400 &&
    !/\/(?:log-?in|sign-?in)\b/i.test(new URL(response.finalUrl).pathname)
  );
}

/**
 * Signs in once and leaves the session in the client's jar. There is exactly one attempt per scan:
 * a wrong password or code is never retried, so scans cannot lock the account. Credentials are
 * read from the environment, sent only to the configured origin, and never appear in the result.
 */
export async function establishSession(
  client: HttpClient,
  jar: SessionJar,
  options: SessionOptions,
): Promise<SessionInfo> {
  const { config, env } = options;
  const login = config.login;
  const username = need(env, login.usernameEnv, 'login username');
  const password = need(env, login.passwordEnv, 'login password');
  // Fail before sending anything if the second factor can never be completed (no code, no terminal).
  if (login.mfa?.source === 'prompt' && !options.code && !options.prompt)
    throw new UserError(
      'This login needs a verification code. Pass it with --auth-code <code>, or run in an interactive terminal. Nothing was sent.',
    );
  const origin = config.origin;
  const responses: Snapshot[] = [];
  const preLoginCookies = new Map<string, string>();

  // 1. Load the login page: cookies the site sets before login, and hidden CSRF fields.
  let hidden: Record<string, string> = {};
  if (login.csrf === 'auto' || login.format === 'form') {
    const page = await client.request(`${origin}${login.url}`);
    if (!isFailure(page)) {
      responses.push(page);
      if (login.csrf === 'auto') hidden = hiddenFields(page.body, login.passwordField);
    }
  }
  for (const [k, v] of jar.cookies) preLoginCookies.set(k, v);

  // 2. Submit credentials (the only request that carries them).
  const first = encodeBody(login.format, {
    ...login.extraFields,
    ...hidden,
    [login.usernameField]: username,
    [login.passwordField]: password,
  });
  let result = await client.request(`${origin}${login.url}`, {
    method: 'POST',
    body: first.body,
    contentType: first.contentType,
  });
  if (isFailure(result))
    throw new UserError(`The login request failed (${result.code}). Nothing was scanned.`);
  responses.push(result);
  const takeToken = (snap: Snapshot): void => {
    if (!login.tokenPath) return;
    let json: unknown;
    try {
      json = JSON.parse(snap.body);
    } catch {
      return;
    }
    const token = dig(json, login.tokenPath);
    if (token) jar.headers.set('authorization', `Bearer ${token}`);
  };
  takeToken(result);

  // 3. Second factor, if configured.
  let usedMfa = false;
  if (login.mfa) {
    usedMfa = true;
    const mfa = login.mfa;
    let code: string | undefined;
    if (mfa.source === 'totp') {
      const secret = need(env, mfa.totpSecretEnv ?? '', 'TOTP secret');
      const clock = options.now ?? (() => new Date());
      const left = totpSecondsLeft(clock());
      if (left < 3) await options.sleep((left + 1) * 1000);
      try {
        code = totp(secret, clock());
      } catch (error) {
        throw new UserError(error instanceof Error ? error.message : 'Invalid TOTP secret.');
      }
    } else if (mfa.source === 'env') code = need(env, mfa.codeEnv ?? '', 'one-time code');
    else {
      code = options.code;
      if (!code && options.prompt)
        code = (await options.prompt(`Verification code for ${config.accountLabel}: `)).trim();
      if (!code)
        throw new UserError(
          'This login needs a verification code. Pass it with --auth-code <code>, or run in an interactive terminal.',
        );
    }
    if (!/^[A-Za-z0-9 -]{4,16}$/.test(code))
      throw new UserError('The verification code must be 4-16 letters or digits.');
    const hiddenMfa = result.body ? hiddenFields(result.body, mfa.field) : {};
    const second = encodeBody(mfa.format, {
      ...mfa.extraFields,
      ...(login.csrf === 'auto' ? hiddenMfa : {}),
      [mfa.field]: code.replace(/[\s-]/g, ''),
    });
    result = await client.request(`${origin}${mfa.url}`, {
      method: 'POST',
      body: second.body,
      contentType: second.contentType,
    });
    if (isFailure(result))
      throw new UserError(`The verification request failed (${result.code}). Nothing was scanned.`);
    responses.push(result);
    takeToken(result);
  }

  if (!successful(config, result, jar, preLoginCookies))
    throw new UserError(
      `Sign-in to ${origin} did not succeed (HTTP ${result.status}). Check the credentials and the "success" settings in the auth config. Kinga tries once only, so the account is not locked by retries. Nothing was scanned.`,
    );

  return {
    origin,
    accountLabel: config.accountLabel,
    preLoginCookies,
    cookieNames: jar.names(),
    usedMfa,
    unrotatedCookies: jar
      .names()
      .filter(
        (n) =>
          isSessionCookie(n) &&
          preLoginCookies.has(n) &&
          preLoginCookies.get(n) === jar.cookies.get(n),
      ),
    bearer: jar.headers.has('authorization'),
    responses,
    avoid: config.avoidPaths.map(
      (p) => new RegExp(`^${p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:[/?#]|$)`, 'i'),
    ),
  };
}
