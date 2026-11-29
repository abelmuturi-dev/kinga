import { promises as fs } from 'node:fs';
import { UserError } from '../../errors.js';
import { isRecord } from '../../util/json.js';

/**
 * Describes how to sign in to the target. It never contains secrets: usernames, passwords and
 * one-time-code secrets are read from environment variables, and the file only names them.
 */
export interface AuthConfig {
  /** Exact origin the credentials may be sent to, for example `https://staging.example.com`. */
  origin: string;
  /** Shown in notes instead of the username. */
  accountLabel: string;
  login: {
    url: string;
    format: 'form' | 'json';
    usernameField: string;
    passwordField: string;
    usernameEnv: string;
    passwordEnv: string;
    extraFields: Record<string, string>;
    /** Copy hidden inputs (CSRF tokens) from the login page into the submission. */
    csrf: 'auto' | 'none';
    /** Dot path to a bearer token in a JSON login response. */
    tokenPath?: string;
    mfa?: {
      url: string;
      format: 'form' | 'json';
      field: string;
      source: 'totp' | 'env' | 'prompt';
      totpSecretEnv?: string;
      codeEnv?: string;
      extraFields: Record<string, string>;
    };
  };
  success: {
    cookie?: string;
    token?: boolean;
    statusIn?: number[];
    bodyContains?: string;
    bodyNotContains?: string;
    finalUrlNotContains?: string;
  };
  /** Paths that must never be requested while signed in (log out, delete account...). */
  avoidPaths: string[];
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

function str(
  obj: Record<string, unknown>,
  key: string,
  where: string,
  required = true,
): string | undefined {
  const v = obj[key];
  if (v === undefined) {
    if (required) throw new UserError(`${where}: "${key}" is required.`);
    return undefined;
  }
  if (typeof v !== 'string' || v === '' || v.length > 512 || /[\r\n]/.test(v))
    throw new UserError(`${where}: "${key}" must be a short single-line string.`);
  return v;
}

function envName(
  obj: Record<string, unknown>,
  key: string,
  where: string,
  required = true,
): string | undefined {
  const v = str(obj, key, where, required);
  if (v !== undefined && !ENV_NAME.test(v))
    throw new UserError(
      `${where}: "${key}" must be the NAME of an environment variable, not its value.`,
    );
  return v;
}

function path(obj: Record<string, unknown>, key: string, where: string): string {
  const v = str(obj, key, where) ?? '';
  if (!v.startsWith('/') || v.startsWith('//'))
    throw new UserError(
      `${where}: "${key}" must be a path on the target origin that starts with a single "/".`,
    );
  return v;
}

function fields(value: unknown, where: string): Record<string, string> {
  if (value === undefined) return {};
  if (!isRecord(value)) throw new UserError(`${where}: must be an object of string values.`);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(value)) {
    if (typeof v !== 'string' || v.length > 256)
      throw new UserError(`${where}: "${k}" must be a short string.`);
    out[k] = v;
  }
  return out;
}

export function parseAuthConfig(raw: unknown): AuthConfig {
  if (!isRecord(raw)) throw new UserError('Auth config must be a JSON object.');
  const originRaw = str(raw, 'origin', 'auth config') ?? '';
  let origin: URL;
  try {
    origin = new URL(originRaw);
  } catch {
    throw new UserError('auth config: "origin" must be an absolute http(s) origin.');
  }
  if (
    !['http:', 'https:'].includes(origin.protocol) ||
    origin.username ||
    origin.password ||
    origin.pathname !== '/' ||
    origin.search ||
    origin.hash
  )
    throw new UserError('auth config: "origin" must contain only scheme, host and optional port.');
  const login = raw['login'];
  if (!isRecord(login)) throw new UserError('auth config: "login" is required.');
  const format = login['format'] ?? 'form';
  if (format !== 'form' && format !== 'json')
    throw new UserError('auth config: login.format must be "form" or "json".');
  const csrf = login['csrf'] ?? 'auto';
  if (csrf !== 'auto' && csrf !== 'none')
    throw new UserError('auth config: login.csrf must be "auto" or "none".');
  const tokenPath = str(login, 'tokenPath', 'auth config login', false);
  if (tokenPath !== undefined && !/^[\w$-]+(?:\.[\w$-]+)*$/.test(tokenPath))
    throw new UserError('auth config: login.tokenPath must be a dot path such as "data.token".');

  let mfa: AuthConfig['login']['mfa'];
  const mfaRaw = login['mfa'];
  if (mfaRaw !== undefined) {
    if (!isRecord(mfaRaw)) throw new UserError('auth config: login.mfa must be an object.');
    const source = mfaRaw['source'];
    if (source !== 'totp' && source !== 'env' && source !== 'prompt')
      throw new UserError('auth config: login.mfa.source must be "totp", "env" or "prompt".');
    const mfaFormat = mfaRaw['format'] ?? format;
    if (mfaFormat !== 'form' && mfaFormat !== 'json')
      throw new UserError('auth config: login.mfa.format must be "form" or "json".');
    const totpSecretEnv = envName(
      mfaRaw,
      'totpSecretEnv',
      'auth config login.mfa',
      source === 'totp',
    );
    const codeEnv = envName(mfaRaw, 'codeEnv', 'auth config login.mfa', source === 'env');
    mfa = {
      url:
        mfaRaw['url'] === undefined
          ? path(login, 'url', 'auth config login')
          : path(mfaRaw, 'url', 'auth config login.mfa'),
      format: mfaFormat,
      field: str(mfaRaw, 'field', 'auth config login.mfa') ?? 'code',
      source,
      ...(totpSecretEnv ? { totpSecretEnv } : {}),
      ...(codeEnv ? { codeEnv } : {}),
      extraFields: fields(mfaRaw['extraFields'], 'auth config login.mfa.extraFields'),
    };
  }

  const successRaw = raw['success'] ?? {};
  if (!isRecord(successRaw)) throw new UserError('auth config: "success" must be an object.');
  const success: AuthConfig['success'] = {};
  const cookie = str(successRaw, 'cookie', 'auth config success', false);
  if (cookie) success.cookie = cookie;
  if (successRaw['token'] === true) success.token = true;
  if (successRaw['statusIn'] !== undefined) {
    const s = successRaw['statusIn'];
    if (
      !Array.isArray(s) ||
      s.length === 0 ||
      !s.every((n) => Number.isInteger(n) && n >= 100 && n < 600)
    )
      throw new UserError('auth config: success.statusIn must be a list of HTTP status codes.');
    success.statusIn = s as number[];
  }
  for (const key of ['bodyContains', 'bodyNotContains', 'finalUrlNotContains'] as const) {
    const v = str(successRaw, key, 'auth config success', false);
    if (v !== undefined) success[key] = v;
  }

  const avoid = raw['avoidPaths'] ?? [];
  if (
    !Array.isArray(avoid) ||
    !avoid.every((p) => typeof p === 'string' && p.startsWith('/') && p.length < 200)
  )
    throw new UserError('auth config: avoidPaths must be a list of paths starting with "/".');

  return {
    origin: origin.origin,
    accountLabel: str(raw, 'accountLabel', 'auth config', false) ?? 'the configured account',
    login: {
      url: path(login, 'url', 'auth config login'),
      format,
      usernameField: str(login, 'usernameField', 'auth config login', false) ?? 'username',
      passwordField: str(login, 'passwordField', 'auth config login', false) ?? 'password',
      usernameEnv: envName(login, 'usernameEnv', 'auth config login') ?? '',
      passwordEnv: envName(login, 'passwordEnv', 'auth config login') ?? '',
      extraFields: fields(login['extraFields'], 'auth config login.extraFields'),
      csrf,
      ...(tokenPath ? { tokenPath } : {}),
      ...(mfa ? { mfa } : {}),
    },
    success,
    avoidPaths: avoid as string[],
  };
}

export async function loadAuthConfig(file: string): Promise<AuthConfig> {
  let text: string;
  try {
    const stat = await fs.stat(file);
    if (!stat.isFile() || stat.size > 64_000) throw new Error('size');
    text = await fs.readFile(file, 'utf8');
  } catch {
    throw new UserError(`Cannot read auth config ${file} (missing, not a file, or over 64 KB).`);
  }
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    throw new UserError(`Auth config ${file} is not valid JSON.`);
  }
  return parseAuthConfig(json);
}
