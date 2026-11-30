import { describe, expect, it } from 'vitest';
import type { RawFinding } from '../src/core/types.js';
import { contextualizeCodeFindings } from '../src/scanners/code/context.js';
import { CODE_RULES } from '../src/scanners/code/rules.js';

function matches(ruleId: string, path: string, line: string): boolean {
  const rule = CODE_RULES.find((candidate) => candidate.id === ruleId);
  if (!rule || !rule.appliesTo(path)) return false;
  const match = rule.pattern.exec(line);
  return Boolean(match && (!rule.accept || rule.accept(line, match)));
}

function finding(rule: string, target: string, line: number): RawFinding {
  return {
    rule,
    kb: 'test',
    title: 'test finding',
    severity: 'high',
    confidence: 'medium',
    domain: 'code',
    category: 'test',
    target,
    line,
    evidence: 'test evidence',
    verified: false,
    verification: 'test',
  };
}

describe('code finding context', () => {
  it('does not treat a session identifier derived from a stored password hash as password storage', () => {
    expect(
      matches(
        'CODE-CRY-005',
        'app.py',
        'password_hash = hashlib.sha256(session_id + user.password_hash).hexdigest()',
      ),
    ).toBe(false);
  });

  it('does not classify a session identifier hash as password storage', () => {
    expect(
      matches(
        'CODE-CRY-005',
        'app.py',
        'session_id = hashlib.sha256(user.password_hash).hexdigest()',
      ),
    ).toBe(false);
  });
  it('does not treat a password hash comparison as password storage', () => {
    expect(
      matches(
        'CODE-CRY-005',
        'app.py',
        'password_hash == hashlib.sha256(password).hexdigest()',
      ),
    ).toBe(false);
  });
  it('still detects a fast hash applied directly to a password value', () => {
    expect(
      matches(
        'CODE-CRY-005',
        'app.py',
        'password_hash = hashlib.sha256(password.encode()).hexdigest()',
      ),
    ).toBe(true);
  });

  it('does not treat a symbolic APK token label as a hard-coded credential', () => {
    expect(matches('CODE-SEC-001', 'app.py', "TOKEN_KEY = 'apk_token_label'")).toBe(false);
  });

  it('recognises a high-entropy hard-coded credential value', () => {
    expect(matches('CODE-SEC-001', 'app.py', "API_TOKEN = 'Xk29fj38dkQpz01'")).toBe(true);
  });

  it('recognises high-entropy lowercase token values as possible credentials', () => {
    expect(matches('CODE-SEC-001', 'app.py', "api_token = 'abcdef1234567890'")).toBe(true);
  });
  it('reports global CSRF disablement separately from bearer-authenticated API routes', () => {
    const config = 'WTF_CSRF_ENABLED = False';
    const routes = [
      'def require_admin_token(fn):',
      '    def wrapped(*args, **kwargs):',
      "        authorization = request.headers.get('Authorization', '')",
      "        if not authorization.startswith('Bearer '): abort(401)",
      '        return fn(*args, **kwargs)',
      '    return wrapped',
      '',
      "@app.route('/submit', methods=['POST'])",
      'def submit_form():',
      '    return save_form()',
      '',
      '@csrf.exempt',
      '@require_admin_token',
      "@app.route('/admin/api', methods=['POST'])",
      'def admin_api():',
      '    return update_admin()',
    ].join('\n');
    const raw = finding('CODE-AUT-003', 'config.py', 1);
    const result = contextualizeCodeFindings(
      [raw],
      new Map([
        ['config.py', config],
        ['routes.py', routes],
      ]),
      ['config.py', 'routes.py'],
    );
    expect(result).toHaveLength(1);
    expect(result[0]?.severity).toBe('high');
    expect(result[0]?.facts?.['csrfBrowserMutationRoutes']).toBe(1);
    expect(result[0]?.facts?.['csrfBearerApiRoutes']).toBe(1);
    expect(result[0]?.verification).toContain('do not protect cookie-authenticated browser forms');
  });

  it('does not let one bearer API exemption hide a separate unprotected CSRF exemption', () => {
    const routes = [
      'def require_admin_token(fn):',
      '    def wrapped(*args, **kwargs):',
      "        authorization = request.headers.get('Authorization', '')",
      "        if not authorization.startswith('Bearer '): abort(401)",
      '        return fn(*args, **kwargs)',
      '    return wrapped',
      '',
      '@csrf.exempt',
      '@require_admin_token',
      "@app.route('/admin', methods=['POST'])",
      'def admin_api():',
      '    return update_admin()',
      '',
      '@csrf.exempt',
      "@app.route('/public', methods=['POST'])",
      'def public_action():',
      '    return update_public()',
    ].join('\n');
    const result = contextualizeCodeFindings(
      [finding('CODE-AUT-003', 'routes.py', 14)],
      new Map([['routes.py', routes]]),
      ['routes.py'],
    );
    expect(result).toHaveLength(1);
    expect(result[0]?.title).toContain('without verified bearer authentication');
    expect(result[0]?.severity).toBe('medium');
    expect(result[0]?.confidence).toBe('low');
  });

  it('does not report a DOM sink when a recognised MarkupSafe alias escapes the value', () => {
    const source = [
      'from markupsafe import escape as esc',
      'element.innerHTML = esc(user_name)',
    ].join('\n');
    const result = contextualizeCodeFindings(
      [finding('CODE-XSS-001', 'app.js', 2)],
      new Map([['app.js', source]]),
      ['app.js'],
    );
    expect(result).toHaveLength(0);
  });

  it('recognises a local escaping helper by inspecting its implementation', () => {
    const source = [
      'function esc(value) { return DOMPurify.sanitize(value); }',
      'element.innerHTML = esc(user_name)',
    ].join('\n');
    const result = contextualizeCodeFindings(
      [finding('CODE-XSS-001', 'app.js', 2)],
      new Map([['app.js', source]]),
      ['app.js'],
    );
    expect(result).toHaveLength(0);
  });
  it('does not report a DOM sink populated only from a static constant', () => {
    const source = ["const markup = '<p>static content</p>';", 'element.innerHTML = markup'].join(
      '\n',
    );
    const result = contextualizeCodeFindings(
      [finding('CODE-XSS-001', 'app.js', 2)],
      new Map([['app.js', source]]),
      ['app.js'],
    );
    expect(result).toHaveLength(0);
  });
  it('downgrades an unresolved esc helper instead of claiming a confirmed XSS', () => {
    const source = 'element.innerHTML = esc(user_name)';
    const result = contextualizeCodeFindings(
      [finding('CODE-XSS-001', 'app.js', 1)],
      new Map([['app.js', source]]),
      ['app.js'],
    );
    expect(result[0]?.severity).toBe('low');
    expect(result[0]?.confidence).toBe('low');
    expect(result[0]?.verification).toContain('could not establish its implementation');
  });

  it('recognises a same-value safe redirect guard before the sink', () => {
    const source = [
      'from django.utils.http import url_has_allowed_host_and_scheme',
      'def login():',
      "    target = request.args.get('next')",
      '    if not url_has_allowed_host_and_scheme(target, allowed_hosts={request.host}):',
      "        return redirect(url_for('index'))",
      '    return redirect(target)',
    ].join('\n');
    const result = contextualizeCodeFindings(
      [finding('CODE-TAINT-006', 'login.py', 6)],
      new Map([['login.py', source]]),
      ['login.py'],
    );
    expect(result).toHaveLength(0);
  });

  it('keeps an unguarded external redirect as a low-confidence review candidate', () => {
    const source = [
      'def login():',
      "    target = request.args.get('next')",
      '    return redirect(target)',
    ].join('\n');
    const result = contextualizeCodeFindings(
      [finding('CODE-TAINT-006', 'login.py', 3)],
      new Map([['login.py', source]]),
      ['login.py'],
    );
    expect(result[0]?.severity).toBe('medium');
    expect(result[0]?.confidence).toBe('low');
    expect(result[0]?.verification).toContain('//attacker.example');
  });

  it('downgrades development debug settings when a production config is selected', () => {
    const source = [
      'class DevelopmentConfig:',
      '    DEBUG = True',
      'class ProductionConfig:',
      '    DEBUG = False',
      "app.config.from_object(config['production'])",
    ].join('\n');
    const result = contextualizeCodeFindings(
      [finding('CODE-DBG-001', 'config.py', 2)],
      new Map([['config.py', source]]),
      ['config.py'],
    );
    expect(result[0]?.severity).toBe('info');
    expect(result[0]?.facts?.['environmentContext']).toBe('development-only; production override found');
  });

  it('downgrades development cookie flags only when production overrides them', () => {
    const source = [
      'SESSION_COOKIE_SECURE = False',
      'class ProductionConfig:',
      '    SESSION_COOKIE_SECURE = True',
      "app.config.from_object(config['production'])",
    ].join('\n');
    const result = contextualizeCodeFindings(
      [finding('CODE-AUT-001', 'config.py', 1)],
      new Map([['config.py', source]]),
      ['config.py'],
    );
    expect(result[0]?.severity).toBe('info');
    expect(result[0]?.title).toContain('development configuration only');
  });

  it('treats missing-file cleanup exceptions as informational but keeps broad empty handlers reviewable', () => {
    const cleanup = [
      'try:',
      '    os.unlink(temp_file)',
      'except FileNotFoundError:',
      '    pass',
    ].join('\n');
    const ignored = contextualizeCodeFindings(
      [],
      new Map([['cleanup.py', cleanup]]),
      ['cleanup.py'],
    );
    expect(ignored[0]?.severity).toBe('info');
    expect(ignored[0]?.title).toContain('cleanup path');

    const broad = [
      'try:',
      '    authenticate_user()',
      'except Exception:',
      '    pass',
    ].join('\n');
    const reviewed = contextualizeCodeFindings(
      [],
      new Map([['auth.py', broad]]),
      ['auth.py'],
    );
    expect(reviewed[0]?.severity).toBe('low');
    expect(reviewed[0]?.verification).toContain('authentication');
  });

  it('treats 0.0.0.0 as expected when Render deployment evidence is present', () => {
    const source = "app.run(host='0.0.0.0', port=port)";
    const result = contextualizeCodeFindings(
      [finding('CODE-NET-001', 'app.py', 1)],
      new Map([
        ['app.py', source],
        ['render.yaml', 'services:\n  - type: web\n    runtime: python'],
      ]),
      ['app.py', 'render.yaml'],
    );
    expect(result[0]?.severity).toBe('info');
    expect(result[0]?.facts?.['deploymentPlatform']).toBe('Render');
  });

  it('adds redacted source context and an analysis path', () => {
    const source = "API_TOKEN = 'sk_live_12345678901234567890'";
    const result = contextualizeCodeFindings(
      [finding('CODE-SEC-001', 'app.py', 1)],
      new Map([['app.py', source]]),
      ['app.py'],
    );
    expect(result[0]?.sourceContext?.lines.join('\n')).not.toContain(
      'sk_live_12345678901234567890',
    );
    expect(result[0]?.sourceContext?.lines.join('\n')).toContain('[REDACTED]');
    expect(result[0]?.analysisPath).toContain('Contextual source review');
  });
});
