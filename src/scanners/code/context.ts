import type { RawFinding } from '../../core/types.js';
import { redact } from '../../security/redact.js';

function lineWindow(
  lines: string[],
  line: number,
  radius = 2,
): { startLine: number; endLine: number; lines: string[] } {
  const startLine = Math.max(1, line - radius);
  const endLine = Math.min(lines.length, line + radius);
  return { startLine, endLine, lines: lines.slice(startLine - 1, endLine) };
}

function routeWindows(
  lines: string[],
  file: string,
): Array<{
  text: string;
  decorator: string;
  file: string;
  startLine: number;
  decoratorStartLine: number;
}> {
  const starts: number[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (/^\s*@\w[\w.]*\.(?:route|get|post|put|patch|delete|options)\b/.test(lines[i] ?? ''))
      starts.push(i);
  }
  const decoratorStart = (routeIndex: number): number => {
    let index = routeIndex;
    while (index > 0 && /^\s*@/.test(lines[index - 1] ?? '')) index--;
    return index;
  };
  return starts.map((start, index) => {
    const firstDecorator = decoratorStart(start);
    const defIndex = lines.findIndex((line, i) => i >= start && /^\s*def\s+\w+/.test(line));
    const nextRoute = starts[index + 1];
    const nextRouteDecorator = nextRoute === undefined ? -1 : decoratorStart(nextRoute);
    const nextFunction = lines.findIndex(
      (line, i) => i > defIndex && /^(?:def|class)\s+\w+/.test(line),
    );
    const end =
      nextRouteDecorator >= 0
        ? nextRouteDecorator
        : defIndex < 0
          ? Math.min(lines.length, start + 100)
          : nextFunction < 0
            ? lines.length
            : nextFunction;
    const block = lines.slice(firstDecorator, end);
    return {
      decorator: lines.slice(firstDecorator, start + 1).join('\n'),
      text: block.join('\n'),
      file,
      startLine: start + 1,
      decoratorStartLine: firstDecorator + 1,
    };
  });
}

function helperEnforcesBearer(project: string, helper: string): boolean {
  const lines = project.split(/\r?\n/);
  const definition = new RegExp(
    '^(?:async\\s+)?def\\s+' + helper + '\\b|^function\\s+' + helper + '\\b',
  );
  const start = lines.findIndex((line) => definition.test(line));
  if (start < 0) return false;
  const next = lines.findIndex(
    (line, index) =>
      index > start && /^(?:async\s+)?def\s+\w+|^class\s+\w+|^function\s+\w+/.test(line),
  );
  const body = lines.slice(start, next < 0 ? lines.length : next).join('\n');
  const credentialRead = /Authorization/i.test(body);
  const bearerCheck = /\bBearer\b|verify_bearer_token\s*\(/i.test(body);
  const rejection = /(?:abort\s*\(|raise\b|\b401\b|\b403\b|return\s+(?:False|None))/i.test(body);
  return credentialRead && bearerCheck && rejection;
}

function hasBearerAuthentication(block: string, project: string): boolean {
  if (/@[\w.]*?(?:bearer_required|require_bearer)\b|verify_bearer_token\s*\(/i.test(block))
    return true;
  if (
    /Authorization/i.test(block) &&
    /\bBearer\b/i.test(block) &&
    /(?:abort\s*\(|raise\b|\b401\b|\b403\b)/i.test(block)
  )
    return true;
  const helperNames = [
    'require_admin_token',
    'admin_token_required',
    'token_required',
    'jwt_required',
  ];
  return helperNames.some(
    (helper) =>
      new RegExp('@' + helper + '\\b|' + helper + '\\s*\\(', 'i').test(block) &&
      helperEnforcesBearer(project, helper),
  );
}

function mutatingRoute(decorator: string): boolean {
  const methods = decorator.match(/methods\s*=\s*\[([^\]]+)\]/i)?.[1] ?? '';
  if (methods) return /POST|PUT|PATCH|DELETE/i.test(methods);
  return /\.(?:post|put|patch|delete)\s*\(/i.test(decorator);
}

function isSafeEscaper(line: string, source: string): boolean {
  if (/DOMPurify\.sanitize\s*\(|html\.escape\s*\(|markupsafe\.escape\s*\(/i.test(line)) return true;
  if (
    (/import\s+\{\s*escape\s+as\s+\w+\s*\}\s+from\s+['"]escape-html['"]/i.test(source) &&
      /(?:\bescape\b|\besc\b)\s*\(/i.test(line)) ||
    (/import\s+escapeHtml\s+from\s+['"]escape-html['"]/i.test(source) &&
      /\bescapeHtml\s*\(/i.test(line))
  )
    return true;
  if (
    /import\s+(?:\{\s*)?sanitizeHtml(?:\s*\})?\s+from\s+['"]sanitize-html['"]/i.test(source) &&
    /\bsanitizeHtml\s*\(/i.test(line)
  )
    return true;
  const aliases = [
    ...source.matchAll(/import\s+\{\s*escape\s+as\s+(\w+)\s*\}\s+from\s+['"]escape-html['"]/g),
  ].map((m) => m[1]);
  const pyAlias = source.match(/from\s+(?:markupsafe|html)\s+import\s+escape\s+as\s+(\w+)/)?.[1];
  const names = [...aliases, ...(pyAlias ? [pyAlias] : []), 'escape'];
  if (
    names.some((name) => new RegExp('\\b' + name + '\\s*\\(').test(line)) &&
    /(?:markupsafe|from\s+html\s+import\s+escape)/i.test(source)
  )
    return true;

  const helper = line.match(/\b(esc|escape|escapeHTML|escapeHtml)\s*\(/i)?.[1];
  if (!helper) return false;
  const functionBody = source.match(
    new RegExp('function\\s+' + helper + '\\s*\\([^)]*\\)\\s*\\{([^}]*)\\}', 'i'),
  )?.[1];
  const arrowBody = source.match(
    new RegExp(
      '(?:const|let|var)\\s+' + helper + '\\s*=\\s*(?:\\([^)]*\\)|[\\w$]+)\\s*=>\\s*([^;\\n]+)',
      'i',
    ),
  )?.[1];
  const pythonBody = source.match(
    new RegExp('def\\s+' + helper + '\\s*\\([^)]*\\)\\s*:\\s*\\n\\s+([^\\n]+)', 'i'),
  )?.[1];
  const body = functionBody ?? arrowBody ?? pythonBody ?? '';
  return /(?:markupsafe\.escape|html\.escape|DOMPurify\.sanitize|sanitizeHtml|escapeHtml)\s*\(/i.test(
    body,
  );
}

function redirectGuarded(lines: string[], sinkLine: number, source: string): boolean {
  const sink = lines[sinkLine - 1] ?? '';
  const variable = sink.match(
    /(?:redirect|res\.redirect|location\.assign|location\.replace)\s*\(\s*([\w.]+)/i,
  )?.[1];
  if (!variable) return false;
  const start = Math.max(0, sinkLine - 35);
  const before = lines.slice(start, sinkLine - 1);
  const same = variable.replace(/^.*\./, '');
  const safeHelper = new RegExp(
    'if\\s+not\\s+(url_has_allowed_host_and_scheme|is_safe_url)\\s*\\(\\s*' + same + '\\b',
    'i',
  );
  for (let i = before.length - 1; i >= 0; i--) {
    const guard = before[i] ?? '';
    const helper = guard.match(safeHelper)?.[1];
    const imported =
      helper &&
      new RegExp('from\\s+django\\.utils\\.http\\s+import[^\\n]*\\b' + helper + '\\b').test(source);
    const noWildcard = !/allowed_hosts\s*=\s*(?:\[|{)\s*['"]\*['"]/.test(guard);
    const rejection = before
      .slice(i + 1, Math.min(before.length, i + 6))
      .some((line) => /\b(return|abort|raise|redirect)\b/.test(line));
    if (imported && noWildcard && rejection) return true;
    if (!guard.includes(same)) continue;
    const relativeOnly =
      /not\s+\w+\.startswith\(\s*['"]\/['"]\s*\)/i.test(guard) &&
      /startswith\(\s*['"]\/\/['"]\s*\)/i.test(guard) &&
      /['"]\\['"]\s+in\s+\w+/i.test(guard);
    if (relativeOnly && rejection) return true;
  }
  return false;
}

function hasProductionCookieOverride(project: string, key: string): boolean {
  const production = project.match(/class\s+ProductionConfig\b[\s\S]{0,1600}/)?.[0] ?? '';
  return (
    new RegExp('\\b' + key + '\\s*=\\s*True').test(production) &&
    /from_object\s*\([^)]*ProductionConfig|config\[['"][^'"]*production['"]\]|FLASK_CONFIG[^\n]*production/i.test(
      project,
    )
  );
}

function isDevelopmentOnlyDebug(source: string, project: string): boolean {
  const devClass = /class\s+DevelopmentConfig\b[\s\S]{0,1200}?\bDEBUG\s*=\s*True/.test(source);
  const productionOff = /class\s+ProductionConfig\b[\s\S]{0,1200}?\bDEBUG\s*=\s*False/.test(
    project,
  );
  const productionSelected =
    /from_object\s*\([^)]*ProductionConfig|config\[['"][^'"]*production['"]\]|FLASK_CONFIG[^\n]*production/i.test(
      project,
    );
  return devClass && productionOff && productionSelected;
}

function renderDeployment(paths: readonly string[], project: string): boolean {
  return (
    paths.some((p) => /(^|\/)render\.ya?ml$/i.test(p)) ||
    /RENDER_EXTERNAL_URL|onrender\.com|render\.com\s*:/i.test(project)
  );
}

/** Adds bounded context and conservative framework/deployment interpretation to code candidates. */
export function contextualizeCodeFindings(
  findings: RawFinding[],
  sources: ReadonlyMap<string, string>,
  paths: readonly string[],
): RawFinding[] {
  const projectSources = [...sources.entries()].filter(
    ([file]) => !/(^|\/)(tests?|docs?|examples?|fixtures?|samples?)\//i.test(file),
  );
  const project = projectSources.map(([, text]) => text).join('\n');
  const render = renderDeployment(
    paths.filter((file) => !/(^|\/)(tests?|docs?|examples?|fixtures?|samples?)\//i.test(file)),
    project,
  );
  const projectRoutes = projectSources.flatMap(([file, text]) =>
    routeWindows(text.split(/\r?\n/), file),
  );
  const result: RawFinding[] = [];
  const augmented = [...findings];
  for (const [file, source] of sources) {
    if (!/\.py$/i.test(file) || /(^|\/)(tests?|docs?|examples?|fixtures?)\//i.test(file)) continue;
    const lines = source.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const current = lines[i] ?? '';
      const match = current.match(/^(\s*)except(?:\s+[^:]+)?\s*:\s*$/);
      if (!match) continue;
      let next = i + 1;
      while (next < lines.length && /^\s*(?:#.*)?$/.test(lines[next] ?? '')) next++;
      const candidate = lines[next] ?? '';
      const indent = candidate.match(/^\s*/)?.[0].length ?? 0;
      if (!/^\s*pass\s*(?:#.*)?$/.test(candidate) || indent <= (match[1]?.length ?? 0)) continue;
      if (
        augmented.some(
          (finding) =>
            finding.rule === 'CODE-ERR-001' && finding.target === file && finding.line === i + 1,
        )
      )
        continue;
      augmented.push({
        rule: 'CODE-ERR-001',
        kb: 'empty-catch',
        title: 'Empty exception handler hides errors',
        severity: 'low',
        confidence: 'low',
        domain: 'code',
        category: 'error-handling',
        target: file,
        line: i + 1,
        evidence: current.trim(),
        verified: false,
        verification:
          'An except block contains only pass; inspect whether ignoring this exception is intentional.',
        analysisPath: 'Python block-aware exception-handler check.',
      });
    }
  }

  for (const finding of augmented) {
    const source = sources.get(finding.target);
    const lines = source?.split(/\r?\n/) ?? [];
    if (source && finding.line !== undefined) {
      const window = lineWindow(lines, finding.line);
      finding.sourceContext = {
        ...window,
        lines: window.lines.map((line) =>
          [...redact(line)]
            .filter((character) => {
              const code = character.charCodeAt(0);
              return code >= 32 && code !== 127;
            })
            .join('')
            .slice(0, 240),
        ),
      };
    }

    if (finding.rule === 'CODE-XSS-001' && source && finding.line !== undefined) {
      const line = lines[finding.line - 1] ?? '';
      if (isSafeEscaper(line, source)) continue;
      const staticValue = line.match(/(?:innerHTML|outerHTML)\s*=\s*([A-Za-z_$][\w$]*)/i)?.[1];
      const staticDefinition =
        staticValue &&
        source.split(/\r?\n/).some((candidate) => {
          const declaration = candidate.match(
            /^\s*const\s+([A-Za-z_$][\w$]*)\s*=\s*(['"\x60])[^$]*\2\s*;?\s*$/,
          );
          return declaration?.[1] === staticValue;
        });
      if (staticDefinition) continue;

      if (/\b(?:esc|escape|escapeHTML)\s*\(/i.test(line)) {
        finding.title = 'HTML sink uses a helper whose escaping must be verified';
        finding.severity = 'low';
        finding.confidence = 'low';
        finding.verification =
          'A helper named esc/escape is used, but Kinga could not establish its implementation or HTML-context safety. Inspect the helper and test an event-handler payload.';
      } else {
        finding.verification =
          'HTML sink detected. Review the value reaching it; textContent and framework auto-escaping are safer for plain text. Kinga cannot prove the dynamic value is attacker-controlled from this line alone.';
      }
    }

    if (finding.rule === 'CODE-AUT-003' && source && finding.line !== undefined) {
      const line = lines[finding.line - 1] ?? '';
      const routes = projectRoutes;
      const exemptRoute = routes.find(
        (route) =>
          route.file === finding.target &&
          finding.line! >= route.decoratorStartLine &&
          finding.line! <= route.startLine &&
          /csrf_exempt|csrf\.exempt/.test(route.decorator),
      );
      if (exemptRoute && hasBearerAuthentication(exemptRoute.text, project)) continue;
      if (/csrf_exempt|csrf\.exempt/.test(line)) {
        finding.title = 'CSRF exemption applied to a route without verified bearer authentication';
        finding.severity = 'medium';
        finding.confidence = 'low';
        finding.verification =
          'This route is exempt from CSRF checks, but Kinga could not verify that it requires a non-cookie bearer token. Confirm the route rejects requests without a valid Authorization: Bearer credential.';
      }

      if (
        /^\s*(?:WTF_CSRF_ENABLED|CSRF_ENABLED)\s*=\s*False\b|^\s*(?:app\.)?config\[['"]WTF_CSRF_ENABLED['"]\]\s*=\s*False|^\s*(?:app|config)\.config\.update\([^)]*WTF_CSRF_ENABLED\s*=\s*False|^\s*['"]WTF_CSRF_ENABLED['"]\s*:\s*False/.test(
          line,
        )
      ) {
        const browserMutations = routes.filter(
          (route) =>
            mutatingRoute(route.decorator) && !hasBearerAuthentication(route.text, project),
        ).length;
        const bearerApis = routes.filter(
          (route) => mutatingRoute(route.decorator) && hasBearerAuthentication(route.text, project),
        ).length;
        finding.title = 'Global CSRF protection disabled for the application';
        finding.severity = browserMutations > 0 ? 'high' : 'medium';
        finding.confidence = browserMutations > 0 ? 'medium' : 'low';
        finding.evidence += ` Routes inspected: ${browserMutations} mutating route(s) without visible bearer authentication; ${bearerApis} mutating bearer-authenticated API route(s).`;
        finding.facts = {
          ...finding.facts,
          csrfBrowserMutationRoutes: browserMutations,
          csrfBearerApiRoutes: bearerApis,
          csrfExemptBearerRoutes: routes.filter(
            (route) =>
              /csrf_exempt|csrf\.exempt/.test(route.decorator) &&
              hasBearerAuthentication(route.text, project),
          ).length,
        };
        finding.verification =
          'WTF_CSRF_ENABLED=False disables Flask-WTF protection globally. Bearer-authenticated API exemptions can be appropriate, but do not protect cookie-authenticated browser forms. Confirm the listed route counts and restore CSRF for browser form routes.';
      }
    }

    if (finding.rule === 'CODE-TAINT-006' && source && finding.line !== undefined) {
      if (redirectGuarded(lines, finding.line, source)) continue;
      finding.severity = 'medium';
      finding.confidence = 'low';
      finding.title =
        'Request-derived value reaches a redirect; external-target validation needs review';
      finding.verification =
        'Kinga did not find a clear same-value allowlist guard that rejects invalid targets before this redirect. Test https://attacker.example, //attacker.example, backslash variants and encoded separators; verify the redirect remains same-origin.';
    }

    if (finding.rule === 'CODE-AUT-001' && source && finding.line !== undefined) {
      const line = lines[finding.line - 1] ?? '';
      const key = line.match(
        /(SESSION_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY|CSRF_COOKIE_SECURE)/,
      )?.[1];
      if (
        key &&
        /(?:SESSION_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY|CSRF_COOKIE_SECURE)\s*=\s*False/.test(
          line,
        ) &&
        hasProductionCookieOverride(project, key)
      ) {
        finding.severity = 'info';
        finding.confidence = 'low';
        finding.title = 'Cookie security flag disabled in development configuration only';
        finding.evidence +=
          ' A ProductionConfig override enables this flag and the project contains a production config selection path.';
        finding.verification =
          'A ProductionConfig override enables this cookie flag and the project appears to select it for production. Confirm the deployed app actually loads that class and inspect the live Set-Cookie header.';
      }
    }

    if (finding.rule === 'CODE-DBG-001' && source && isDevelopmentOnlyDebug(source, project)) {
      finding.severity = 'info';
      finding.confidence = 'low';
      finding.title = 'Debug mode enabled in development configuration only';
      finding.evidence +=
        ' DevelopmentConfig.DEBUG=True; ProductionConfig.DEBUG=False; production selection reference found.';
      finding.verification =
        'A separate ProductionConfig sets DEBUG=False and the project appears to select it for production. Kinga cannot inspect deployed environment variables or Render settings; verify the production config is actually selected at runtime.';
      finding.facts = {
        ...finding.facts,
        environmentContext: 'development-only; production override found',
      };
    }

    if (finding.rule === 'CODE-NET-001' && render) {
      finding.severity = 'info';
      finding.confidence = 'high';
      finding.title = 'Service binds to all interfaces (expected for Render web services)';
      finding.evidence += ' Render deployment marker found in project configuration or source.';
      finding.verification =
        'Render deployment indicators were found. Binding to 0.0.0.0 is normally required for a Render web service; verify the service type, exposed ports and platform access controls rather than changing it to loopback.';
      finding.facts = { ...finding.facts, deploymentPlatform: 'Render' };
    }

    if (finding.rule === 'CODE-ERR-001' && source && finding.line !== undefined) {
      const window = lineWindow(lines, finding.line, 6).lines.join('\n');
      if (
        /FileNotFoundError|OSError|ENOENT/i.test(window) &&
        /cleanup|unlink|remove|close|temporary|tempfile|rmtree/i.test(window)
      ) {
        finding.severity = 'info';
        finding.confidence = 'low';
        finding.title = 'Exception intentionally ignored in a cleanup path (verify scope)';
        finding.verification =
          'The nearby code suggests best-effort cleanup of a missing or temporary resource. Confirm the handler cannot also swallow authentication, authorization or network-operation failures.';
      } else {
        finding.confidence = 'low';
        finding.verification =
          'An empty handler was detected. Determine whether it suppresses a cleanup-only error or hides an authentication, authorization, persistence or network failure; log unexpected exceptions and keep handlers narrowly scoped.';
      }
    }

    finding.analysisPath ??=
      'Contextual source review; static heuristics only, no runtime execution.';
    result.push(finding);
  }
  return result;
}
