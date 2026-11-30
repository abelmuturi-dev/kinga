import type {
  Advice,
  CodeExample,
  Confidence,
  Effort,
  Finding,
  RawFinding,
  Severity,
  StackKey,
} from '../core/types.js';
import { CODE_TOPICS } from './kb/code.js';
import { SESSION_TOPICS } from './kb/session.js';
import { TAINT_TOPICS } from './kb/taint.js';
import { INFRA_TOPICS } from './kb/infra.js';
import { OWASP_NAMES, type Topic, type TopicMap } from './kb/types.js';
import { WEB_TOPICS } from './kb/web.js';
import { compatibleKeys } from './stack.js';
import { createHash } from 'node:crypto';

export const TOPICS: TopicMap = {
  ...WEB_TOPICS,
  ...SESSION_TOPICS,
  ...CODE_TOPICS,
  ...TAINT_TOPICS,
  ...INFRA_TOPICS,
};

const FALLBACK: Topic = {
  cwe: [],
  owasp: [],
  effort: 'hours',
  summary:
    'Review this finding and apply the vendor or framework guidance for the affected component.',
  why: 'This pattern is commonly associated with security weaknesses.',
  steps: [
    'Confirm the issue applies to your deployment.',
    'Apply the fix recommended by your framework or vendor.',
    'Re-run Kinga to confirm it no longer appears.',
  ],
  examples: [],
  verify: 'Re-run Kinga and confirm the finding is gone.',
  references: ['https://owasp.org/Top10/'],
};

const SEVERITY_BASE: Record<Severity, number> = {
  critical: 92,
  high: 74,
  medium: 48,
  low: 22,
  info: 6,
};
const CONFIDENCE_FACTOR: Record<Confidence, number> = { high: 1, medium: 0.88, low: 0.68 };

/** 0-100: how soon this should be fixed. Mixes severity, certainty, whether it was observed, and context. */
export function riskScore(f: RawFinding): number {
  let score = SEVERITY_BASE[f.severity] * CONFIDENCE_FACTOR[f.confidence];
  if (f.verified) score += 4;
  if (f.domain === 'secrets') score += 4;
  if (f.domain === 'web' && f.facts?.['local'] !== true) score += 3;
  if (
    f.domain !== 'web' &&
    /(^|\/)(tests?|__tests__|spec|examples?|docs?|fixtures?)\//i.test(f.target)
  )
    score -= 15;
  return Math.max(0, Math.min(100, Math.round(score)));
}

export function fingerprint(f: RawFinding): string {
  const key = [
    f.rule,
    f.target,
    f.line ?? '',
    f.domain === 'web' ? '' : f.evidence.slice(0, 80),
  ].join('|');
  return createHash('sha256').update(key).digest('hex').slice(0, 16);
}

function topicFor(kb: string): Topic {
  return TOPICS[kb] ?? FALLBACK;
}

/** Examples for the detected stack first, then generic ones; unknown stack gets a short selection. */
const ECOSYSTEM_STACK: Record<string, StackKey> = { npm: 'node', pypi: 'python', maven: 'java' };

function chooseExamples(
  allExamples: readonly CodeExample[],
  stacks: readonly StackKey[],
  ecosystem?: string,
): CodeExample[] {
  // A dependency finding already knows its ecosystem; only show that package manager's commands.
  const forced = ecosystem ? ECOSYSTEM_STACK[ecosystem] : undefined;
  const examples = forced
    ? allExamples.filter((e) => e.stack === forced || e.stack === 'generic')
    : allExamples;
  if (forced) return [...examples];
  if (examples.length === 0) return [];
  const compatible = compatibleKeys(stacks);
  const matching = examples.filter((e) => compatible.has(e.stack));
  const generic = examples.filter((e) => e.stack === 'generic');
  const picked = [...matching, ...generic.filter((g) => !matching.includes(g))];
  if (matching.length > 0) return picked.slice(0, 4);
  return examples.slice(0, 3);
}

function fillPlaceholders(text: string, facts: RawFinding['facts']): string {
  if (!facts) return text;
  return text
    .replace(/<package>/g, String(facts['package'] ?? '<package>'))
    .replace(/<fixed-version>/g, String(facts['fixedIn'] ?? '<fixed-version>'));
}

export function buildAdvice(raw: RawFinding, stacks: readonly StackKey[]): Advice {
  const topic = topicFor(raw.kb);
  let summary = topic.summary;
  let steps = [...topic.steps];
  const facts = raw.facts;

  // Finding-specific tailoring: the engine rewrites generic advice using what the scanner observed.
  if (raw.kb === 'vulnerable-dependency' || raw.kb === 'vulnerable-js-library') {
    const pkg = String(facts?.['package'] ?? '');
    const fixed = String(facts?.['fixedIn'] ?? '');
    const advisory = String(facts?.['advisory'] ?? '');
    if (pkg && fixed) {
      summary = `Upgrade ${pkg} to ${fixed} or newer${advisory ? ` to fix ${advisory}` : ''}.`;
      steps = [`Upgrade ${pkg} to at least ${fixed}.`, ...steps.slice(1)];
    }
  }
  if (facts?.['cookie'] && raw.kb.startsWith('cookie-')) {
    const name = String(facts['cookie']);
    summary = `${summary.replace(/\.$/, '')} (cookie "${name}").`;
    if (facts['session'] === true)
      steps = [`"${name}" looks like a session cookie, so fix it first.`, ...steps];
  }

  return {
    summary: fillPlaceholders(summary, facts),
    why: topic.why,
    steps: steps.map((s) => fillPlaceholders(s, facts)),
    examples: chooseExamples(
      topic.examples,
      stacks,
      typeof facts?.['ecosystem'] === 'string' ? facts['ecosystem'] : undefined,
    ).map((e) => ({
      ...e,
      code: fillPlaceholders(e.code, facts),
    })),
    verify: topic.verify,
    references: topic.references,
    effort: topic.effort,
  };
}

export function standardsFor(
  raw: RawFinding,
  extraCwe: readonly string[] = [],
): { cwe: string[]; owasp: string[] } {
  const topic = topicFor(raw.kb);
  const cwe = [
    ...new Set([...topic.cwe, ...(raw.tags ?? []).filter((t) => /^CWE-\d+$/.test(t)), ...extraCwe]),
  ];
  const owasp = topic.owasp.map((id) => OWASP_NAMES[id] ?? id);
  return { cwe, owasp };
}

export function effortRank(e: Effort): number {
  return e === 'minutes' ? 0 : e === 'hours' ? 1 : 2;
}

function contextualAdvice(
  raw: RawFinding,
  advice: ReturnType<typeof buildAdvice>,
): ReturnType<typeof buildAdvice> {
  if (raw.facts?.['deploymentPlatform'] === 'Render') {
    return {
      ...advice,
      summary:
        'Keep the 0.0.0.0 bind required by a Render web service; control exposure through service networking and application access controls.',
      why: 'Render web services need to listen on the assigned interface and port. Loopback binding can prevent the platform proxy from reaching the app; the bind itself does not prove the service is private.',
      steps: [
        'Confirm this is a Render web service and the app listens on the platform-provided PORT.',
        'Use Render private services or private networking when the service should not be public.',
        'Keep authentication, authorization and rate limits on application routes; do not rely on the bind address as an access-control boundary.',
        'Review exposed ports and the deployed service configuration separately.',
      ],
      verify:
        'Check the deployed service health and Render service exposure settings. A source scan cannot confirm the live deployment or network reachability.',
    };
  }
  if (raw.rule === 'CODE-AUT-003' && Number(raw.facts?.['csrfBrowserMutationRoutes'] ?? 0) > 0) {
    return {
      ...advice,
      summary:
        'Re-enable Flask-WTF CSRF protection for browser forms and exempt only API routes that require a bearer token.',
      why: 'A bearer-token API exemption can be appropriate, but global CSRF disablement leaves cookie-authenticated browser state changes without CSRF validation.',
      steps: [
        'Set WTF_CSRF_ENABLED=True in the effective application configuration.',
        'Keep a CSRF exemption only on routes that reject requests without a non-cookie bearer credential.',
        'Ensure every browser form includes and validates a CSRF token.',
        'Do not count a route as bearer-protected unless the handler or its authentication decorator enforces the token.',
      ],
      verify:
        'A browser form submission without a CSRF token should be rejected; the exempt API should reject missing or invalid bearer tokens with 401/403.',
    };
  }
  if (raw.facts?.['environmentContext'] === 'development-only; production override found') {
    return {
      ...advice,
      summary:
        'Keep debug mode enabled only in development and verify production startup always selects the non-debug configuration.',
      why: 'A development default is not proof of production exposure, but selecting the wrong configuration at runtime can expose tracebacks and interactive debug features.',
      steps: [
        'Select ProductionConfig explicitly in the production entrypoint or environment.',
        'Keep DEBUG=False in the production class and fail startup if the production setting is missing.',
        'Avoid relying on a developer shell variable to select the production configuration.',
      ],
      verify:
        'Inspect the deployed environment and trigger a controlled error; the public response must not contain a traceback or interactive debugger.',
    };
  }
  if (raw.title.includes('Cookie security flag disabled in development configuration only')) {
    return {
      ...advice,
      summary:
        'Verify the production configuration enables Secure, HttpOnly and an appropriate SameSite policy.',
      why: 'The development setting may be intentional, but a missing production override can expose session cookies to insecure transport or script access.',
      steps: [
        'Confirm the deployed app loads ProductionConfig.',
        'Set SESSION_COOKIE_SECURE=True and SESSION_COOKIE_HTTPONLY=True for HTTPS deployments.',
        'Set SESSION_COOKIE_SAMESITE to Lax or Strict unless a documented cross-site flow requires another policy.',
      ],
      verify:
        'Inspect the deployed Set-Cookie headers over HTTPS; confirm Secure, HttpOnly and SameSite are present.',
    };
  }
  if (raw.title.includes('cleanup path')) {
    return {
      ...advice,
      summary: 'Catch only the expected cleanup exception and keep unexpected failures visible.',
      why: 'Ignoring FileNotFoundError during best-effort cleanup can be intentional; swallowing broader exceptions can hide failed security or network operations.',
      steps: [
        'Narrow the handler to the expected cleanup exception, such as FileNotFoundError.',
        'Add a short comment explaining why the missing resource is safe to ignore.',
        'Log or re-raise unexpected exceptions outside the cleanup-only operation.',
      ],
      verify:
        'Test both the missing-resource cleanup path and a simulated unexpected failure; only the expected cleanup case should be ignored.',
    };
  }
  return advice;
}

export function toFinding(raw: RawFinding, id: string, stacks: readonly StackKey[]): Finding {
  const advice = contextualAdvice(raw, buildAdvice(raw, stacks));
  return {
    ...raw,
    id,
    ...standardsFor(raw),
    risk: riskScore(raw),
    advice,
    fingerprint: fingerprint(raw),
  };
}
