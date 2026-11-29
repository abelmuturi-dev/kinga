import type { RawFinding } from '../../../core/types.js';
import { webFinding, isHtml, type WebCheck, type WebContext } from '../context.js';
import { header } from '../http.js';

/** Checks that only make sense once the scan has signed in. */
export const sessionChecks: WebCheck = {
  id: 'session',
  title: 'Authenticated session',
  level: 'passive',
  run(ctx: WebContext): RawFinding[] {
    const session = ctx.session;
    if (!session) return [];
    const out: RawFinding[] = [];

    if (session.unrotatedCookies.length > 0) {
      out.push(
        webFinding({
          rule: 'WEB-SES-001',
          kb: 'session-fixation',
          title: 'Session identifier is not replaced when a user signs in',
          severity: 'high',
          confidence: 'high',
          category: 'session-management',
          target: `${session.origin}`,
          evidence: `The cookie${session.unrotatedCookies.length > 1 ? 's' : ''} ${session.unrotatedCookies.map((n) => `"${n}"`).join(', ')} had the same value before and after sign-in, so an attacker who plants a known session ID can take over the account once the victim logs in.`,
          facts: { cookies: session.unrotatedCookies.join(',') },
        }),
      );
    }

    const cacheable = ctx.pages.filter((page) => {
      if (page.status !== 200 || !isHtml(page)) return false;
      const control = (header(page, 'cache-control') ?? '').toLowerCase();
      return !/\bno-store\b/.test(control);
    });
    if (cacheable.length > 0) {
      out.push(
        webFinding({
          rule: 'WEB-SES-002',
          kb: 'cache-sensitive',
          title: 'Pages shown to a signed-in user can be stored by browsers and proxies',
          severity: 'low',
          confidence: 'medium',
          category: 'session-management',
          target: cacheable[0]?.finalUrl ?? session.origin,
          evidence: `${cacheable.length} page(s) fetched while signed in were sent without "Cache-Control: no-store" (for example ${cacheable
            .slice(0, 3)
            .map((p) => new URL(p.finalUrl).pathname)
            .join(', ')}). Account pages may stay readable after logout on a shared computer.`,
          verified: true,
        }),
      );
    }
    return out;
  },
};
