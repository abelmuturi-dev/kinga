import { randomBytes } from 'node:crypto';
import type { RawFinding } from '../../../core/types.js';
import { webFinding, type WebCheck, type WebContext } from '../context.js';
import { BudgetExceeded, isFailure } from '../http.js';

const SKIP_PARAMETER = /(pass(word)?|token|secret|auth|session|csrf|key|signature|email)/i;
const SQL_ERRORS = [
  /SQLSTATE\[[0-9A-Z]+\]/i,
  /You have an error in your SQL syntax/i,
  /Unclosed quotation mark after the character string/i,
  /Microsoft OLE DB Provider for SQL Server/i,
  /ORA-\d{5}/i,
  /PostgreSQL.*ERROR:/i,
  /pg_query\(\)|mysqli?_[a-z_]+\(\)/i,
  /SQLiteException|SQLITE_ERROR/i,
];

function sameOriginUrl(base: URL, name: string, value: string): string {
  const candidate = new URL(base);
  candidate.searchParams.set(name, value);
  return candidate.toString();
}

/**
 * Two bounded, non-destructive GET probes against existing query parameters.
 * No authentication guessing, data extraction, stacked queries or time-delay payloads.
 */
export const injectionProbeCheck: WebCheck = {
  id: 'injection-probes',
  title: 'Non-destructive reflected XSS and SQL error probes',
  level: 'active',
  async run(ctx: WebContext): Promise<RawFinding[]> {
    const page = ctx.primary;
    if (!page) return [];
    const base = new URL(page.finalUrl);
    const params = [...base.searchParams.entries()].filter(
      ([name]) => !SKIP_PARAMETER.test(name),
    );
    if (params.length === 0) {
      ctx.notes.push(
        'Injection probes skipped: no non-sensitive query parameters were present on the landing URL.',
      );
      return [];
    }
    const [name, value] = params[0]!;
    const out: RawFinding[] = [];
    const marker = `kinga-xss-${randomBytes(6).toString('hex')}`;
    const xssPayload = `"><svg/onload=alert(1)>${marker}`;
    try {
      const xss = await ctx.client.request(sameOriginUrl(base, name, xssPayload), {
        follow: false,
        peekBytes: 262_144,
      });
      if (!isFailure(xss) && xss.status < 500 && xss.body.includes(xssPayload)) {
        out.push(
          webFinding({
            rule: 'WEB-XSS-001',
            kb: 'reflected-xss',
            title: 'Potential reflected cross-site scripting',
            severity: 'high',
            confidence: 'medium',
            category: 'injection',
            target: xss.finalUrl,
            evidence: `The parameter "${name}" was returned with an unencoded HTML/SVG event-handler payload. The scanner did not execute JavaScript.`,
            verified: false,
            verification:
              'Reflection was observed in the response; browser execution and the exact HTML context require manual confirmation.',
          }),
        );
      }
    } catch (error) {
      if (!(error instanceof BudgetExceeded)) throw error;
      ctx.notes.push('Request budget reached; SQL error probe was skipped.');
      return out;
    }

    try {
      const sqlValue = `${value}'`;
      const sql = await ctx.client.request(sameOriginUrl(base, name, sqlValue), {
        follow: false,
        peekBytes: 262_144,
      });
      if (!isFailure(sql) && sql.status < 500) {
        const signature = SQL_ERRORS.find((pattern) => pattern.test(sql.body));
        if (signature) {
          out.push(
            webFinding({
              rule: 'WEB-SQL-001',
              kb: 'sql-error-disclosure',
              title: 'Database error exposed after a quote probe',
              severity: 'medium',
              confidence: 'medium',
              category: 'injection',
              target: sql.finalUrl,
              evidence: `A single quote appended to query parameter "${name}" caused a response containing a database error signature. No data was extracted.`,
              verified: false,
              verification:
                'Error-based signal only; the parameter may be reflected or the error may be unrelated. Confirm manually before treating it as SQL injection.',
            }),
          );
        }
      }
    } catch (error) {
      if (!(error instanceof BudgetExceeded)) throw error;
      ctx.notes.push('Request budget reached during SQL error probe.');
    }
    return out;
  },
};
