import type { RawFinding } from '../../../core/types.js';
import { webFinding, type WebCheck, type WebContext } from '../context.js';
import { header } from '../http.js';

const TECHNOLOGY_HEADERS: Array<{ name: string; pattern: RegExp; label: string }> = [
  { name: 'server', pattern: /nginx/i, label: 'nginx' },
  { name: 'server', pattern: /apache/i, label: 'Apache HTTP Server' },
  { name: 'server', pattern: /caddy/i, label: 'Caddy' },
  { name: 'server', pattern: /microsoft-iis/i, label: 'Microsoft IIS' },
  { name: 'x-powered-by', pattern: /express/i, label: 'Express' },
  { name: 'x-powered-by', pattern: /php/i, label: 'PHP' },
  { name: 'x-powered-by', pattern: /asp\.net/i, label: 'ASP.NET' },
  { name: 'x-generator', pattern: /wordpress/i, label: 'WordPress' },
  { name: 'x-generator', pattern: /drupal/i, label: 'Drupal' },
  { name: 'x-powered-by', pattern: /next\.js/i, label: 'Next.js' },
];

const WAF_SIGNATURES: Array<{ name: string; label: string }> = [
  { name: 'cf-ray', label: 'Cloudflare' },
  { name: 'x-sucuri-id', label: 'Sucuri' },
  { name: 'x-akamai-transformed', label: 'Akamai' },
  { name: 'x-iinfo', label: 'Imperva/Incapsula' },
  { name: 'x-cdn', label: 'CDN/WAF (vendor not certain)' },
  { name: 'x-amz-cf-id', label: 'Amazon CloudFront' },
  { name: 'x-fastly-request-id', label: 'Fastly' },
];

export const fingerprintCheck: WebCheck = {
  id: 'fingerprint',
  title: 'Technology and edge protection fingerprinting',
  level: 'passive',
  run(ctx: WebContext): RawFinding[] {
    const page = ctx.primary;
    if (!page) return [];
    const technologies = new Set<string>();
    for (const item of TECHNOLOGY_HEADERS) {
      const value = header(page, item.name);
      if (value && item.pattern.test(value)) technologies.add(item.label);
    }
    const body = page.body;
    if (/__NEXT_DATA__|\/_next\/static\//i.test(body)) technologies.add('Next.js');
    if (/wp-content\/|wp-includes\//i.test(body)) technologies.add('WordPress');
    if (/data-drupal-selector|drupalSettings/i.test(body)) technologies.add('Drupal');
    if (/ng-version=["']\d/i.test(body)) technologies.add('Angular');
    if (/data-reactroot|react\.production\.min\.js/i.test(body)) technologies.add('React');
    if (/data-v-[a-f0-9]{6,}/i.test(body)) technologies.add('Vue.js');

    const wafs = WAF_SIGNATURES.filter((item) => page.headers.has(item.name)).map(
      (item) => item.label,
    );
    const out: RawFinding[] = [];
    if (technologies.size > 0) {
      out.push(
        webFinding({
          rule: 'WEB-TEC-001',
          kb: 'technology-fingerprint',
          title: 'Web technology fingerprint identified',
          severity: 'info',
          confidence: 'medium',
          category: 'technology',
          target: page.finalUrl,
          evidence: `Passive response fingerprints suggest: ${[...technologies].join(', ')}. Version accuracy is not guaranteed.`,
          verified: false,
          verification:
            'Inferred from public response headers and page markers; spoofed or stale markers are possible.',
          facts: { technologies: [...technologies].join(', ') },
        }),
      );
    }
    if (wafs.length > 0) {
      out.push(
        webFinding({
          rule: 'WEB-WAF-001',
          kb: 'waf-detection',
          title: 'Web application firewall or CDN fingerprint identified',
          severity: 'info',
          confidence: 'medium',
          category: 'technology',
          target: page.finalUrl,
          evidence: `Response headers suggest ${wafs.join(', ')}. This is a fingerprint, not proof that every route is protected.`,
          verified: false,
          verification:
            'Inferred from vendor-associated response headers; headers can be proxied or spoofed.',
          facts: { providers: wafs.join(', ') },
        }),
      );
    }
    return out;
  },
};
