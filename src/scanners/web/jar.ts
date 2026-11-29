/**
 * An origin-scoped session store for authenticated scans. It holds cookies and fixed request
 * headers (for example a bearer token) for exactly one origin; requests to any other origin, scheme
 * or port receive nothing. Cookie path and Secure attributes are honoured. Values live in memory
 * only and are never written to reports.
 */
export class SessionJar {
  readonly cookies = new Map<string, string>();
  readonly headers = new Map<string, string>();
  private readonly cookiePaths = new Map<string, string>();
  private readonly secureCookies = new Set<string>();

  constructor(readonly origin: string) {}

  /** Records cookies from a response; empty values and expired cookies delete. */
  ingest(setCookies: readonly string[], responseUrl?: URL): void {
    for (const raw of setCookies) {
      const parts = raw.split(';').map((p) => p.trim());
      const first = parts.shift() ?? '';
      const eq = first.indexOf('=');
      if (eq <= 0) continue;
      const name = first.slice(0, eq).trim();
      const value = first.slice(eq + 1).trim();
      const maxAge = parts.find((p) => /^max-age=/i.test(p));
      const expires = parts.find((p) => /^expires=/i.test(p));
      // RFC 6265 gives Max-Age precedence over Expires when both are present.
      const maxAgeSeconds = maxAge === undefined ? null : Number.parseInt(maxAge.slice(8), 10);
      const expired =
        maxAgeSeconds !== null && Number.isFinite(maxAgeSeconds)
          ? maxAgeSeconds <= 0
          : expires !== undefined && Date.parse(expires.slice(8)) < Date.now();
      if (value === '' || value === '""' || expired) {
        this.cookies.delete(name);
        this.cookiePaths.delete(name);
        this.secureCookies.delete(name);
        continue;
      }

      const pathAttribute = parts.find((p) => /^path=/i.test(p))?.slice(5);
      const requestPath = responseUrl?.pathname ?? '/';
      const lastSlash = requestPath.lastIndexOf('/');
      const defaultPath =
        requestPath === '/' || lastSlash <= 0 ? '/' : requestPath.slice(0, lastSlash);
      const cookiePath =
        pathAttribute && pathAttribute.startsWith('/') ? pathAttribute : defaultPath;
      this.cookies.set(name, value);
      this.cookiePaths.set(name, cookiePath);
      if (parts.some((p) => /^secure$/i.test(p))) this.secureCookies.add(name);
      else this.secureCookies.delete(name);
    }
  }

  cookieHeader(url?: URL): string | null {
    const target = url ?? new URL(this.origin);
    const requestPath = target.pathname || '/';
    const pairs: string[] = [];
    for (const [name, value] of this.cookies) {
      const cookiePath = this.cookiePaths.get(name) ?? '/';
      const pathMatches =
        cookiePath === '/' ||
        requestPath === cookiePath ||
        requestPath.startsWith(cookiePath.endsWith('/') ? cookiePath : `${cookiePath}/`);
      if (!pathMatches || (this.secureCookies.has(name) && target.protocol !== 'https:')) continue;
      pairs.push(`${name}=${value}`);
    }
    return pairs.length > 0 ? pairs.join('; ') : null;
  }

  appliesTo(url: URL): boolean {
    return url.origin === this.origin;
  }

  names(): string[] {
    return [...this.cookies.keys()];
  }
}
