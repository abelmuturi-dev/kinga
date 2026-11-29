/**
 * An origin-scoped session store for authenticated scans. It holds cookies and fixed request
 * headers (for example a bearer token) for exactly one origin; requests to any other origin, scheme
 * or port receive nothing. Values live in memory only and are never written to reports.
 */
export class SessionJar {
  readonly cookies = new Map<string, string>();
  readonly headers = new Map<string, string>();

  constructor(readonly origin: string) {}

  /** Records cookies from `Set-Cookie` header values; empty values and expired cookies delete. */
  ingest(setCookies: readonly string[]): void {
    for (const raw of setCookies) {
      const parts = raw.split(';').map((p) => p.trim());
      const first = parts.shift() ?? '';
      const eq = first.indexOf('=');
      if (eq <= 0) continue;
      const name = first.slice(0, eq).trim();
      const value = first.slice(eq + 1).trim();
      const maxAge = parts.find((p) => /^max-age=/i.test(p));
      const expires = parts.find((p) => /^expires=/i.test(p));
      const expired =
        (maxAge !== undefined && Number.parseInt(maxAge.slice(8), 10) <= 0) ||
        (expires !== undefined && Date.parse(expires.slice(8)) < Date.now());
      if (value === '' || value === '""' || expired) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }

  cookieHeader(): string | null {
    if (this.cookies.size === 0) return null;
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ');
  }

  appliesTo(url: URL): boolean {
    return url.origin === this.origin;
  }

  names(): string[] {
    return [...this.cookies.keys()];
  }
}
