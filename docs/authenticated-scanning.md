# Authenticated web scanning

Kinga supports an opt-in, single-origin authentication header for authorized web scans. It does not
store credentials in configuration files, reports or scan history.

Set these environment variables in the shell that runs Kinga:

```bash
export KINGA_AUTH_ORIGIN="https://staging.example.com"
export KINGA_AUTH_HEADER="Authorization"
export KINGA_AUTH_VALUE="Bearer $STAGING_TOKEN"
kinga web https://staging.example.com --authorized
```

For a session cookie, use `KINGA_AUTH_HEADER=Cookie` and supply the cookie value through
`KINGA_AUTH_VALUE`. Do not paste credentials into shell history; use your operating system's
secret manager or a protected environment injection mechanism.

Safety boundaries:

- `KINGA_AUTH_ORIGIN` must be an absolute HTTP(S) origin without a path, query or fragment.
- Only Authorization and Cookie headers are accepted.
- Credentials are attached only when the request origin exactly matches the configured origin.
- Credentials are not sent to a different scheme, port, hostname or redirect destination.
- Authenticated scans always require `--authorized`.
- Credentials are never sent to non-loopback HTTP targets; HTTPS is mandatory.
- Authenticated web scans refuse `--insecure` and stop if certificate validation fails.
- The header value is never included in Kinga findings or reports.
- Header authentication does not log in for you. For login forms, JSON login APIs and one-time
  codes, use the login runner below.

Use a dedicated low-privilege test account and revoke its session when finished.

## Signing in with a user account (login runner)

Use `--auth-config` to let Kinga sign in once and scan as that user. The file only _names_
environment variables; it never contains the password, TOTP secret or code.

```json
{
  "origin": "https://staging.example.com",
  "accountLabel": "qa-user",
  "login": {
    "url": "/login",
    "format": "form",
    "usernameField": "email",
    "passwordField": "password",
    "usernameEnv": "KINGA_LOGIN_USER",
    "passwordEnv": "KINGA_LOGIN_PASSWORD",
    "csrf": "auto",
    "mfa": {
      "url": "/login/verify",
      "field": "code",
      "source": "totp",
      "totpSecretEnv": "KINGA_TOTP_SECRET"
    }
  },
  "success": { "finalUrlNotContains": "/login" },
  "avoidPaths": ["/logout", "/account/delete"]
}
```

```bash
export KINGA_LOGIN_USER=qa@example.com KINGA_LOGIN_PASSWORD='...'
kinga web https://staging.example.com --level active --authorized --auth-config auth.json
```

Verification codes (`mfa.source`):

- `totp`: Kinga computes the RFC 6238 code from the secret in the named environment variable.
- `env`: the code is read from the named environment variable (a code you generated just now).
- `prompt`: pass `--auth-code 123456`, or Kinga asks in an interactive terminal.

Safety rules: one login attempt per scan (a wrong password or code is never retried, so the account
is not locked); credentials go only to the configured origin and never to a redirect target on
another origin; HTTPS is required for non-loopback hosts; `--authorized` is required; `--insecure`
is refused; paths in `avoidPaths` are never requested; secrets and session values never appear in
output. Session cookies are restricted to the configured origin and honour their Path and Secure attributes. Hidden CSRF fields on the login page are copied automatically. Kinga also reports a session
cookie that is not renewed at login (session fixation).

Not supported: SSO or identity-provider redirects, CAPTCHAs, push-approval MFA and refresh-token
flows. Use the header method with a token you obtained yourself for those.
Crawling pages behind login needs `--level active`.
