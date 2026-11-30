# Changelog

## 0.2.0

- Taint engine: interprocedural and cross-file data flow for JavaScript/TypeScript with traces;
  Python standard-library AST data flow for selected sources and sinks; line-based taint for PHP,
  Java, Go, C# and Ruby; new rules CODE-TAINT-001 to 009 and advisor topics.
- `kinga fix`: safe automatic fixes for TLS verification, `yaml.safe_load`, cookie flags,
  `rel=noopener` and vulnerable dependency bumps, as a diff; `--apply` with git-dirty refusal,
  backups and re-scan verification.
- `kinga assurance corpus`: evaluation against pinned OWASP Juice Shop and DVWA snapshots.
- Authenticated scanning: `--auth-config` login (form/JSON, CSRF, TOTP, `--auth-code`), one attempt,
  avoid paths, session fixation check (WEB-SES-001/002).
- Post-merge hardening: sink-specific taint sanitizers retained through JavaScript aliases, complete inferred benchmark scoring, symlink-safe
  staged fixes with backup protection, and origin/path/Secure-scoped session cookies.

## 0.1.0

First release. Kinga is a security framework derived from the Mia Code code base.

- Web scanner (passive and active): headers, CSP, HSTS, cookies, TLS, redirects, forms, mixed
  content, SRI, vulnerable front-end libraries, error leakage, CORS, HTTP methods, exposed files.
- Code scanner: 45+ pattern rules (injection, XSS, crypto, auth, deserialization, SSRF, path
  traversal, secrets, CI), Docker/Compose/Kubernetes/Terraform checks, dependency advisories for
  npm, PyPI and Maven (bundled snapshot, extensible).
- Kinga Advisor: built-in offline knowledge base with stack-tailored fixes, cross-finding insights,
  a prioritised fix plan and paste-ready fix bundles.
- Reports: text, Markdown, HTML, JSON, SARIF. Baselines, config file, custom rules, `--fail-on`.
- Removed: external AI-provider integration, API-key storage, chat and coding-agent features.
