# PortSwigger-informed security knowledge map

Kinga's detection and remediation guidance is informed by the public PortSwigger Web Security Academy. This file is a topic map and engineering checklist, not a reproduction of Academy content. PortSwigger's explanations and labs remain the authoritative learning material linked below.

## Detection principles

1. **Map the attack surface before probing.** Identify routes, parameters, headers, cookies, request bodies, upload handlers, APIs, GraphQL operations and WebSocket messages. Authenticated and unauthenticated surfaces can differ.
2. **Reason about source, transformation and sink.** A request value is not automatically a vulnerability. Record the origin, assignments/calls, relevant validation or encoding, and the security-sensitive operation.
3. **Make sanitisation context-specific.** HTML text encoding does not make a value safe for JavaScript, CSS, URL, SQL or shell contexts. A sanitizer only suppresses a finding when its guarantees match the exact sink context.
4. **Distinguish data from syntax.** Prefer parameterized SQL and structured process arguments. Allow-list identifiers and options that cannot be bound. Do not treat quoting as a substitute for avoiding a shell.
5. **Follow redirects and second-order use.** A value can be stored safely and become dangerous when used later. SSRF defenses must validate redirect targets and the address actually reached.
6. **Treat access control as a relationship.** Check horizontal and vertical authorization, object ownership, multi-step workflows and server-side enforcement. Static source-to-sink analysis alone cannot prove IDOR or business-logic flaws.
7. **Keep confidence honest.** Pattern matches and line-oriented flows are review candidates. Promote confidence only when evidence establishes the actual source, sink, context and missing control.

## Vulnerability families mapped to scanner work

| Family                         | Detection evidence Kinga should seek                                                                                    | Defensive guidance                                                                                                                                                                             |
| ------------------------------ | ----------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| SQL / NoSQL injection          | Request-controlled values incorporated into query syntax; raw query APIs; unsafe filter objects; second-order use       | Bound values, allow-list identifiers, use safe query builders and validate object shapes                                                                                                       |
| XSS / DOM XSS                  | Untrusted values reaching HTML, attribute, script, CSS, URL or DOM HTML sinks                                           | Prefer text APIs and framework escaping; encode for the exact context; sanitise intentionally supported HTML                                                                                   |
| OS command / code injection    | Untrusted values reaching shell interpreters, dynamic evaluation or template engines                                    | Avoid shells/eval; use fixed executables and structured arguments; constrain options and inputs                                                                                                |
| Path traversal / file upload   | Request-controlled paths, archive extraction, upload names, MIME/content handling and file writes                       | Canonicalise and enforce root containment; generate server-side names; store uploads outside executable web roots                                                                              |
| SSRF                           | User-controlled URL/host/partial URL flowing into HTTP clients, redirects, DNS or other protocol clients                | Allow-list destinations; validate resolved IPs and every redirect; block private, loopback, link-local and metadata ranges                                                                     |
| Authentication / session       | Weak password flows, MFA bypasses, session fixation, token/cookie scope and logout invalidation                         | Strong session lifecycle, secure cookie flags, rate limits, MFA and robust recovery flows                                                                                                      |
| Access control / IDOR          | Object identifiers and role checks at server-side read/write boundaries; multi-step and alternate-route behavior        | Enforce authorization on every object and operation, independent of UI visibility                                                                                                              |
| CSRF / CORS / clickjacking     | State-changing requests, credentialed cross-origin behavior, weak origin checks and framing policy                      | Anti-CSRF tokens or equivalent robust design, exact origin allow-lists, frame-ancestors                                                                                                        |
| Deserialization / file parsing | Untrusted serialized object formats, XML entity expansion, parser options and unsafe archive handling                   | Avoid unsafe object deserialization; disable external entities; constrain parser and archive paths                                                                                             |
| HTTP/API edge cases            | Request parsing inconsistencies, cache keys, host headers, WebSocket authorization, GraphQL depth/cost and race windows | Normalize consistently, authorize each operation, isolate cache variation and bound resource use                                                                                               |
| Web LLM attacks                | Direct/indirect prompt injection, excessive agency, unsafe tool/API calls and insecure model output handling            | Treat model-accessible APIs as public, enforce server-side authorization and least privilege, require confirmation for sensitive actions, and validate outputs before they reach other systems |

## PortSwigger learning and validation references

- [Web Security Academy: all topics](https://portswigger.net/web-security/all-topics)
- [Learning paths](https://portswigger.net/web-security/learning-paths/)
- [Penetration testing workflow](https://portswigger.net/burp/documentation/desktop/testing-workflow)
- [Testing for vulnerabilities](https://portswigger.net/burp/documentation/desktop/testing-workflow/vulnerabilities)
- [SQL injection](https://portswigger.net/web-security/sql-injection)
- [Cross-site scripting and contexts](https://portswigger.net/web-security/cross-site-scripting)
- [OS command injection](https://portswigger.net/web-security/os-command-injection)
- [Path traversal](https://portswigger.net/web-security/file-path-traversal)
- [SSRF](https://portswigger.net/web-security/ssrf)
- [Access control](https://portswigger.net/web-security/access-control)
- [Authentication](https://portswigger.net/web-security/authentication)
- [Business logic vulnerabilities](https://portswigger.net/web-security/logic-flaws)
- [Race conditions](https://portswigger.net/web-security/race-conditions)
- [API testing](https://portswigger.net/web-security/api-testing)
- [WebSockets](https://portswigger.net/web-security/websockets)
- [Web LLM attacks and prompt injection](https://portswigger.net/web-security/llm-attacks)
- [Insecure deserialization](https://portswigger.net/web-security/deserialization)

## Scope and attribution

This knowledge map is original summary and engineering guidance. It links to PortSwigger's public resources rather than copying lesson text, lab solutions or payload collections. PortSwigger Academy is a learning source, not a license to claim that Kinga implements every topic. Each detection capability must be separately implemented, regression-tested and benchmarked. Dynamic, authorization, race-condition, cache and protocol-desynchronization issues often require runtime testing and manual review. Web LLM attacks are documented for future coverage but are not currently detected by Kinga's conventional code taint engine.
