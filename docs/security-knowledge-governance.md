# Kinga security knowledge governance and 2027 coverage plan

**Status:** engineering policy and roadmap  
**Review date:** 2026-11-29  
**Purpose:** make scanner knowledge traceable, legally reusable, testable and honest about implemented coverage.

## 1. Source and licensing policy

Kinga must not scrape, copy, mirror, summarize proprietary lesson text, ingest lab solutions, collect flags or hints, or derive synthetic benchmarks from restricted training platforms.

In particular, the published TryHackMe Terms of Service restrict automated extraction and use of its content to build or improve AI systems and knowledge bases. Hack The Box's published platform rules prohibit using its content to train, evaluate, test or develop AI systems and prohibit enriching a knowledge base with that content. Unless Kinga receives explicit written permission covering the intended use, these platforms are learning destinations for human researchers, not ingestion sources for the product.

This policy applies to course pages, room/module text, lab instructions, walkthroughs, hints, flags, challenge write-ups, screenshots, platform datasets and derived payload collections. Do not use a user's platform credentials or automate access to either service.

Relevant terms:

- TryHackMe Terms of Service: https://tryhackme.com/legal/terms-of-use
- TryHackMe Acceptable Use Policy: https://tryhackme.com/legal/acceptable-use-policy
- Hack The Box Platform Rules: https://help.hackthebox.com/en/articles/12325897-hack-the-box-platform-rules

Use independently licensed or public primary sources instead. Before importing any structured content, record its license, version, retrieval date, attribution requirements and whether redistribution is allowed. Keep source text separate from Kinga's original summaries, detection logic and test fixtures. Never assume that publicly viewable means reusable.

## 2. Preferred independent knowledge sources

| Source                                                            | Appropriate use in Kinga                                                         | Important limitation                                                                |
| ----------------------------------------------------------------- | -------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| OWASP Web Security Testing Guide (WSTG)                           | Testing methodology, evidence requirements and web/API test coverage             | A test guide is not proof that a static scanner can detect a vulnerability          |
| OWASP Application Security Verification Standard (ASVS) 5.0       | Versioned security-control requirements and coverage mapping                     | Verification requirements need an appropriate runtime, design or code-review method |
| OWASP Cheat Sheet Series                                          | Actionable defensive remediation and implementation guidance                     | A cheat sheet does not replace framework-specific validation                        |
| MITRE CWE                                                         | Weakness taxonomy, root-cause mapping and benchmark labels                       | Map to the narrowest supported weakness; do not infer CWE solely from a rule name   |
| MITRE ATT&CK                                                      | Enterprise adversary behaviours, technique context and defensive detection ideas | ATT&CK is not a software weakness taxonomy or a scanner coverage score              |
| NIST SSDF and related publications                                | Secure development lifecycle, supply-chain and verification controls             | Process controls do not directly establish application exploitability               |
| Official framework and platform documentation                     | Exact source/sink semantics, safe APIs, version-specific behaviour               | Pin versions and add regression tests for every supported framework assumption      |
| Maintained vulnerability advisories and vendor security bulletins | Affected versions, exploit prerequisites, mitigations and upgrade guidance       | Verify package coordinates, version ranges and advisory provenance                  |

Core starting points:

- OWASP WSTG: https://owasp.org/www-project-web-security-testing-guide/
- OWASP ASVS 5.0: https://asvs.owasp.org/
- OWASP Cheat Sheet Series: https://cheatsheetseries.owasp.org/
- MITRE CWE: https://cwe.mitre.org/
- MITRE ATT&CK Enterprise: https://attack.mitre.org/
- NIST SSDF: https://csrc.nist.gov/Projects/ssdf
- CISA Known Exploited Vulnerabilities: https://www.cisa.gov/known-exploited-vulnerabilities-catalog

## 3. Knowledge model required for every detection

A knowledge entry is not complete merely because it names an attack. Each rule or analysis capability must record:

1. **Weakness:** root cause and the narrowest defensible CWE mapping.
2. **Attack preconditions:** attacker position, required privileges, reachable interface, configuration and environmental assumptions.
3. **Sources:** where untrusted or security-sensitive data originates, including framework-specific request, file, database, environment and message sources.
4. **Transformations:** assignments, aliases, sanitizers, encoders, validators, deserializers, URL parsing, canonicalisation and trust-boundary changes.
5. **Sinks:** the exact security-sensitive operation and the argument or context that matters.
6. **Control semantics:** whether a validation check dominates the sink, validates the same value, rejects invalid input, and is appropriate for that sink.
7. **Evidence:** source location, sink location, trace, relevant code excerpt and any assumptions.
8. **Confidence:** distinguish lexical match, intra-procedural flow, interprocedural flow, cross-file flow, configuration proof and runtime verification.
9. **Impact and exploitability:** describe plausible impact only when prerequisites support it.
10. **Remediation:** framework-idiomatic safe API and a regression test.
11. **References:** versioned primary sources and retrieval/review date.
12. **Limitations:** known blind spots, unsupported framework versions and cases requiring runtime/manual validation.

A sanitizer is never universal. HTML encoding does not secure JavaScript, CSS, URL, SQL or shell contexts. Shell escaping does not make a value safe as a command option. URL encoding does not establish an allowed origin. A scalar type check does not establish authorization. A finding must not be suppressed unless the analysis can show that the relevant control applies to the same value on every path to the sink.

## 4. 2027 coverage programme

### A. Web applications and APIs

Build source-to-sink and dynamic checks for:

- SQL, NoSQL, LDAP, XPath and ORM/query-language injection.
- Reflected, stored, DOM and context-specific XSS.
- SSRF, redirect validation, DNS rebinding and redirect-chain validation.
- Path traversal, archive extraction, upload validation and unsafe file handling.
- Authentication, MFA, recovery, session fixation, token validation and logout.
- Object-level and function-level authorization, IDOR and multi-step business logic.
- CSRF, CORS, clickjacking, cache poisoning and cache-key confusion.
- HTTP request smuggling/desynchronisation, WebSocket authorization and GraphQL depth/cost controls.
- Race conditions, TOCTOU and second-order flows.
- Unsafe deserialization, XML external entities, template injection and prototype pollution.

Static analysis should report only what it can establish. Authorization, race, cache, request-smuggling and protocol edge cases generally need authenticated runtime tests and careful request/response evidence.

### B. Language and framework data flow

Do not describe regex propagation as full data-flow analysis. Keep the current line-based PHP/Python/Java/Go/C#/Ruby pass explicitly labelled heuristic until a parser-backed engine exists.

Target parser-backed, scope-aware analysis in this order:

1. JavaScript/TypeScript: preserve and improve the existing TypeScript AST engine.
2. Python: Django, Flask, FastAPI, Starlette, Tornado, SQLAlchemy and common DB-API sinks.
3. PHP: native superglobals, Laravel, Symfony, Slim, Yii, PDO, mysqli and common templating sinks.
4. Java: Spring MVC/WebFlux, Servlets, JDBC, JPA/Hibernate, JNDI, process APIs and template engines.
5. Go: net/http, Gin, Echo, Fiber, database/sql, template/html and os/exec.
6. C#: ASP.NET Core/MVC, Minimal APIs, Entity Framework, ADO.NET, Razor and process APIs.
7. Ruby: Rails, Sinatra, Rack, ActiveRecord, ERB and process APIs.

For each language, implement symbol/scope-aware assignment, parameter/return summaries, call graph edges, field/collection propagation, framework models and context-specific sanitizers. Add inter-file tests, aliasing tests, branch-sensitive validation tests, negative tests and multi-version framework fixtures. Do not mark a language as fully supported until its acceptance suite passes.

### C. Enterprise networks and identity

Add an opt-in, permission-scoped assessment mode for configuration and exposure review of:

- DNS, HTTP(S), SSH, SMB, LDAP, Kerberos, RDP, database services and network-management protocols.
- TLS versions, certificate validity, weak cipher configuration and trust-chain errors.
- SMB signing and guest access, exposed shares and unsafe permissions.
- LDAP signing/channel binding, anonymous binds and insecure directory settings.
- Kerberos encryption policy, service-account exposure, delegation and ticket lifetime configuration.
- Active Directory object ACLs, privileged group membership, stale identities, trust boundaries and dangerous delegation.
- AD Certificate Services templates, enrollment permissions and certificate mapping risks.
- NTLM relay prerequisites, signing/channel-binding protections and legacy authentication.
- Network segmentation, reachable management interfaces and excessive service exposure.

Prefer read-only enumeration and configuration evidence. Never attempt credential theft, ticket abuse, relay, persistence, lateral movement or exploitation as part of a default scan. These require a separate, explicitly authorised engagement workflow and must not be silently enabled by a repository scan.

### D. Linux, Windows, containers and cloud

Add configuration checks for:

- Linux sudoers, SUID/SGID, file capabilities, writable service units, cron/systemd jobs, PATH precedence, exposed secrets and unsafe mounts.
- Windows service permissions, unquoted service paths, scheduled tasks, weak ACLs, dangerous privileges, credential storage and insecure registry/service configuration.
- Containers: privileged mode, host mounts, capabilities, root users, exposed sockets, secrets, image provenance and runtime configuration.
- Kubernetes: RBAC, service accounts, admission policies, network policies, secret handling, host namespaces and workload security context.
- Cloud IAM: public storage, wildcard permissions, key exposure, metadata access paths, trust policies and logging gaps.

A configuration finding should include the exact resource, effective permission, reachable trust boundary and remediation. Avoid declaring privilege escalation from a single suspicious string without evaluating effective permissions and execution context.

### E. Vulnerability intelligence and prioritisation

Combine CVE/advisory data, CWE root cause, CISA KEV status, affected version ranges, reachable code paths, asset exposure and evidence quality. Keep exploit maturity and likelihood separate from impact. Never claim that a CVE is exploitable merely because a dependency name or version string resembles an affected package.

## 5. Analysis architecture and evidence levels

Use explicit analysis levels in findings:

| Level | Evidence                                                    | Permitted wording                                  |
| ----- | ----------------------------------------------------------- | -------------------------------------------------- |
| L0    | Token or pattern match                                      | Possible unsafe construct; manual review required  |
| L1    | Intra-file variable propagation                             | Heuristic data-flow candidate                      |
| L2    | Parser-backed, scope-aware flow                             | Static data-flow trace                             |
| L3    | Interprocedural/cross-file flow with control-flow reasoning | Traced source-to-sink path with stated assumptions |
| L4    | Runtime validation in an isolated, authorised target        | Dynamically reproduced in the tested environment   |

Never label L0-L3 as exploited or verified. Runtime verification applies only to the exact tested target and request; it must not be generalized to other versions or deployments.

Use language-specific frontends with a shared intermediate representation for sources, sinks, sanitizers, call edges, control-flow facts and evidence. Keep framework models versioned and independently testable. A parser failure must be visible in scan coverage, not silently treated as a clean result.

## 6. Benchmark and release gates

- Keep deterministic synthetic fixtures for precise regression tests.
- Maintain pinned vulnerable applications for repeatability, but disclose that tuning against them creates benchmark leakage.
- Add held-out applications and framework versions selected independently of rule authors.
- Include vulnerable and safe variants, including correctly parameterized queries and validated inputs.
- Have reviewers adjudicate false positives and false negatives without seeing the expected label where practical.
- Record all excluded and unresolved units; never convert missing labels into true negatives.
- Test source-to-sink traces, sanitizer correctness, branch dominance, aliasing, interprocedural calls and framework version drift.
- Publish precision, recall, F1, coverage, excluded-unit counts, per-language results and benchmark commit hashes.
- Run adversarial tests against automatic fixes: symlink swaps, path traversal, concurrent writers, crash/interruption, partial writes, disk-full, permission failures, rollback failures and backup integrity.
- Require clean formatting, lint, type-check, tests, build, dependency audit, self-scan and pinned corpus before release.
- Require an independent security review before claiming production readiness.

## 7. Safety and scope controls

Default scans must be passive or read-only. Active probes must require explicit target scope, rate limits, safe request budgets and clear user confirmation. Never scan third-party systems merely because they are reachable. Never brute-force credentials, exploit a service, persist, exfiltrate data or execute destructive payloads by default. Keep lab-only and production-safe modes visibly distinct.

## 8. Current implementation truth

As of this review:

- JavaScript/TypeScript have the AST-assisted taint engine.
- PHP, Python, Java, Go, C# and Ruby are currently handled by a line-oriented heuristic pass, not full parser-backed data-flow analysis.
- The web scanner has HTTP, headers, cookies, session and authenticated scan capabilities, but static code analysis cannot prove all runtime authorization, business-logic, race or protocol flaws.
- Juice Shop and DVWA are pinned development corpora. Results from tuning against those corpora are not independent validation.
- The self-scan and dependency audit are useful gates, not an independent security audit.

These limitations must be reflected in CLI output, reports and release notes. A feature is supported only when implementation, tests, documentation and benchmark evidence agree.
