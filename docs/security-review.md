# Kinga security review

**Review date:** 2026-11-29  
**Scope:** source-level review of the CLI, web scanner and HTTP client, authenticated-session handling, configuration/custom rules, process execution, file remediation, dependency audit and self-scan.  
**Review type:** maintainer security review; not an independent penetration test or formal audit.

## Executive assessment

Kinga has several useful security controls: subprocesses are spawned without a shell, web redirects are restricted to the same hostname and do not downgrade HTTPS, authentication is origin-scoped and requires explicit authorization, login attempts are limited to one, HTTP request/body budgets are enforced, and file-fix staging uses exclusive temporary files. The remediation path now preserves a recovery copy if rollback itself fails.

The repository's CI also runs Kinga against its own source and audits production dependencies. Those controls reduce risk but do not establish that Kinga is safe for unrestricted production deployment.

**Release decision: hold a stable production release.** The remaining findings below should be addressed or explicitly accepted with a documented threat model before promoting beyond a controlled beta.

## Controls reviewed

| Area              | Evidence in source                                                                                                                                               | Assessment                                                                                               |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| Process execution | `src/platform/exec.ts` uses `spawn` with an argument array and `shell: false`                                                                                    | Good shell-injection boundary; timeout/process-tree handling still needs improvement                     |
| Web redirects     | `src/scanners/web/http.ts` rejects cross-host redirects, HTTPS downgrade, credential URLs and non-HTTP schemes                                                   | Redirect boundary plus DNS policy and socket pinning now enforced                                        |
| Authentication    | `src/scanners/web/scan.ts`, `session.ts` and `jar.ts` scope credentials and cookies to one origin, require explicit authorization and limit login to one attempt | Good credential scoping; dynamic testing against diverse identity providers remains necessary            |
| TLS               | Authenticated scans require certificate verification; unauthenticated scans record certificate errors before any insecure retry                                  | Appropriate separation                                                                                   |
| Resource limits   | Web requests, response bodies, timeouts, crawl pages and request budgets are bounded                                                                             | Good baseline; process output accounting is character-based rather than byte-based                       |
| File writes       | `src/platform/safefs.ts` provides an anchored, atomic writer; scan, baseline, init, assurance exports and fix patch/recovery-backup writes use it                | Stronger output handling; source-file replacement and non-Linux race behavior still need review          |
| Configuration     | JSON schema-like validation is performed for custom rules and paths                                                                                              | Custom regular expressions still need execution-safety controls                                          |
| Dependencies      | CI runs `npm audit --omit=dev --audit-level=high`                                                                                                                | Point-in-time check only; development dependencies and transitive supply-chain risk need separate policy |
| Self-scan         | CI runs `node dist/cli.js code . --fail-on high`                                                                                                                 | Useful regression gate, not an independent security assessment                                           |

## Findings and required follow-up

### KNG-SEC-01 â Custom-rule regular-expression denial of service

**Severity:** Medium  
**Location:** `src/core/config.ts` â `parseCustomRule`; `src/core/safe-regex.ts`

Custom rule patterns are now compiled with `re2js` (a pure-JavaScript RE2 implementation) instead of the native backtracking engine. Both the finding pattern and optional file selector use the same safe compiler. Pattern length is capped at 256 characters; global/sticky/stateful flags are rejected. RE2's syntax intentionally rejects backreferences and look-ahead assertions rather than falling back to native `RegExp`. Matching is linear in input length, avoiding catastrophic backtracking. Source lines remain capped at 2,000 characters by the scanner.

**Verification:** adversarial tests cover nested-quantifier input, unsupported backtracking-only syntax, pattern-size limits, file-selector handling, and configuration loading. CI passed on Node.js 22.13 and 24. The bundled source-line cap remains 2,000 characters. This does not replace an independent audit of the regex library or broader resource controls.

**Status:** Implemented and CI-verified.

### KNG-SEC-02 â Output and baseline writes follow filesystem links

**Severity:** Medium  
**Locations:** `src/commands/scan.ts`, `src/core/config.ts`, and output-writing assurance commands

Report, baseline, initialization and assurance export paths now use `writeFileAtomic` in `src/platform/safefs.ts`. The helper rejects symlinked parent components and symlink/non-regular final targets, creates a random same-directory temporary file with exclusive creation, flushes file contents, and publishes atomically. Create-only outputs use an atomic hard-link publication step so a concurrent creator cannot be overwritten. On Linux, parent traversal is anchored through open directory descriptors; on other platforms, the implementation uses path checks and final-component no-follow behavior, so a narrower parent-directory race remains. The fix command's exported patch and non-Git recovery backup use the helper as well.

**Remaining gaps:** automatic source-file replacement and rollback still use their existing staged rename flow; assurance scan-history persistence is handled by a separate writer and has not yet been migrated. The portable non-Linux path does not provide the same directory-descriptor anchoring as Linux. These paths need a follow-up review before this finding can be closed.

**Verification:** tests cover replacement of regular files, final-component symlinks, parent-directory symlinks, create-only behavior and concurrent create races. A fix-command regression test checks that a symlinked recovery backup cannot overwrite its target.

**Status:** Partially mitigated; remaining gaps are open.

### KNG-SEC-03 — DNS rebinding and private-address policy

**Severity:** Medium  
**Locations:** `src/scanners/web/network-policy.ts`, `src/scanners/web/http.ts`, `src/scanners/web/tls.ts`, `src/scanners/web/scan.ts`

The web scanner now resolves every A/AAAA answer before connecting and rejects mixed answer sets containing disallowed destinations. The policy blocks unspecified, reserved, documentation, shared-address, multicast, broadcast, IPv4-mapped IPv6 and cloud metadata destinations. Private RFC1918, ULA and link-local addresses require both `--authorized` and the separate `--allow-private-network` opt-in. Explicit loopback literals and `localhost` remain available for local development; a DNS hostname resolving to loopback is rejected unless private-network access is explicitly enabled. Cloud metadata hostnames and well-known metadata IPs remain blocked even with both flags.

The HTTP client pins the vetted address into the socket lookup callback, preserves the URL hostname for Host and TLS hostname verification, disables connection pooling, and repeats resolution/validation for every request. Redirects remain restricted to the original hostname and each followed hop receives a fresh policy check and pinned connection. TLS probes use a separately validated, pinned lookup rather than performing an unguarded DNS lookup.

**Residual scope:** `--allow-private-network` permits private and link-local destinations for the explicitly supplied hostname after `--authorized`; it is an acknowledgement, not a CIDR allowlist or network segmentation boundary. Cross-host redirects remain blocked. This control does not attempt to defend against a compromised kernel, routing table, transparent proxy or malicious DNS resolver returning a public address that is itself an attacker-controlled relay.

**Verification:** deterministic tests cover loopback, RFC1918, ULA, link-local, reserved/documentation, multicast, IPv4-mapped IPv6, cloud metadata, DNS-to-loopback rebinding, mixed public/private answers and explicitly authorised internal ranges. Full CI verification is recorded below.

**Status:** Implemented and CI-verified; independent adversarial testing remains outstanding.

### KNG-SEC-04 â Child-process timeout and output accounting

**Severity:** Low  
**Location:** `src/platform/exec.ts`

The runner uses `shell: false`, which is positive. On timeout it kills the direct child but does not manage a process group or escalate to a forced kill if the child ignores termination. The output cap is named in bytes but currently counts JavaScript string characters.

**Recommendation:** Use process-group/job-object termination where supported, add a bounded SIGKILL escalation, and count Buffer byte lengths before decoding output.

**Status:** Open.

## Verification evidence

**Verified CI run for the ReDoS hardening:** [46252849187](https://github.com/abelmuturi-dev/kinga/actions/runs/46252849187), source commit `29914c261613e76ac80b2305d80df755f4d2b2da`.

**Verified CI run for the atomic output writer:** [46254906212](https://github.com/abelmuturi-dev/kinga/actions/runs/46254906212), source commit `056aaa7484ae201242d5627d05deaea551b53a95`.

**Verified CI run for DNS rebinding protection and the CLI terminal UI:** [46258298857](https://github.com/abelmuturi-dev/kinga/actions/runs/46258298857), source commit `e30b0ccb6eec9f8290bb25d2d9c020aef2f3ca8a`.

- Node.js 22.13 and 24 passed formatting, lint, TypeScript type-checking and all 228 tests across 26 test files.
- Both Node versions built successfully and Kinga's self-scan reported zero findings.
- Production dependency audit reported zero vulnerabilities.
- The pinned Juice Shop/DVWA corpus job completed successfully.

**Earlier CI evidence:**

- Node.js 22.13 and 24 both passed the complete `npm run check` pipeline.
- 217 tests across 25 test files passed after the filesystem hardening changes.
- Production dependency audit reported zero vulnerabilities.
- TypeScript build passed on both Node versions.
- Kinga's self-scan reported zero findings.
- The pinned Juice Shop/DVWA corpus job passed and uploaded artifact [`15306443120`](https://github.com/abelmuturi-dev/kinga/actions/runs/46252849187).

The pinned corpus scored 74 units: 53 true positives, 1 false positive, 0 false negatives and
20 true negatives (98.15% precision, 100% recall and 99.07% F1). A further 110 units were
unevaluated and 236 findings were in unlabelled source locations. The one false alarm is
`dvwa:exec:impossible`; see the [benchmark report](../benchmark/results/2026-11-29.md).

Reviewed initial misses, safe variants, exclusions and the remaining false positive are recorded
in `benchmark/adjudication.csv`. The Juice Shop XSS variant with unverified rendering context
remains unresolved and is excluded from scoring.

Do not treat a passing self-scan as proof that Kinga has no vulnerabilities. The corpus figures
are development-set measurements, not independent production accuracy claims.

## Review limitations

This review is source-based. It does not include a full dynamic penetration test of the CLI, an adversarial test of every filesystem race, fuzzing of parsers and custom rules, a full dependency/supply-chain audit, or an independent third-party assessment. Web application behavior such as access-control flaws, business logic, race conditions and identity-provider integration requires runtime testing.

Revisit this document after closing the open findings and after each material change to network, authentication, configuration or file-write code.
