# Kinga benchmark methodology

Run the deterministic built-in rule fixture benchmark:

```bash
kinga assurance benchmark
```

The command evaluates shipped pattern rules against version-controlled positive and negative
source-line fixtures. It reports true positives, false positives, false negatives, true negatives,
precision, recall, F1 and per-rule metrics. CI runs the same fixtures.

This is a regression benchmark, not an independent efficacy study. The fixtures are synthetic and
were authored alongside the rule set. Perfect fixture scores do not establish real-world precision
or recall.

## Pinned Juice Shop and DVWA corpus

```bash
node scripts/fetch-corpus.mjs
kinga assurance corpus --juice-shop .corpus/juice-shop --dvwa .corpus/dvwa --detail
```

The source snapshots are pinned in `benchmark/corpus.pins.json`. Kinga downloads and scans source
only; it does not start either vulnerable application. Juice Shop labels come from its challenge
metadata, code-fix variants and source markers. DVWA labels come from its per-level source files;
the `high` level is excluded because it has no clean label.

Findings are matched to a labelled vulnerability family using CWE identifiers where present and
the scanner rule category as a fallback. This matters because some pattern rules do not carry CWE
metadata. Detailed reports retain the matching rule IDs and categories for manual review.

See the [published 2026-11-29 benchmark results](../benchmark/results/2026-11-29.md) for the latest pinned-corpus measurements.

## Manual label corrections and scope

The initial corpus assumption that every non-`_correct` Juice Shop fix remains vulnerable was too
broad. Manual source review identified variants that are safe for the labelled family even though
they are not the project's designated correct fix:

- `loginAdminChallenge_3` and `loginJimChallenge_3` use bound SQL values.
- `redirectChallenge_2` always returns false and therefore blocks redirects (although it breaks
  the feature).

These are labelled safe for the benchmark family. The `restfulXssChallenge_2` variant remains
unresolved until its exact downstream rendering context is verified, so it is held out of scoring.
The LLM chatbot prompt-injection challenges are
excluded as out of scope: prompt injection into an LLM tool policy is not conventional code
injection. DVWA CSRF cases and stored-XSS cases are also unevaluated because Kinga does not yet
model browser CSRF token behavior or database-persisted, cross-request taint flows. Weak session
identifiers and cryptographic weaknesses remain in scope.

Manual decisions and evidence are recorded in `benchmark/adjudication.csv`. The original raw
outcomes are retained in that file for auditability. Dispositions include `true_positive`,
`false_positive`, `false_negative`, `true_negative`, `out_of_scope` and `unresolved`.
Unresolved cases must not be silently counted as true negatives. The benchmark command reports
automated outcomes; manual dispositions must be reviewed alongside those outcomes and the detailed
artifact.

## Automated pinned-corpus CI

CI builds Kinga, fetches the exact commits in `benchmark/corpus.pins.json`, evaluates Juice Shop
and DVWA, and uploads `corpus-report.json` as the `kinga-pinned-corpus-report` artifact. The
artifact includes the Kinga version, corpus commit IDs, pin verification, per-family outcomes,
detailed matching rule evidence, unlabelled findings and unevaluated categories. Retain it with
the commit SHA and workflow run URL when publishing results.

A repeatable corpus run is not an independent evaluation. Do not publish precision, recall or F1 as
independently validated until findings and labelled misses have been reviewed against the exact
source revision and runtime behavior. Rules tuned after viewing these corpora make the results
development-set measurements, not held-out results.

## Reporting limitations

- The corpora are not random samples of production software and do not represent every framework,
  application configuration or deployment.
- A static finding is not proof of exploitability. Authentication state, runtime reachability,
  browser behavior, database persistence and deployment configuration can change the result.
- Findings in unlabelled files and unsupported vulnerability families are unevaluated, not true
  negatives.
- The CI job does not execute vulnerable applications or perform dynamic penetration testing.
- The corpora are development benchmarks, not a third-party certification or statistically
  representative efficacy study.
