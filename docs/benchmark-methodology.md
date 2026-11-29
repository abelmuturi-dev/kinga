# Kinga benchmark methodology

Run the deterministic built-in rule fixture benchmark:

```bash
kinga assurance benchmark
```

The command evaluates the shipped pattern rules against version-controlled positive and negative
source-line fixtures. It reports true positives, false positives, false negatives, true negatives,
precision, recall, F1 and per-rule metrics. The test suite runs the same fixture set during CI.

This is a regression benchmark, not an independent efficacy study. The fixtures are synthetic and
small, and they were authored alongside the rule set; therefore perfect scores do not establish
real-world precision or recall. The fixture benchmark does not run OWASP Juice Shop or DVWA (see the corpus evaluation
below), measure exploitability, or represent a statistically sampled production corpus. Do not publish its
scores as independent validation. A credible external evaluation needs a held-out corpus, explicit
ground truth, versioned vulnerable application snapshots, reproducible scanner settings and manual
adjudication of false positives and false negatives.

## Juice Shop and DVWA corpus evaluation

```bash
node scripts/fetch-corpus.mjs            # clones pinned snapshots into .corpus/ (read, never run)
kinga assurance corpus --juice-shop .corpus/juice-shop --dvwa .corpus/dvwa --text
```

Ground truth comes from the maintainers, not from us. For Juice Shop, `data/static/codefixes`
holds vulnerable variants and a `*_correct.ts` fix per challenge, plus `vuln-code-snippet` markers
and `challenges.yml` categories. For DVWA, `low`, `medium` and `impossible` sources are used
(`high` is excluded). Each unit is scored TP/FP/FN/TN per vulnerability family using finding CWE
ids. Commits are pinned in `benchmark/corpus.pins.json`.

An earlier development run on 91 labelled units recorded precision 96.0% to 97.6% and recall
35.3% to 58.8%. Those figures predate the post-merge taint, sanitizer and scanner-safety corrections
now in the repository; rerun the corpus command before treating any numbers as current. Caveats: this is a development set, because rules were tuned after seeing
results, so the numbers are optimistic. Categories that are not code-level (66 Juice Shop, 27 DVWA)
are reported as unevaluated, 222 findings fall in unlabelled files and were not adjudicated, and
logic flaws (redirect allow-list bypasses, CSRF, crypto semantics) are mostly missed. One known
false positive: `dvwa:exec:impossible`. Do not present these figures as independent validation.

## Automated pinned-corpus CI

The CI workflow now builds Kinga, fetches the exact commits in `benchmark/corpus.pins.json`,
runs the corpus evaluator against those source snapshots (without starting either vulnerable
application), and uploads `corpus-report.json` as the `kinga-pinned-corpus-report` artifact.
The artifact records the Kinga version, corpus commit IDs, whether each checkout matches its pin,
per-family outcomes, unlabelled findings and unevaluated categories. Retain the artifact with the
commit SHA and workflow run URL when publishing results.

The CI corpus run is a repeatable measurement, not manual adjudication. Do not publish a precision,
recall or F1 figure as independently validated until every reported finding and every labelled
miss has been reviewed against the exact source revision and rule semantics. The evaluator's
maintainer labels are useful ground truth but are not a substitute for reviewing whether the finding
is a genuine exploitable flow in the selected application configuration.

## Manual adjudication protocol

For each false-positive candidate, record the finding ID, file and line; inspect the complete
source-to-sink path; determine whether the value is attacker-controlled; inspect the exact encoder,
validator, parameterization or authorization guard; and record a reproducible reason for accepting
or rejecting the finding. For each false-negative candidate, inspect the vulnerable source and
known fix, identify the missing source, propagation, sink or sanitizer model, and add a regression
fixture before changing a rule.

Use `benchmark/adjudication-template.csv` to record decisions. Allowed dispositions are
`true_positive`, `false_positive`, `false_negative`, `true_negative` and `unresolved`.
An unresolved item must remain visible in the report and must not be silently counted as a true
negative. Record reviewer, date, evidence and rationale. A second reviewer should verify any
high-severity disputed decision.

## Reporting limitations

- Juice Shop and DVWA are intentionally vulnerable source corpora; the CI job downloads and scans
  source only. It does not launch either application or exercise runtime routes.
- The corpora are not a random sample of production software. Their challenge labels can favour
  known vulnerability patterns and do not represent every framework or deployment.
- A line-level match is not proof of exploitability. Dynamic behavior, authentication state,
  deployment configuration, reachability and exploit preconditions may change the result.
- Findings in unlabelled files and vulnerability families not represented by the labels remain
  unevaluated, not true negatives.
- The two corpora must be described as a pinned development benchmark, not an independent
  third-party certification or a statistically representative efficacy study.
=== FORMAT OUTPUT: docs/portswigger-knowledge-map.md ===