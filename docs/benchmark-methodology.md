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
