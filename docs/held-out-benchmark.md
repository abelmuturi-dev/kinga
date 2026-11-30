# Independently adjudicated benchmark

The built-in `kinga assurance benchmark` remains a synthetic regression suite. The pinned Juice Shop and DVWA corpora remain development corpora because rule authors can inspect and tune against them. Neither source is an independent efficacy study.

Kinga now has a separate held-out benchmark evaluator:

```bash
kinga assurance benchmark --heldout benchmark/held-out-cases.json
```

The input is a JSON object with a `cases` array. Each case must include:

- A unique case ID and explicit expected/actual rule IDs.
- `split: "held-out"`.
- Source project name and immutable 40- or 64-character Git revision.
- Language, framework and framework version.
- A reviewer ID, adjudication timestamp and `blindAdjudication: true`.
- A disposition: `included`, `unresolved` or `out-of-scope`.

Only included cases contribute to metrics. Unresolved and out-of-scope cases are counted as excluded, never treated as true negatives. The report includes overall, per-language and per-framework metrics plus project/revision/reviewer provenance.

## Example record

```json
{
  "cases": [
    {
      "id": "project-a-python-sqli-001",
      "expectedRules": ["CODE-TAINT-002"],
      "actualRules": ["CODE-TAINT-002"],
      "tags": ["sql-injection", "positive"],
      "split": "held-out",
      "sourceProject": "project-a",
      "sourceRevision": "0123456789abcdef0123456789abcdef01234567",
      "language": "python",
      "framework": "django",
      "frameworkVersion": "5.1.0",
      "reviewerId": "reviewer-01",
      "adjudicatedAt": "2026-11-30T12:00:00.000Z",
      "blindAdjudication": true,
      "disposition": "included"
    }
  ]
}
```

The example is a format illustration, not a real benchmark result or a claim that the named project/revision was evaluated. Do not publish held-out precision, recall or F1 until the dataset contains independently selected projects, immutable revisions, safe and vulnerable variants, blinded reviewer adjudication, and a documented record of exclusions. Keep benchmark authors from seeing labels before the scanner output is frozen where practical.

A held-out label must be based on source review and, where necessary, a controlled runtime reproduction. Record the evidence and review decision in the benchmark's accompanying adjudication record. Do not derive benchmark cases from restricted training-platform content or use credentials to automate access to those platforms.

## Interpretation

- Metrics describe only the evaluated cases and supported rule universe.
- Per-framework groups are version-specific; do not merge incompatible framework versions without disclosure.
- A high score on a small dataset is not a population estimate.
- Rules changed after any held-out labels are revealed have consumed that holdout; create a fresh holdout for subsequent independent evaluation.
- Keep raw scanner output, adjudication, exclusions and the exact Kinga commit together for reproducibility.
