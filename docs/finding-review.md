# Finding review, suppressions and feedback

Kinga's source-code findings are static-analysis candidates unless the report explicitly says a fact was directly observed. Each code finding includes a short, redacted source window and an analysis-path description. These explain what Kinga inspected; they do not imply that project code was executed or that a deployment was tested.

## Evidence levels

Reports distinguish evidence from confidence:

- **Pattern detected:** a lexical rule matched source text; no data flow is established.
- **Heuristic data flow:** line-oriented variable tracking found a possible flow, without parser-backed control-flow reasoning.
- **AST data-flow trace:** the JavaScript/TypeScript AST engine traced a source to a sink. It remains heuristic and does not prove validation dominance or runtime reachability.
- **Directly observed fact:** Kinga directly observed a fact (for example, a response header or served file). This does not mean the scanner exploited or reproduced a vulnerability.

Confidence remains a separate estimate. A high-confidence pattern match is still not a confirmed vulnerability. If a JavaScript/TypeScript parser reports syntax diagnostics, the project scan includes a coverage note because analysis of that file may be partial.

## Record reviewer feedback

Use the rule ID and project-relative file path shown in the report:

```bash
kinga feedback CODE-XSS-001 src/templates/profile.js \
  --status not-exploitable \
  --reason "The value is escaped by the shared MarkupSafe helper"
```

Available statuses are `confirmed`, `not-exploitable` and `fixed`. Add `--line N` to scope feedback to one line, or `--project DIR` when scanning a project other than the current directory.

Feedback is stored in `.kinga/feedback.json` and shown on later matching findings. It is review history, not proof: it does not mark a finding as scanner-verified, lower its severity, or hide it. If a finding marked `fixed` appears again, review the new occurrence.

## Add an expiring suppression

For a confirmed false positive that should be hidden temporarily, add an exact suppression to `kinga.config.json`:

```json
{
  "suppressions": [
    {
      "rule": "CODE-CRY-001",
      "target": "src/checksum.py",
      "line": 42,
      "reason": "SHA-256 is used only for a non-security cache checksum",
      "expires": "2027-03-31"
    }
  ]
}
```

The `line` field is optional. The rule and project-relative path are required. A reason of at least eight characters and a valid `YYYY-MM-DD` expiry are mandatory. The expiry date is inclusive; expired suppressions are ignored and reported. Suppressions are exact matches, so a new occurrence on another line or in another file remains visible.

Existing `ignoreRules`, `ignorePaths` and baseline support remain available, but expiring suppressions are preferred for a reviewed false positive because they retain a reason and an expiry date.

## Interpretation limits

- Source windows are redacted before entering reports. Review the original file when context is truncated.
- Route, sanitizer, deployment and configuration context is heuristic. Verify framework helper implementations and the actual production configuration.
- A bearer-token exemption is appropriate only when the route truly rejects requests without the bearer credential; it does not protect browser forms that rely on cookies.
- A Render deployment marker explains why binding to `0.0.0.0` may be expected. It does not prove that the service is private or correctly firewalled.
- A `fixed` or `not-exploitable` feedback status is an assertion from the reviewer, not an independent Kinga verification.
