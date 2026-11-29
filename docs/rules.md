# Rules and knowledge base

Rule ids: `WEB-*` web checks, `CODE-*` source patterns, `CFG-*` config/IaC, `DEP-*` dependencies,
`SEC-*` secrets. Each finding is numbered per rule (`CODE-INJ-001#2`) and carries a stable fingerprint
used by baselines.

Code rule fields: `id`, `title`, `severity`, `confidence`, `kb`, `appliesTo` (file regex), `pattern`,
optional `accept(match, line)` to reject false positives, and a `verification` note. Use
`confidence: 'low'` for pattern-only matches.

Custom rules can be added without code via `customRules` in `kinga.config.json`.
List topics with `kinga topics`; read one with `kinga explain <topic>`.

## Custom regular-expression safety

Patterns and optional `files` selectors supplied through `kinga.config.json` are compiled with
RE2JS, a linear-time regular-expression engine. Expressions are limited to 256 characters.
Look-ahead assertions and backreferences are not supported and are rejected; look-behind is
supported by RE2JS. Kinga never falls back to JavaScript's native backtracking engine for a
custom rule. This intentionally trades a small amount of regex syntax compatibility for
predictable scan-time behavior.
