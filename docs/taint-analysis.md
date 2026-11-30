# Taint analysis

## Parser and evidence coverage

JavaScript/TypeScript use the TypeScript AST frontend. Python uses the Python standard-library `ast` parser through an isolated `python3 -I -S` process. Project source is sent as JSON on stdin and is parsed, never imported or executed. Syntax diagnostics and unavailable-interpreter/input-limit conditions are surfaced as project coverage notes. Both AST engines remain heuristic: branch-sensitive validation, complete alias analysis and dynamic framework behavior are not established. PHP, Java, Go, C# and Ruby continue to use the line-oriented, single-file heuristic pass and must not be described as parser-backed or full data-flow analysis.

Kinga follows untrusted input to dangerous operations (command and code execution, SQL, XSS, file
paths, SSRF, redirects, NoSQL filters).

- JavaScript and TypeScript: AST based. Each function gets a summary (which parameters reach which
  sinks or return values); summaries are solved to a fixed point, so flows across functions and
  across files (relative `import`/`require`) are found. Findings carry a hop-by-hop trace.
- Python: standard-library AST analysis within a single file. It tracks request arguments, form,
  JSON and input sources through assignments, f-strings and common expressions to selected SQL,
  command, code-execution, SSRF, path, redirect, HTML-markup and deserialization sinks. It
  recognises `html.escape`/`markupsafe.escape` only for HTML sinks, `shlex.quote` only for shell
  sinks, and `secure_filename` only for path sinks. `subprocess` calls are considered command sinks
  only when `shell=True`; parameterised SQL calls are not flagged merely because bound parameters
  are tainted. Python AST work is bounded by per-batch, total-input, file-count, output and timeout
  limits. If `python3` is unavailable or parsing fails, Kinga reports incomplete coverage.
- PHP: line-oriented variable tracking within a single file (`linetaint`), including upload and
  deserialization sinks.
- Java, Go, C# and Ruby: conservative line-oriented, intra-method assignment tracking for selected
  framework sources and dangerous sinks. These adapters are an initial data-flow layer, not
  language-native AST/control-flow analysis; they do not model branches, aliases, callbacks,
  complex object properties, framework dependency injection or cross-file flows.
- Sanitizers are sink-specific: JavaScript/TypeScript tracks recognised HTML encoders (`DOMPurify.sanitize`, `he.encode`, `_.escape`) through local aliases and trusts them only at HTML sinks; Python recognises `html.escape`/`markupsafe.escape` only for HTML sinks, `shlex.quote` only for shell sinks, and `secure_filename` only for path sinks. Shell quoting is never treated as HTML or SQL escaping. A conditional path that can reintroduce the raw value remains tainted. Numeric coercions are treated as scalar
  conversions. An arbitrary tagged template is
  not assumed to parameterise SQL; only the explicit `Prisma.sql` tag is currently trusted.
- PHP/Python validation checks are not assumed to protect a later sink because this pass cannot
  prove that the check dominates the use or validates the same value. Upload checks are likewise
  reported as review candidates rather than suppressed by an unrelated validation call.

Limits: results are heuristic and are reported as "possible", never as proven exploitable. There is
no path sensitivity (a validation branch is not understood), sources are recognised by framework
naming convention, dynamic dispatch is not resolved, and the line-oriented PHP/Python/Java/Go/C#/Ruby
flows do not cross files. Java/Go/C#/Ruby coverage is narrow and should not be read as comprehensive
framework support. Runtime-only behavior, authorization, business logic, race conditions and protocol
issues need dynamic testing and manual review. For MongoDB filter analysis, a rejecting `typeof value !== 'string'` guard is treated as a scalar check only when the invalid branch exits before the sink; a check that merely sends an error response without returning is not treated as sanitization.

Review each trace before acting.
