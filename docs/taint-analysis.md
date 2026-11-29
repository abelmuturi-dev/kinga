# Taint analysis

Kinga follows untrusted input to dangerous operations (command and code execution, SQL, XSS, file
paths, SSRF, redirects, NoSQL filters).

- JavaScript and TypeScript: AST based. Each function gets a summary (which parameters reach which
  sinks or return values); summaries are solved to a fixed point, so flows across functions and
  across files (relative `import`/`require`) are found. Findings carry a hop-by-hop trace.
- PHP and Python: line-oriented variable tracking within a single file (`linetaint`), including
  upload and deserialization sinks.
- Recognised sanitizers and validation lower or remove a finding; uncertain pass-through and
  name-only method resolution lower confidence.

Limits: results are heuristic and are reported as "possible", never as proven exploitable. There is
no path sensitivity (a validation branch is not understood), sources are recognised by framework
naming convention (`req`, `request`), dynamic dispatch is not resolved, and PHP/Python flows do not
cross files. Review each trace before acting.
