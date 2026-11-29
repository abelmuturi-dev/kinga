import { ex, REF, type TopicMap } from './types.js';

/** Guidance for the data-flow (taint) findings. Each topic matches one sink class. */
export const TAINT_TOPICS: TopicMap = {
  'tainted-command': {
    cwe: ['CWE-78', 'CWE-95'],
    owasp: ['A03'],
    effort: 'hours',
    summary:
      'Never build a command or evaluated code from request data: use an argument array, or avoid the shell and eval entirely.',
    why: 'The trace shows request, URL or argument data reaching a command or code-evaluation call. An attacker who controls that value can run their own commands or code on the server.',
    steps: [
      'Confirm the trace and identify the exact interpreter boundary. Shell quoting is context-specific; escaping for a POSIX shell does not secure Windows command parsing, PowerShell, or a different interpreter.',
      'Avoid the shell: use execFile/spawn with a fixed executable and an argument array. Validate each argument against its expected type or allow-list; argument arrays prevent shell parsing but do not prevent dangerous options or unsafe application-level arguments. Never combine shell: true with attacker-controlled input.',
      'Validate against a fixed allow-list of values; remove eval, new Function and vm calls that take dynamic input.',
      'Re-run Kinga and add a regression test for the corrected flow.',
    ],
    examples: [
      ex(
        'node',
        'javascript',
        'Node.js',
        `// before: exec(\`convert \${req.query.file} out.png\`)
import { execFile } from 'node:child_process';
const allowed = new Set(['a.png', 'b.png']);
const file = String(req.query.file);
if (!allowed.has(file)) return res.status(400).end();
execFile('convert', [file, 'out.png'], (err) => { /* ... */ });`,
      ),
    ],
    verify:
      'In a test environment, send shell metacharacters (; | $() backticks) in the input and confirm they are treated as plain data.',
    references: [
      REF.owasp('OS_Command_Injection_Defense_Cheat_Sheet'),
      REF.cwe(78),
      REF.asvs,
      REF.wstg,
      'https://portswigger.net/web-security/os-command-injection',
    ],
  },
  'tainted-sql': {
    cwe: ['CWE-89'],
    owasp: ['A03'],
    effort: 'hours',
    summary:
      'Pass request data to the database as bound parameters, never by building the SQL string.',
    why: 'The trace shows request data reaching the text of a SQL query. A crafted value can change the query to read, modify or delete other data.',
    steps: [
      'Confirm the trace and that the value is concatenated or interpolated into the SQL text.',
      'Use placeholders with a values array, or your ORM query builder, so data values never become SQL syntax. Identifiers (table names, column names, sort direction) generally cannot be bound: map those to a strict allow-list.',
      'Allow-list anything that cannot be a parameter (column or table names, sort order).',
      'Test both direct and second-order flows: store a hostile value, then exercise the later code path that uses it. Include quotes, comment syntax and UNION-shaped input, while verifying that bound values remain data.',
    ],
    examples: [
      ex(
        'node',
        'javascript',
        'Node.js',
        `// before: pool.query(\`SELECT * FROM users WHERE id = \${req.params.id}\`)
const { rows } = await pool.query('SELECT * FROM users WHERE id = $1', [req.params.id]);
// Sequelize: sequelize.query('SELECT ... WHERE id = :id', { replacements: { id }, type: QueryTypes.SELECT })`,
      ),
    ],
    verify:
      'In a test environment, send a single quote and a UNION SELECT payload; the query must behave as if the input were plain text.',
    references: [
      REF.owasp('SQL_Injection_Prevention_Cheat_Sheet'),
      REF.cwe(89),
      REF.asvs,
      REF.wstg,
      'https://portswigger.net/web-security/sql-injection',
      'https://portswigger.net/web-security/sql-injection/second-order',
    ],
  },
  'tainted-xss': {
    cwe: ['CWE-79'],
    owasp: ['A03'],
    effort: 'hours',
    summary:
      'Encode request data for the HTML context it lands in, or use a framework binding that escapes by default.',
    why: "The trace shows request or URL data reaching an HTML/DOM sink (innerHTML, document.write, an HTML response or a trust-bypass call). An attacker can run script in a visitor's browser.",
    steps: [
      'Prefer textContent or framework text bindings, which escape automatically.',
      'If HTML is required, sanitise it with a maintained library such as DOMPurify before inserting. For plain data, encode for the exact output context (HTML text, attribute, JavaScript, CSS or URL); HTML escaping is not a universal encoder.',
      'Remove bypassSecurityTrust* calls on values a user can influence.',
      'Add a restrictive Content-Security-Policy as defence in depth, but do not treat CSP as a substitute for safe sinks and context-aware encoding.',
    ],
    examples: [
      ex(
        'node',
        'javascript',
        'Browser / Node.js',
        `// before: el.innerHTML = location.hash.slice(1)
el.textContent = name;
// when HTML is genuinely needed:
import DOMPurify from 'dompurify';
el.innerHTML = DOMPurify.sanitize(html);`,
      ),
    ],
    verify:
      'In a test environment, submit <img src=x onerror=alert(1)> and confirm it is shown as text.',
    references: [
      REF.owasp('Cross_Site_Scripting_Prevention_Cheat_Sheet'),
      REF.cwe(79),
      REF.asvs,
      REF.wstg,
      'https://portswigger.net/web-security/cross-site-scripting',
      'https://portswigger.net/web-security/cross-site-scripting/contexts',
    ],
  },
  'tainted-path': {
    cwe: ['CWE-22'],
    owasp: ['A01'],
    effort: 'hours',
    summary:
      'Resolve user-supplied file names against a fixed directory and reject anything that escapes it.',
    why: 'The trace shows request data reaching a file-system call. With ../ sequences an attacker can read or overwrite files outside the intended folder.',
    steps: [
      'Take only the base name of the input, or map it to an ID from an allow-list.',
      'Canonicalise the final path once, resolve it against a trusted root, and verify containment using path-aware APIs (not a raw string prefix). Account for platform separators, encoded traversal and symlink behaviour.',
      'Keep uploads outside the web root and generate server-side file names.',
    ],
    examples: [
      ex(
        'node',
        'javascript',
        'Node.js',
        `import path from 'node:path';
const root = path.resolve('uploads');
const target = path.resolve(root, path.basename(String(req.query.file)));
if (!target.startsWith(root + path.sep)) return res.status(400).end();
res.sendFile(target);`,
      ),
    ],
    verify:
      'In a test environment, request ../../etc/passwd (and an encoded variant) and confirm it is rejected.',
    references: [
      REF.owasp('Input_Validation_Cheat_Sheet'),
      REF.cwe(22),
      REF.asvs,
      REF.wstg,
      'https://portswigger.net/web-security/file-path-traversal',
    ],
  },
  'tainted-ssrf': {
    cwe: ['CWE-918'],
    owasp: ['A10'],
    effort: 'hours',
    summary:
      'Only fetch URLs from an allow-list of hosts, and block private and metadata addresses.',
    why: 'The trace shows request data deciding where the server sends an outbound request. An attacker can make the server call internal services or cloud metadata endpoints.',
    steps: [
      'Accept an identifier and map it to a known URL instead of accepting a full URL.',
      'If URLs are required, parse them and check scheme and host against an allow-list.',
      'Resolve and validate every A/AAAA result, reject loopback/private/link-local and metadata ranges, and defend against DNS rebinding. Revalidate every redirect target (or disable redirects); validate the actual connected address, not only the original hostname.',
    ],
    examples: [
      ex(
        'node',
        'javascript',
        'Node.js',
        `const ALLOWED = new Set(['api.example.com']);
const url = new URL(String(req.query.url));
if (url.protocol !== 'https:' || !ALLOWED.has(url.hostname)) return res.status(400).end();
const r = await fetch(url, { redirect: 'error' });`,
      ),
    ],
    verify:
      'In a test environment, point the parameter at http://127.0.0.1 and http://169.254.169.254 and confirm both are refused.',
    references: [
      REF.owasp('Server_Side_Request_Forgery_Prevention_Cheat_Sheet'),
      REF.cwe(918),
      REF.asvs,
      REF.wstg,
      'https://portswigger.net/web-security/ssrf',
      'https://portswigger.net/web-security/ssrf/blind',
    ],
  },
  'tainted-redirect': {
    cwe: ['CWE-601'],
    owasp: ['A01'],
    effort: 'minutes',
    summary: 'Redirect only to relative paths or to hosts on an allow-list.',
    why: 'The trace shows request data used as a redirect target. Attackers use this to send victims from your trusted domain to a phishing site.',
    steps: [
      'Redirect to a fixed route, or map a short key to a destination.',
      'If a URL is accepted, require a path starting with a single / and reject // and backslashes.',
      'Otherwise compare the parsed host against an allow-list.',
    ],
    examples: [
      ex(
        'node',
        'javascript',
        'Express',
        `const next = String(req.query.next ?? '/');
const safe = next.startsWith('/') && !next.startsWith('//') && !next.includes('\\\\');
res.redirect(safe ? next : '/');`,
      ),
    ],
    verify:
      'Try ?next=https://evil.example and ?next=//evil.example in a test environment; both must land on your own site.',
    references: [
      REF.owasp('Unvalidated_Redirects_and_Forwards_Cheat_Sheet'),
      REF.cwe(601),
      REF.asvs,
      REF.wstg,
      'https://portswigger.net/web-security/dom-based/open-redirection',
    ],
  },
};
