/**
 * Variable-tracking taint pass for PHP, Python, Java, Go, C# and Ruby.
 *
 * It follows untrusted input (superglobals, `request.*`) through assignments, string building and
 * interpolation within a file, then reports when a tracked value reaches a sensitive call. It is a
 * text-level heuristic: no parser, no control flow, no cross-function or cross-file tracking.
 * Validation conditions are not treated as sanitizers: this pass has no control-flow model and
 * cannot prove that a check dominates a sink or applies to the same value. This may add review
 * candidates for guarded code, but avoids silently clearing taint after an unrelated check.
 * Results are review candidates, never proof.
 */

export type LineTaintClass =
  'command' | 'code' | 'sql' | 'xss' | 'path' | 'redirect' | 'ssrf' | 'upload' | 'deserialization';

export interface LineTaintFlow {
  class: LineTaintClass;
  rule: string;
  kb: string;
  severity: 'high' | 'medium';
  confidence: 'medium' | 'low';
  sink: string;
  line: number;
  evidence: string;
}

const META: Record<
  LineTaintClass,
  { rule: string; kb: string; severity: 'high' | 'medium'; label: string }
> = {
  command: {
    rule: 'CODE-TAINT-001',
    kb: 'tainted-command',
    severity: 'high',
    label: 'a shell command',
  },
  code: {
    rule: 'CODE-TAINT-001',
    kb: 'tainted-command',
    severity: 'high',
    label: 'code evaluation',
  },
  sql: { rule: 'CODE-TAINT-002', kb: 'tainted-sql', severity: 'high', label: 'a SQL query' },
  xss: { rule: 'CODE-TAINT-003', kb: 'tainted-xss', severity: 'medium', label: 'HTML output' },
  path: {
    rule: 'CODE-TAINT-004',
    kb: 'tainted-path',
    severity: 'medium',
    label: 'a file path or include',
  },
  ssrf: {
    rule: 'CODE-TAINT-005',
    kb: 'tainted-ssrf',
    severity: 'medium',
    label: 'an outbound request',
  },
  redirect: {
    rule: 'CODE-TAINT-006',
    kb: 'tainted-redirect',
    severity: 'medium',
    label: 'a redirect target',
  },
  upload: {
    rule: 'CODE-TAINT-008',
    kb: 'unsafe-upload',
    severity: 'medium',
    label: 'an uploaded-file write',
  },
  deserialization: {
    rule: 'CODE-TAINT-009',
    kb: 'insecure-deserialization',
    severity: 'high',
    label: 'a deserialiser',
  },
};

interface Sink {
  cls: LineTaintClass;
  pattern: RegExp;
  name: string;
  /** Which argument matters (0 = first). Omit to use the whole remaining call text. */
  arg?: number;
}

interface Lang {
  source: RegExp;
  assign: RegExp;
  varRef: (name: string) => RegExp;
  strong: RegExp;
  escape: RegExp | null;
  safeByContext: Partial<Record<LineTaintClass, RegExp>>;
  passThrough: Set<string>;
  sinks: Sink[];
  functionStart: RegExp;
  comment: RegExp;
  htmlVar: RegExp;
}

const PHP: Lang = {
  source:
    /\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\s*\[\s*['"](?:HTTP_\w+|QUERY_STRING|REQUEST_URI|PHP_SELF)['"]\s*\]|php:\/\/input|\brequest\(\)\s*->\s*(?:input|query|post|all)\s*\(|\$request\s*->\s*(?:query|request|cookies|headers|files)\b|\bYii::\$app\s*->\s*request\s*->\s*(?:get|post)\s*\(|\$this\s*->\s*request\s*->\s*(?:getQuery|getData|getParam)\s*\(/,
  assign: /^\s*\$(\w+)(?:\[[^\]]*\])*\s*(\.?=)(?!=)\s*(.*)$/,
  varRef: (n) => new RegExp(`\\$${n}\\b`),
  strong:
    /\b(?:intval|floatval|abs|strlen|count|is_numeric|ctype_\w+|random_int|mt_rand)\s*\((?:[^()]|\([^()]*\))*\)|\(\s*(?:int|integer|float|double|bool|boolean)\s*\)\s*\$?\w+(?:\[[^\]]*\])*/g,
  escape: /\b(?:\w*real_escape_string|pg_escape_string)\s*\((?:[^()]|\([^()]*\))*\)/g,
  safeByContext: {
    xss: /\b(?:htmlspecialchars|htmlentities)\s*\((?:[^()]|\([^()]*\))*\)/,
    command: /\b(?:escapeshellarg|escapeshellcmd)\s*\((?:[^()]|\([^()]*\))*\)/,
  },
  passThrough: new Set([
    'str_replace',
    'trim',
    'ltrim',
    'rtrim',
    'strtolower',
    'strtoupper',
    'urldecode',
    'rawurldecode',
    'stripslashes',
    'substr',
    'sprintf',
    'implode',
    'explode',
    'join',
    'array_merge',
    'nl2br',
    'html_entity_decode',
    'htmlspecialchars_decode',
    'strrev',
    'ucfirst',
    'preg_replace',
    'array_values',
    'array_keys',
    'array_map',
    'strip_tags',
    'base64_decode',
    'str_pad',
    'serialize',
    'unserialize',
    'file_get_contents',
    'array',
    'isset',
    'empty',
    'htmlspecialchars',
    'htmlentities',
    'escapeshellarg',
    'escapeshellcmd',
    // Context-dependent transformations must preserve taint until the sink is known.
    'filter_var',
    'urlencode',
    'rawurlencode',
    'basename',
    'md5',
    'sha1',
    'hash',
    'crypt',
    'password_hash',
    'json_encode',
    'bin2hex',
    'addslashes',
    'mysql_escape_string',
    'quote',
  ]),
  sinks: [
    {
      cls: 'sql',
      pattern:
        /\b(?:mysqli_query|mysql_query|pg_query|sqlite_query|mssql_query|odbc_exec|mysqli_multi_query)\s*\(/,
      name: 'mysqli_query',
      arg: 1,
    },
    {
      cls: 'sql',
      pattern: /->\s*(?:query|exec|real_query|multi_query|prepare)\s*\(/,
      name: 'query',
      arg: 0,
    },
    {
      cls: 'sql',
      pattern:
        /\bDB::(?:select|statement|unprepared)\s*\(|->\s*(?:whereRaw|orderByRaw|selectRaw|executeQuery|executeStatement)\s*\(/,
      name: 'framework raw SQL',
      arg: 0,
    },
    {
      cls: 'ssrf',
      pattern: /\bHttp::(?:get|post|put|delete)\s*\(|->\s*(?:request|get|post|put|delete)\s*\(/,
      name: 'framework HTTP request',
      arg: 0,
    },
    {
      cls: 'command',
      pattern: /\b(?:shell_exec|exec|system|passthru|popen|proc_open|pcntl_exec)\s*\(/,
      name: 'shell_exec',
      arg: 0,
    },
    { cls: 'code', pattern: /\b(?:eval|assert|create_function)\s*\(/, name: 'eval', arg: 0 },
    {
      cls: 'path',
      pattern: /\b(?:include|include_once|require|require_once)\b\s*\(?/,
      name: 'include',
    },
    {
      cls: 'path',
      pattern:
        /\b(?:fopen|readfile|file_put_contents|unlink|rmdir|mkdir|rename|copy|opendir|scandir|highlight_file|show_source)\s*\(/,
      name: 'file operation',
      arg: 0,
    },
    { cls: 'redirect', pattern: /\bheader\s*\(\s*['"]\s*location\s*:/i, name: 'header(Location)' },
    { cls: 'deserialization', pattern: /\bunserialize\s*\(/, name: 'unserialize', arg: 0 },
    { cls: 'xss', pattern: /\b(?:echo|print|printf|print_r|die|exit)\b\s*\(?/, name: 'echo' },
    { cls: 'xss', pattern: /<\?=/, name: '<?=' },
  ],
  functionStart: /^\s*(?:(?:public|private|protected|static|final)\s+)*function\s+\w+/,
  comment: /^\s*(?:\/\/|#|\*|\/\*)/,
  htmlVar: /^(?:html|output|out|content|body|message|msg|response|page|result_html)$/i,
};

const PY: Lang = {
  source:
    /\brequest\.(?:args|form|values|json|data|cookies|headers|files|GET|POST|query_params|path_params|view_args|environ|get_json|path|url)\b|\b(?:request|self\.request)\.(?:META|COOKIES|FILES|GET|POST)\b|\binput\s*\(|\bsys\.argv\b|\bself\.get_(?:argument|query_argument|body_argument)\s*\(|\bself\.request\.(?:arguments|body|query)/,
  assign: /^\s*(\w+)\s*(\+?=)(?!=)\s*(.*)$/,
  varRef: (n) => new RegExp(`\\b${n}\\b`),
  strong: /\b(?:int|float|bool|len|uuid\.UUID)\s*\((?:[^()]|\([^()]*\))*\)/g,
  escape: null,
  safeByContext: {
    xss: /\b(?:html\.escape|markupsafe\.escape)\s*\((?:[^()]|\([^()]*\))*\)/,
    command: /\bshlex\.quote\s*\((?:[^()]|\([^()]*\))*\)/,
    path: /\b(?:secure_filename|os\.path\.basename)\s*\((?:[^()]|\([^()]*\))*\)/,
  },
  passThrough: new Set([
    'str',
    'strip',
    'lower',
    'upper',
    'replace',
    'format',
    'join',
    'split',
    'decode',
    'encode',
    'get',
    'getlist',
    'bytes',
    'loads',
    'unquote',
    'unquote_plus',
    'lstrip',
    'rstrip',
    'title',
    'dict',
    'list',
    'escape',
    'quote',
    'secure_filename',
    'basename',
    'quote_plus',
    'dumps',
    'sha256',
    'sha1',
    'sha512',
    'md5',
    'blake2b',
    'blake2s',
    'hexdigest',
    'digest',
  ]),
  sinks: [
    {
      cls: 'sql',
      pattern:
        /\.\s*(?:execute|executemany|executescript)\s*\(|\.\s*raw\s*\(|\bsqlalchemy\.text\s*\(|\bextra\s*\(/,
      name: 'execute',
      arg: 0,
    },
    {
      cls: 'command',
      pattern: /\bos\.(?:system|popen)\s*\(|\bcommands\.getoutput\s*\(/,
      name: 'os.system',
      arg: 0,
    },
    {
      cls: 'command',
      pattern: /\bsubprocess\.\w+\s*\([^)]*shell\s*=\s*True|\bsubprocess\.\w+\s*\(\s*f?['"]/,
      name: 'subprocess',
      arg: 0,
    },
    { cls: 'code', pattern: /(?<![.\w])(?:eval|exec)\s*\(/, name: 'eval', arg: 0 },
    {
      cls: 'deserialization',
      pattern:
        /\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?SafeLoader)|\bmarshal\.loads?\s*\(/,
      name: 'pickle/yaml.load',
      arg: 0,
    },
    {
      cls: 'path',
      pattern: /(?<![.\w])open\s*\(|\bsend_file\s*\(|\bsend_from_directory\s*\(/,
      name: 'open',
      arg: 0,
    },
    { cls: 'redirect', pattern: /(?<![.\w])redirect\s*\(/, name: 'redirect', arg: 0 },
    {
      cls: 'ssrf',
      pattern:
        /\brequests\.(?:get|post|put|delete|head|patch)\s*\(|\burlopen\s*\(|\bhttpx\.(?:get|post|put|delete)\s*\(|\b(?:aiohttp\.ClientSession|ClientSession|session|client)\.(?:get|post|put|delete|request)\s*\(/,
      name: 'requests.get',
      arg: 0,
    },
    {
      cls: 'xss',
      pattern: /\brender_template_string\s*\(|\bMarkup\s*\(|\bmark_safe\s*\(|\bHttpResponse\s*\(/,
      name: 'render_template_string',
      arg: 0,
    },
    { cls: 'xss', pattern: /^\s*return\s+(?=f?['"][^'"]*<)/, name: 'return HTML' },
  ],
  functionStart: /^\s*(?:async\s+)?def\s+\w+/,
  comment: /^\s*#/,
  htmlVar: /^(?:html|output|out|content|body|message|msg|response|page)$/i,
};

/** Conservative intra-method assignment tracking for Java, Go, C# and Ruby. */
function extraLanguage(
  source: RegExp,
  assign: RegExp,
  varRef: (name: string) => RegExp,
  sinks: Sink[],
  functionStart: RegExp,
  comment: RegExp,
): Lang {
  return {
    source,
    assign,
    varRef,
    strong:
      /\b(?:Integer\.parseInt|Long\.parseLong|Double\.parseDouble|strconv\.Atoi|strconv\.ParseInt|Convert\.ToInt32|Convert\.ToInt64|int|Integer|Long|Float|Double)\s*\((?:[^()]|\([^()]*\))*\)/g,
    escape: null,
    safeByContext: {
      xss: /\b(?:HtmlUtils\.htmlEscape|HtmlEncoder\.Default\.Encode|template\.HTMLEscapeString|ERB::Util\.html_escape|CGI\.escapeHTML)\s*\((?:[^()]|\([^()]*\))*\)/,
      command: /\b(?:Shellwords\.escape|shlex\.quote)\s*\((?:[^()]|\([^()]*\))*\)/,
      path: /\b(?:Path\.GetFileName|filepath\.Base|File\.basename)\s*\((?:[^()]|\([^()]*\))*\)/,
    },
    passThrough: new Set([
      'toString',
      'trim',
      'strip',
      'lower',
      'upper',
      'replace',
      'format',
      'join',
      'split',
      'substring',
      'concat',
      'get',
      'getParameter',
      'getHeader',
      'getQueryString',
      'getPathInfo',
      'getCookies',
      'getReader',
      'getInputStream',
      'Query',
      'Form',
      'Header',
      'Get',
      'PathValue',
      'FormValue',
      'PostFormValue',
      'basename',
      'escapeHTML',
      'htmlEscape',
      'HTMLEscapeString',
      'Atoi',
      'ParseInt',
    ]),
    sinks,
    functionStart,
    comment,
    htmlVar: /^(?:html|output|out|content|body|response)$/i,
  };
}
const JAVA: Lang = extraLanguage(
  /\b(?:request|httpRequest|servletRequest)\.(?:getParameter|getHeader|getQueryString|getPathInfo|getCookies|getInputStream|getReader)\s*\(|\b(?:request|httpRequest)\.(?:getParameterMap|getParameterNames)\s*\(/,
  /^\s*(?:(?:final|var|String|Object|int|long|boolean|double|float|char|byte|short|Path|File|URI|URL)\s+)?([A-Za-z_$][\w$]*)\s*(\+?=)\s*(.*)$/,
  (n) => new RegExp('\\b' + n + '\\b'),
  [
    {
      cls: 'sql',
      pattern:
        /\b\w+\.(?:executeQuery|executeUpdate|execute|query|queryForObject|update|prepareStatement)\s*\(/,
      name: 'JDBC query',
      arg: 0,
    },
    {
      cls: 'command',
      pattern: /\bRuntime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(/,
      name: 'Runtime.exec',
      arg: 0,
    },
    { cls: 'command', pattern: /\bnew\s+ProcessBuilder\s*\(/, name: 'ProcessBuilder', arg: 0 },
    {
      cls: 'code',
      pattern: /\b(?:engine|scriptEngine)\.eval\s*\(/i,
      name: 'ScriptEngine.eval',
      arg: 0,
    },
    {
      cls: 'path',
      pattern:
        /\b(?:Files\.(?:readString|readAllBytes|write|newInputStream|newOutputStream|delete|deleteIfExists)|new\s+File(?:InputStream|OutputStream)?)\s*\(/,
      name: 'file operation',
      arg: 0,
    },
    {
      cls: 'ssrf',
      pattern: /\b(?:new\s+URL|RestTemplate\.(?:getForObject|postForObject|exchange))\s*\(/,
      name: 'outbound request',
      arg: 0,
    },
    {
      cls: 'xss',
      pattern: /\b(?:response\.)?getWriter\s*\(\s*\)\s*\.\s*(?:write|print)\s*\(/,
      name: 'response writer',
      arg: 0,
    },
  ],
  /^\s*(?:(?:public|private|protected|static|final|synchronized|abstract|native)\s+)*(?:[\w<>\x5B\x5D,.?]+\s+)+\w+\s*\(/,
  /^\s*(?:\/\/|\/\*|\*|$)/,
);
const GO: Lang = extraLanguage(
  /\b(?:r|req)\.(?:URL\.Query|FormValue|PostFormValue|PathValue|Header\.Get|Body)\b|\b(?:r|req)\.(?:Form|PostForm|URL\.RawQuery)\b|\bos\.Args\b/,
  /^\s*(?:(?:var)\s+)?([A-Za-z_]\w*)\s*(:=|\+?=)\s*(.*)$/,
  (n) => new RegExp('\\b' + n + '\\b'),
  [
    {
      cls: 'sql',
      pattern:
        /\b(?:db|tx|stmt|s)\.(?:Exec|ExecContext|Query|QueryContext|QueryRow|QueryRowContext|Prepare|PrepareContext)\s*\(/,
      name: 'database query',
      arg: 0,
    },
    {
      cls: 'command',
      pattern: /\bexec\.Command\s*\(\s*["'](?:sh|bash|cmd|powershell)["']\s*,\s*["']-c["']\s*,?/,
      name: 'exec.Command shell -c',
    },
    {
      cls: 'path',
      pattern:
        /\b(?:os\.(?:Open|ReadFile|WriteFile|Create|Remove|Rename)|ioutil\.(?:ReadFile|WriteFile))\s*\(/,
      name: 'file operation',
      arg: 0,
    },
    {
      cls: 'ssrf',
      pattern: /\b(?:http\.(?:Get|Post|NewRequest)|client\.(?:Get|Post|Do))\s*\(/,
      name: 'HTTP request',
      arg: 0,
    },
    { cls: 'xss', pattern: /\bfmt\.Fprintf\s*\(/, name: 'fmt.Fprintf', arg: 1 },
  ],
  /^\s*func\s+(?:\([^)]*\)\s*)?\w+\s*\(/,
  /^\s*(?:(?:\/\/|\/\*|\*))/,
);
const CSHARP: Lang = extraLanguage(
  /\b(?:HttpContext\.)?Request\.(?:Query|Form|Headers|Cookies|Path|QueryString|Body)\b|\bRequest\.(?:Unvalidated|Params)\b|\bConsole\.ReadLine\s*\(|\bargs\s*\[/,
  /^\s*(?:(?:const|readonly|var|string|object|int|long|bool|double|float|decimal|Guid|Uri|FileInfo|Path)\s+)?([A-Za-z_]\w*)\s*(\+?=)\s*(.*)$/,
  (n) => new RegExp('\\b' + n + '\\b'),
  [
    {
      cls: 'sql',
      pattern:
        /\b(?:new\s+SqlCommand|ExecuteSqlRaw|FromSqlRaw|ExecuteReader|ExecuteNonQuery|ExecuteScalar)\s*\(/,
      name: 'ADO.NET / EF raw SQL',
      arg: 0,
    },
    { cls: 'command', pattern: /\bProcess\.Start\s*\(/, name: 'Process.Start', arg: 1 },
    {
      cls: 'code',
      pattern: /\b(?:CSharpScript|ScriptEngine)\.EvaluateAsync?\s*\(/,
      name: 'dynamic evaluation',
      arg: 0,
    },
    {
      cls: 'path',
      pattern:
        /\bFile\.(?:ReadAllText|ReadAllBytes|WriteAllText|WriteAllBytes|Open|Delete|Move|Copy)\s*\(|\bnew\s+FileStream\s*\(/,
      name: 'file operation',
      arg: 0,
    },
    {
      cls: 'ssrf',
      pattern:
        /\b(?:HttpClient|httpClient)\.(?:GetAsync|PostAsync|PutAsync|SendAsync)\s*\(|\bWebRequest\.Create\s*\(/,
      name: 'HTTP request',
      arg: 0,
    },
    {
      cls: 'xss',
      pattern: /\b(?:Html\.Raw|Response\.Write|WriteAsync)\s*\(/,
      name: 'raw HTML response',
      arg: 0,
    },
    { cls: 'redirect', pattern: /\b(?:Redirect|LocalRedirect)\s*\(/, name: 'redirect', arg: 0 },
  ],
  /^\s*(?:(?:public|private|protected|internal|static|async|virtual|override|sealed)\s+)*(?:[\w<>\x5B\x5D,.?]+\s+)+\w+\s*\(/,
  /^\s*(?:(?:\/\/|\/\*|\*))/,
);
const RUBY: Lang = extraLanguage(
  /\bparams\s*\[|\brequest\.(?:params|query_parameters|request_parameters|headers|body)\b|\b(?:ARGV|ENV)\b|\bgets\b/,
  /^\s*(@?[A-Za-z_]\w*)\s*(\+?=)\s*(.*)$/,
  (n) => new RegExp('(?:^|[^\\w])' + n + '\\b'),
  [
    {
      cls: 'sql',
      pattern: /\b(?:where|find_by_sql|execute|exec_query|select_all)\s*\(/,
      name: 'ActiveRecord raw query',
      arg: 0,
    },
    { cls: 'command', pattern: /\b(?:system|exec|spawn)\s*\(/, name: 'shell command', arg: 0 },
    { cls: 'code', pattern: /\b(?:eval|instance_eval|class_eval)\s*\(/, name: 'Ruby eval', arg: 0 },
    {
      cls: 'path',
      pattern: /\b(?:File\.(?:read|write|open|delete|unlink)|IO\.read|send_file)\s*\(/,
      name: 'file operation',
      arg: 0,
    },
    {
      cls: 'ssrf',
      pattern: /\b(?:Net::HTTP\.(?:get|post|start)|URI\.open|open)\s*\(/,
      name: 'outbound request',
      arg: 0,
    },
    {
      cls: 'xss',
      pattern: /(?:\braw\s*\(|\bhtml_safe\b|\brender\s+inline:)/,
      name: 'raw HTML output',
    },
    { cls: 'redirect', pattern: /\bredirect_to\s+/, name: 'redirect_to' },
  ],
  /^\s*def\s+(?:self\.)?\w+/,
  /^\s*#/,
);

interface Taint {
  line: number;
  desc: string;
  /** Wrapped only in an escaping function: safe inside quotes, unsafe in a numeric/bare context. */
  escaped: boolean;
  safeFor?: LineTaintClass[];
}

function clip(text: string, max = 60): string {
  const flat = text.replace(/\s+/g, ' ').trim();
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
}

/** The text of a call's argument list, following the call onto up to three more lines. */
function callArgs(lines: string[], index: number, from: number): string {
  let text = (lines[index] ?? '').slice(from);
  let depth = 1;
  const balance = (s: string): void => {
    for (const ch of s) {
      if (ch === '(') depth++;
      else if (ch === ')') depth--;
    }
  };
  balance(text);
  for (let k = 1; k <= 3 && depth > 0; k++) {
    const next = lines[index + k];
    if (next === undefined) break;
    text += ` ${next}`;
    balance(next);
  }
  return text;
}

function splitArgs(text: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let quote = '';
  let current = '';
  for (const ch of text) {
    if (quote) {
      current += ch;
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
    } else if (ch === '(' || ch === '[' || ch === '{') {
      depth++;
      current += ch;
    } else if (ch === ')' || ch === ']' || ch === '}') {
      if (depth === 0) break;
      depth--;
      current += ch;
    } else if (ch === ',' && depth === 0) {
      out.push(current);
      current = '';
    } else current += ch;
  }
  out.push(current);
  return out;
}

function analyse(text: string, lang: Lang, isPhp: boolean): LineTaintFlow[] {
  const lines = text.split(/\r?\n/);
  const tainted = new Map<string, Taint>();
  const flows: LineTaintFlow[] = [];
  const seen = new Set<string>();
  const stripStrong = (e: string): string => e.replace(lang.strong, ' ');

  /** What untrusted data does this expression carry, if any? */
  const taintOf = (expr: string, context: LineTaintClass | null): Taint | null => {
    const raw = stripStrong(expr);
    const safeFor = (Object.entries(lang.safeByContext) as Array<[LineTaintClass, RegExp]>)
      .filter(([, pattern]) => pattern.test(raw))
      .map(([cls]) => cls);
    const contextualSanitizer = context ? lang.safeByContext[context] : undefined;
    if (contextualSanitizer?.test(raw)) {
      const remainder = raw.replace(contextualSanitizer, ' ');
      const otherSource = lang.source.test(remainder);
      const otherVariable = [...tainted.keys()].some((name) => lang.varRef(name).test(remainder));
      if (!otherSource && !otherVariable) return null;
    }
    let strict = raw;
    // Strip only the sanitizer that matches this sink. Other context-specific encoders
    // must remain tainted so (for example) HTML escaping cannot hide SQL injection.
    if (contextualSanitizer) strict = strict.replace(contextualSanitizer, ' ');
    if (lang.escape) strict = strict.replace(lang.escape, ' ');
    const direct = lang.source.exec(strict);
    if (direct) {
      if (context && safeFor.includes(context)) return null;
      return {
        line: 0,
        desc: clip(direct[0], 40),
        escaped: false,
        ...(safeFor.length ? { safeFor } : {}),
      };
    }
    const viaEscape = lang.escape ? lang.source.exec(raw) : null;
    if (viaEscape && lang.escape) {
      // SQL escaping protects only values placed inside quotes.
      const quoted =
        context === 'sql' &&
        /['"]\s*\.?\s*(?:\w+\s*\(\s*)?$/.test(raw.slice(0, raw.search(lang.source)));
      if (!quoted)
        return {
          line: 0,
          desc: `${clip(viaEscape[0], 40)} (escaped, but not quoted)`,
          escaped: true,
        };
    }
    for (const [name, t] of tainted) {
      const ref = lang.varRef(name);
      const variablePattern = lang.varRef(name);
      const quoted =
        context === 'sql' &&
        [...raw.matchAll(new RegExp(variablePattern.source, 'g'))].some((match) => {
          const index = match.index ?? 0;
          const before = raw.slice(0, index).trimEnd();
          const after = raw.slice(index + match[0].length).trimStart();
          const quotedLiteral = /['"]\{?$/.test(before) && /^\}?[^'"]*['"]/.test(after);
          const quotedConcat = /['"]["']?\s*\.$/.test(before) && /^\.\s*["']/.test(after);
          return quotedLiteral || quotedConcat;
        });
      if (t.escaped && context === 'sql' && quoted) continue;
      if (context && t.safeFor?.includes(context)) continue;
      if (ref.test(strict)) return t;
      if (lang.escape && ref.test(raw)) return { ...t, escaped: true };
      if (ref.test(raw)) return t;
    }
    return null;
  };

  /** True when a non-pass-through function call consumes tainted data (its result is not tracked). */
  const consumedByCall = (expr: string): boolean => {
    const visible = lang.escape ? expr.replace(lang.escape, ' ') : expr;
    for (const m of visible.matchAll(/\b([A-Za-z_]\w*)\s*\(((?:[^()]|\([^()]*\))*)\)/g)) {
      const name = m[1] ?? '';
      if (
        lang.passThrough.has(name) ||
        /^(?:if|while|for|foreach|switch|array|list|isset|empty)$/.test(name)
      )
        continue;
      if (taintOf(m[2] ?? '', null)) return true;
    }
    return false;
  };

  const report = (cls: LineTaintClass, sink: string, lineIndex: number, t: Taint): void => {
    const key = `${lineIndex}:${cls}`;
    if (seen.has(key)) return;
    seen.add(key);
    const meta = META[cls];
    const where = t.line > 0 ? ` (assigned on line ${t.line})` : '';
    flows.push({
      class: cls,
      rule: meta.rule,
      kb: meta.kb,
      severity: meta.severity,
      confidence: t.escaped ? 'low' : 'medium',
      sink,
      line: lineIndex + 1,
      evidence: `Untrusted input (${t.desc}${where}) reaches ${meta.label} via ${sink}. No effective sanitisation was recognised on this path; review it and confirm exploitability.`,
    });
  };

  lines.forEach((line, i) => {
    if (lang.comment.test(line)) return;
    if (lang.functionStart.test(line)) tainted.clear();

    // Do not clear taint merely because a validation helper appears on this line.
    // Without control-flow analysis we cannot prove its result guards the later sink.
    const assignment = lang.assign.exec(line);
    const rhs = assignment?.[3] ?? '';
    const sqlish = /\b(?:select|insert|update|delete)\b[\s\S]*\b(?:from|into|set|where)\b/i.test(
      rhs,
    );

    // Sinks (the right-hand side of an assignment can itself be a sink call).
    for (const sink of lang.sinks) {
      const m = sink.pattern.exec(line);
      if (!m) continue;
      if (sink.cls === 'xss' && sink.name === 'echo' && assignment) continue;
      const afterIndex = m.index + m[0].length;
      let target: string;
      if (sink.arg === undefined) target = line.slice(afterIndex);
      else target = splitArgs(callArgs(lines, i, afterIndex))[sink.arg] ?? '';
      if (sink.cls === 'upload') continue;
      const t = taintOf(target, sink.cls);
      if (t) report(sink.cls, sink.name, i, t);
    }

    if (isPhp && /\bmove_uploaded_file\s*\(/.test(line) && /\$_FILES\b/.test(line))
      report('upload', 'move_uploaded_file', i, {
        line: 0,
        desc: '$_FILES upload',
        escaped: false,
      });

    if (!assignment) return;
    const name = assignment[1] ?? '';
    const op = assignment[2] ?? '=';

    // HTML accumulated into an output variable counts as an HTML sink.
    if (lang.htmlVar.test(name) && /<[a-zA-Z/]/.test(rhs)) {
      const t = taintOf(rhs, 'xss');
      if (t) report('xss', `${isPhp ? '$' : ''}${name}`, i, t);
    }

    const t = taintOf(rhs, sqlish ? 'sql' : null);
    const propagates = t && !consumedByCall(rhs);
    if (propagates && t) tainted.set(name, { ...t, line: t.line === 0 ? i + 1 : t.line });
    else if (op === '=' && !t) tainted.delete(name);
  });
  return flows;
}

export function analyseLineTaint(text: string, fileName: string): LineTaintFlow[] {
  if (/\.(?:php\d?|phtml|inc)$/i.test(fileName)) return analyse(text, PHP, true);
  if (/\.py$/i.test(fileName)) return analyse(text, PY, false);
  if (/\.java$/i.test(fileName)) return analyse(text, JAVA, false);
  if (/\.go$/i.test(fileName)) return analyse(text, GO, false);
  if (/\.cs$/i.test(fileName)) return analyse(text, CSHARP, false);
  if (/\.rb$/i.test(fileName)) return analyse(text, RUBY, false);
  return [];
}
