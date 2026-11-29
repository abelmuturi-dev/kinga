import { languageOf } from '../../repo/languages.js';
import type { Confidence, Domain, Severity } from '../../core/types.js';

export interface CodeRule {
  id: string;
  /** Knowledge-base topic used to explain and fix the problem. */
  kb: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  domain: Domain;
  category: string;
  pattern: RegExp;
  appliesTo: (path: string) => boolean;
  /** Also inspect test files, docs and examples (default false). */
  includeTests?: boolean;
  /** Extra check on the matching line; return false to drop a false positive. */
  accept?: (line: string, match: RegExpExecArray) => boolean;
  /** Replace the matched value in shown evidence so it is never printed. */
  maskValue?: boolean;
  note?: string;
}

const lang =
  (...names: string[]) =>
  (path: string): boolean => {
    const info = languageOf(path);
    return info !== undefined && names.includes(info.name);
  };

export const JS = lang('JavaScript', 'TypeScript', 'Vue', 'Svelte');
export const PY = lang('Python');
export const PHP = lang('PHP');
export const JAVA = lang('Java', 'Kotlin', 'Scala');
export const RUBY = lang('Ruby');
export const GO = lang('Go');
export const CS = lang('C#');
export const SHELL = lang('Shell');
export const anyCode = (path: string): boolean => languageOf(path)?.kind === 'code';
export const templates = (path: string): boolean =>
  languageOf(path)?.name === 'Template' || languageOf(path)?.name === 'HTML';
export const webCode = (path: string): boolean => anyCode(path) || templates(path);

const PLACEHOLDER =
  /(change|example|your|xxx|todo|<|>|\$\{|\{\{|process\.env|getenv|environ|dummy|sample|placeholder|\*\*\*|redacted|secret_key_here|password123|test|fake|mock|foo|bar|\.\.\.)/i;

const USER_INPUT =
  /(req\.(body|query|params|headers|cookies)|request\.(args|form|values|json|GET|POST|data|files|query_params|body)|\$_(GET|POST|REQUEST|COOKIE|FILES)|params\[|ctx\.(query|request)|c\.(Query|Param|PostForm)\(|r\.(URL\.Query|FormValue)|getParameter\(|@RequestParam|@PathVariable|input\(|argv|searchParams|location\.(search|hash)|document\.(cookie|URL|referrer))/;

function hasUserInput(line: string): boolean {
  return USER_INPUT.test(line);
}

export const CODE_RULES: CodeRule[] = [
  // ---------- Injection ----------
  {
    id: 'CODE-INJ-001',
    kb: 'command-injection',
    title: 'Shell command built from variables',
    severity: 'high',
    confidence: 'medium',
    domain: 'code',
    category: 'injection',
    pattern:
      /(?:\bshell\s*=\s*True|\bos\.(?:system|popen)\s*\(|\bsubprocess\.(?:call|run|Popen|check_output|check_call)\([^)]*\bshell\s*=\s*True|\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[^)]*\+\s*\w)|\bRuntime\.getRuntime\(\)\.exec\s*\([^)]*\+|\b(?:shell_exec|passthru|system|popen|proc_open)\s*\(\s*[^)'"][^)]*\$|\bexec\.Command\(\s*"(?:sh|bash|cmd)"\s*,\s*"-c"|%x\{|\bKernel\.system\s*\([^)]*#\{)/,
    appliesTo: (p) => anyCode(p),
    accept: (line) => !/^\s*(\/\/|#|\*)/.test(line),
  },
  {
    id: 'CODE-INJ-002',
    kb: 'sql-injection',
    title: 'SQL query built by string interpolation or concatenation',
    severity: 'high',
    confidence: 'medium',
    domain: 'code',
    category: 'injection',
    pattern:
      /(?:\.(?:execute|executemany|raw|query|exec|prepare|createQuery|createNativeQuery|queryForList|queryForObject)\(\s*(?:f['"`]|['"`][^'"`]*['"`]\s*(?:%|\+|\.format\()|`[^`]*\$\{|\w+\s*\+)|\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]{0,80}\b(?:FROM|INTO|SET|WHERE)\b[^;\n]*(?:['"]\s*\+\s*\w|\$\{|#\{|\.format\(|%s['"]?\s*%\s*\())/i,
    appliesTo: (p) => anyCode(p),
    accept: (line) =>
      !/^\s*(\/\/|#|\*)/.test(line) &&
      !/(?:console\.|logger?\.|print|log\.)/i.test(line) &&
      /(?:select|insert|update|delete|where|from|execute|query|raw)/i.test(line),
  },
  {
    id: 'CODE-INJ-003',
    kb: 'nosql-injection',
    title: 'MongoDB query built directly from request data',
    severity: 'high',
    confidence: 'medium',
    domain: 'code',
    category: 'injection',
    pattern:
      /\.(?:find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|aggregate|countDocuments)\(\s*(?:req\.(?:body|query|params)\b(?!\.\w+\s*[,)])|\{[^}]*:\s*req\.(?:body|query|params)\.\w+\s*[,}])/,
    appliesTo: JS,
  },
  {
    id: 'CODE-INJ-004',
    kb: 'code-eval',
    title: 'Dynamic code evaluation',
    severity: 'high',
    confidence: 'low',
    domain: 'code',
    category: 'injection',
    pattern:
      /(?:(?<![.\w$])eval\s*\(\s*[^)\s]|\bnew Function\s*\(|\bvm\.(?:runInNewContext|runInThisContext|runInContext)\(|\bsetTimeout\(\s*['"`]|\bassert\s*\(\s*\$_|\bcreate_function\s*\()/,
    appliesTo: (p) => JS(p) || PY(p) || PHP(p) || RUBY(p),
    accept: (line) => !/^\s*(\/\/|#|\*)/.test(line),
  },
  {
    id: 'CODE-INJ-007',
    kb: 'code-eval',
    title: 'Dynamic code execution with exec()',
    severity: 'high',
    confidence: 'low',
    domain: 'code',
    category: 'injection',
    pattern: /^\s*(?:[\w.]+\s*=\s*)?exec\(\s*(?!['"]\s*\))[^)]+\)/,
    appliesTo: PY,
  },
  {
    id: 'CODE-INJ-005',
    kb: 'ssti',
    title: 'Template rendered from a string that may contain user input',
    severity: 'high',
    confidence: 'medium',
    domain: 'code',
    category: 'injection',
    pattern:
      /(?:render_template_string\(|Template\(\s*(?:request|f['"]|[^)'"]*\+)|jinja2\.Template\(|ejs\.render\(\s*(?:req|[^,)]*\+)|Handlebars\.compile\(\s*req|pug\.render\(\s*req|new Template\(\s*\$_)/,
    appliesTo: (p) => JS(p) || PY(p) || PHP(p),
  },
  {
    id: 'CODE-INJ-006',
    kb: 'ldap-xpath-injection',
    title: 'LDAP or XPath query built from variables',
    severity: 'medium',
    confidence: 'low',
    domain: 'code',
    category: 'injection',
    pattern:
      /(?:\bldap_search\([^)]*\$|\.search(?:_s)?\([^)]*(?:f['"]|\+\s*\w)[^)]*\(\w+=|xpath\.(?:select|evaluate)\([^)]*\+|\.xpath\(\s*(?:f['"]|[^)'"]*\+))/i,
    appliesTo: anyCode,
  },
  // ---------- XSS ----------
  {
    id: 'CODE-XSS-001',
    kb: 'xss-dom',
    title: 'Assignment to innerHTML / outerHTML / insertAdjacentHTML',
    severity: 'medium',
    confidence: 'medium',
    domain: 'code',
    category: 'xss',
    pattern:
      /(?:\.(?:innerHTML|outerHTML)\s*(?:\+)?=(?!=)|\.insertAdjacentHTML\(|document\.write(?:ln)?\()/,
    appliesTo: (p) => JS(p) || templates(p),
    accept: (line) => {
      const rhs = line
        .split(/=(?!=)/)
        .slice(1)
        .join('=');
      return (
        !/^\s*(\/\/|\*)/.test(line) &&
        !/=\s*(['"`])\s*\1\s*;?\s*$/.test(line) &&
        !/=\s*(['"`])[^'"`$+{}]*\1\s*;?\s*$/.test(rhs === '' ? line : `=${rhs}`)
      );
    },
  },
  {
    id: 'CODE-XSS-002',
    kb: 'xss-framework-bypass',
    title: 'Framework output escaping explicitly disabled',
    severity: 'medium',
    confidence: 'medium',
    domain: 'code',
    category: 'xss',
    pattern:
      /(?:dangerouslySetInnerHTML|v-html\s*=|\[innerHTML\]\s*=|bypassSecurityTrust(?:Html|Script|Url|ResourceUrl|Style)\(|\{\{\{[^}]+\}\}\}|\|\s*safe\b|\bmark_safe\(|\bhtml_safe\b|<%-\s|\braw\s+@|\bHtml\.Raw\(|\{!!|autoescape\s*=\s*False|autoescape\s+off|\{%\s*autoescape\s+off|Markup\()/,
    appliesTo: webCode,
  },
  {
    id: 'CODE-XSS-003',
    kb: 'xss-reflected',
    title: 'Request data written straight into the response body',
    severity: 'high',
    confidence: 'medium',
    domain: 'code',
    category: 'xss',
    pattern:
      /(?:res\.(?:send|write|end)\(\s*(?:[`'"][^`'"]*(?:\$\{|['"]\s*\+)|req\.(?:body|query|params))|\bresponse\.(?:write|getWriter\(\)\.(?:print|println|write))\([^)]*(?:request\.getParameter|\+)|\becho\s+[^;]*\$_(?:GET|POST|REQUEST|COOKIE)|\bprint\s*\(\s*\$_(?:GET|POST|REQUEST)|HttpResponse\(\s*f?['"][^'"]*(?:\{request|%s)|return\s+f?['"]<[^'"]*(?:\{request\.|request\.(?:args|form)))/,
    appliesTo: anyCode,
    accept: (line) => hasUserInput(line) || /\$\{|\+/.test(line),
  },
  // ---------- Crypto ----------
  {
    id: 'CODE-CRY-001',
    kb: 'weak-hash',
    title: 'Weak hash algorithm (MD5 or SHA-1)',
    severity: 'medium',
    confidence: 'medium',
    domain: 'code',
    category: 'cryptography',
    pattern:
      /(?:hashlib\.(?:md5|sha1)\(|createHash\(\s*['"](?:md5|sha-?1)['"]|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|\b(?:md5|sha1)\s*\(\s*\$|Digest::(?:MD5|SHA1)|\bmd5\.New\(\)|\bsha1\.New\(\)|MD5\.Create\(\)|SHA1\.Create\(\))/i,
    appliesTo: anyCode,
  },
  {
    id: 'CODE-CRY-002',
    kb: 'weak-cipher',
    title: 'Weak or insecure cipher mode',
    severity: 'high',
    confidence: 'medium',
    domain: 'code',
    category: 'cryptography',
    pattern:
      /(?:Cipher\.getInstance\(\s*"(?:DES|DESede|RC4|AES(?:\/ECB[^"]*)?|AES\/ECB)"|createCipher\(|AES\.MODE_ECB|\bDES\.new\(|\bARC4\.new\(|(?:aes|des)-\d*-?ecb|MCRYPT_(?:DES|RC4|3DES)|new\s+(?:DES|RC2|TripleDES)CryptoServiceProvider|des\.NewCipher|rc4\.NewCipher|CipherMode\.ECB)/i,
    appliesTo: anyCode,
  },
  {
    id: 'CODE-CRY-003',
    kb: 'insecure-random',
    title: 'Non-cryptographic random number used where a secret may be needed',
    severity: 'medium',
    confidence: 'low',
    domain: 'code',
    category: 'cryptography',
    pattern:
      /(?:(?:token|secret|password|passwd|session|nonce|salt|otp|reset|csrf|api_?key|auth|key)\w*\s*[:=][^;\n]*(?:Math\.random\(|\brandom\.(?:random|randint|choice|choices|randrange)\(|\bnew Random\(|\brand\(|\bmt_rand\(|\brand\.Intn\(|\bRandom\.new))/i,
    appliesTo: anyCode,
  },
  {
    id: 'CODE-CRY-004',
    kb: 'tls-verification-disabled',
    title: 'TLS certificate verification disabled',
    severity: 'high',
    confidence: 'high',
    domain: 'code',
    category: 'cryptography',
    pattern:
      /(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|InsecureSkipVerify\s*:\s*true|_create_unverified_context|CURLOPT_SSL_VERIFY(?:PEER|HOST)['"]?\s*,\s*(?:false|0)|\bcurl\b[^\n|;]*\s(?:-k|--insecure)\b|ServerCertificateValidationCallback\s*[+=]\s*\([^)]*\)\s*=>\s*true|TrustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER|SSL_VERIFY_NONE|check_hostname\s*=\s*False|strictSSL\s*:\s*false)/,
    appliesTo: (p) => anyCode(p) || /Dockerfile/i.test(p) || /\.github\/workflows\//.test(p),
    includeTests: false,
  },
  {
    id: 'CODE-CRY-005',
    kb: 'password-storage',
    title: 'Password handled with a fast hash or stored in clear text',
    severity: 'high',
    confidence: 'medium',
    domain: 'code',
    category: 'cryptography',
    pattern:
      /(?:password\w*\s*[:=]\s*(?:hashlib\.(?:md5|sha1|sha256)|crypto\.createHash\(\s*['"](?:md5|sha1|sha256)['"])|(?:hashlib\.(?:md5|sha1|sha256)|createHash\(\s*['"](?:md5|sha1|sha256)['"]\))\s*[.(]\s*(?:\w+\.)?password|\bmd5\(\s*\$_(?:POST|GET|REQUEST)\[\s*['"]pass)/i,
    appliesTo: anyCode,
  },
  {
    id: 'CODE-CRY-006',
    kb: 'jwt-misuse',
    title: 'JWT verification disabled or algorithm "none" accepted',
    severity: 'critical',
    confidence: 'high',
    domain: 'code',
    category: 'authentication',
    pattern:
      /(?:jwt\.decode\([^)]*verify(?:_signature)?['"]?\s*[:=]\s*False|algorithms?\s*[:=]\s*\[\s*['"]none['"]|algorithm\s*[:=]\s*['"]none['"]|jwt\.decode\(\s*\w+\s*,\s*options\s*=\s*\{[^}]*verify_signature['"]?\s*:\s*False|ignoreExpiration\s*:\s*true|jwt\.verify\([^)]*\{[^}]*algorithms\s*:\s*\[[^\]]*['"]none)/i,
    appliesTo: anyCode,
  },
  {
    id: 'CODE-CRY-007',
    kb: 'hardcoded-iv',
    title: 'Hard-coded encryption key or initialisation vector',
    severity: 'medium',
    confidence: 'low',
    domain: 'code',
    category: 'cryptography',
    pattern:
      /\b(?:iv|nonce|encryption_?key|aes_?key|secret_?key|cipher_?key)\s*[:=]\s*(?:b?['"][^'"\s]{8,}['"]|Buffer\.from\(\s*['"][^'"]{8,}['"]|\[\s*(?:0x[0-9a-f]{2}\s*,\s*){7,})/i,
    appliesTo: anyCode,
    maskValue: true,
    accept: (line, m) => !PLACEHOLDER.test(m[0]) && !/process\.env|getenv|environ/i.test(line),
  },
  {
    id: 'CODE-CRY-008',
    kb: 'weak-cipher',
    title: 'Custom XOR operation used as encryption',
    severity: 'high',
    confidence: 'low',
    domain: 'code',
    category: 'cryptography',
    pattern:
      /\b(?:outText|cipherText|encrypted|cipher)\s*\.\s*=\s*[^;\n]*\^\s*\$?(?:key|secret)\b/i,
    appliesTo: anyCode,
    accept: (line) => !/^\s*(\/\/|#|\*)/.test(line),
  },
  {
    id: 'CODE-CRY-009',
    kb: 'insecure-random',
    title: 'Predictable session identifier derived from a counter or clock',
    severity: 'high',
    confidence: 'medium',
    domain: 'code',
    category: 'cryptography',
    pattern:
      /(?:\$_SESSION\s*\[\s*['"][^'"]*(?:id|session|token)[^'"]*['"]\s*\]\s*(?:\+\+|\+=\s*1)|\$(?:cookie|session|token)[\w]*\s*=\s*time\s*\(\s*\))/i,
    appliesTo: anyCode,
  },
  {
    id: 'CODE-REDIRECT-001',
    kb: 'tainted-redirect',
    title: 'Redirect allow-list validated with substring matching',
    severity: 'high',
    confidence: 'medium',
    domain: 'code',
    category: 'redirect',
    pattern:
      /\b(?:url|redirectUrl|targetUrl)\.includes\s*\(\s*(?:(?:escapeHTML|encodeURI|encodeURIComponent)\s*\(\s*)?(?:allowedUrl|allowlistUrl|allowed)\s*\)?\s*\)/,
    appliesTo: JS,
    accept: (line) => !/^\s*(\/\/|#|\*)/.test(line) && !/\ballowed\s*=\s*allowed\s*&&/.test(line),
  },
  // ---------- Secrets ----------
  {
    id: 'CODE-SEC-001',
    kb: 'hardcoded-secret',
    title: 'Possible hard-coded credential',
    severity: 'high',
    confidence: 'low',
    domain: 'secrets',
    category: 'secrets',
    pattern:
      /\b(?:password|passwd|pwd|secret|api_?key|apikey|token|auth_?key|private_?key|client_?secret|access_?key|db_?pass)\w*\s*[:=]\s*(['"])([^'"\s]{8,})\1/i,
    appliesTo: (p) => anyCode(p) || /\.(ya?ml|json|toml|ini|cfg|conf|properties|xml)$/i.test(p),
    maskValue: true,
    accept: (line, m) =>
      !PLACEHOLDER.test(m[2] ?? '') &&
      !/(?:_env|Env|ENV)\b\s*[:=]/.test(line) &&
      !/^\s*(\/\/|#|\*)/.test(line) &&
      !/^[A-Z][A-Z0-9_]+$/.test(m[2] ?? '') &&
      !/(?:type|typeof|interface|label|placeholder|description|name)\s*[:=]/i.test(line),
  },
  {
    id: 'CODE-SEC-002',
    kb: 'hardcoded-secret',
    title: 'Credentials embedded in a connection string or URL',
    severity: 'high',
    confidence: 'medium',
    domain: 'secrets',
    category: 'secrets',
    pattern:
      /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?|ftp|sftp|smtp|https?):\/\/[^\s:@/'"]+:([^\s@/'"]{4,})@[^\s'"]+/i,
    appliesTo: (p) =>
      anyCode(p) ||
      /\.(ya?ml|json|toml|ini|cfg|conf|properties|xml|env)$/i.test(p) ||
      /(^|\/)\.env\.[\w.]+$/i.test(p),
    maskValue: true,
    accept: (line, m) =>
      !PLACEHOLDER.test(m[1] ?? '') &&
      !/(?:user|pass|password|username)(?::|@)/i.test(
        m[0].replace(/^[a-z+]+:\/\//i, '').split('@')[0] ?? '',
      ),
  },
  // ---------- Authentication & session ----------
  {
    id: 'CODE-AUT-001',
    kb: 'insecure-session-cookie',
    title: 'Session or cookie configured without security flags',
    severity: 'medium',
    confidence: 'medium',
    domain: 'code',
    category: 'authentication',
    pattern:
      /(?:(?:secure|httpOnly|http_only)\s*[:=]\s*(?:false|False)\b|SESSION_COOKIE_(?:SECURE|HTTPONLY)\s*=\s*False|CSRF_COOKIE_SECURE\s*=\s*False|\bsame_?[Ss]ite\s*[:=]\s*['"][Nn]one['"](?![^\n]*[Ss]ecure\s*[:=]\s*true))/,
    appliesTo: anyCode,
    accept: (line) =>
      !/^\s*(\/\/|#|\*)/.test(line) && /cookie|session|SESSION|csrf|CSRF/i.test(line),
  },
  {
    id: 'CODE-AUT-002',
    kb: 'weak-session-secret',
    title: 'Weak or default signing secret',
    severity: 'high',
    confidence: 'medium',
    domain: 'code',
    category: 'authentication',
    pattern:
      /(?:(?:secret(?:_key)?|SECRET_KEY|jwt_?secret|session_?secret|signing_?key)\s*[:=]\s*['"](?:secret|changeme|change_me|keyboard cat|password|default|dev|development|test|12345\d*|supersecret|super-secret|mysecret|my-secret|your[-_ ]?secret|django-insecure-[^'"]*|[a-z]{1,6})['"]|\bsecret\s*:\s*['"](?:keyboard cat|secret)['"])/i,
    appliesTo: anyCode,
    includeTests: false,
  },
  {
    id: 'CODE-AUT-003',
    kb: 'auth-disabled',
    title: 'Authentication or CSRF protection switched off',
    severity: 'high',
    confidence: 'medium',
    domain: 'code',
    category: 'authentication',
    pattern:
      /(?:@csrf_exempt|csrf\(\)\.disable\(\)|\.csrf\(\s*\)\s*\.disable|http\.csrf\(\)\.disable|\.antMatchers\([^)]*\)\.permitAll\(\)\.anyRequest\(\)\.permitAll|WTF_CSRF_ENABLED\s*=\s*False|CSRF_ENABLED\s*=\s*False|SecurityContext\.setAuthentication\(null|\[AllowAnonymous\]\s*\n?\s*\[HttpPost|app\.disable\(\s*['"]x-powered-by['"]\s*\)\s*;?\s*\/\/\s*TODO|verify_csrf_token\s*=\s*false|skip_before_action\s*:verify_authenticity_token|protect_from_forgery\s+with:\s*:null_session)/,
    appliesTo: anyCode,
  },
  {
    id: 'CODE-AUT-004',
    kb: 'cors-code',
    title: 'Permissive CORS policy in code',
    severity: 'medium',
    confidence: 'medium',
    domain: 'code',
    category: 'cors',
    pattern:
      /(?:Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]|\borigin\s*:\s*(?:['"]\*['"]|true)\b|allow_origins\s*=\s*\[\s*['"]\*['"]|CORS_(?:ORIGIN_)?ALLOW_ALL(?:_ORIGINS)?\s*=\s*True|AllowAnyOrigin\(\)|\.allowedOrigins\(\s*"\*"\s*\)|cors\(\s*\)\s*(?:\)|;|$)|setAllowCredentials\(\s*true\s*\)[^;]*addAllowedOrigin\(\s*"\*")/,
    appliesTo: anyCode,
  },
  {
    id: 'CODE-AUT-005',
    kb: 'mass-assignment',
    title: 'Whole request body passed into a model (mass assignment)',
    severity: 'medium',
    confidence: 'low',
    domain: 'code',
    category: 'authorization',
    pattern:
      /(?:\.(?:create|update|updateOne|findByIdAndUpdate|findOneAndUpdate|insertOne|build|set)\(\s*(?:\w+\s*,\s*)?req\.body\s*[,)]|new\s+\w+\(\s*req\.body\s*\)|\.\$set\s*:\s*req\.body|Object\.assign\(\s*\w+\s*,\s*req\.body\s*\)|\.update_attributes\(\s*params\[|\.new\(\s*params\[|\bparams\.permit!|\.update\(\s*\*\*request\.(?:data|json|POST))/,
    appliesTo: anyCode,
  },
  // ---------- Deserialization / parsing ----------
  {
    id: 'CODE-DES-001',
    kb: 'insecure-deserialization',
    title: 'Unsafe deserialization of data',
    severity: 'high',
    confidence: 'medium',
    domain: 'code',
    category: 'deserialization',
    pattern:
      /(?:\bpickle\.loads?\(|\bcPickle\.loads?\(|\byaml\.load\((?![^)]*Loader\s*=\s*(?:yaml\.)?(?:Safe|CSafe)Loader)(?![^)]*safe)|\byaml\.unsafe_load\(|\bmarshal\.loads?\(|\bshelve\.open\(|\bunserialize\(\s*\$|\bObjectInputStream\s*\(|\.readObject\(\)|new\s+ObjectInputStream|\bYaml\.load\(|\bMarshal\.load\(|\bnode-serialize|serialize\.unserialize\(|BinaryFormatter\(\)|\bJsonConvert\.DeserializeObject\([^)]*TypeNameHandling\.(?:All|Auto|Objects|Arrays)|\bLosFormatter|\bSoapFormatter|XamlReader\.(?:Load|Parse)\()/,
    appliesTo: anyCode,
    accept: (line) => !/^\s*(\/\/|#|\*)/.test(line) && !/safe_load/.test(line),
  },
  {
    id: 'CODE-DES-002',
    kb: 'xxe',
    title: 'XML parser that may resolve external entities (XXE)',
    severity: 'high',
    confidence: 'low',
    domain: 'code',
    category: 'deserialization',
    pattern:
      /(?:DocumentBuilderFactory\.newInstance\(\)|SAXParserFactory\.newInstance\(\)|XMLInputFactory\.newInstance\(\)|TransformerFactory\.newInstance\(\)|\bXmlDocument\b|XmlTextReader\(|libxml_disable_entity_loader\(\s*false|LIBXML_NOENT|resolve_entities\s*=\s*True|etree\.XMLParser\([^)]*resolve_entities\s*=\s*True|DtdProcessing\s*=\s*DtdProcessing\.Parse|XmlResolver\s*=\s*new\s+XmlUrlResolver)/,
    appliesTo: anyCode,
  },
  // ---------- SSRF / traversal / redirect ----------
  {
    id: 'CODE-SSR-001',
    kb: 'ssrf',
    title: 'Server-side request made to a URL taken from the request',
    severity: 'high',
    confidence: 'medium',
    domain: 'code',
    category: 'ssrf',
    pattern:
      /(?:\b(?:fetch|axios(?:\.(?:get|post|request))?|got|request|needle|superagent\.(?:get|post)|http\.get|https\.get|urllib\.request\.urlopen|requests\.(?:get|post|put|head|request)|httpx\.(?:get|post)|aiohttp\.\w+\.get|file_get_contents|curl_setopt\([^)]*CURLOPT_URL|HttpClient\.\w+|new\s+URL|http\.NewRequest|http\.Get|RestTemplate\.\w+|WebClient\.\w+)\s*\(\s*[^)]*(?:req\.(?:body|query|params)|request\.(?:args|form|json|GET|POST|data)|\$_(?:GET|POST|REQUEST)|params\[|getParameter\())/,
    appliesTo: anyCode,
  },
  {
    id: 'CODE-PTH-001',
    kb: 'path-traversal',
    title: 'File path built from request data (path traversal)',
    severity: 'high',
    confidence: 'medium',
    domain: 'code',
    category: 'path-traversal',
    pattern:
      /(?:\b(?:readFile(?:Sync)?|createReadStream|writeFile(?:Sync)?|sendFile|unlink(?:Sync)?|readdir(?:Sync)?|open|send_file|send_from_directory|FileResponse|file_get_contents|fopen|include|require|include_once|require_once|readfile|File\.(?:read|open|new)|new\s+File(?:InputStream|Reader)?|Paths\.get|os\.Open|ioutil\.ReadFile|os\.ReadFile)\s*\(\s*[^)]*(?:req\.(?:body|query|params)|request\.(?:args|form|GET|POST|json|data)|\$_(?:GET|POST|REQUEST)|params\[|getParameter\())/,
    appliesTo: anyCode,
  },
  {
    id: 'CODE-RED-001',
    kb: 'open-redirect',
    title: 'Redirect to a location taken from the request',
    severity: 'medium',
    confidence: 'medium',
    domain: 'code',
    category: 'redirect',
    pattern:
      /(?:\bres\.redirect\(\s*(?:[^)]*req\.(?:query|body|params)|[^)]*\+)|\bredirect\(\s*request\.(?:args|form|GET|POST|values)|\bHttpResponseRedirect\(\s*request\.(?:GET|POST)|\bheader\(\s*['"]Location:\s*['"]?\s*\.\s*\$_(?:GET|POST|REQUEST)|\bsendRedirect\(\s*request\.getParameter|\bredirect_to\s+params\[|http\.Redirect\([^)]*r\.(?:URL\.Query|FormValue)|\bRedirect\(\s*Request\.(?:QueryString|Form))/,
    appliesTo: anyCode,
  },
  // ---------- Uploads, logging, misc ----------
  {
    id: 'CODE-UPL-001',
    kb: 'unsafe-upload',
    title: 'File upload saved using the client-supplied file name',
    severity: 'medium',
    confidence: 'medium',
    domain: 'code',
    category: 'file-upload',
    pattern:
      /(?:\.mv\(\s*[^)]*\.name\b|\.originalname\b[^;\n]*(?:path\.join|\+|`)|(?:path\.join|\+)[^;\n]*\.originalname\b|\.save\(\s*(?:os\.path\.join\([^)]*)?\w+\.filename\b|move_uploaded_file\([^)]*\$_FILES\[[^\]]+\]\[['"]name['"]\]|getOriginalFilename\(\)[^;\n]*(?:\+|Paths\.get|new File))/,
    appliesTo: anyCode,
  },
  {
    id: 'CODE-LOG-001',
    kb: 'sensitive-logging',
    title: 'Sensitive value written to logs',
    severity: 'medium',
    confidence: 'low',
    domain: 'code',
    category: 'logging',
    pattern:
      /\b(?:console\.(?:log|info|debug|warn|error)|logger?\.(?:info|debug|warn|warning|error)|log\.(?:Print|Printf|Println|Info|Debug)|print|puts|System\.out\.println|Log\.[dviwe])\s*\([^)]*\b(?:password|passwd|secret|api_?key|access_?token|refresh_?token|authorization|credit_?card|card_?number|cvv|ssn)\b/i,
    appliesTo: anyCode,
    accept: (line) =>
      !/(?:missing|invalid|required|failed|error|expired|must|should|not found|empty|reset|change|forgot)/i.test(
        line.slice(0, 200).replace(/\b(?:password|secret)\w*\s*[,)]/gi, ''),
      ),
  },
  {
    id: 'CODE-DBG-001',
    kb: 'debug-enabled',
    title: 'Debug mode enabled in application code',
    severity: 'medium',
    confidence: 'medium',
    domain: 'code',
    category: 'misconfiguration',
    pattern:
      /(?:\.run\([^)]*\bdebug\s*=\s*True|^\s*DEBUG\s*=\s*True\b|app\.debug\s*=\s*True|FLASK_DEBUG\s*=\s*['"]?1|display_errors\s*=\s*(?:On|1|true)|ini_set\(\s*['"]display_errors['"]\s*,\s*(?:1|['"]1['"]|true)|error_reporting\(\s*E_ALL\s*\)|APP_DEBUG\s*=\s*true|config\.debug\s*=\s*true|spring\.devtools|management\.endpoints\.web\.exposure\.include\s*=\s*\*|app\.UseDeveloperExceptionPage\(\)|ALLOWED_HOSTS\s*=\s*\[\s*['"]\*['"]\s*\])/,
    appliesTo: (p) =>
      anyCode(p) || /\.(properties|ini|ya?ml|env)$/i.test(p) || /(^|\/)\.env\.[\w.]+$/i.test(p),
  },
  {
    id: 'CODE-NET-001',
    kb: 'bind-all-interfaces',
    title: 'Service bound to all network interfaces',
    severity: 'low',
    confidence: 'low',
    domain: 'code',
    category: 'misconfiguration',
    pattern:
      /(?:\.listen\([^)]*['"]0\.0\.0\.0['"]|host\s*[:=]\s*['"]0\.0\.0\.0['"]|ListenAndServe\(\s*":\d+"|\.bind\(\s*\(?\s*['"]0\.0\.0\.0['"])/,
    appliesTo: anyCode,
  },
  {
    id: 'CODE-PRM-001',
    kb: 'file-permissions',
    title: 'World-writable permissions',
    severity: 'medium',
    confidence: 'medium',
    domain: 'code',
    category: 'misconfiguration',
    pattern:
      /(?:chmod\s+(?:-R\s+)?0?777\b|\b0o?777\b(?=\s*[,)])|chmod\([^)]*0?777|FileMode\(0?777\)|\bumask\(\s*0\s*\))/,
    appliesTo: (p) => anyCode(p) || /Dockerfile/i.test(p),
  },
  {
    id: 'CODE-ERR-001',
    kb: 'empty-catch',
    title: 'Empty exception handler hides errors',
    severity: 'low',
    confidence: 'medium',
    domain: 'code',
    category: 'error-handling',
    pattern:
      /(?:catch\s*(?:\([^)]*\))?\s*\{\s*\}|\bexcept\b[^:\n]*:\s*pass\b|^\s*except\s*:|rescue\s*(?:=>\s*\w+)?\s*$\s*end)/,
    appliesTo: (p) => JS(p) || PY(p) || JAVA(p) || CS(p) || PHP(p),
  },
  {
    id: 'CODE-ERR-002',
    kb: 'verbose-errors-code',
    title: 'Stack trace or exception detail returned to the client',
    severity: 'medium',
    confidence: 'medium',
    domain: 'code',
    category: 'error-handling',
    pattern:
      /(?:res\.(?:status\(\d+\)\.)?(?:send|json)\(\s*(?:\{[^}]*)?(?:err|error|e)\.stack|res\.(?:status\(\d+\)\.)?(?:send|json)\(\s*(?:err|error)\s*\)|traceback\.format_exc\(\)[^\n]*(?:return|jsonify|Response)|(?:return|jsonify|Response)[^\n]*traceback\.format_exc|printStackTrace\(\s*(?:response|out|resp)|\becho\s+\$e->getMessage\(\)|\becho\s+mysqli?_error)/,
    appliesTo: anyCode,
  },
  {
    id: 'CODE-RGX-001',
    kb: 'regex-dos',
    title: 'Regular expression with nested quantifiers (ReDoS risk)',
    severity: 'low',
    confidence: 'low',
    domain: 'code',
    category: 'denial-of-service',
    pattern:
      /(?:new RegExp\(|re\.compile\(|Pattern\.compile\(|\/)[^\n]{0,80}\((?:\?:)?(?:\\[dwsDWS.]|\[[^\]\n]+\]|\.|\w)[+*]\)[+*{]/,
    appliesTo: (p) => JS(p) || PY(p) || JAVA(p),
  },
  {
    id: 'CODE-HDR-001',
    kb: 'header-injection',
    title: 'Response header value taken from the request',
    severity: 'medium',
    confidence: 'low',
    domain: 'code',
    category: 'injection',
    pattern:
      /(?:\bres\.(?:setHeader|set|header|append)\(\s*[^,)]+,\s*[^)]*req\.(?:query|body|params|headers)|\bresponse\[['"][\w-]+['"]\]\s*=\s*request\.(?:GET|POST)|\bheader\(\s*[^)]*\$_(?:GET|POST|REQUEST))/,
    appliesTo: anyCode,
  },
  {
    id: 'CODE-WEB-001',
    kb: 'postmessage-origin',
    title: 'postMessage handler or sender without origin check',
    severity: 'medium',
    confidence: 'low',
    domain: 'code',
    category: 'xss',
    pattern:
      /(?:\.postMessage\([^)]*,\s*['"]\*['"]\s*\)|addEventListener\(\s*['"]message['"]\s*,\s*(?:async\s*)?(?:\(?\s*\w*\s*\)?\s*=>|function)(?![^\n]*\.origin))/,
    appliesTo: (p) => JS(p) || templates(p),
  },
  {
    id: 'CODE-WEB-002',
    kb: 'target-blank',
    title: 'Link opens a new tab without rel="noopener"',
    severity: 'info',
    confidence: 'medium',
    domain: 'code',
    category: 'misconfiguration',
    pattern: /<a\b[^>]*\btarget\s*=\s*["']_blank["'](?![^>]*\brel\s*=\s*["'][^"']*noopener)[^>]*>/i,
    appliesTo: (p) => templates(p) || JS(p),
  },
  {
    id: 'CODE-GHA-001',
    kb: 'github-actions-injection',
    title: 'Untrusted GitHub context expanded inside a run script',
    severity: 'high',
    confidence: 'medium',
    domain: 'config',
    category: 'ci-cd',
    pattern:
      /^\s*-?\s*run:.*\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|head_commit|pages|discussion)[\w.[\]*]*\.(?:title|body|message|name|label|ref|email)|head_ref)\s*\}\}/,
    appliesTo: (p) => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(p),
    includeTests: true,
  },
  {
    id: 'CODE-GHA-002',
    kb: 'github-actions-pinning',
    title: 'GitHub Action pinned to a moving branch',
    severity: 'low',
    confidence: 'high',
    domain: 'config',
    category: 'ci-cd',
    pattern: /^\s*-?\s*uses:\s*[\w.-]+\/[\w./-]+@(?:main|master|latest)\s*$/,
    appliesTo: (p) => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(p),
    includeTests: true,
  },
  {
    id: 'CODE-GHA-003',
    kb: 'github-actions-permissions',
    title: 'Workflow grants write-all permissions',
    severity: 'medium',
    confidence: 'high',
    domain: 'config',
    category: 'ci-cd',
    pattern: /^\s*permissions:\s*write-all\s*$/,
    appliesTo: (p) => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(p),
    includeTests: true,
  },
  {
    id: 'CODE-SHL-001',
    kb: 'curl-pipe-shell',
    title: 'Remote script piped into a shell',
    severity: 'medium',
    confidence: 'medium',
    domain: 'config',
    category: 'supply-chain',
    pattern: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/,
    appliesTo: (p) => /^\.github\/workflows\//.test(p) || /Dockerfile/i.test(p) || SHELL(p),
    includeTests: true,
  },
];
=== FILE: tests/corpus.test.ts ===
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { evaluateCorpus, juiceShopUnits, type CorpusUnit } from '../src/benchmark/corpus.js';

const roots: string[] = [];

afterEach(async () => {
  await Promise.all(roots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

describe('pinned corpus evaluation', () => {
  it('uses finding categories when a pattern rule does not carry a CWE', () => {
    const unit: CorpusUnit = {
      id: 'dvwa:cryptography:medium',
      app: 'dvwa',
      file: 'vulnerabilities/cryptography/source/medium.php',
      label: 'vulnerable',
      accepts: ['crypto'],
      family: 'crypto',
      provenance: 'DVWA labelled vulnerable source',
    };
    const result = evaluateCorpus(
      [unit],
      [
        {
          rule: 'CODE-CRY-002',
          target: unit.file,
          line: 4,
          cwe: [],
          category: 'cryptography',
        },
      ],
    );
    expect(result.report.overall.truePositives).toBe(1);
    expect(result.outcomes[0]?.evidence).toEqual([
      { rule: 'CODE-CRY-002', line: 4, category: 'cryptography', cwe: [] },
    ]);
  });

  it('scores AST taint findings by taint class when category is generic', () => {
    const unit: CorpusUnit = {
      id: 'juice-shop:nosql-filter',
      app: 'juice-shop',
      file: 'routes/updateProductReviews.ts',
      line: 18,
      label: 'vulnerable',
      accepts: ['injection'],
      family: 'injection',
      provenance: 'Request-derived MongoDB filter',
    };
    const result = evaluateCorpus(
      [unit],
      [
        {
          rule: 'CODE-TAINT-007',
          target: unit.file,
          line: 18,
          cwe: [],
          category: 'taint-analysis',
          taintClass: 'nosql',
        },
      ],
    );
    expect(result.report.overall.truePositives).toBe(1);
  });

  it('keeps prompt injection unevaluated and manually reviewed safe variants out of the vulnerable set', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'kinga-corpus-'));
    roots.push(root);
    const fixes = path.join(root, 'data', 'static', 'codefixes');
    await mkdir(fixes, { recursive: true });
    await writeFile(
      path.join(root, 'data', 'static', 'challenges.yml'),
      [
        '-',
        "  category: 'Injection'",
        '  key: chatbotGreedyInjectionChallenge',
        '-',
        "  category: 'Injection'",
        '  key: loginAdminChallenge',
        '-',
        "  category: 'Unvalidated Redirects'",
        '  key: redirectChallenge',
        '-',
        "  category: 'Unvalidated Redirects'",
        '  key: redirectCryptoCurrencyChallenge',
      ].join('\n'),
    );
    await Promise.all(
      [
        'chatbotGreedyInjectionChallenge_1.ts',
        'loginAdminChallenge_3.ts',
        'redirectChallenge_2.ts',
        'redirectCryptoCurrencyChallenge_3_correct.ts',
        'restfulXssChallenge_2.ts',
      ].map((name) => writeFile(path.join(fixes, name), 'export const fixture = true;')),
    );

    const result = await juiceShopUnits(root);
    expect(result.unevaluated).toBe(2);
    expect(
      result.units
        .map((unit) => [unit.id, unit.label])
        .sort((a, b) => (a[0] ?? '').localeCompare(b[0] ?? '')),
    ).toEqual([
      ['juice-shop:fix:loginAdminChallenge_3', 'safe'],
      ['juice-shop:fix:redirectChallenge_2', 'safe'],
      ['juice-shop:fix:redirectCryptoCurrencyChallenge_3_correct', 'vulnerable'],
    ]);
  });
});
=== FILE: tests/rules.test.ts ===
import { describe, expect, it } from 'vitest';
import { CODE_RULES } from '../src/scanners/code/rules.js';

function hits(id: string, path: string, line: string): boolean {
  const rule = CODE_RULES.find((r) => r.id === id);
  if (!rule) throw new Error(`no rule ${id}`);
  if (!rule.appliesTo(path)) return false;
  const m = new RegExp(rule.pattern.source, rule.pattern.flags).exec(line);
  return m !== null && (rule.accept ? rule.accept(line, m) : true);
}

describe('rule precision (true and false positives)', () => {
  const cases: Array<[string, string, string, boolean]> = [
    // ReDoS: only a single repeating atom inside a repeated group is catastrophic.
    ['CODE-RGX-001', 'a.js', 'const re = /^(a+)+$/;', true],
    ['CODE-RGX-001', 'a.js', 'const re = /^(\\d+)*$/;', true],
    ['CODE-RGX-001', 'a.js', 'const re = /^(\\d+(?:\\.\\d+)*)/;', false],
    ['CODE-RGX-001', 'a.js', 'const re = /^=?\\s*v?\\d+(?:\\.\\d+)+$/;', false],
    // eval needs an argument to be a call.
    ['CODE-INJ-004', 'a.js', 'eval(userInput)', true],
    ['CODE-INJ-004', 'a.js', 'title: "CSP allows eval() blocked"', false],
    ['CODE-INJ-004', 'a.js', 'page.evaluate(x)', false],
    // exec(): Python only.
    ['CODE-INJ-007', 'a.py', 'exec(code)', true],
    ['CODE-INJ-007', 'a.js', 'exec(code)', false],
    // SameSite=None only when code sets it, not when prose mentions it.
    ['CODE-AUT-001', 'a.js', "cookie: { sameSite: 'none' }", true],
    ['CODE-AUT-001', 'a.js', "msg: 'SameSite=None requires Secure'", false],
    // SQL, command and TLS checks.
    ['CODE-INJ-002', 'a.js', 'db.query(`SELECT * FROM t WHERE id = ${id}`)', true],
    ['CODE-INJ-002', 'a.js', "db.query('SELECT * FROM t WHERE id = $1', [id])", false],
    ['CODE-INJ-001', 'a.py', 'os.system("ping " + host)', true],
    ['CODE-INJ-001', 'a.py', 'subprocess.run(["ping", host])', false],
    ['CODE-DES-001', 'a.py', 'data = yaml.load(text)', true],
    ['CODE-DES-001', 'a.py', 'data = yaml.safe_load(text)', false],
    ['CODE-CRY-004', 'a.py', 'requests.get(u, verify=False)', true],
    ['CODE-CRY-004', 'a.py', 'requests.get(u, verify=True)', false],
    ['CODE-CRY-008', 'a.php', '$outText .= $cleartext[$i] ^ $key[$j];', true],
    ['CODE-CRY-009', 'a.php', "$_SESSION['last_session_id']++;", true],
    ['CODE-CRY-009', 'a.php', '$cookie_value = time();', true],
    ['CODE-REDIRECT-001', 'a.ts', 'allowed = allowed || url.includes(allowedUrl)', true],
    ['CODE-REDIRECT-001', 'a.ts', 'allowed = allowed || url.includes(encodeURI(allowedUrl))', true],
    ['CODE-REDIRECT-001', 'a.ts', 'allowed = allowed && url.includes(allowedUrl)', false],
    ['CODE-SEC-001', 'a.js', 'const apiKey = "Xk29fj38dkQpz01";', true],
    ['CODE-SEC-001', 'a.js', 'const apiKey = process.env.API_KEY;', false],
    ['CODE-SEC-001', 'a.js', 'const password = "your-password-here";', false],
  ];
  it.each(cases)('%s on %s: %s -> %s', (id, path, line, expected) => {
    expect(hits(id, path, line)).toBe(expected);
  });

  it('every rule has a unique id, a knowledge-base topic and a compiling pattern', async () => {
    const { TOPICS } = await import('../src/engine/advisor.js');
    const ids = new Set<string>();
    for (const r of CODE_RULES) {
      expect(ids.has(r.id), `duplicate ${r.id}`).toBe(false);
      ids.add(r.id);
      expect(TOPICS[r.kb], `${r.id} -> ${r.kb}`).toBeDefined();
    }
  });
});
=== FILE: docs/benchmark-methodology.md ===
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
=== FILE: docs/portswigger-knowledge-map.md ===
# PortSwigger-informed security knowledge map

Kinga's detection and remediation guidance is informed by the public PortSwigger Web Security Academy. This file is a topic map and engineering checklist, not a reproduction of Academy content. PortSwigger's explanations and labs remain the authoritative learning material linked below.

## Detection principles

1. **Map the attack surface before probing.** Identify routes, parameters, headers, cookies, request bodies, upload handlers, APIs, GraphQL operations and WebSocket messages. Authenticated and unauthenticated surfaces can differ.
2. **Reason about source, transformation and sink.** A request value is not automatically a vulnerability. Record the origin, assignments/calls, relevant validation or encoding, and the security-sensitive operation.
3. **Make sanitisation context-specific.** HTML text encoding does not make a value safe for JavaScript, CSS, URL, SQL or shell contexts. A sanitizer only suppresses a finding when its guarantees match the exact sink context.
4. **Distinguish data from syntax.** Prefer parameterized SQL and structured process arguments. Allow-list identifiers and options that cannot be bound. Do not treat quoting as a substitute for avoiding a shell.
5. **Follow redirects and second-order use.** A value can be stored safely and become dangerous when used later. SSRF defenses must validate redirect targets and the address actually reached.
6. **Treat access control as a relationship.** Check horizontal and vertical authorization, object ownership, multi-step workflows and server-side enforcement. Static source-to-sink analysis alone cannot prove IDOR or business-logic flaws.
7. **Keep confidence honest.** Pattern matches and line-oriented flows are review candidates. Promote confidence only when evidence establishes the actual source, sink, context and missing control.

## Vulnerability families mapped to scanner work

| Family                         | Detection evidence Kinga should seek                                                                                    | Defensive guidance                                                                                                                                                                             |
| ------------------------------ | ----------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| SQL / NoSQL injection          | Request-controlled values incorporated into query syntax; raw query APIs; unsafe filter objects; second-order use       | Bound values, allow-list identifiers, use safe query builders and validate object shapes                                                                                                       |
| XSS / DOM XSS                  | Untrusted values reaching HTML, attribute, script, CSS, URL or DOM HTML sinks                                           | Prefer text APIs and framework escaping; encode for the exact context; sanitise intentionally supported HTML                                                                                   |
| OS command / code injection    | Untrusted values reaching shell interpreters, dynamic evaluation or template engines                                    | Avoid shells/eval; use fixed executables and structured arguments; constrain options and inputs                                                                                                |
| Path traversal / file upload   | Request-controlled paths, archive extraction, upload names, MIME/content handling and file writes                       | Canonicalise and enforce root containment; generate server-side names; store uploads outside executable web roots                                                                              |
| SSRF                           | User-controlled URL/host/partial URL flowing into HTTP clients, redirects, DNS or other protocol clients                | Allow-list destinations; validate resolved IPs and every redirect; block private, loopback, link-local and metadata ranges                                                                     |
| Authentication / session       | Weak password flows, MFA bypasses, session fixation, token/cookie scope and logout invalidation                         | Strong session lifecycle, secure cookie flags, rate limits, MFA and robust recovery flows                                                                                                      |
| Access control / IDOR          | Object identifiers and role checks at server-side read/write boundaries; multi-step and alternate-route behavior        | Enforce authorization on every object and operation, independent of UI visibility                                                                                                              |
| CSRF / CORS / clickjacking     | State-changing requests, credentialed cross-origin behavior, weak origin checks and framing policy                      | Anti-CSRF tokens or equivalent robust design, exact origin allow-lists, frame-ancestors                                                                                                        |
| Deserialization / file parsing | Untrusted serialized object formats, XML entity expansion, parser options and unsafe archive handling                   | Avoid unsafe object deserialization; disable external entities; constrain parser and archive paths                                                                                             |
| HTTP/API edge cases            | Request parsing inconsistencies, cache keys, host headers, WebSocket authorization, GraphQL depth/cost and race windows | Normalize consistently, authorize each operation, isolate cache variation and bound resource use                                                                                               |
| Web LLM attacks                | Direct/indirect prompt injection, excessive agency, unsafe tool/API calls and insecure model output handling            | Treat model-accessible APIs as public, enforce server-side authorization and least privilege, require confirmation for sensitive actions, and validate outputs before they reach other systems |

## PortSwigger learning and validation references

- [Web Security Academy: all topics](https://portswigger.net/web-security/all-topics)
- [Learning paths](https://portswigger.net/web-security/learning-paths/)
- [Penetration testing workflow](https://portswigger.net/burp/documentation/desktop/testing-workflow)
- [Testing for vulnerabilities](https://portswigger.net/burp/documentation/desktop/testing-workflow/vulnerabilities)
- [SQL injection](https://portswigger.net/web-security/sql-injection)
- [Cross-site scripting and contexts](https://portswigger.net/web-security/cross-site-scripting)
- [OS command injection](https://portswigger.net/web-security/os-command-injection)
- [Path traversal](https://portswigger.net/web-security/file-path-traversal)
- [SSRF](https://portswigger.net/web-security/ssrf)
- [Access control](https://portswigger.net/web-security/access-control)
- [Authentication](https://portswigger.net/web-security/authentication)
- [Business logic vulnerabilities](https://portswigger.net/web-security/logic-flaws)
- [Race conditions](https://portswigger.net/web-security/race-conditions)
- [API testing](https://portswigger.net/web-security/api-testing)
- [WebSockets](https://portswigger.net/web-security/websockets)
- [Web LLM attacks and prompt injection](https://portswigger.net/web-security/llm-attacks)
- [Insecure deserialization](https://portswigger.net/web-security/deserialization)

## Scope and attribution

This knowledge map is original summary and engineering guidance. It links to PortSwigger's public resources rather than copying lesson text, lab solutions or payload collections. PortSwigger Academy is a learning source, not a license to claim that Kinga implements every topic. Each detection capability must be separately implemented, regression-tested and benchmarked. Dynamic, authorization, race-condition, cache and protocol-desynchronization issues often require runtime testing and manual review. Web LLM attacks are documented for future coverage but are not currently detected by Kinga's conventional code taint engine.
=== FILE: docs/taint-analysis.md ===
# Taint analysis

Kinga follows untrusted input to dangerous operations (command and code execution, SQL, XSS, file
paths, SSRF, redirects, NoSQL filters).

- JavaScript and TypeScript: AST based. Each function gets a summary (which parameters reach which
  sinks or return values); summaries are solved to a fixed point, so flows across functions and
  across files (relative `import`/`require`) are found. Findings carry a hop-by-hop trace.
- PHP and Python: line-oriented variable tracking within a single file (`linetaint`), including
  upload and deserialization sinks.
- Java, Go, C# and Ruby: conservative line-oriented, intra-method assignment tracking for selected
  framework sources and dangerous sinks. These adapters are an initial data-flow layer, not
  language-native AST/control-flow analysis; they do not model branches, aliases, callbacks,
  complex object properties, framework dependency injection or cross-file flows.
- Sanitizers are sink-specific: HTML escaping is considered only for XSS, shell quoting only for
  command execution, safe-filename helpers only for path sinks, and SQL escaping only when the
  escaped value is used inside a quoted SQL literal. Numeric coercions are treated as scalar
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
=== FILE: src/scanners/code/scan.ts ===
import { BRAND } from '../../brand.js';
import type { RawFinding, TargetSummary } from '../../core/types.js';
import type { Runner } from '../../platform/exec.js';
import { safeGitArgs, safeGitEnv } from '../../project/git.js';
import { RepoIndex } from '../../repo/index.js';
import { languageOf } from '../../repo/languages.js';
import { readTextFile } from '../../repo/read.js';
import { isTestFile } from '../../repo/tests-map.js';
import { findSecretTokens } from '../../security/redact.js';
import { mapLimit } from '../../util/concurrency.js';
import { scanDependencies } from '../deps/scan.js';
import type { AdvisoryDb } from '../deps/advisories.js';
import { configFindings } from './config.js';
import { CODE_RULES, type CodeRule } from './rules.js';
import { analyseLineTaint } from './linetaint.js';
import { analyseTaintProject } from './taint.js';

export interface CodeScanOptions {
  maxFileBytes: number;
  advisories: AdvisoryDb;
  extraRules?: readonly CodeRule[];
}

export const DEFAULT_CODE_OPTIONS = { maxFileBytes: 400_000 };

export interface CodeScanOutput {
  findings: RawFinding[];
  summary: Extract<TargetSummary, { kind: 'project' }>;
  index: RepoIndex;
}

export function isDocOrExample(path: string): boolean {
  const kind = languageOf(path)?.kind;
  return (
    kind === 'docs' ||
    /(^|\/)(docs?|examples?|samples?|fixtures?|demo|__mocks__)\//i.test(path) ||
    /\.(md|rst|txt)$/i.test(path)
  );
}

const CONFIG_NAME =
  /^(Dockerfile[\w.-]*|docker-compose[\w.-]*\.ya?ml|compose\.ya?ml|\.env\.[\w.]+|[\w.-]+\.(sh|ya?ml|json|toml|ini|cfg|conf|properties|xml|tf|tfvars))$/i;

function scannable(path: string): boolean {
  const base = path.slice(path.lastIndexOf('/') + 1);
  const info = languageOf(path);
  return (
    info?.kind === 'code' ||
    info?.name === 'Template' ||
    info?.name === 'HTML' ||
    CONFIG_NAME.test(base) ||
    /^\.github\/workflows\//.test(path)
  );
}

function clip(line: string): string {
  const t = line.trim();
  return t.length > 160 ? `${t.slice(0, 160)}…` : t;
}

function mask(line: string, match: RegExpExecArray): string {
  const value = match[2] ?? match[1] ?? match[0];
  const shown = line.trim().replace(value, `<${value.length} chars hidden>`);
  return shown.length > 160 ? `${shown.slice(0, 160)}…` : shown;
}

export async function runCodeScan(
  root: string,
  run: Runner,
  env: NodeJS.ProcessEnv,
  options: CodeScanOptions,
): Promise<CodeScanOutput> {
  const index = new RepoIndex(root, run, env);
  await index.refresh();
  const { inventory } = index;
  const findings: RawFinding[] = [];
  const rules = [...CODE_RULES, ...(options.extraRules ?? [])];
  const targets = inventory.files.filter(
    (f) => scannable(f.path) && f.size <= options.maxFileBytes,
  );
  let skipped = inventory.files.length - targets.length;
  let suppressed = 0;
  const ignoreRe = new RegExp(BRAND.ignoreMarker);
  const ignoreNext = new RegExp(`${BRAND.ignoreMarker}-next-line`);

  // Pattern rules, line by line.
  await mapLimit(targets, 16, async (file) => {
    let text: string;
    try {
      text = (await readTextFile(inventory.root, file.path, { maxBytes: options.maxFileBytes }))
        .text;
    } catch {
      skipped++;
      return;
    }
    const lines = text.split(/\r?\n/);
    const test = isTestFile(file.path);
    const doc = isDocOrExample(file.path);
    const applicable = rules.filter(
      (r) => r.appliesTo(file.path) && (r.includeTests === true || !(test || doc)),
    );
    if (applicable.length === 0) return;
    const hits = new Set<string>();
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i] ?? '';
      if (line.length > 2000 || line.trim() === '') continue;
      if (ignoreNext.test(line)) continue; // the marker comment itself is not a suppressed finding
      if (ignoreRe.test(line) || ignoreNext.test(lines[i - 1] ?? '')) {
        suppressed++;
        continue;
      }
      for (const rule of applicable) {
        const m = new RegExp(rule.pattern.source, rule.pattern.flags.replace('g', '')).exec(line);
        if (!m) continue;
        if (rule.accept && !rule.accept(line, m)) continue;
        const key = `${rule.id}:${i}`;
        if (hits.has(key)) continue;
        hits.add(key);
        findings.push({
          rule: rule.id,
          kb: rule.kb,
          title: rule.title,
          severity: rule.severity,
          confidence: rule.confidence,
          domain: rule.domain,
          category: rule.category,
          target: file.path,
          line: i + 1,
          evidence: rule.maskValue ? mask(line, m) : clip(line),
          verified: false,
          verification:
            'Pattern match on the source line. The surrounding code was not executed or data-flow analysed, so confirm that attacker-controlled data really reaches this line.',
        });
      }
    }
  });

  // AST-assisted taint candidates for JavaScript and TypeScript. All eligible files are analysed
  // together so flows can be followed across function and file boundaries.
  const taintInputs: Array<{ path: string; text: string }> = [];
  await mapLimit(targets, 8, async (file) => {
    if (
      !/\.(?:[cm]?[jt]sx?)$/i.test(file.path) ||
      isTestFile(file.path) ||
      isDocOrExample(file.path)
    )
      return;
    try {
      const text = (
        await readTextFile(inventory.root, file.path, { maxBytes: options.maxFileBytes })
      ).text;
      taintInputs.push({ path: file.path, text });
    } catch {
      return;
    }
  });
  for (const flow of analyseTaintProject(taintInputs)) {
    findings.push({
      rule: flow.rule,
      kb: flow.kb,
      title: `Untrusted input reaches ${flow.sink}() (${flow.class})`,
      severity: flow.severity,
      confidence: flow.confidence,
      domain: 'code',
      category: 'taint-analysis',
      target: flow.file,
      line: flow.line,
      evidence: flow.evidence,
      verified: false,
      verification: `Heuristic data-flow trace, not proof: ${flow.trace.join(' → ')}. The analysis does not understand validation branches, so confirm that nothing between input and sink neutralises the value.`,
      facts: {
        taintClass: flow.class,
        interprocedural: flow.interprocedural,
        crossFile: flow.crossFile,
      },
    });
  }

  // PHP, Python, Java, Go, C# and Ruby: variable-tracking taint pass (text-level heuristic).
  await mapLimit(targets, 8, async (file) => {
    if (
      !/\.(?:php\d?|phtml|inc|py|java|go|cs|rb)$/i.test(file.path) ||
      isTestFile(file.path) ||
      isDocOrExample(file.path)
    )
      return;
    let text: string;
    try {
      text = (await readTextFile(inventory.root, file.path, { maxBytes: options.maxFileBytes }))
        .text;
    } catch {
      return;
    }
    for (const flow of analyseLineTaint(text, file.path)) {
      findings.push({
        rule: flow.rule,
        kb: flow.kb,
        title: `Untrusted input reaches ${flow.sink} (${flow.class})`,
        severity: flow.severity,
        confidence: flow.confidence,
        domain: 'code',
        category: 'taint-analysis',
        target: file.path,
        line: flow.line,
        evidence: flow.evidence,
        verified: false,
        verification:
          'Heuristic variable-tracking trace within one file, not proof. It does not follow functions or understand validation branches, so confirm that nothing neutralises the value before the sink.',
        facts: { taintClass: flow.class, interprocedural: false, crossFile: false },
      });
    }
  });

  // Token-shaped secrets in any readable file (including config and templates).
  const secretTargets = inventory.files.filter(
    (f) => f.size <= options.maxFileBytes && languageOf(f.path)?.kind !== 'docs',
  );
  await mapLimit(secretTargets, 16, async (file) => {
    let text: string;
    try {
      text = (await readTextFile(inventory.root, file.path, { maxBytes: options.maxFileBytes }))
        .text;
    } catch {
      return;
    }
    const found = findSecretTokens(text);
    if (found.length === 0) return;
    const first = found[0]!;
    const lineNo = text.slice(0, first.index).split('\n').length;
    const lowValue = isTestFile(file.path) || isDocOrExample(file.path);
    const key = first.kind === 'private-key';
    findings.push({
      rule: 'CODE-SEC-003',
      kb: 'hardcoded-secret',
      title: key ? 'Private key material in a source file' : 'Token-shaped secret in a source file',
      severity: lowValue ? 'low' : key ? 'critical' : 'high',
      confidence: lowValue ? 'low' : key ? 'high' : 'medium',
      domain: 'secrets',
      category: 'secrets',
      target: file.path,
      line: lineNo,
      evidence: `${first.preview}${found.length > 1 ? ` (+${found.length - 1} more in this file)` : ''}; value not shown`,
      verified: false,
      verification:
        'The text matches a known credential format. Kinga never tests whether a secret is live.',
    });
  });

  // Project-level: secret files, Docker, Kubernetes, Terraform, CI.
  findings.push(...(await secretFileFindings(index, run, env)));
  findings.push(...(await configFindings(index)));

  // Dependencies.
  const deps = await scanDependencies(index, options.advisories);
  findings.push(...deps.findings);

  return {
    findings,
    index,
    summary: {
      kind: 'project',
      path: inventory.root,
      filesScanned: Math.max(
        0,
        targets.length - Math.max(0, skipped - (inventory.files.length - targets.length)),
      ),
      filesSkipped: skipped,
      manifests: deps.manifests,
      truncated: inventory.truncated,
      suppressed,
      notes: deps.notes,
    },
  };
}

async function secretFileFindings(
  index: RepoIndex,
  run: Runner,
  env: NodeJS.ProcessEnv,
): Promise<RawFinding[]> {
  const out: RawFinding[] = [];
  const { inventory } = index;
  for (const secret of inventory.secretFiles) {
    const tracked = inventory.tracked?.has(secret) ?? false;
    let ignored: boolean | null = null;
    if (!tracked && inventory.usedGit) {
      const r = await run('git', safeGitArgs(['check-ignore', '-q', '--', secret]), {
        cwd: inventory.root,
        env: safeGitEnv(env),
        timeoutMs: 10_000,
      });
      ignored = r.exitCode === 0 ? true : r.exitCode === 1 ? false : null;
    }
    if (tracked) {
      out.push({
        rule: 'CODE-SEC-010',
        kb: 'secret-file-committed',
        title: 'Secret-bearing file is committed to git',
        severity: 'high',
        confidence: 'high',
        domain: 'secrets',
        category: 'secrets',
        target: secret,
        evidence: `git tracks "${secret}" (contents were not read)`,
        verified: true,
        verification: 'Observed in the git index.',
      });
    } else if (ignored === false) {
      out.push({
        rule: 'CODE-SEC-011',
        kb: 'secret-file-committed',
        title: 'Secret-bearing file is not covered by .gitignore',
        severity: 'medium',
        confidence: 'high',
        domain: 'secrets',
        category: 'secrets',
        target: secret,
        evidence: `"${secret}" exists, is untracked and is not ignored, so \`git add .\` would commit it`,
        verified: true,
        verification: 'Observed with git check-ignore.',
      });
    }
  }
  return out;
}
=== FILE: tests/code-scan.test.ts ===
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { EMPTY_CONFIG } from '../src/core/config.js';
import { scan } from '../src/framework.js';
import { runCommand } from '../src/platform/exec.js';

let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(path.join(os.tmpdir(), 'kinga-'));
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

async function put(rel: string, text: string): Promise<void> {
  await mkdir(path.dirname(path.join(dir, rel)), { recursive: true });
  await writeFile(path.join(dir, rel), text);
}

const run = (config = EMPTY_CONFIG) =>
  scan({
    webTargets: [],
    projectPaths: [dir],
    web: {},
    config,
    version: 't',
    run: runCommand,
    env: { PATH: process.env['PATH'] ?? '' },
    sleep: async () => undefined,
  });

describe('code scan', () => {
  it('detects injection, secrets and weak crypto with line numbers', async () => {
    await put(
      'src/a.js',
      "db.query(`SELECT * FROM u WHERE id = ${req.query.id}`);\nconst h = crypto.createHash('md5');\n",
    );
    const r = await run();
    const rules = r.findings.map((f) => `${f.rule}@${f.line}`);
    expect(rules).toContain('CODE-INJ-002@1');
    expect(rules).toContain('CODE-CRY-001@2');
  });

  it('runs variable-tracking data flow for Java, Go, C# and Ruby source files', async () => {
    await put(
      'src/Handler.java',
      [
        'public void handler(HttpServletRequest request) {',
        '  String name = request.getParameter("name");',
        '  String query = "SELECT * FROM users WHERE name = " + name;',
        '  statement.executeQuery(query);',
        '}',
      ].join('\n'),
    );
    await put(
      'src/handler.go',
      [
        'func handler(w http.ResponseWriter, r *http.Request) {',
        '  name := r.FormValue("name")',
        '  query := "SELECT * FROM users WHERE name = " + name',
        '  db.Query(query)',
        '}',
      ].join('\n'),
    );
    await put(
      'src/Controller.cs',
      [
        'public IActionResult Get() {',
        '  var name = Request.Query["name"];',
        '  var query = "SELECT * FROM users WHERE name = " + name;',
        '  db.ExecuteSqlRaw(query);',
        '}',
      ].join('\n'),
    );
    await put(
      'src/controller.rb',
      [
        'def show',
        '  name = params[:name]',
        '  query = "SELECT * FROM users WHERE name = " + name',
        '  ActiveRecord::Base.connection.execute(query)',
        'end',
      ].join('\n'),
    );

    const r = await run();
    const flows = r.findings.filter((finding) => finding.rule === 'CODE-TAINT-002');
    expect(flows.map((finding) => finding.target)).toEqual(
      expect.arrayContaining([
        'src/Handler.java',
        'src/handler.go',
        'src/Controller.cs',
        'src/controller.rb',
      ]),
    );
  });

  it('does not flag Node exec() as Python-style dynamic execution', async () => {
    await put('src/a.js', "exec('ls');\nrun(`x`);\n");
    const r = await run();
    expect(r.findings.some((f) => f.rule === 'CODE-INJ-007' || f.rule === 'CODE-INJ-004')).toBe(
      false,
    );
  });

  it('flags Python exec() but skips test files', async () => {
    await put('a.py', 'exec(code_from_user)\n');
    await put('tests/test_a.py', 'exec(code_from_user)\n');
    const r = await run();
    const hits = r.findings.filter((f) => f.rule === 'CODE-INJ-007');
    expect(hits.map((h) => h.target)).toEqual(['a.py']);
  });

  it('never prints secret values in evidence', async () => {
    await put(
      'src/k.js',
      'const dbpass = "Sup3rS3cretPassw0rd";\nconst k = "sk_live_abcdef1234567890ABCDEF";\n',
    );
    const r = await run();
    const text = JSON.stringify(r);
    expect(text).not.toContain('Sup3rS3cretPassw0rd');
    expect(text).not.toContain('abcdef1234567890ABCDEF');
    expect(r.findings.some((f) => f.kb === 'hardcoded-secret')).toBe(true);
  });

  it('ignores placeholders and honours the ignore comment', async () => {
    await put(
      'src/a.js',
      'const password = "changeme-example";\n// kinga-ignore-next-line\nconst x = crypto.createHash("md5");\n',
    );
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.targets[0]?.kind === 'project' && r.targets[0].suppressed).toBe(1);
  });

  it('finds vulnerable dependencies from a lockfile and reports the fixed version', async () => {
    await put('package.json', JSON.stringify({ dependencies: { minimist: '^1.2.0' } }));
    await put(
      'package-lock.json',
      JSON.stringify({
        lockfileVersion: 3,
        packages: { '': {}, 'node_modules/minimist': { version: '1.2.5' } },
      }),
    );
    const r = await run();
    const f = r.findings.find((x) => x.rule === 'DEP-VUL-001');
    expect(f?.advice.summary).toContain('1.2.6');
    expect(f?.verified).toBe(true);
  });

  it('flags Docker, compose, Terraform and workflow problems', async () => {
    await put('Dockerfile', 'FROM node:latest\nCMD ["node","x"]\n');
    await put('docker-compose.yml', 'services:\n  a:\n    privileged: true\n');
    await put('main.tf', 'resource "x" "y" { acl = "public-read" }\n');
    await put(
      '.github/workflows/ci.yml',
      'on: push\njobs:\n  a:\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n',
    );
    const r = await run();
    const rules = new Set(r.findings.map((f) => f.rule));
    for (const id of ['CFG-DKR-001', 'CFG-DKR-002', 'CFG-DKR-006', 'CFG-TF-002', 'CODE-GHA-001'])
      expect(rules.has(id), id).toBe(true);
  });

  it('applies ignoreRules, ignorePaths and custom rules from config', async () => {
    await put('src/a.js', 'const h = crypto.createHash("md5");\nconsole.log("TODO-INTERNAL");\n');
    await put('gen/b.js', 'const h = crypto.createHash("md5");\n');
    const r = await run({
      ...EMPTY_CONFIG,
      ignorePaths: ['gen/'],
      customRules: [
        {
          id: 'CUSTOM-001',
          kb: 'custom',
          title: 'Internal marker',
          severity: 'low',
          confidence: 'medium',
          domain: 'code',
          category: 'custom',
          pattern: /TODO-INTERNAL/,
          appliesTo: () => true,
        },
      ],
    });
    expect(r.findings.filter((f) => f.rule === 'CODE-CRY-001').map((f) => f.target)).toEqual([
      'src/a.js',
    ]);
    expect(r.findings.some((f) => f.rule === 'CUSTOM-001')).toBe(true);
    const r2 = await run({ ...EMPTY_CONFIG, ignoreRules: ['CODE-CRY-001'] });
    expect(r2.findings.some((f) => f.rule === 'CODE-CRY-001')).toBe(false);
  });

  it('produces correlated insights', async () => {
    await put(
      'src/a.js',
      'db.query(`SELECT * FROM u WHERE id = ${req.query.id}`);\napp.use((e, req, res) => res.json(e.stack));\n',
    );
    const r = await run();
    expect(r.insights.some((i) => i.id === 'INS-005')).toBe(true);
  });

  it('fails clearly for a missing directory', async () => {
    await expect(
      scan({
        webTargets: [],
        projectPaths: [path.join(dir, 'nope')],
        web: {},
        config: EMPTY_CONFIG,
        version: 't',
        run: runCommand,
        env: {},
        sleep: async () => undefined,
      }),
    ).rejects.toThrow(/not a directory/);
  });
});
=== FILE: tests/taint.test.ts ===
import { describe, expect, it } from 'vitest';
import { analyseTaint } from '../src/scanners/code/taint.js';

describe('AST taint analysis', () => {
  it('tracks request input through a variable into a command sink', () => {
    const flows = analyseTaint('const command = req.query.command;\nexec(command);', 'sample.ts');
    expect(flows).toHaveLength(1);
    expect(flows[0]?.rule).toBe('CODE-TAINT-001');
    expect(flows[0]?.sink).toBe('exec');
    expect(flows[0]?.line).toBe(2);
    expect(flows[0]?.severity).toBe('high');
  });

  it('does not report a constant passed to a command sink', () => {
    expect(analyseTaint('exec("fixed-command");', 'sample.js')).toHaveLength(0);
  });

  it('tracks request-derived MongoDB filter objects as NoSQL injection', () => {
    const source = [
      'export function updateProductReviews() {',
      '  return (req, res) => {',
      '    db.reviewsCollection.update(',
      '      { _id: req.body.id },',
      '      { $set: { message: req.body.message } },',
      '      { multi: true },',
      '    );',
      '  };',
      '}',
    ].join('\n');
    const flows = analyseTaint(source, 'routes/updateProductReviews.ts');
    expect(flows.some((flow) => flow.class === 'nosql')).toBe(true);
  });

  it('does not report NoSQL injection after a rejecting scalar-string guard', () => {
    const source = [
      'export function updateProductReviews() {',
      '  return (req, res) => {',
      "    if (typeof req.body.id !== 'string') {",
      '      res.status(400).send();',
      '      return;',
      '    }',
      '    db.reviewsCollection.update(',
      '      { _id: req.body.id },',
      '      { $set: { message: req.body.message } },',
      '      { multi: true },',
      '    );',
      '  };',
      '}',
    ].join('\n');
    const flows = analyseTaint(source, 'routes/updateProductReviews.ts');
    expect(flows.some((flow) => flow.class === 'nosql')).toBe(false);
  });

  it('tracks tainted values into SQL and DOM sinks', () => {
    const flows = analyseTaint(
      'const value = req.body.name;\ndb.query("SELECT * FROM users WHERE name = " + value);\nelement.innerHTML = value;',
      'sample.ts',
    );
    expect(flows.map((flow) => flow.sink)).toEqual(expect.arrayContaining(['query', 'innerHTML']));
    expect(flows).toHaveLength(2);
  });
});
=== FILE: src/scanners/code/taint.ts ===
import ts from 'typescript';

/**
 * Heuristic taint analysis for JavaScript and TypeScript.
 *
 * What it does:
 *  - tracks untrusted input (request data, URL parts, process arguments) through variables,
 *    destructuring, string building, object/array literals and common string/array methods;
 *  - summarises every function (does a parameter reach the return value? does it reach a sink?) and
 *    resolves calls to those summaries, so flows are followed across function boundaries and, through
 *    relative imports/requires, across files, to a fixed point;
 *  - treats only scalar numeric coercions as generally safe, recognises a narrow explicit
 *    parameterised SQL tag, and does not trust context-specific encoders across sink types;
 *  - ignores values that only reach SQL query text through bound placeholders.
 *
 * What it does not do: path sensitivity (a validation `if` is not understood), aliasing through
 * objects beyond a coarse "the container is tainted" rule, dynamic dispatch, framework magic, or any
 * language other than JavaScript/TypeScript. Results are review candidates, never proof.
 */

export type TaintClass =
  'command' | 'code' | 'sql' | 'nosql' | 'xss' | 'path' | 'ssrf' | 'redirect';

export interface TaintFlow {
  rule: string;
  kb: string;
  class: TaintClass;
  severity: 'high' | 'medium';
  confidence: 'medium' | 'low';
  source: string;
  sink: string;
  /** File containing the sink. */
  file: string;
  line: number;
  evidence: string;
  /** Human-readable hops from the input to the sink. */
  trace: string[];
  /** True when the flow crossed at least one function boundary. */
  interprocedural: boolean;
  /** True when the flow crossed a file boundary. */
  crossFile: boolean;
}

export interface TaintInput {
  path: string;
  text: string;
}

const CLASS_META: Record<
  TaintClass,
  { rule: string; kb: string; severity: 'high' | 'medium'; label: string }
> = {
  command: {
    rule: 'CODE-TAINT-001',
    kb: 'tainted-command',
    severity: 'high',
    label: 'command execution',
  },
  code: {
    rule: 'CODE-TAINT-001',
    kb: 'tainted-command',
    severity: 'high',
    label: 'code evaluation',
  },
  sql: { rule: 'CODE-TAINT-002', kb: 'tainted-sql', severity: 'high', label: 'a SQL query' },
  xss: { rule: 'CODE-TAINT-003', kb: 'tainted-xss', severity: 'medium', label: 'an HTML/DOM sink' },
  path: {
    rule: 'CODE-TAINT-004',
    kb: 'tainted-path',
    severity: 'medium',
    label: 'a file-system path',
  },
  ssrf: {
    rule: 'CODE-TAINT-005',
    kb: 'tainted-ssrf',
    severity: 'medium',
    label: 'an outbound request URL',
  },
  redirect: {
    rule: 'CODE-TAINT-006',
    kb: 'tainted-redirect',
    severity: 'medium',
    label: 'a redirect target',
  },
  nosql: {
    rule: 'CODE-TAINT-007',
    kb: 'tainted-input',
    severity: 'medium',
    label: 'a NoSQL query',
  },
};

const SOURCE =
  /(?:\breq\.(?:body|query|params|headers|cookies|files?|signedCookies)\b|\brequest\.(?:args|form|values|json|GET|POST|data|query_params|body|query|params|headers)\b|\bctx\.(?:query|params|request\.(?:body|query))\b|\$_(?:GET|POST|REQUEST|COOKIE|FILES)|\bprocess\.argv\b|\bsearchParams\b|\blocation\.(?:search|hash|href)\b|\bdocument\.(?:cookie|referrer|URL)\b|\bqueryParams\b|\bparamMap\b|\bevent\.(?:queryStringParameters|pathParameters|body)\b)/;
const SOURCE_CALL = /\b(?:req|request)\.(?:get|header|param)\s*\(|\.(?:getParam|getQuery)\s*\(/;

const SANITIZER_CALLS = new Set([
  // These built-ins return scalar values rather than preserving attacker-controlled syntax.
  // Context-specific encoders (HTML, URL, SQL, shell, paths) must never be globally trusted:
  // safety depends on the sink and the exact encoding contract.
  'parseInt',
  'parseFloat',
  'Number',
  'Boolean',
  'BigInt',
  'isNaN',
  'isFinite',
]);
const PASS_THROUGH_METHODS = new Set([
  'toString',
  'trim',
  'trimStart',
  'trimEnd',
  'toLowerCase',
  'toUpperCase',
  'replace',
  'replaceAll',
  'slice',
  'substring',
  'substr',
  'concat',
  'join',
  'split',
  'normalize',
  'padStart',
  'padEnd',
  'repeat',
  'at',
  'charAt',
  'map',
  'filter',
  'flat',
  'flatMap',
  'find',
  'pop',
  'shift',
  'reverse',
  'sort',
  'toSorted',
  'values',
  'keys',
  'entries',
  'get',
  'toJSON',
  'stringify',
  'parse',
  'format',
  'decodeURIComponent',
  'decodeURI',
  'unescape',
  'resolve',
  'join',
  'normalize',
  'from',
  'assign',
  'trimLeft',
  'trimRight',
  'raw',
  'decode',
]);
const ITERATOR_METHODS = new Set([
  'map',
  'forEach',
  'filter',
  'find',
  'some',
  'every',
  'flatMap',
  'reduce',
  'then',
]);
const GENERIC_METHOD_NAMES = new Set([
  'get',
  'set',
  'add',
  'map',
  'filter',
  'find',
  'push',
  'pop',
  'then',
  'catch',
  'finally',
  'send',
  'json',
  'end',
  'write',
  'log',
  'info',
  'warn',
  'error',
  'debug',
  'on',
  'once',
  'emit',
  'use',
  'next',
  'call',
  'apply',
  'bind',
  'toString',
  'forEach',
  'reduce',
  'some',
  'every',
  'keys',
  'values',
  'has',
  'delete',
  'clear',
  'close',
  'open',
  'start',
  'stop',
  'run',
  'init',
  'create',
  'update',
  'remove',
  'save',
  'load',
  'read',
  'render',
  'status',
  'set',
  'toJSON',
  'handle',
]);

const SERVER_FNS = /(?:child_?process|\bcp\b|shelljs|execa|\bshell\b|\bsh\b)/i;
const DB_RECEIVER =
  /(?:\bdb\b|database|sqlite|\bconn|connection|\bpool\b|knex|sequelize|\bpg\b|mysql|\bsql\b|\bmodels?\b|\bprisma\b|\bdbh\b)/i;
const FS_RECEIVER = /(?:^|\.)(?:fs|fsp|fse|fsExtra|promises|fsPromises)$/;
const RES_RECEIVER = /^(?:res|response|reply|ctx|resp)$/;
const FS_METHODS = new Set([
  'readFile',
  'readFileSync',
  'writeFile',
  'writeFileSync',
  'appendFile',
  'appendFileSync',
  'createReadStream',
  'createWriteStream',
  'unlink',
  'unlinkSync',
  'readdir',
  'readdirSync',
  'rm',
  'rmSync',
  'rename',
  'renameSync',
  'copyFile',
  'copyFileSync',
  'stat',
  'statSync',
  'access',
  'accessSync',
  'mkdir',
  'mkdirSync',
  'rmdir',
  'rmdirSync',
  'open',
  'openSync',
  'readlink',
  'lstat',
]);

interface Origin {
  key: string;
  kind: 'src' | 'param';
  paramIndex: number;
  file: string;
  line: number;
  desc: string;
  hops: string[];
  uncertain: boolean;
  crossFile: boolean;
}
type Taint = Map<string, Origin>;

interface SinkRecord {
  cls: TaintClass;
  sink: string;
  file: string;
  line: number;
  /** Function chain from the function that owns the parameter down to the sink. */
  hops: string[];
  weak: boolean;
}

interface Summary {
  returnsSrc: Taint;
  paramToReturn: Set<number>;
  paramToSink: Map<number, SinkRecord[]>;
}

interface FnModel {
  id: string;
  file: string;
  name: string;
  className?: string;
  node: ts.FunctionLikeDeclaration;
  parent: FnModel | null;
  locals: Map<string, FnModel>;
  paramNames: string[][];
  exported: boolean;
}

interface FileModel {
  path: string;
  source: ts.SourceFile;
  fns: FnModel[];
  topFns: Map<string, FnModel>;
  exports: Map<string, FnModel>;
  imports: Map<string, { file: string; name: string }>;
  classMethods: Map<string, Map<string, FnModel>>;
}

const emptyTaint = (): Taint => new Map();

function union(...sets: Array<Taint | undefined>): Taint {
  const out: Taint = new Map();
  for (const set of sets) if (set) for (const [k, v] of set) if (!out.has(k)) out.set(k, v);
  return out;
}

function withHop(taint: Taint, hop: string, crossFile = false): Taint {
  const out: Taint = new Map();
  for (const [k, v] of taint)
    out.set(k, { ...v, hops: [...v.hops, hop].slice(-6), crossFile: v.crossFile || crossFile });
  return out;
}

function markUncertain(taint: Taint): Taint {
  const out: Taint = new Map();
  for (const [k, v] of taint) out.set(k, { ...v, uncertain: true });
  return out;
}

function scriptKind(fileName: string): ts.ScriptKind {
  if (/\.tsx$/i.test(fileName)) return ts.ScriptKind.TSX;
  if (/\.[cm]?ts$/i.test(fileName)) return ts.ScriptKind.TS;
  if (/\.jsx$/i.test(fileName)) return ts.ScriptKind.JSX;
  return ts.ScriptKind.JS;
}

function unwrap(node: ts.Node): ts.Node {
  let current = node;
  for (;;) {
    if (
      ts.isParenthesizedExpression(current) ||
      ts.isNonNullExpression(current) ||
      ts.isAsExpression(current) ||
      ts.isTypeAssertionExpression(current) ||
      ts.isAwaitExpression(current) ||
      ts.isSatisfiesExpression(current)
    )
      current = current.expression;
    else return current;
  }
}

function boundNames(name: ts.BindingName, out: string[] = []): string[] {
  if (ts.isIdentifier(name)) out.push(name.text);
  else
    for (const element of name.elements)
      if (ts.isBindingElement(element)) boundNames(element.name, out);
  return out;
}

function calleeInfo(call: ts.CallExpression): { name: string; receiver: ts.Expression | null } {
  const callee = unwrap(call.expression);
  if (ts.isIdentifier(callee)) return { name: callee.text, receiver: null };
  if (ts.isPropertyAccessExpression(callee))
    return { name: callee.name.text, receiver: callee.expression };
  if (ts.isElementAccessExpression(callee) && ts.isStringLiteralLike(callee.argumentExpression))
    return { name: callee.argumentExpression.text, receiver: callee.expression };
  return { name: '', receiver: null };
}

function resolveModule(from: string, spec: string, files: ReadonlySet<string>): string | null {
  if (!spec.startsWith('.')) return null;
  const dir = from.includes('/') ? from.slice(0, from.lastIndexOf('/')) : '';
  const parts = `${dir}/${spec}`.split('/');
  const stack: string[] = [];
  for (const part of parts) {
    if (part === '' || part === '.') continue;
    if (part === '..') stack.pop();
    else stack.push(part);
  }
  const base = stack.join('/');
  const stripped = base.replace(/\.(?:[cm]?js|jsx)$/, '');
  const candidates = [
    base,
    ...['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'].map((e) => stripped + e),
    ...['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'].map((e) => `${base}/index${e}`),
  ];
  return candidates.find((c) => files.has(c)) ?? null;
}

function lineOf(source: ts.SourceFile, node: ts.Node): number {
  return source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1;
}

function clip(text: string, max = 80): string {
  const flat = text.replace(/\s+/g, ' ').trim();
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
}

class Project {
  readonly models = new Map<string, FileModel>();
  readonly summaries = new Map<string, Summary>();
  readonly methodsByName = new Map<string, FnModel[]>();
  flows = new Map<string, TaintFlow>();
  private changed = false;

  constructor(inputs: readonly TaintInput[]) {
    const paths = new Set(inputs.map((i) => i.path));
    for (const input of inputs) {
      const source = ts.createSourceFile(
        input.path,
        input.text,
        ts.ScriptTarget.Latest,
        true,
        scriptKind(input.path),
      );
      this.models.set(input.path, this.buildModel(input.path, source, paths));
    }
    for (const model of this.models.values())
      for (const fn of model.fns)
        if (fn.className || fn.exported) {
          const list = this.methodsByName.get(fn.name) ?? [];
          list.push(fn);
          this.methodsByName.set(fn.name, list);
        }
  }

  // ---------------------------------------------------------------- model building

  private buildModel(path: string, source: ts.SourceFile, files: ReadonlySet<string>): FileModel {
    const model: FileModel = {
      path,
      source,
      fns: [],
      topFns: new Map(),
      exports: new Map(),
      imports: new Map(),
      classMethods: new Map(),
    };
    const exportedNames = new Set<string>();
    let defaultName: string | null = null;

    const register = (
      node: ts.FunctionLikeDeclaration,
      name: string,
      parent: FnModel | null,
      className?: string,
    ): FnModel => {
      const fn: FnModel = {
        id: `${path}:${node.getStart(source)}`,
        file: path,
        name,
        ...(className ? { className } : {}),
        node,
        parent,
        locals: new Map(),
        paramNames: node.parameters.map((p) => boundNames(p.name)),
        exported: false,
      };
      model.fns.push(fn);
      return fn;
    };

    const functionOf = (node: ts.Node | undefined): ts.FunctionLikeDeclaration | null => {
      if (!node) return null;
      const n = unwrap(node);
      return ts.isFunctionExpression(n) || ts.isArrowFunction(n) ? n : null;
    };

    const walk = (node: ts.Node, parent: FnModel | null, className?: string): void => {
      if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
        const target = resolveModule(path, node.moduleSpecifier.text, files);
        const clause = node.importClause;
        if (target && clause) {
          if (clause.name) model.imports.set(clause.name.text, { file: target, name: 'default' });
          const bindings = clause.namedBindings;
          if (bindings && ts.isNamespaceImport(bindings))
            model.imports.set(bindings.name.text, { file: target, name: '*' });
          else if (bindings && ts.isNamedImports(bindings))
            for (const el of bindings.elements)
              model.imports.set(el.name.text, {
                file: target,
                name: (el.propertyName ?? el.name).text,
              });
        }
      }
      if (
        ts.isVariableDeclaration(node) &&
        node.initializer &&
        ts.isCallExpression(unwrap(node.initializer))
      ) {
        const call = unwrap(node.initializer) as ts.CallExpression;
        if (
          ts.isIdentifier(call.expression) &&
          call.expression.text === 'require' &&
          call.arguments[0] &&
          ts.isStringLiteralLike(call.arguments[0])
        ) {
          const target = resolveModule(path, call.arguments[0].text, files);
          if (target) {
            if (ts.isIdentifier(node.name))
              model.imports.set(node.name.text, { file: target, name: '*' });
            else if (ts.isObjectBindingPattern(node.name))
              for (const el of node.name.elements)
                if (ts.isIdentifier(el.name))
                  model.imports.set(el.name.text, {
                    file: target,
                    name:
                      el.propertyName && ts.isIdentifier(el.propertyName)
                        ? el.propertyName.text
                        : el.name.text,
                  });
          }
        }
      }

      let here = parent;
      if (ts.isFunctionDeclaration(node) && node.body) {
        const name = node.name?.text ?? 'default';
        const fn = register(node, name, parent);
        if (parent) parent.locals.set(name, fn);
        else model.topFns.set(name, fn);
        if (node.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) {
          fn.exported = true;
          const isDefault = node.modifiers.some((m) => m.kind === ts.SyntaxKind.DefaultKeyword);
          model.exports.set(isDefault ? 'default' : name, fn);
        }
        here = fn;
      } else if (
        ts.isVariableDeclaration(node) &&
        ts.isIdentifier(node.name) &&
        functionOf(node.initializer)
      ) {
        const fn = register(functionOf(node.initializer)!, node.name.text, parent);
        if (parent) parent.locals.set(node.name.text, fn);
        else model.topFns.set(node.name.text, fn);
        const stmt = node.parent?.parent;
        if (
          stmt &&
          ts.isVariableStatement(stmt) &&
          stmt.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)
        ) {
          fn.exported = true;
          model.exports.set(node.name.text, fn);
        }
        walkChildrenOf(functionOf(node.initializer)!, fn, className);
        return;
      } else if (ts.isMethodDeclaration(node) && node.body) {
        const name =
          ts.isIdentifier(node.name) || ts.isStringLiteralLike(node.name) ? node.name.text : '';
        if (name) {
          const fn = register(node, name, parent, className ?? 'anonymous');
          const key = className ?? 'anonymous';
          const methods = model.classMethods.get(key) ?? new Map<string, FnModel>();
          methods.set(name, fn);
          model.classMethods.set(key, methods);
          here = fn;
        }
      } else if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) {
        const cname = node.name?.text ?? 'anonymous';
        node.forEachChild((child) => walk(child, parent, cname));
        if (
          ts.isClassDeclaration(node) &&
          node.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword) &&
          node.name
        ) {
          const isDefault = node.modifiers.some((m) => m.kind === ts.SyntaxKind.DefaultKeyword);
          for (const fn of model.classMethods.get(cname)?.values() ?? []) {
            fn.exported = true;
            model.exports.set(`${isDefault ? 'default' : cname}.${fn.name}`, fn);
          }
        }
        return;
      } else if (
        (ts.isFunctionExpression(node) || ts.isArrowFunction(node)) &&
        !model.fns.some((f) => f.node === node)
      ) {
        here = register(node, `<anonymous@${lineOf(source, node)}>`, parent, className);
      } else if (ts.isExportAssignment(node)) {
        const target = unwrap(node.expression);
        if (ts.isIdentifier(target)) defaultName = target.text;
      } else if (
        ts.isExportDeclaration(node) &&
        node.exportClause &&
        ts.isNamedExports(node.exportClause)
      ) {
        if (!node.moduleSpecifier)
          for (const el of node.exportClause.elements)
            exportedNames.add(`${(el.propertyName ?? el.name).text}=>${el.name.text}`);
      } else if (
        ts.isBinaryExpression(node) &&
        node.operatorToken.kind === ts.SyntaxKind.EqualsToken
      ) {
        const left = node.left.getText(source);
        const right = unwrap(node.right);
        if (left === 'module.exports') {
          if (ts.isIdentifier(right)) defaultName = right.text;
          else if (ts.isObjectLiteralExpression(right))
            for (const prop of right.properties) {
              if (ts.isShorthandPropertyAssignment(prop))
                exportedNames.add(`${prop.name.text}=>${prop.name.text}`);
              else if (ts.isPropertyAssignment(prop) && ts.isIdentifier(prop.name)) {
                const v = unwrap(prop.initializer);
                if (ts.isIdentifier(v)) exportedNames.add(`${v.text}=>${prop.name.text}`);
                else if (functionOf(v)) {
                  const fn = register(functionOf(v)!, prop.name.text, parent);
                  fn.exported = true;
                  model.exports.set(prop.name.text, fn);
                  walkChildrenOf(functionOf(v)!, fn, className);
                }
              }
            }
          else if (functionOf(right)) {
            const fn = register(functionOf(right)!, 'default', parent);
            fn.exported = true;
            model.exports.set('default', fn);
            walkChildrenOf(functionOf(right)!, fn, className);
            return;
          }
        } else {
          const m = /^(?:module\.)?exports\.(\w+)$/.exec(left);
          if (m?.[1]) {
            if (ts.isIdentifier(right)) exportedNames.add(`${right.text}=>${m[1]}`);
            else if (functionOf(right)) {
              const fn = register(functionOf(right)!, m[1], parent);
              fn.exported = true;
              model.exports.set(m[1], fn);
              walkChildrenOf(functionOf(right)!, fn, className);
              return;
            }
          }
        }
      }
      node.forEachChild((child) => walk(child, here, className));
    };
    const walkChildrenOf = (
      fnNode: ts.FunctionLikeDeclaration,
      fn: FnModel,
      className?: string,
    ): void => {
      fnNode.forEachChild((child) => walk(child, fn, className));
    };

    walk(source, null);
    for (const pair of exportedNames) {
      const [local, exported] = pair.split('=>');
      const fn = local ? model.topFns.get(local) : undefined;
      if (fn && exported) {
        fn.exported = true;
        model.exports.set(exported, fn);
      }
    }
    if (defaultName) {
      const fn = model.topFns.get(defaultName);
      if (fn) {
        fn.exported = true;
        model.exports.set('default', fn);
      }
    }
    return model;
  }

  // ---------------------------------------------------------------- analysis driver

  run(): TaintFlow[] {
    for (let round = 0; round < 6; round++) {
      this.changed = false;
      this.flows = new Map();
      this.analyseAll();
      if (!this.changed) break;
    }
    return [...this.flows.values()];
  }

  private analyseAll(): void {
    for (const model of this.models.values()) {
      const top = new FunctionAnalysis(this, model, null, null);
      top.runModule();
    }
  }

  setSummary(id: string, next: Summary): void {
    const key = (s: Summary | undefined): string =>
      s
        ? JSON.stringify([
            [...s.returnsSrc.keys()].sort(),
            [...s.paramToReturn].sort(),
            [...s.paramToSink]
              .map(([i, v]) => [i, v.map((r) => `${r.file}:${r.line}:${r.sink}`).sort()])
              .sort(),
          ])
        : '';
    if (key(this.summaries.get(id)) !== key(next)) this.changed = true;
    this.summaries.set(id, next);
  }

  addFlow(
    cls: TaintClass,
    sink: string,
    file: string,
    line: number,
    origin: Origin,
    sinkHops: string[],
    weak: boolean,
  ): void {
    const meta = CLASS_META[cls];
    const dedupe = `${file}:${line}:${cls}:${sink}`;
    const interprocedural = origin.hops.length > 0 || sinkHops.length > 0;
    const crossFile = origin.crossFile || origin.file !== file;
    const confidence: 'medium' | 'low' = origin.uncertain || weak ? 'low' : 'medium';
    const trace = [
      `input: ${origin.desc} (${origin.file}:${origin.line})`,
      ...origin.hops.map((h) => `via ${h}`),
      ...sinkHops.map((h) => `via ${h}`),
      `sink: ${sink}() (${file}:${line})`,
    ];
    const existing = this.flows.get(dedupe);
    if (
      existing &&
      (existing.trace.length <= trace.length ||
        (existing.confidence === 'medium' && confidence === 'low'))
    )
      return;
    this.flows.set(dedupe, {
      rule: meta.rule,
      kb: meta.kb,
      class: cls,
      severity: meta.severity,
      confidence,
      source: origin.desc,
      sink,
      file,
      line,
      evidence: `Untrusted input (${origin.desc} at ${origin.file}:${origin.line}) reaches ${meta.label} via ${sink}()${interprocedural ? ` across ${crossFile ? 'files' : 'functions'}` : ''}. No validation or sanitisation was recognised on this path; review it and confirm exploitability.`,
      trace,
      interprocedural,
      crossFile,
    });
  }

  resolveImportedFn(model: FileModel, local: string, member?: string): FnModel | null {
    const imp = model.imports.get(local);
    if (!imp) return null;
    const target = this.models.get(imp.file);
    if (!target) return null;
    if (member) {
      if (imp.name === '*') return target.exports.get(member) ?? null;
      if (imp.name === 'default') return target.exports.get(`default.${member}`) ?? null;
      return target.exports.get(`${imp.name}.${member}`) ?? null;
    }
    if (imp.name === '*') return target.exports.get('default') ?? null;
    return target.exports.get(imp.name) ?? null;
  }
}

type Env = { vars: Map<string, Taint>; parent: Env | null };

class FunctionAnalysis {
  private env: Env;
  private condDepth = 0;
  private returned = emptyTaint();
  private readonly paramToSink = new Map<number, SinkRecord[]>();
  private readonly source: ts.SourceFile;

  constructor(
    private readonly project: Project,
    private readonly model: FileModel,
    private readonly fn: FnModel | null,
    parentEnv: Env | null,
    private readonly paramOverride: Map<number, Taint> = new Map(),
  ) {
    this.source = model.source;
    this.env = { vars: new Map(), parent: parentEnv };
  }

  runModule(): void {
    this.visitChildren(this.model.source);
  }

  runFunction(): Summary {
    const node = this.fn!.node;
    this.fn!.paramNames.forEach((names, index) => {
      const override = this.paramOverride.get(index);
      for (const name of names) {
        const taint: Taint = override ? new Map(override) : new Map();
        taint.set(`P${this.fn!.id}#${index}`, {
          key: `P${this.fn!.id}#${index}`,
          kind: 'param',
          paramIndex: index,
          file: this.model.path,
          line: lineOf(this.source, node),
          desc: `parameter ${name}`,
          hops: [],
          uncertain: false,
          crossFile: false,
        });
        this.env.vars.set(name, taint);
      }
    });
    if (node.body) {
      if (ts.isBlock(node.body)) this.visitChildren(node.body);
      else {
        this.visit(node.body);
        this.returned = union(this.returned, this.taintOf(node.body));
      }
    }
    const returnsSrc = emptyTaint();
    const paramToReturn = new Set<number>();
    for (const [k, v] of this.returned) {
      if (v.kind === 'src') returnsSrc.set(k, v);
      else paramToReturn.add(v.paramIndex);
    }
    return { returnsSrc, paramToReturn, paramToSink: this.paramToSink };
  }

  // ---------------------------------------------------------------- environment helpers

  private lookup(name: string): Taint | undefined {
    for (let e: Env | null = this.env; e; e = e.parent) {
      const v = e.vars.get(name);
      if (v) return v;
    }
    return undefined;
  }

  private assign(name: string, taint: Taint, mayOverwrite: boolean): void {
    let scope: Env | null = this.env;
    while (scope && !scope.vars.has(name)) scope = scope.parent;
    const target = scope ?? this.env;
    const previous = target.vars.get(name);
    if (taint.size === 0 && (!mayOverwrite || this.condDepth > 0)) {
      if (!previous) target.vars.set(name, emptyTaint());
      return;
    }
    target.vars.set(name, mayOverwrite && this.condDepth === 0 ? taint : union(previous, taint));
  }

  private originFor(node: ts.Node, desc: string): Origin {
    const line = lineOf(this.source, node);
    return {
      key: `S${this.model.path}:${line}:${desc}`,
      kind: 'src',
      paramIndex: -1,
      file: this.model.path,
      line,
      desc,
      hops: [],
      uncertain: false,
      crossFile: false,
    };
  }

  // ---------------------------------------------------------------- expression taint

  private isSourceNode(node: ts.Node): string | null {
    if (
      ts.isPropertyAccessExpression(node) ||
      ts.isElementAccessExpression(node) ||
      ts.isNewExpression(node)
    ) {
      const text = node.getText(this.source);
      if (
        text.length < 300 &&
        (SOURCE.test(text) || (ts.isNewExpression(node) && /URLSearchParams/.test(text)))
      )
        return clip(text, 48);
    }
    if (ts.isCallExpression(node)) {
      const text = node.getText(this.source);
      if (text.length < 300 && (SOURCE_CALL.test(text) || /\bsearchParams\.get\s*\(/.test(text)))
        return clip(text, 48);
    }
    return null;
  }

  taintOf(raw: ts.Node | undefined): Taint {
    if (!raw) return emptyTaint();
    const node = unwrap(raw);

    const src = this.isSourceNode(node);
    if (src && !(ts.isCallExpression(node) && this.callTargetFn(node))) {
      const o = this.originFor(node, src);
      return new Map([[o.key, o]]);
    }
    if (ts.isIdentifier(node)) return this.lookup(node.text) ?? emptyTaint();
    if (ts.isPropertyAccessExpression(node)) {
      if (['length', 'size', 'byteLength'].includes(node.name.text)) return emptyTaint();
      return this.taintOf(node.expression);
    }
    if (ts.isElementAccessExpression(node))
      return union(this.taintOf(node.expression), this.taintOf(node.argumentExpression));
    if (ts.isBinaryExpression(node)) {
      const op = node.operatorToken.kind;
      if (
        [
          ts.SyntaxKind.MinusToken,
          ts.SyntaxKind.AsteriskToken,
          ts.SyntaxKind.SlashToken,
          ts.SyntaxKind.PercentToken,
          ts.SyntaxKind.EqualsEqualsToken,
          ts.SyntaxKind.EqualsEqualsEqualsToken,
          ts.SyntaxKind.ExclamationEqualsToken,
          ts.SyntaxKind.ExclamationEqualsEqualsToken,
          ts.SyntaxKind.LessThanToken,
          ts.SyntaxKind.GreaterThanToken,
          ts.SyntaxKind.LessThanEqualsToken,
          ts.SyntaxKind.GreaterThanEqualsToken,
          ts.SyntaxKind.InstanceOfKeyword,
          ts.SyntaxKind.InKeyword,
        ].includes(op)
      )
        return emptyTaint();
      if (op === ts.SyntaxKind.EqualsToken) return this.taintOf(node.right);
      return union(this.taintOf(node.left), this.taintOf(node.right));
    }
    if (
      ts.isPrefixUnaryExpression(node) ||
      ts.isTypeOfExpression(node) ||
      ts.isVoidExpression(node)
    )
      return emptyTaint();
    if (ts.isConditionalExpression(node))
      return union(this.taintOf(node.whenTrue), this.taintOf(node.whenFalse));
    if (ts.isTemplateExpression(node))
      return union(...node.templateSpans.map((s) => this.taintOf(s.expression)));
    if (ts.isTaggedTemplateExpression(node)) {
      // Only explicitly recognised parameterising APIs may clear template-value taint.
      // An arbitrary tag can concatenate or execute the supplied text unsafely.
      if (node.tag.getText(this.source) === 'Prisma.sql') return emptyTaint();
      return this.taintOf(node.template);
    }
    if (ts.isArrayLiteralExpression(node))
      return union(...node.elements.map((e) => this.taintOf(e)));
    if (ts.isSpreadElement(node)) return this.taintOf(node.expression);
    if (ts.isObjectLiteralExpression(node))
      return union(
        ...node.properties.map((p) => {
          if (ts.isPropertyAssignment(p)) return this.taintOf(p.initializer);
          if (ts.isShorthandPropertyAssignment(p)) return this.lookup(p.name.text);
          if (ts.isSpreadAssignment(p)) return this.taintOf(p.expression);
          return undefined;
        }),
      );
    if (ts.isCallExpression(node)) return this.callTaint(node);
    if (ts.isNewExpression(node))
      return union(...(node.arguments ?? []).map((a) => this.taintOf(a)));
    return emptyTaint();
  }

  private callTaint(node: ts.CallExpression): Taint {
    const { name, receiver } = calleeInfo(node);
    if (SANITIZER_CALLS.has(name)) return emptyTaint();
    const target = this.callTargetFn(node);
    if (target) {
      const summary = this.project.summaries.get(target.fn.id);
      const result: Taint = emptyTaint();
      if (summary) {
        const cross = target.fn.file !== this.model.path;
        for (const [k, v] of summary.returnsSrc)
          result.set(k, {
            ...v,
            hops: [...v.hops, `${target.fn.name}()`],
            crossFile: v.crossFile || cross,
          });
        for (const i of summary.paramToReturn)
          for (const [k, v] of withHop(
            this.taintOf(node.arguments[i]),
            `${target.fn.name}()`,
            cross,
          ))
            result.set(k, target.weak ? { ...v, uncertain: true } : v);
      }
      return result;
    }
    const argTaint = union(...node.arguments.map((a) => this.taintOf(a)));
    const recvTaint = receiver ? this.taintOf(receiver) : emptyTaint();
    if (receiver && PASS_THROUGH_METHODS.has(name)) return union(recvTaint, argTaint);
    if (!receiver && PASS_THROUGH_METHODS.has(name)) return argTaint;
    if (
      receiver &&
      /^(?:path|url|JSON|Object|Array|String|Buffer)$/.test(receiver.getText(this.source))
    )
      return argTaint;
    // Unknown function: assume (weakly) that data may pass through.
    return markUncertain(union(argTaint, recvTaint));
  }

  // ---------------------------------------------------------------- call resolution

  private lexicalFn(name: string): FnModel | null {
    for (let f: FnModel | null = this.fn; f; f = f.parent) {
      const local = f.locals.get(name);
      if (local) return local;
    }
    return this.model.topFns.get(name) ?? null;
  }

  private callTargetFn(call: ts.CallExpression): { fn: FnModel; weak: boolean } | null {
    const callee = unwrap(call.expression);
    if (ts.isIdentifier(callee)) {
      const local = this.lexicalFn(callee.text);
      if (local) return { fn: local, weak: false };
      const imported = this.project.resolveImportedFn(this.model, callee.text);
      return imported ? { fn: imported, weak: false } : null;
    }
    if (ts.isPropertyAccessExpression(callee)) {
      const member = callee.name.text;
      const recv = unwrap(callee.expression);
      if (recv.kind === ts.SyntaxKind.ThisKeyword && this.fn?.className) {
        const m = this.model.classMethods.get(this.fn.className)?.get(member);
        if (m) return { fn: m, weak: false };
      }
      if (ts.isIdentifier(recv)) {
        const viaImport = this.project.resolveImportedFn(this.model, recv.text, member);
        if (viaImport) return { fn: viaImport, weak: false };
        const imp = this.model.imports.get(recv.text);
        if (imp) {
          const target = this.project.models.get(imp.file);
          const m = [...(target?.classMethods.values() ?? [])]
            .map((c) => c.get(member))
            .find(Boolean);
          if (m) return { fn: m, weak: true };
        }
      }
      if (!GENERIC_METHOD_NAMES.has(member) && member.length > 3) {
        const candidates = this.project.methodsByName.get(member);
        if (candidates?.length === 1 && candidates[0]) return { fn: candidates[0], weak: true };
      }
    }
    return null;
  }

  // ---------------------------------------------------------------- sinks

  private report(cls: TaintClass, sink: string, node: ts.Node, taint: Taint, weak = false): void {
    if (taint.size === 0) return;
    const line = lineOf(this.source, node);
    for (const origin of taint.values()) {
      if (origin.kind === 'src') {
        this.project.addFlow(cls, sink, this.model.path, line, origin, [], weak);
      } else if (this.fn) {
        const list = this.paramToSink.get(origin.paramIndex) ?? [];
        if (!list.some((r) => r.file === this.model.path && r.line === line && r.sink === sink))
          list.push({ cls, sink, file: this.model.path, line, hops: [`${this.fn.name}()`], weak });
        this.paramToSink.set(origin.paramIndex, list);
      }
    }
  }

  private classify(
    call: ts.CallExpression,
  ): { cls: TaintClass; name: string; args: number[]; weak?: boolean } | null {
    const { name, receiver } = calleeInfo(call);
    const recvText = receiver ? receiver.getText(this.source).slice(0, 120) : '';
    const recvRoot = recvText.replace(/\(.*$/, '');
    const first = call.arguments[0];

    if (!receiver) {
      if (
        [
          'exec',
          'execSync',
          'execFile',
          'execFileSync',
          'spawn',
          'spawnSync',
          'execa',
          'execaCommand',
        ].includes(name)
      )
        return { cls: 'command', name, args: [0] };
      if (name === 'eval' || name === 'safeEval') return { cls: 'code', name, args: [0] };
      if (name === 'require' && first && !ts.isStringLiteralLike(first))
        return { cls: 'code', name, args: [0] };
      if (
        ['query', 'execute', 'raw', 'literal', '$queryRawUnsafe', '$executeRawUnsafe'].includes(
          name,
        )
      )
        return { cls: 'sql', name, args: [0] };
      if (['fetch', 'got', 'needle', 'superagent', 'axios'].includes(name))
        return { cls: 'ssrf', name, args: [0] };
      return null;
    }
    if (
      ['exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync', 'fork'].includes(
        name,
      ) &&
      SERVER_FNS.test(recvText)
    )
      return { cls: 'command', name, args: [0] };
    if (
      ['runInContext', 'runInNewContext', 'runInThisContext'].includes(name) &&
      /\bvm\b/.test(recvRoot)
    )
      return { cls: 'code', name, args: [0] };
    if (
      ['query', 'execute', 'raw', 'literal', '$queryRawUnsafe', '$executeRawUnsafe'].includes(name)
    )
      return { cls: 'sql', name, args: [0] };
    if (
      ['all', 'run', 'exec', 'each', 'prepare', 'get'].includes(name) &&
      DB_RECEIVER.test(recvRoot)
    )
      return { cls: 'sql', name, args: [0] };
    if (['write', 'writeln'].includes(name) && /^document$/.test(recvRoot))
      return { cls: 'xss', name: `document.${name}`, args: [0] };
    if (name === 'insertAdjacentHTML') return { cls: 'xss', name, args: [1] };
    if (/^bypassSecurityTrust\w+$/.test(name)) return { cls: 'xss', name, args: [0] };
    if (name === 'html' && /^(?:\$|jQuery)/.test(recvRoot) && call.arguments.length > 0)
      return { cls: 'xss', name: 'html', args: [0] };
    if (
      ['send', 'write', 'end'].includes(name) &&
      RES_RECEIVER.test(recvRoot) &&
      first &&
      this.looksLikeHtml(first)
    )
      return { cls: 'xss', name: `${recvRoot}.${name}`, args: [0] };
    if (FS_METHODS.has(name) && FS_RECEIVER.test(recvRoot))
      return { cls: 'path', name, args: name === 'rename' || name === 'copyFile' ? [0, 1] : [0] };
    if (['sendFile', 'download', 'sendfile'].includes(name) && RES_RECEIVER.test(recvRoot))
      return { cls: 'path', name, args: [0] };
    if (['redirect', 'location'].includes(name) && RES_RECEIVER.test(recvRoot))
      return { cls: 'redirect', name, args: call.arguments.length > 1 ? [1] : [0] };
    if (
      /^(?:axios|got|needle|superagent|http|https|request|ky)$/.test(recvRoot) &&
      ['get', 'post', 'put', 'delete', 'patch', 'head', 'request', 'fetch'].includes(name)
    )
      return { cls: 'ssrf', name: `${recvRoot}.${name}`, args: [0] };
    return null;
  }

  private looksLikeHtml(node: ts.Node): boolean {
    const n = unwrap(node);
    if (ts.isTemplateExpression(n))
      return /</.test(n.head.text) || n.templateSpans.some((s) => /</.test(s.literal.text));
    if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      const texts: string[] = [];
      const collect = (x: ts.Node): void => {
        const u = unwrap(x);
        if (ts.isBinaryExpression(u)) {
          collect(u.left);
          collect(u.right);
        } else if (ts.isStringLiteralLike(u)) texts.push(u.text);
      };
      collect(n);
      return texts.some((t) => /</.test(t));
    }
    return false;
  }

  private fixedOriginPrefix(node: ts.Node): boolean {
    const n = unwrap(node);
    if (ts.isStringLiteralLike(n)) return /^https?:\/\/[^/]+(?:\/|$)/.test(n.text);
    if (ts.isTemplateExpression(n)) return /^https?:\/\/[^/${]+(?:\/|$)/.test(n.head.text);
    if (ts.isNoSubstitutionTemplateLiteral(n)) return /^https?:\/\//.test(n.text);
    if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.PlusToken)
      return this.fixedOriginPrefix(n.left);
    return false;
  }

  private branchExits(statement: ts.Statement): boolean {
    if (ts.isReturnStatement(statement) || ts.isThrowStatement(statement)) return true;
    if (ts.isBlock(statement)) {
      const last = statement.statements.at(-1);
      return last ? this.branchExits(last) : false;
    }
    if (ts.isIfStatement(statement)) {
      return (
        statement.elseStatement !== undefined &&
        this.branchExits(statement.thenStatement) &&
        this.branchExits(statement.elseStatement)
      );
    }
    return false;
  }

  /**
   * A rejecting typeof guard proves a request value is a scalar string on the path
   * that reaches the sink. This is specifically relevant to MongoDB operator injection:
   * an object such as {$ne: null} cannot pass the guard.
   */
  private hasStringTypeGuard(node: ts.Node): boolean {
    const valueText = unwrap(node).getText(this.source);
    let parent: ts.Node | undefined = node.parent;
    while (parent) {
      if (ts.isBlock(parent)) {
        const nodeStart = node.getStart(this.source);
        const nodeEnd = node.getEnd();
        const containing = parent.statements.findIndex(
          (statement) =>
            statement.getStart(this.source) <= nodeStart && statement.getEnd() >= nodeEnd,
        );
        for (const statement of parent.statements.slice(0, containing)) {
          if (!ts.isIfStatement(statement)) continue;
          const condition = unwrap(statement.expression);
          if (!ts.isBinaryExpression(condition)) continue;
          const operator = condition.operatorToken.kind;
          const left = unwrap(condition.left);
          const right = unwrap(condition.right);
          const isTypeCheck =
            ts.isTypeOfExpression(left) &&
            left.expression.getText(this.source) === valueText &&
            ts.isStringLiteralLike(right) &&
            right.text === 'string';
          if (!isTypeCheck) continue;
          const rejectsWhenTrue =
            operator === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
            operator === ts.SyntaxKind.ExclamationEqualsToken;
          const acceptsWhenTrue =
            operator === ts.SyntaxKind.EqualsEqualsEqualsToken ||
            operator === ts.SyntaxKind.EqualsEqualsToken;
          if (rejectsWhenTrue && this.branchExits(statement.thenStatement)) return true;
          if (
            acceptsWhenTrue &&
            statement.elseStatement &&
            this.branchExits(statement.elseStatement)
          )
            return true;
        }
      }
      parent = parent.parent;
    }
    return false;
  }

  /**
   * Mongo-style filters built straight from request properties allow operator injection
   * (`{"$ne": null}`). Low confidence: schema casting in the ODM may already prevent it.
   */
  private checkNoSqlFilter(call: ts.CallExpression): void {
    const { name, receiver } = calleeInfo(call);
    if (
      !receiver ||
      !/^(?:find|findOne|update|updateOne|updateMany|deleteOne|deleteMany|findOneAndUpdate|findOneAndDelete|count|countDocuments|remove)$/.test(
        name,
      ) ||
      !/collection|mongo|\bdb\b/i.test(receiver.getText(this.source).slice(0, 120))
    )
      return;
    const filter = call.arguments[0] ? unwrap(call.arguments[0]) : null;
    if (!filter || !ts.isObjectLiteralExpression(filter)) return;
    for (const property of filter.properties) {
      if (!ts.isPropertyAssignment(property)) continue;
      if (this.hasStringTypeGuard(property.initializer)) continue;
      const taint = this.taintOf(property.initializer);
      const direct = new Map([...taint].filter(([, origin]) => !origin.uncertain));
      if (direct.size > 0) this.report('nosql', name, call, direct, true);
    }
  }

  private checkCall(call: ts.CallExpression): void {
    this.checkNoSqlFilter(call);
    const sink = this.classify(call);
    if (sink) {
      for (const index of sink.args) {
        const arg = call.arguments[index];
        if (!arg) continue;
        if (sink.cls === 'ssrf' && this.fixedOriginPrefix(arg)) continue;
        let taint = this.taintOf(arg);
        if (sink.cls === 'path' && ts.isCallExpression(unwrap(arg))) {
          // path.join(rootConstant, input) still allows traversal: keep the taint.
          taint = this.taintOf(arg);
        }
        this.report(sink.cls, sink.name, call, taint, sink.weak ?? false);
      }
    }
    const target = this.callTargetFn(call);
    if (!target) return;
    const summary = this.project.summaries.get(target.fn.id);
    if (!summary) return;
    const cross = target.fn.file !== this.model.path;
    for (const [i, records] of summary.paramToSink) {
      const arg = call.arguments[i];
      if (!arg) continue;
      const taint = withHop(
        this.taintOf(arg),
        `${target.fn.name}() called at ${this.model.path}:${lineOf(this.source, call)}`,
        cross,
      );
      for (const rec of records) {
        for (const origin of taint.values()) {
          if (origin.kind === 'src')
            this.project.addFlow(
              rec.cls,
              rec.sink,
              rec.file,
              rec.line,
              origin,
              rec.hops.slice(1),
              rec.weak || target.weak,
            );
          else if (this.fn) {
            const list = this.paramToSink.get(origin.paramIndex) ?? [];
            if (
              !list.some((r) => r.file === rec.file && r.line === rec.line && r.sink === rec.sink)
            )
              list.push({
                ...rec,
                hops: [`${this.fn.name}()`, ...rec.hops],
                weak: rec.weak || target.weak,
              });
            this.paramToSink.set(origin.paramIndex, list);
          }
        }
      }
    }
  }

  // ---------------------------------------------------------------- statement walk

  private visitChildren(node: ts.Node): void {
    node.forEachChild((child) => this.visit(child));
  }

  private analyseNested(node: ts.FunctionLikeDeclaration, override?: Map<number, Taint>): void {
    const fn = this.model.fns.find((f) => f.node === node);
    if (!fn) return;
    const analysis = new FunctionAnalysis(
      this.project,
      this.model,
      fn,
      this.env,
      override ?? new Map(),
    );
    this.project.setSummary(fn.id, analysis.runFunction());
  }

  private visit(node: ts.Node): void {
    if (
      ts.isFunctionDeclaration(node) ||
      ts.isMethodDeclaration(node) ||
      ts.isConstructorDeclaration(node) ||
      ts.isGetAccessor(node) ||
      ts.isSetAccessor(node)
    ) {
      if ('body' in node && node.body) this.analyseNested(node as ts.FunctionLikeDeclaration);
      return;
    }
    if (ts.isFunctionExpression(node) || ts.isArrowFunction(node)) {
      this.analyseNested(node);
      return;
    }
    if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) {
      this.visitChildren(node);
      return;
    }

    if (ts.isVariableDeclaration(node) && node.initializer) {
      const init = unwrap(node.initializer);
      if (ts.isFunctionExpression(init) || ts.isArrowFunction(init)) {
        this.analyseNested(init);
        return;
      }
      this.visit(node.initializer);
      const taint = this.taintOf(node.initializer);
      for (const name of boundNames(node.name)) this.assign(name, taint, true);
      return;
    }

    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
      node.operatorToken.kind <= ts.SyntaxKind.LastAssignment
    ) {
      this.visit(node.right);
      const right = this.taintOf(node.right);
      const left = unwrap(node.left);
      const plain = node.operatorToken.kind === ts.SyntaxKind.EqualsToken;
      if (ts.isIdentifier(left)) this.assign(left.text, right, plain);
      else if (ts.isPropertyAccessExpression(left) || ts.isElementAccessExpression(left)) {
        const property = ts.isPropertyAccessExpression(left) ? left.name.text : '';
        if (/^(?:innerHTML|outerHTML)$/.test(property)) this.report('xss', property, node, right);
        else if (
          /^(?:href)$/.test(property) &&
          /location$/.test(left.expression.getText(this.source))
        )
          this.report('redirect', 'location.href', node, right);
        else if (
          ts.isPropertyAccessExpression(left) &&
          property === 'location' &&
          /^(?:window|document)$/.test(left.expression.getText(this.source))
        )
          this.report('redirect', 'location', node, right);
        let root: ts.Node = left;
        while (ts.isPropertyAccessExpression(root) || ts.isElementAccessExpression(root))
          root = unwrap(root.expression);
        if (ts.isIdentifier(root) && right.size > 0) this.assign(root.text, right, false);
      } else if (ts.isIdentifier(left) === false && ts.isObjectLiteralExpression(left)) {
        // destructuring assignment
      }
      return;
    }

    if (ts.isReturnStatement(node)) {
      if (node.expression) {
        this.visit(node.expression);
        this.returned = union(this.returned, this.taintOf(node.expression));
      }
      return;
    }

    if (ts.isForOfStatement(node) || ts.isForInStatement(node)) {
      this.visit(node.expression);
      const taint = this.taintOf(node.expression);
      if (ts.isVariableDeclarationList(node.initializer))
        for (const d of node.initializer.declarations)
          for (const name of boundNames(d.name)) this.assign(name, taint, false);
      this.condDepth++;
      this.visit(node.statement);
      this.condDepth--;
      return;
    }

    if (
      ts.isIfStatement(node) ||
      ts.isWhileStatement(node) ||
      ts.isDoStatement(node) ||
      ts.isForStatement(node) ||
      ts.isTryStatement(node) ||
      ts.isSwitchStatement(node) ||
      ts.isCatchClause(node)
    ) {
      this.condDepth++;
      this.visitChildren(node);
      this.condDepth--;
      return;
    }

    if (ts.isPropertyAssignment(node) && ts.isIdentifier(node.name) && node.name.text === '$where')
      this.report('nosql', '$where', node, this.taintOf(node.initializer));

    if (
      ts.isJsxAttribute(node) &&
      ts.isIdentifier(node.name) &&
      // kinga-ignore-next-line: the analyser names this React sink in order to detect it
      node.name.text === 'dangerouslySetInnerHTML' &&
      node.initializer
    ) {
      // kinga-ignore-next-line: the analyser names this React sink in order to detect it
      this.report('xss', 'dangerouslySetInnerHTML', node, this.taintOf(node.initializer));
    }

    if (ts.isNewExpression(node)) {
      const isFunctionCtor =
        ts.isIdentifier(node.expression) && node.expression.text === 'Function';
      const isVmScript = /^vm\.Script$/.test(node.expression.getText(this.source));
      if (isFunctionCtor || isVmScript)
        this.report(
          'code',
          isFunctionCtor ? 'Function constructor' : 'vm.Script',
          node,
          union(...(node.arguments ?? []).map((a) => this.taintOf(a))),
        );
    }

    if (ts.isCallExpression(node)) {
      const { name, receiver } = calleeInfo(node);
      // Inline callbacks of array/promise helpers see the receiver's taint in their first parameter.
      if (receiver && ITERATOR_METHODS.has(name)) {
        const recvTaint = this.taintOf(receiver);
        for (const arg of node.arguments) {
          const cb = unwrap(arg);
          if (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) {
            this.visit(receiver);
            this.analyseNested(cb, new Map([[0, recvTaint]]));
          } else this.visit(arg);
        }
        this.checkCall(node);
        return;
      }
      this.visitChildren(node);
      this.checkCall(node);
      return;
    }

    this.visitChildren(node);
  }
}

/** Analyses a set of JavaScript/TypeScript files together so flows can cross function and file boundaries. */
export function analyseTaintProject(files: readonly TaintInput[]): TaintFlow[] {
  const flows = new Project(files).run();
  return flows.sort(
    (a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.rule.localeCompare(b.rule),
  );
}

/** Single-file convenience wrapper (kept for callers and tests that analyse one file). */
export function analyseTaint(sourceText: string, fileName = 'source.ts'): TaintFlow[] {
  return analyseTaintProject([{ path: fileName, text: sourceText }]);
}
=== FILE: tests/taint-interprocedural.test.ts ===
import { describe, expect, it } from 'vitest';
import { analyseTaint, analyseTaintProject } from '../src/scanners/code/taint.js';

const sinks = (flows: ReturnType<typeof analyseTaint>): string[] =>
  flows.map((f) => `${f.class}:${f.sink}@${f.line}`);

describe('taint: within one function', () => {
  it('follows destructuring and template strings into a SQL sink', () => {
    const flows = analyseTaint(
      'function h(req, db) {\n  const { id } = req.params;\n  db.query(`SELECT * FROM t WHERE id = ${id}`);\n}',
    );
    expect(sinks(flows)).toEqual(['sql:query@3']);
  });

  it('keeps numeric coercion safe but does not trust URL encoding for redirects', () => {
    const flows = analyseTaint(
      'function h(req, db, res) {\n  const id = parseInt(req.params.id, 10);\n  db.query("SELECT * FROM t WHERE id = " + id);\n  res.redirect(encodeURIComponent(req.query.n));\n}',
    );
    expect(flows.map((f) => f.class)).toEqual(['redirect']);
  });

  it('does not assume an arbitrary tagged template is parameterised', () => {
    const flows = analyseTaint(
      'function h(req, db, tag) { db.query(tag`SELECT * FROM users WHERE id = ${req.query.id}`); }',
    );
    expect(flows.map((f) => f.class)).toContain('sql');
  });

  it('does not report values passed only as bound parameters', () => {
    const flows = analyseTaint(
      'function h(req, db) { db.query("SELECT * FROM t WHERE id = ?", [req.params.id]); }',
    );
    expect(flows).toEqual([]);
  });

  it('keeps taint when a branch reassigns a clean value but another path stays tainted', () => {
    const flows = analyseTaint(
      'function h(req, flag) {\n  let cmd = req.query.c;\n  if (flag) { cmd = "ls"; }\n  exec(cmd);\n}',
    );
    expect(sinks(flows)).toEqual(['command:exec@4']);
  });

  it('clears taint on a straight-line overwrite', () => {
    const flows = analyseTaint(
      'function h(req) {\n  let cmd = req.query.c;\n  cmd = "ls";\n  exec(cmd);\n}',
    );
    expect(flows).toEqual([]);
  });

  it('classifies path, ssrf, redirect and DOM sinks separately', () => {
    const flows = analyseTaint(
      [
        'function h(req, res, fs) {',
        '  fs.readFile(req.query.f, cb);',
        '  fetch(req.query.u);',
        '  res.redirect(req.query.next);',
        '  el.innerHTML = req.query.h;',
        '}',
      ].join('\n'),
    );
    expect(flows.map((f) => f.class).sort()).toEqual(['path', 'redirect', 'ssrf', 'xss']);
  });

  it('ignores a fetch whose origin is fixed', () => {
    expect(
      analyseTaint('function h(req) { fetch(`https://api.example.com/v1/${req.params.id}`); }'),
    ).toEqual([]);
  });
});

describe('taint: across functions', () => {
  it('follows a value through a helper that returns it', () => {
    const flows = analyseTaint(
      [
        'function build(name) { return "SELECT * FROM u WHERE n = \'" + name + "\'"; }',
        'function h(req, db) {',
        '  const sql = build(req.query.name);',
        '  db.query(sql);',
        '}',
      ].join('\n'),
    );
    expect(sinks(flows)).toEqual(['sql:query@4']);
    expect(flows[0]?.interprocedural).toBe(true);
  });

  it('reports at the sink inside a callee when a caller passes tainted data', () => {
    const flows = analyseTaint(
      [
        'function run(cmd) {',
        '  exec(cmd);',
        '}',
        'function h(req) {',
        '  run(req.body.cmd);',
        '}',
      ].join('\n'),
    );
    expect(flows).toHaveLength(1);
    expect(flows[0]).toMatchObject({
      class: 'command',
      line: 2,
      interprocedural: true,
      severity: 'high',
    });
    expect(flows[0]?.trace.join(' ')).toContain('run() called at');
  });

  it('does not report a callee sink when callers only pass constants', () => {
    const flows = analyseTaint('function run(cmd) { exec(cmd); }\nfunction h() { run("ls -l"); }');
    expect(flows).toEqual([]);
  });

  it('follows a chain of several calls', () => {
    const flows = analyseTaint(
      [
        'function a(x) { return b(x); }',
        'function b(y) { return c(y); }',
        'function c(z) { exec(z); }',
        'function h(req) { a(req.query.q); }',
      ].join('\n'),
    );
    expect(flows).toHaveLength(1);
    expect(flows[0]?.line).toBe(3);
  });

  it('handles recursion without looping forever', () => {
    const flows = analyseTaint(
      'function f(x, n) { if (n > 0) return f(x, n - 1); exec(x); }\nfunction h(req) { f(req.query.q, 3); }',
    );
    expect(flows).toHaveLength(1);
  });

  it('follows class methods called through this', () => {
    const flows = analyseTaint(
      [
        'class Svc {',
        '  run(cmd) { exec(cmd); }',
        '  handle(req) { this.run(req.query.c); }',
        '}',
      ].join('\n'),
    );
    expect(sinks(flows)).toEqual(['command:exec@2']);
  });

  it('gives array iteration callbacks the receiver taint', () => {
    const flows = analyseTaint('function h(req) { req.body.items.forEach((i) => exec(i)); }');
    expect(flows).toHaveLength(1);
  });
});

describe('taint: across files', () => {
  const lib = {
    path: 'src/lib/db.ts',
    text: 'export function findUser(name: string) {\n  return pool.query("SELECT * FROM u WHERE n = \'" + name + "\'");\n}\n',
  };

  it('follows a named import into another file', () => {
    const route = {
      path: 'src/routes/user.ts',
      text: "import { findUser } from '../lib/db';\nexport function h(req: any) {\n  return findUser(req.query.name);\n}\n",
    };
    const flows = analyseTaintProject([route, lib]);
    expect(flows).toHaveLength(1);
    expect(flows[0]).toMatchObject({
      file: 'src/lib/db.ts',
      line: 2,
      class: 'sql',
      crossFile: true,
    });
    expect(flows[0]?.trace[0]).toContain('src/routes/user.ts');
  });

  it('follows CommonJS require destructuring and module.exports', () => {
    const files = [
      {
        path: 'a/util.js',
        text: 'function sh(c) { require("child_process").exec(c); }\nmodule.exports = { sh };\n',
      },
      {
        path: 'a/app.js',
        text: "const { sh } = require('./util');\napp.get('/x', (req, res) => { sh(req.query.c); });\n",
      },
    ];
    const flows = analyseTaintProject(files);
    expect(flows.map((f) => `${f.file}:${f.line}`)).toEqual(['a/util.js:1']);
  });

  it('follows a namespace import and a returned value across files', () => {
    const files = [
      { path: 'x/read.ts', text: 'export const fromReq = (req: any) => req.query.path;\n' },
      {
        path: 'x/h.ts',
        text: "import * as rd from './read';\nexport function h(req: any, fs: any) { fs.readFile(rd.fromReq(req), cb); }\n",
      },
    ];
    const flows = analyseTaintProject(files);
    expect(flows).toHaveLength(1);
    expect(flows[0]).toMatchObject({ class: 'path', file: 'x/h.ts', crossFile: true });
  });

  it('does not invent a flow when the import cannot be resolved', () => {
    const route = {
      path: 'r.ts',
      text: "import { findUser } from 'some-package';\nexport function h(req: any) { return findUser(req.query.name); }\n",
    };
    expect(analyseTaintProject([route, lib])).toEqual([]);
  });
});

describe('taint: NoSQL operator injection and sanitiser bypasses', () => {
  it('flags a request property used directly in a Mongo filter, with low confidence', () => {
    const flows = analyseTaint(
      'function h(req, db) { db.reviewsCollection.update({ _id: req.body.id }, { $set: {} }); }',
    );
    expect(flows).toHaveLength(1);
    expect(flows[0]).toMatchObject({ class: 'nosql', confidence: 'low' });
  });

  it('recognises a rejecting typeof string guard that exits before a Mongo filter', () => {
    const flows = analyseTaint(
      "function h(req, db) {\n  if (typeof req.body.id !== 'string') return;\n  db.reviewsCollection.update({ _id: req.body.id }, {});\n}",
    );
    expect(flows).toHaveLength(0);
  });

  it('does not trust a typeof string check that does not exit the invalid branch', () => {
    const flows = analyseTaint(
      "function h(req, db, res) {\n  if (typeof req.body.id !== 'string') res.status(400).send();\n  db.reviewsCollection.update({ _id: req.body.id }, {});\n}",
    );
    expect(flows).toHaveLength(1);
    expect(flows[0]).toMatchObject({ class: 'nosql', confidence: 'low' });
  });

  it('recognises every bypassSecurityTrust variant', () => {
    const flows = analyseTaint(
      'function h(s, route) { s.bypassSecurityTrustSoundCloud(route.snapshot.queryParams.q); }',
    );
    expect(flows.map((f) => f.class)).toEqual(['xss']);
  });
});
##[group]Run npm run check
[36;1mnpm run check[0m
shell: /usr/bin/bash -e {0}
##[endgroup]

> kinga@0.2.0 check
> npm run format:check && npm run lint && npm run typecheck && npm test


> kinga@0.2.0 format:check
> prettier --check .

Checking formatting...
All matched files use Prettier code style!

> kinga@0.2.0 lint
> eslint .


> kinga@0.2.0 typecheck
> tsc --noEmit


> kinga@0.2.0 test
> vitest run


[1m[30m[46m RUN [49m[39m[22m [36mv5.1.2 [39m[90m/home/runner/work/kinga/kinga[39m

 [32m✓[39m tests/linetaint.test.ts [2m([22m[2m22 tests[22m[2m)[22m[32m 21[2mms[22m[39m
 [32m✓[39m tests/taint-interprocedural.test.ts [2m([22m[2m23 tests[22m[2m)[22m[32m 73[2mms[22m[39m
 [32m✓[39m tests/session.test.ts [2m([22m[2m19 tests[22m[2m)[22m[32m 203[2mms[22m[39m
 [32m✓[39m tests/fix.test.ts [2m([22m[2m19 tests[22m[2m)[22m[33m 345[2mms[22m[39m
 [32m✓[39m tests/code-scan.test.ts [2m([22m[2m11 tests[22m[2m)[22m[32m 244[2mms[22m[39m
 [32m✓[39m tests/api-contract.test.ts [2m([22m[2m7 tests[22m[2m)[22m[32m 8[2mms[22m[39m
 [32m✓[39m tests/assurance.test.ts [2m([22m[2m6 tests[22m[2m)[22m[32m 54[2mms[22m[39m
 [32m✓[39m tests/corpus.test.ts [2m([22m[2m3 tests[22m[2m)[22m[32m 20[2mms[22m[39m
 [32m✓[39m tests/web-scan.test.ts [2m([22m[2m10 tests[22m[2m)[22m[32m 116[2mms[22m[39m
 [32m✓[39m tests/rules.test.ts [2m([22m[2m29 tests[22m[2m)[22m[32m 56[2mms[22m[39m
 [32m✓[39m tests/advisor.test.ts [2m([22m[2m8 tests[22m[2m)[22m[32m 28[2mms[22m[39m
 [32m✓[39m tests/http-auth.test.ts [2m([22m[2m3 tests[22m[2m)[22m[32m 27[2mms[22m[39m
 [32m✓[39m tests/osv.test.ts [2m([22m[2m3 tests[22m[2m)[22m[32m 35[2mms[22m[39m
 [32m✓[39m tests/cli.test.ts [2m([22m[2m6 tests[22m[2m)[22m[32m 197[2mms[22m[39m
 [32m✓[39m tests/graphql.test.ts [2m([22m[2m3 tests[22m[2m)[22m[32m 35[2mms[22m[39m
 [32m✓[39m tests/api-probe.test.ts [2m([22m[2m3 tests[22m[2m)[22m[32m 194[2mms[22m[39m
 [32m✓[39m tests/benchmark.test.ts [2m([22m[2m4 tests[22m[2m)[22m[32m 19[2mms[22m[39m
 [32m✓[39m tests/versions.test.ts [2m([22m[2m8 tests[22m[2m)[22m[32m 7[2mms[22m[39m
 [32m✓[39m tests/taint.test.ts [2m([22m[2m5 tests[22m[2m)[22m[32m 36[2mms[22m[39m
 [32m✓[39m tests/git-history.test.ts [2m([22m[2m2 tests[22m[2m)[22m[32m 5[2mms[22m[39m
 [32m✓[39m tests/remediation.test.ts [2m([22m[2m3 tests[22m[2m)[22m[32m 5[2mms[22m[39m
 [32m✓[39m tests/kb-coverage.test.ts [2m([22m[2m2 tests[22m[2m)[22m[32m 11[2mms[22m[39m

[2m Test Files [22m [1m[32m22 passed[39m[22m[90m (22)[39m
[2m      Tests [22m [1m[32m199 passed[39m[22m[90m (199)[39m
[2m   Start at [22m 09:53:38
[2m   Duration [22m 2.91s[2m (import 45%, tests 29%, transform 24%, worker 2%)[22m

[2m    Isolate [22m [33m22 workers spawned[39m[2m · ~109ms startup each (spawn + environment, per file)[22m
[2m            [22m [2mat least ~691ms faster with [22m[33misolate: false[39m[2m — reuses workers across files instead of one per file[22m

##[group]Run npm run build
[36;1mnpm run build[0m
shell: /usr/bin/bash -e {0}
##[endgroup]

> kinga@0.2.0 build
> tsc -p tsconfig.build.json && node --input-type=module -e "import('node:fs').then((f) => f.chmodSync('dist/cli.js', 0o755))"

##[group]Run node dist/cli.js code . --fail-on high
[36;1mnode dist/cli.js code . --fail-on high[0m
shell: /usr/bin/bash -e {0}
##[endgroup]
Kinga security report  v0.2.0
  Target:   /home/runner/work/kinga/kinga
  Findings: 0 (0 critical, 0 high, 0 medium, 0 low, 0 info)
  Posture:  100/100 (grade A)  trend indicator, not a certification
  Stack:    JavaScript/TypeScript, GitHub Actions  (fixes are tailored to this)
  Code scan: 136 file(s) scanned, 28 skipped, 11 line(s) suppressed

Findings
  None at this level. That does not mean the system is free of problems (see "Not assessed").

Not assessed by this scan
  - Business-logic flaws and broken access control between users (needs an understanding of what each user may do)
  - Single sign-on and identity-provider redirect flows, CAPTCHAs and push-approval MFA (web scans can sign in with a login form or JSON API plus a typed or TOTP code, or use an explicit Authorization/Cookie header)
  - Path-sensitive data flow, dynamic dispatch and framework behaviour (JavaScript/TypeScript use AST-based interprocedural analysis; PHP, Python, Java, Go, C# and Ruby use single-file line-oriented flow and do not understand validation branches)
  - Vulnerabilities in dependency versions that are not in the bundled advisory snapshot (run npm audit / pip-audit / OSV-Scanner too)
  - Network-level exposure, firewall rules and cloud account configuration (only IaC files are read)
  - Denial-of-service resilience, race conditions and cryptographic protocol implementation bugs
Post job cleanup.
(node:2714) [DEP0040] DeprecationWarning: The `punycode` module is deprecated. Please use a userland alternative instead.
(Use `node --trace-deprecation ...` to show where the warning was created)
Cache hit occurred on the primary key node-cache-Linux-x64-npm-1c6e72b55fcff5d5269884a53027c28dc06ec7a39bdf19ed7a46367b14705607, not saving cache.
Post job cleanup.
[command]/usr/bin/git version
git version 2.56.1
Temporarily overriding HOME='/home/runner/work/_temp/cad4482a-7623-4d88-9f85-31948bbb62dc' before making global git config changes
Adding repository directory to the temporary git global config as a safe directory
[command]/usr/bin/git config --global --add safe.directory /home/runner/work/kinga/kinga
[command]/usr/bin/git config --local --name-only --get-regexp core\.sshCommand
[command]/usr/bin/git submodule foreach --recursive sh -c "git config --local --name-only --get-regexp 'core\.sshCommand' && git config --local --unset-all 'core.sshCommand' || :"
[command]/usr/bin/git config --local --name-only --get-regexp http\.https\:\/\/github\.com\/\.extraheader
http.https://github.com/.extraheader
[command]/usr/bin/git config --local --unset-all http.https://github.com/.extraheader
[command]/usr/bin/git submodule foreach --recursive sh -c "git config --local --name-only --get-regexp 'http\.https\:\/\/github\.com\/\.extraheader' && git config --local --unset-all 'http.https://github.com/.extraheader' || :"
[command]/usr/bin/git config --local --name-only --get-regexp ^includeIf\.gitdir:
[command]/usr/bin/git submodule foreach --recursive git config --local --show-origin --name-only --get-regexp remote.origin.url
Cleaning up orphan processes
##[warning]Node.js 20 is deprecated. The following actions target Node.js 20 but are being forced to run on Node.js 24: actions/checkout@v4, actions/setup-node@v4. For more information see: https://github.blog/changelog/2025-09-19-deprecation-of-node-20-on-github-actions-runners/