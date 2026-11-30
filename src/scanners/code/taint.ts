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
  /** Sink contexts neutralised by a recognised, context-specific encoder. */
  safeFor?: TaintClass[];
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
  for (const set of sets) {
    if (!set) continue;
    for (const [k, v] of set) {
      const previous = out.get(k);
      if (!previous) out.set(k, v);
      else if (previous.safeFor || v.safeFor) {
        const safeFor = (previous.safeFor ?? []).filter((item) => (v.safeFor ?? []).includes(item));
        out.set(k, { ...previous, ...(safeFor.length ? { safeFor } : { safeFor: undefined }) });
      }
    }
  }
  return out;
}

function withHop(taint: Taint, hop: string, crossFile = false): Taint {
  const out: Taint = new Map();
  for (const [k, v] of taint)
    out.set(k, { ...v, hops: [...v.hops, hop].slice(-6), crossFile: v.crossFile || crossFile });
  return out;
}

function markSafe(taint: Taint, cls: TaintClass): Taint {
  const out: Taint = new Map();
  for (const [k, v] of taint)
    out.set(k, { ...v, safeFor: [...new Set([...(v.safeFor ?? []), cls])] });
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

  private isTrustedHtmlSanitizer(node: ts.CallExpression): boolean {
    const { name, receiver } = calleeInfo(node);
    if (this.lexicalFn(name)) return false;
    const receiverNode = receiver ? unwrap(receiver) : undefined;
    if (
      receiverNode &&
      ts.isIdentifier(receiverNode) &&
      this.model.classMethods.get(receiverNode.text)?.has(name)
    )
      return false;
    const callee = node.expression.getText(this.source).replace(/\\s+/g, '');
    return /^(?:DOMPurify\\.sanitize|he\\.encode|_\\.escape)$/.test(callee);
  }

  /** Apply only sanitizers whose contract matches the sink context being inspected. */
  private taintForSink(raw: ts.Node | undefined, cls: TaintClass): Taint {
    if (!raw) return emptyTaint();
    const node = unwrap(raw);
    if (ts.isCallExpression(node)) {
      if (cls === 'xss' && this.isTrustedHtmlSanitizer(node)) return emptyTaint();
      return this.taintOf(node);
    }
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken)
      return union(this.taintForSink(node.left, cls), this.taintForSink(node.right, cls));
    if (ts.isTemplateExpression(node))
      return union(...node.templateSpans.map((span) => this.taintForSink(span.expression, cls)));
    if (ts.isArrayLiteralExpression(node))
      return union(...node.elements.map((element) => this.taintForSink(element, cls)));
    if (ts.isObjectLiteralExpression(node))
      return union(
        ...node.properties.map((property) => {
          if (ts.isPropertyAssignment(property))
            return this.taintForSink(property.initializer, cls);
          if (ts.isShorthandPropertyAssignment(property)) return this.lookup(property.name.text);
          if (ts.isSpreadAssignment(property)) return this.taintForSink(property.expression, cls);
          return undefined;
        }),
      );
    const taint = this.taintOf(node);
    return new Map([...taint].filter(([, origin]) => !origin.safeFor?.includes(cls)));
  }

  private callTaint(node: ts.CallExpression): Taint {
    const { name, receiver } = calleeInfo(node);
    if (SANITIZER_CALLS.has(name)) return emptyTaint();
    if (this.isTrustedHtmlSanitizer(node))
      return markSafe(union(...node.arguments.map((argument) => this.taintOf(argument))), 'xss');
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
        let taint = this.taintForSink(arg, sink.cls);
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
        if (/^(?:innerHTML|outerHTML)$/.test(property))
          this.report('xss', property, node, this.taintForSink(node.right, 'xss'));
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
      this.report(
        'xss',
        'dangerouslySetInnerHTML',
        node,
        this.taintForSink(node.initializer, 'xss'),
      );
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
