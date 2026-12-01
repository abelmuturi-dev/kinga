import type { Runner } from '../../platform/exec.js';

export interface PythonTaintInput {
  path: string;
  text: string;
}

export interface PythonTaintFlow {
  rule: string;
  kb: string;
  class: string;
  severity: 'high' | 'medium';
  confidence: 'medium' | 'low';
  sink: string;
  file: string;
  line: number;
  source: string;
  sourceLine: number;
  evidence: string;
  trace: string[];
}

export interface PythonTaintResult {
  flows: PythonTaintFlow[];
  notes: string[];
}

const ANALYSER =
  'import ast, json, re, sys\n\nSOURCE = re.compile(r"(?:request|self\\.request)\\.(?:args|form|values|json|data|cookies|headers|files|GET|POST|query_params|path_params|view_args|META|COOKIES|FILES|url|path)|\\binput\\s*\\(|\\bsys\\.argv\\b")\ndef unparse(n):\n    try: return ast.unparse(n)\n    except Exception: return ""\ndef merge(*sets):\n    out=[]\n    seen=set()\n    for group in sets:\n        for item in group:\n            key=(item["source"], item["line"], tuple(item["safe"]))\n            if key not in seen:\n                seen.add(key); out.append(item)\n    return out\ndef source_of(n):\n    text=unparse(n)\n    if SOURCE.search(text) or (isinstance(n, ast.Call) and unparse(n.func)=="input"):\n        return [{"source":text[:100], "line":getattr(n,"lineno",1), "safe":[]}]\n    return []\ndef taint(n, env):\n    if n is None: return []\n    direct=source_of(n)\n    if direct: return direct\n    if isinstance(n, ast.Name): return env.get(n.id, [])\n    if isinstance(n, ast.Call):\n        fn=unparse(n.func)\n        args=merge(*(taint(a,env) for a in n.args), *(taint(k.value,env) for k in n.keywords))\n        if fn in ("html.escape","markupsafe.escape","markupsafe._native.escape"):\n            return [{**x,"safe":list(set(x["safe"]+["xss"]))} for x in args]\n        if fn=="shlex.quote":\n            return [{**x,"safe":list(set(x["safe"]+["command"]))} for x in args]\n        if fn in ("secure_filename","werkzeug.utils.secure_filename"):\n            return [{**x,"safe":list(set(x["safe"]+["path"]))} for x in args]\n        return merge(args, taint(n.func,env) if isinstance(n.func, ast.Attribute) else [])\n    if isinstance(n, ast.Attribute):\n        return taint(n.value,env)\n    if isinstance(n, ast.Subscript):\n        return merge(taint(n.value,env),taint(n.slice,env))\n    if isinstance(n, ast.BinOp): return merge(taint(n.left,env),taint(n.right,env))\n    if isinstance(n, ast.JoinedStr): return merge(*(taint(v,env) for v in n.values))\n    if isinstance(n, ast.FormattedValue): return taint(n.value,env)\n    if isinstance(n, (ast.List,ast.Tuple,ast.Set)):\n        return merge(*(taint(v,env) for v in n.elts))\n    if isinstance(n, ast.Dict):\n        return merge(*(taint(v,env) for v in n.values if v is not None))\n    if isinstance(n, ast.UnaryOp): return taint(n.operand,env)\n    if isinstance(n, ast.IfExp): return merge(taint(n.body,env),taint(n.orelse,env))\n    if isinstance(n, ast.BoolOp): return merge(*(taint(v,env) for v in n.values))\n    if isinstance(n, ast.Compare): return []\n    return []\n\ndef sink(call):\n    fn=unparse(call.func)\n    short=fn.split(".")[-1]\n    if short in ("eval","exec"): return ("code",short,[0])\n    if short in ("execute","executemany","executescript","raw","RawSQL","extra") and ("." in fn):\n        recv=fn.rsplit(".",1)[0].lower()\n        if any(x in recv for x in ("cursor","conn","connection","db","session","queryset","manager")):\n            return ("sql",short,[0])\n    if fn in ("sqlalchemy.text","text"): return ("sql",short,[0])\n    if fn in ("Markup","markupsafe.Markup","mark_safe","django.utils.safestring.mark_safe"): return ("xss",short,[0])\n    if fn in ("os.system","os.popen"): return ("command",short,[0])\n    if fn.startswith("subprocess.") and any(k.arg=="shell" and isinstance(k.value,ast.Constant) and k.value.value is True for k in call.keywords):\n        return ("command",short,[0])\n    if fn in ("requests.get","requests.post","requests.put","requests.delete","requests.request","httpx.get","httpx.post","urllib.request.urlopen","urlopen"):\n        return ("ssrf",short,[0])\n    if short in ("redirect","HttpResponseRedirect","RedirectResponse"): return ("redirect",short,[0])\n    if fn in ("pickle.load","pickle.loads","marshal.load","marshal.loads","yaml.load","ruamel.yaml.load"):\n        safe=any(k.arg=="Loader" and ("SafeLoader" in unparse(k.value)) for k in call.keywords)\n        if not safe: return ("deserialization",short,[0])\n    if short in ("open","send_file","send_from_directory"): return ("path",short,[0])\n    if fn.startswith("pathlib.Path.") and short in ("open","read_text","write_text"): return ("path",short,[0])\n    return None\n\ndef names(target):\n    if isinstance(target,ast.Name): return [target.id]\n    if isinstance(target,(ast.Tuple,ast.List)): return sum((names(x) for x in target.elts),[])\n    return []\n\nclass Analyzer:\n    def __init__(self,path,tree):\n        self.path=path; self.flows={}; self.env={}\n    def check(self,node):\n        info=sink(node)\n        if not info: return\n        cls,name,indices=info\n        for i in indices:\n            if i>=len(node.args): continue\n            for item in taint(node.args[i],self.env):\n                if cls in item["safe"]: continue\n                key=(node.lineno,cls,name,item["source"])\n                self.flows[key]={"rule":{"sql":"CODE-TAINT-002","xss":"CODE-TAINT-003","command":"CODE-TAINT-001","code":"CODE-TAINT-001","ssrf":"CODE-TAINT-005","path":"CODE-TAINT-004","redirect":"CODE-TAINT-006","deserialization":"CODE-TAINT-009"}[cls],"kb":"python-ast-taint","class":cls,"severity":"high" if cls in ("sql","command","code","deserialization") else "medium","confidence":"medium","sink":name,"file":self.path,"line":node.lineno,"source":item["source"],"sourceLine":item["line"],"evidence":"Python AST traced request-derived data into "+name+"; sanitizers are recognised only for their matching sink context.","trace":["input: "+item["source"]+" ("+self.path+":"+str(item["line"])+")","sink: "+name+" ("+self.path+":"+str(node.lineno)+")"]}\n    def expr(self,node):\n        if isinstance(node,ast.Call):\n            for a in node.args: self.expr(a)\n            for k in node.keywords: self.expr(k.value)\n            self.check(node)\n        else:\n            for child in ast.iter_child_nodes(node): self.expr(child)\n    def block(self,body,env=None):\n        if env is not None: self.env=env\n        for node in body:\n            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):\n                saved=dict(self.env)\n                if isinstance(node,ast.ClassDef):\n                    for child in node.body:\n                        if isinstance(child,(ast.FunctionDef,ast.AsyncFunctionDef)): self.block(child.body,dict(saved))\n                else:\n                    function_env=dict(saved)\n                    positional=node.args.args\n                    defaults=node.args.defaults\n                    default_start=len(positional)-len(defaults)\n                    source_markers=("Query","Path","Body","Header","Cookie","Form","File")\n                    for index,arg in enumerate(positional):\n                        markers=[]\n                        if arg.annotation is not None: markers.extend(ast.walk(arg.annotation))\n                        if index>=default_start: markers.extend(ast.walk(defaults[index-default_start]))\n                        if any(isinstance(marker,ast.Call) and unparse(marker.func).split(".")[-1] in source_markers for marker in markers):\n                            function_env[arg.arg]=[{"source":"framework request parameter "+arg.arg,"line":arg.lineno,"safe":[]}]\n                    for arg in node.args.kwonlyargs:\n                        markers=list(ast.walk(arg.annotation)) if arg.annotation is not None else []\n                        if any(isinstance(marker,ast.Call) and unparse(marker.func).split(".")[-1] in source_markers for marker in markers):\n                            function_env[arg.arg]=[{"source":"framework request parameter "+arg.arg,"line":arg.lineno,"safe":[]}]\n                    self.block(node.body,function_env)\n                self.env=saved\n            elif isinstance(node,(ast.Assign,ast.AnnAssign,ast.NamedExpr)):\n                value=node.value\n                self.expr(value)\n                val=taint(value,self.env)\n                targets=node.targets if isinstance(node,ast.Assign) else [node.target]\n                for target in targets:\n                    for name in names(target): self.env[name]=val\n            elif isinstance(node,ast.AugAssign):\n                self.expr(node.value); self.env.update({n:merge(self.env.get(n,[]),taint(node.value,self.env)) for n in names(node.target)})\n            elif isinstance(node,ast.If):\n                self.expr(node.test)\n                before=dict(self.env)\n                self.block(node.body,dict(before)); left=dict(self.env)\n                self.block(node.orelse,dict(before)); right=dict(self.env)\n                self.env={k:merge(left.get(k,[]),right.get(k,[])) for k in set(left)|set(right)}\n            elif isinstance(node,(ast.For,ast.AsyncFor,ast.While)):\n                self.expr(node.iter if hasattr(node,"iter") else node.test)\n                before=dict(self.env); self.block(node.body,dict(before)); after=dict(self.env)\n                self.block(node.orelse,dict(before))\n                self.env={k:merge(before.get(k,[]),after.get(k,[]),self.env.get(k,[])) for k in set(before)|set(after)|set(self.env)}\n            elif isinstance(node,ast.Try):\n                before=dict(self.env); branches=[]\n                self.block(node.body,dict(before)); branches.append(dict(self.env))\n                for h in node.handlers: self.block(h.body,dict(before)); branches.append(dict(self.env))\n                self.block(node.orelse,dict(self.env)); self.block(node.finalbody,dict(self.env)); branches.append(dict(self.env))\n                self.env={k:merge(*(b.get(k,[]) for b in branches)) for k in set().union(*(b.keys() for b in branches))}\n            elif isinstance(node,(ast.With,ast.AsyncWith)):\n                for item in node.items: self.expr(item.context_expr)\n                self.block(node.body,dict(self.env))\n            else:\n                self.expr(node)\n    def run(self,tree):\n        self.block(tree.body)\n        return list(self.flows.values())\n\nif sys.version_info < (3, 9):\n    json.dump({"results": [], "notes": ["Python AST analysis requires Python 3.9 or newer."]}, sys.stdout)\n    sys.exit(0)\n\nout={"results":[],"notes":[]}\ntry:\n    payload=json.load(sys.stdin)\n    for item in payload.get("files",[]):\n        path=item["path"]\n        try: tree=ast.parse(item["text"],filename=path,type_comments=True)\n        except SyntaxError as e:\n            out["notes"].append("Python parser coverage incomplete for %s: syntax error at line %s."%(path,e.lineno or "?")); continue\n        out["results"].extend(Analyzer(path,tree).run(tree))\n    json.dump(out,sys.stdout)\nexcept Exception as e:\n    json.dump({"results":[],"notes":["Python AST analysis failed safely: "+type(e).__name__]},sys.stdout)\n';
const MAX_BATCH_BYTES = 1_500_000;
const MAX_TOTAL_BYTES = 8_000_000;
const MAX_FILES = 500;

/** Parse Python with the standard-library AST module. Project files are supplied as data on stdin and are never imported or executed. */
export async function analysePythonProject(
  files: readonly PythonTaintInput[],
  run: Runner,
  env: NodeJS.ProcessEnv,
): Promise<PythonTaintResult> {
  const result: PythonTaintResult = { flows: [], notes: [] };
  const batches: PythonTaintInput[][] = [];
  let batch: PythonTaintInput[] = [];
  let size = 0;
  let totalBytes = 0;
  let acceptedFiles = 0;
  let skipped = 0;

  for (const file of files) {
    const bytes = Buffer.byteLength(file.text, 'utf8');
    if (acceptedFiles >= MAX_FILES || totalBytes + bytes > MAX_TOTAL_BYTES) {
      skipped++;
      continue;
    }
    if (bytes > MAX_BATCH_BYTES) {
      result.notes.push(`Python AST skipped ${file.path}: file exceeds the parser input limit.`);
      continue;
    }
    if (batch.length && size + bytes > MAX_BATCH_BYTES) {
      batches.push(batch);
      batch = [];
      size = 0;
    }
    batch.push(file);
    size += bytes;
    totalBytes += bytes;
    acceptedFiles++;
  }

  if (batch.length) batches.push(batch);
  if (skipped > 0) {
    result.notes.push(
      `Python AST analysis input budget skipped ${skipped} file(s); those files were not fully analysed.`,
    );
  }

  for (const group of batches) {
    const args = ['-I', '-S', '-c', ANALYSER];
    const options = {
      input: JSON.stringify({ files: group }),
      timeoutMs: 10_000,
      maxOutputBytes: 2_000_000,
      env: { ...env, PYTHONDONTWRITEBYTECODE: '1' },
    };
    let child = await run('python3', args, options);
    if (child.error?.message.includes('ENOENT')) child = await run('python', args, options);

    if (child.error || child.exitCode !== 0 || child.timedOut || child.truncated) {
      const reason = child.timedOut
        ? 'timed out'
        : child.error?.message.includes('ENOENT')
          ? 'python3/python is unavailable'
          : 'failed or exceeded its output limit';
      const diagnostic = child.stderr.replace(/[\\u0000-\\u001f\\u007f]/g, ' ').slice(0, 180);
      result.notes.push(
        `Python AST analysis ${reason}${diagnostic ? `: ${diagnostic}` : ''}; Python files were not represented as fully analysed.`,
      );
      continue;
    }

    try {
      const parsed = JSON.parse(child.stdout) as {
        results?: PythonTaintFlow[];
        notes?: string[];
      };
      if (Array.isArray(parsed.results)) result.flows.push(...parsed.results);
      if (Array.isArray(parsed.notes)) result.notes.push(...parsed.notes);
    } catch {
      result.notes.push(
        'Python AST analysis returned invalid output; Python files were not represented as fully analysed.',
      );
    }
  }

  if (files.length && batches.length === 0 && result.notes.length === 0) {
    result.notes.push('Python AST analysis skipped all files because they exceeded parser limits.');
  }
  return result;
}
