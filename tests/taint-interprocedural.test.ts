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
