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

  it('recognises HTML sanitizers only in the HTML sink context', () => {
    const safeHtml = analyseTaint(
      'const value = req.query.name;\nelement.innerHTML = DOMPurify.sanitize(value);',
      'sample.ts',
    );
    expect(safeHtml.some((flow) => flow.class === 'xss')).toBe(false);

    const wrongContext = analyseTaint(
      'const value = req.query.name;\ndb.query(DOMPurify.sanitize(value));',
      'sample.ts',
    );
    expect(wrongContext.some((flow) => flow.class === 'sql')).toBe(true);
  });

  it('retains HTML sanitizer context through local aliases without trusting it for SQL', () => {
    const html = analyseTaint(
      'const value = req.query.name;\nconst safe = DOMPurify.sanitize(value);\nelement.innerHTML = safe;',
      'sample.ts',
    );
    expect(html.some((flow) => flow.class === 'xss')).toBe(false);

    const sql = analyseTaint(
      'const value = req.query.name;\nconst safe = DOMPurify.sanitize(value);\ndb.query(safe);',
      'sample.ts',
    );
    expect(sql.some((flow) => flow.class === 'sql')).toBe(true);
  });

  it('does not trust a sanitizer when an alternate branch reintroduces raw input', () => {
    const flows = analyseTaint(
      [
        'const value = req.query.name;',
        'let safe = DOMPurify.sanitize(value);',
        'if (useRaw) safe = value;',
        'element.innerHTML = safe;',
      ].join('\n'),
      'sample.ts',
    );
    expect(flows.some((flow) => flow.class === 'xss')).toBe(true);
  });

  it('recognises Hono request accessors as taint sources', () => {
    const sql = analyseTaint(
      'const name = c.req.query("name");\\ndb.query("SELECT * FROM users WHERE name = " + name);',
      'routes/hono.ts',
    );
    expect(sql.some((flow) => flow.class === 'sql')).toBe(true);

    const redirect = analyseTaint(
      'const next = c.req.param("next");\\nres.redirect(next);',
      'routes/hono.ts',
    );
    expect(redirect.some((flow) => flow.class === 'redirect')).toBe(true);
  });

  it('does not treat URL encoding as HTML sanitization', () => {
    const flows = analyseTaint(
      'const value = req.query.name;\\nelement.innerHTML = encodeURIComponent(value);',
      'sample.ts',
    );
    expect(flows.some((flow) => flow.class === 'xss')).toBe(true);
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
